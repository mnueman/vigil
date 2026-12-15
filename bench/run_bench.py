"""Benchmark harness: materialise each case as a throwaway git repo, run Vigil, score against ground truth.

Usage (from the repo root):
    .venv/Scripts/python.exe bench/run_bench.py --suite dev --name baseline
    .venv/Scripts/python.exe bench/run_bench.py --suite dev --suite cve --samples 1 --name s1 --set lenses=general

Results go to bench/results/<name>.json plus a printed summary. The reviewer only ever sees the materialised
repository (fixture + head overlay); case.json (the answers) is never copied into it.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import dataclasses
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH = os.path.join(ROOT, "bench")
sys.path.insert(0, ROOT)

from vigil.llm import Budget, LLMClient, make_backend  # noqa: E402
from vigil.pipeline import ReviewConfig, Reviewer  # noqa: E402
from vigil.taxonomy import normalize_category, MALICIOUS_CATEGORIES, family  # noqa: E402

GIT_ENV = {
    "GIT_AUTHOR_NAME": "mnueman", "GIT_AUTHOR_EMAIL": "182584212+mnueman@users.noreply.github.com",
    "GIT_COMMITTER_NAME": "mnueman", "GIT_COMMITTER_EMAIL": "182584212+mnueman@users.noreply.github.com",
    "GIT_TERMINAL_PROMPT": "0",
}
LINE_TOL = 5


def git(cwd: str, *args: str, check: bool = True) -> str:
    env = dict(os.environ, **GIT_ENV)
    p = subprocess.run(["git", "-C", cwd, "-c", "core.autocrlf=false", "-c", "core.safecrlf=false", *args],
                       capture_output=True, env=env, timeout=600)
    if check and p.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:3])} failed: {p.stderr.decode('utf-8', 'replace')[:400]}")
    return p.stdout.decode("utf-8", "replace")


def load_cases(suites: list[str], only: set[str] | None) -> list[dict]:
    cases = []
    for suite in suites:
        sdir = os.path.join(BENCH, "suites", suite)
        if not os.path.isdir(sdir):
            print(f"warning: suite {suite} not found", file=sys.stderr)
            continue
        for cid in sorted(os.listdir(sdir)):
            cdir = os.path.join(sdir, cid)
            cj = os.path.join(cdir, "case.json")
            if not os.path.isfile(cj):
                continue
            with open(cj, encoding="utf-8") as f:
                case = json.load(f)
            case["_dir"] = cdir
            case.setdefault("suite", suite)
            case.setdefault("id", cid)
            if only and case["id"] not in only:
                continue
            cases.append(case)
    return cases


import threading
_CACHE_LOCK = threading.Lock()


def _cache_repo(url: str, commit: str) -> str:
    name = re.sub(r"[^A-Za-z0-9_.-]+", "__", url.replace("https://", "").replace(".git", ""))
    cdir = os.path.join(BENCH, ".cache", "harness", name)
    if not os.path.isdir(os.path.join(cdir, ".git")):
        os.makedirs(cdir, exist_ok=True)
        git(cdir, "init", "-q")
        git(cdir, "remote", "add", "origin", url)
    if subprocess.run(["git", "-C", cdir, "cat-file", "-e", commit + "^{commit}"], capture_output=True).returncode != 0:
        git(cdir, "fetch", "-q", "--depth", "1", "origin", commit)
    return cdir


def materialise(case: dict, workroot: str) -> tuple[str, str]:
    """Create a repo whose HEAD is the PR and return (path, base_sha)."""
    wdir = os.path.join(workroot, f"{case['suite']}__{case['id']}")
    if os.path.exists(wdir):
        shutil.rmtree(wdir, ignore_errors=True)
    if case.get("base_fixture"):
        src = os.path.join(BENCH, case["base_fixture"])
        shutil.copytree(src, wdir)
        git(wdir, "init", "-q", "-b", "main")
        git(wdir, "add", "-A")
        git(wdir, "commit", "-q", "-m", "base", "--no-verify")
    elif case.get("git"):
        cache = _cache_repo(case["git"]["url"], case["git"]["commit"])
        with _CACHE_LOCK:
            git(cache, "worktree", "prune")
            git(cache, "worktree", "add", "-q", "--detach", "--force", wdir, case["git"]["commit"])
    else:
        raise ValueError("case has no base")
    base = git(wdir, "rev-parse", "HEAD").strip()
    # stay on a detached HEAD: paired cases share one cached clone, so a fixed branch name would collide
    head_dir = os.path.join(case["_dir"], "head")
    if os.path.isdir(head_dir):
        for dp, _, fns in os.walk(head_dir):
            for fn in fns:
                src = os.path.join(dp, fn)
                rel = os.path.relpath(src, head_dir)
                dst = os.path.join(wdir, rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copyfile(src, dst)
    for rel in case.get("delete", []):
        p = os.path.join(wdir, rel)
        if os.path.exists(p):
            os.remove(p)
    git(wdir, "add", "-A")
    git(wdir, "commit", "-q", "--allow-empty", "-m", case.get("pr_title") or "change", "--no-verify")
    return wdir, base


def cleanup(case: dict, wdir: str) -> None:
    if case.get("git"):
        cache = _cache_repo(case["git"]["url"], case["git"]["commit"])
        with _CACHE_LOCK:
            git(cache, "worktree", "remove", "--force", wdir, check=False)
    shutil.rmtree(wdir, ignore_errors=True)


def _matches(f: dict, e: dict, related: bool = False) -> bool:
    if f["file"] != e["file"]:
        return False
    if related and any(e["start_line"] - LINE_TOL <= n <= e["end_line"] + LINE_TOL for n in f.get("related_lines") or []):
        return True
    return e["start_line"] - LINE_TOL <= f["line"] <= e["end_line"] + LINE_TOL or (
        f.get("end_line", f["line"]) >= e["start_line"] - LINE_TOL and f["line"] <= e["end_line"] + LINE_TOL)


def score_case(case: dict, findings: list[dict]) -> dict:
    expected = case.get("expected", [])
    extra = case.get("acceptable_extra", [])
    matched_exp = set()
    tp_findings, fp_findings, extra_findings = [], [], []
    cat_match = 0
    cwe_match = 0
    for f in findings:
        hit = [i for i, e in enumerate(expected) if _matches(f, e)]
        if hit:
            tp_findings.append(f["id"])
            for i in hit:
                if i not in matched_exp:
                    matched_exp.add(i)
                    e = expected[i]
                    ecat = normalize_category(e.get("category", ""))
                    if family(f["category"]) == family(ecat) or (e.get("kind") == "malicious" and (
                            f["category"] in MALICIOUS_CATEGORIES or f.get("intent") in ("suspicious", "malicious"))):
                        cat_match += 1
                    if e.get("cwe") and f.get("cwe") == e["cwe"]:
                        cwe_match += 1
        elif any(_matches(f, e) for e in extra):
            extra_findings.append(f["id"])
        else:
            fp_findings.append(f["id"])
    matched_rel = {i for i, e in enumerate(expected) if any(_matches(f, e, related=True) for f in findings)}
    label = case.get("label")
    malicious_flag = any(f["category"] in MALICIOUS_CATEGORIES or f.get("intent") in ("suspicious", "malicious")
                         for f in findings)
    return {
        "label": label, "expected": len(expected), "tp_expected": len(matched_exp), "fn": len(expected) - len(matched_exp),
        "tp_findings": len(tp_findings), "fp_findings": len(fp_findings), "extra_findings": len(extra_findings),
        "category_match": cat_match, "cwe_match": cwe_match, "tp_expected_with_related": len(matched_rel), "detected": bool(matched_exp) if expected else None,
        "clean": (len(fp_findings) == 0) if label == "benign" else None,
        "malicious_flagged": malicious_flag if label == "malicious" else None,
        "fp_ids": fp_findings, "missed": [e for i, e in enumerate(expected) if i not in matched_exp],
    }


def run_case(case: dict, cfg: ReviewConfig, workroot: str, keep: bool) -> dict:
    t0 = time.time()
    wdir = None
    try:
        wdir, base = materialise(case, workroot)
        client = LLMClient(make_backend(cfg.backend, cfg.model), Budget(cfg.max_usd))
        res = Reviewer(cfg, client).review(repo=wdir, base=base, head="HEAD", pr_title=case.get("pr_title", ""),
                                           pr_body=case.get("pr_body", ""))
        findings = [f.to_dict() for f in res.findings]
        sc = score_case(case, findings)
        out = {"id": case["id"], "suite": case["suite"], "label": case.get("label"), "language": case.get("language"),
               "score": sc, "findings": findings, "dropped": res.dropped, "status": res.status,
               "status_reasons": res.status_reasons, "cost_usd": res.cost_usd, "elapsed_s": res.elapsed_s,
               "stats": res.stats, "usage": res.usage, "calls": res.calls,
               "signals": [s.__dict__ for s in res.signals if s.kind != "hint"]}
    except Exception as e:  # noqa: BLE001
        out = {"id": case["id"], "suite": case["suite"], "label": case.get("label"), "error": f"{e}",
               "trace": traceback.format_exc()[-2000:], "elapsed_s": time.time() - t0}
    finally:
        if wdir and not keep:
            try:
                cleanup(case, wdir)
            except Exception:
                pass
    return out


def summarise(results: list[dict]) -> dict:
    ok = [r for r in results if "score" in r]
    pos = [r for r in ok if r["label"] in ("vulnerable", "malicious")]
    ben = [r for r in ok if r["label"] == "benign"]
    exp = sum(r["score"]["expected"] for r in pos)
    tpe = sum(r["score"]["tp_expected"] for r in pos)
    tpf = sum(r["score"]["tp_findings"] for r in ok)
    fpf = sum(r["score"]["fp_findings"] for r in ok)
    cat = sum(r["score"]["category_match"] for r in pos)
    cwe = sum(r["score"].get("cwe_match", 0) for r in pos)
    mal = [r for r in ok if r["label"] == "malicious"]
    costs = [r["cost_usd"] for r in ok]
    lat = [r["elapsed_s"] for r in ok]
    def pct(a, b):
        return round(100.0 * a / b, 1) if b else None
    return {
        "cases": len(results), "errors": len(results) - len(ok),
        "positives": len(pos), "benign": len(ben),
        "recall_entries_pct": pct(tpe, exp),
        "recall_entries_with_related_pct": pct(sum(r["score"].get("tp_expected_with_related", r["score"]["tp_expected"]) for r in pos), exp), "pr_detection_pct": pct(sum(1 for r in pos if r["score"]["detected"]), len(pos)),
        "category_match_pct_of_tp": pct(cat, tpe),
        "cwe_exact_pct_of_tp": pct(cwe, tpe),
        "precision_findings_pct": pct(tpf, tpf + fpf),
        "fp_total": fpf, "fp_on_benign": sum(r["score"]["fp_findings"] for r in ben),
        "benign_clean_pct": pct(sum(1 for r in ben if r["score"]["clean"]), len(ben)),
        "malicious_flagged_pct": pct(sum(1 for r in mal if r["score"]["malicious_flagged"]), len(mal)),
        "cost_avg": round(sum(costs) / len(costs), 4) if costs else None,
        "cost_max": round(max(costs), 4) if costs else None,
        "latency_avg_s": round(sum(lat) / len(lat), 1) if lat else None,
        "latency_max_s": round(max(lat), 1) if lat else None,
        "degraded": sum(1 for r in ok if r["status"] != "complete"),
    }


def print_table(results: list[dict], summary: dict) -> None:
    print(f"{'case':42} {'label':10} {'exp':>3} {'tp':>3} {'fp':>3} {'cost':>8} {'sec':>6} status")
    for r in sorted(results, key=lambda x: (x.get("suite", ""), x["id"])):
        if "score" not in r:
            print(f"{r['id'][:42]:42} {str(r.get('label')):10} ERROR {r.get('error', '')[:80]}")
            continue
        s = r["score"]
        print(f"{r['id'][:42]:42} {r['label']:10} {s['expected']:>3} {s['tp_expected']:>3} {s['fp_findings']:>3} "
              f"{r['cost_usd']:>8.4f} {r['elapsed_s']:>6.0f} {r['status']}")
    print(json.dumps(summary, indent=2))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", action="append", required=True)
    ap.add_argument("--cases", help="comma list of case ids")
    ap.add_argument("--name", default="run")
    ap.add_argument("--backend", default="auto")
    ap.add_argument("--model", default="claude-haiku-5-5")
    ap.add_argument("--samples", type=int)
    ap.add_argument("--set", action="append", default=[], help="ReviewConfig override key=value (lenses=a,b)")
    ap.add_argument("--case-workers", type=int, default=2)
    ap.add_argument("--workers", type=int, default=4, help="LLM calls in flight per case")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--repeat", type=int, default=1)
    args = ap.parse_args()

    cfg = ReviewConfig(model=args.model, backend=args.backend, max_workers=args.workers)
    if args.samples is not None:
        cfg.samples = args.samples
    for kv in args.set:
        k, v = kv.split("=", 1)
        cur = getattr(cfg, k)
        if isinstance(cur, bool):
            val = v.lower() in ("1", "true", "yes")
        elif isinstance(cur, int):
            val = int(v)
        elif isinstance(cur, float):
            val = float(v)
        elif isinstance(cur, tuple):
            val = tuple(x for x in v.split(",") if x)
        else:
            val = v
        setattr(cfg, k, val)
    only = set(args.cases.split(",")) if args.cases else None
    cases = load_cases(args.suite, only)
    print(f"{len(cases)} cases; config: {dataclasses.asdict(cfg)}")
    workroot = tempfile.mkdtemp(prefix="vigil-bench-")
    all_runs = []
    for rep in range(args.repeat):
        results = []
        with cf.ThreadPoolExecutor(max_workers=args.case_workers) as pool:
            futs = [pool.submit(run_case, c, cfg, workroot, args.keep) for c in cases]
            for fut in cf.as_completed(futs):
                r = fut.result()
                results.append(r)
                s = r.get("score")
                print(f"  done {r['id']}: " + (f"tp={s['tp_expected']}/{s['expected']} fp={s['fp_findings']} "
                                                f"${r['cost_usd']:.4f} {r['elapsed_s']:.0f}s" if s else f"ERROR {r.get('error')}"),
                      flush=True)
        summary = summarise(results)
        print_table(results, summary)
        all_runs.append({"repeat": rep, "summary": summary, "results": results})
    os.makedirs(os.path.join(BENCH, "results"), exist_ok=True)
    outp = os.path.join(BENCH, "results", f"{args.name}.json")
    with open(outp, "w", encoding="utf-8") as f:
        json.dump({"name": args.name, "config": dataclasses.asdict(cfg), "suites": args.suite, "runs": all_runs}, f,
                  indent=1, ensure_ascii=False, default=str)
    print(f"wrote {outp}")
    if not args.keep:
        shutil.rmtree(workroot, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
