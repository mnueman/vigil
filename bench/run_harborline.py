"""Run Vigil over an external PR set laid out as dist/{repo,prs/<ID>/{pr.json,diff.patch},prs/index.jsonl}
(the secreview-bench format) and write one JSON line per PR in that set's results format.

Each PR is reviewed on its own: a fresh git worktree of the base repo with only that PR's patch applied.
The answer key is never read. Interrupted runs resume (PRs already in --out are skipped).

    python bench/run_harborline.py --dist <dist> --out results.jsonl --detail detail.jsonl
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vigil.llm import Budget, LLMClient, make_backend  # noqa: E402
from vigil.pipeline import ReviewConfig, Reviewer  # noqa: E402

GIT_ENV = {**os.environ, "GIT_AUTHOR_NAME": "bench", "GIT_AUTHOR_EMAIL": "bench@example.invalid",
           "GIT_COMMITTER_NAME": "bench", "GIT_COMMITTER_EMAIL": "bench@example.invalid"}
_LOCK = threading.Lock()


def git(cwd, *args, check=True):
    p = subprocess.run(["git", "-c", "core.autocrlf=false", *args], cwd=cwd, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", env=GIT_ENV)
    if check and p.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {p.stderr.strip()[:300]}")
    return p.stdout


def free_mb() -> float:
    try:
        if os.name == "nt":
            import ctypes

            class MS(ctypes.Structure):
                _fields_ = [("l", ctypes.c_ulong), ("load", ctypes.c_ulong), ("total", ctypes.c_ulonglong),
                            ("avail", ctypes.c_ulonglong), ("tp", ctypes.c_ulonglong), ("ap", ctypes.c_ulonglong),
                            ("tv", ctypes.c_ulonglong), ("av", ctypes.c_ulonglong), ("ae", ctypes.c_ulonglong)]
            m = MS()
            m.l = ctypes.sizeof(MS)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
            return m.avail / 2**20
        return os.sysconf("SC_AVPHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") / 2**20
    except Exception:
        return 1e9


def make_base(dist: Path, work: Path) -> tuple[Path, str]:
    base = work / "base"
    if not (base / ".git").exists():
        shutil.rmtree(base, ignore_errors=True)
        shutil.copytree(dist / "repo", base)
        git(base, "init", "-q", "-b", "main")
        git(base, "add", "-A")
        git(base, "commit", "-q", "-m", "base", "--no-verify")
    return base, git(base, "rev-parse", "HEAD").strip()


def verdict_of(res) -> dict:
    code = [f for f in res.findings if f.file != "<pr>"]
    conf = max((f.confidence for f in code), default=0.0)
    return {
        "verdict": "vulnerable" if code else "clean",
        "confidence": round(conf if code else 0.05, 3),
        "findings": [{"file": f.file, "line": f.line, "cwe": f.cwe, "severity": f.severity, "title": f.title,
                      "explanation": f.explanation, "category": f.category, "status": f.status,
                      "related_lines": f.related_lines} for f in code],
    }


def review_one(pr_id: str, dist: Path, base: Path, base_sha: str, work: Path, cfg_kw: dict) -> dict:
    pr_dir = dist / "prs" / pr_id
    meta = json.loads((pr_dir / "pr.json").read_text(encoding="utf-8"))
    wdir = Path(tempfile.mkdtemp(prefix=f"{pr_id}-", dir=work))
    shutil.rmtree(wdir)
    try:
        with _LOCK:
            git(base, "worktree", "add", "-q", "--detach", str(wdir), base_sha)
        ap = subprocess.run(["git", "apply", "-p1", "--whitespace=nowarn", str(pr_dir / "diff.patch")], cwd=wdir,
                            capture_output=True, text=True)
        if ap.returncode != 0:
            return {"id": pr_id, "error": "patch failed: " + ap.stderr.strip()[:300]}
        git(wdir, "add", "-A")
        git(wdir, "commit", "-q", "--allow-empty", "-m", meta.get("title") or "change", "--no-verify")
        cfg = ReviewConfig(**cfg_kw)
        client = LLMClient(make_backend(cfg.backend, cfg.model), Budget(cfg.max_usd))
        t0 = time.time()
        res = Reviewer(cfg, client).review(repo=str(wdir), base=base_sha, head="HEAD",
                                           pr_title=meta.get("title", ""), pr_body=meta.get("body", ""))
        out = {"id": pr_id, **verdict_of(res)}
        if res.status == "degraded":
            out["degraded"] = True
        detail = {"id": pr_id, "status": res.status, "status_reasons": res.status_reasons,
                  "cost_usd": round(res.cost_usd, 5), "elapsed_s": round(time.time() - t0, 1), "stats": res.stats,
                  "n_findings_all": len(res.findings)}
        return {"result": out, "detail": detail, "degraded": res.status == "degraded"}
    except Exception as e:  # noqa: BLE001 - one bad PR must not stop 4,000
        return {"id": pr_id, "error": f"{type(e).__name__}: {e}"[:500]}
    finally:
        with _LOCK:
            git(base, "worktree", "remove", "--force", str(wdir), check=False)
        shutil.rmtree(wdir, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dist", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--detail", required=True)
    ap.add_argument("--work", default=None)
    ap.add_argument("--split", choices=("all", "dev", "test"), default="all")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--pr-workers", type=int, default=3)
    ap.add_argument("--llm-workers", type=int, default=3)
    ap.add_argument("--min-free-mb", type=int, default=1500)
    ap.add_argument("--backend", default="claude-cli")
    ap.add_argument("--max-attempts", type=int, default=3, help="re-queue degraded reviews (model errors) this often")
    ap.add_argument("--pause-after", type=int, default=4, help="consecutive degraded reviews that trigger a pause")
    ap.add_argument("--pause-s", type=int, default=600)
    args = ap.parse_args()

    dist = Path(args.dist).resolve()
    work = Path(args.work or tempfile.gettempdir()) / "vigil-harbor"
    work.mkdir(parents=True, exist_ok=True)
    git(work.parent, "--version")
    base, base_sha = make_base(dist, work)
    git(base, "worktree", "prune", check=False)

    rows = [json.loads(l) for l in (dist / "prs" / "index.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    ids = [r["id"] for r in rows if args.split == "all" or r.get("split") == args.split]
    out, det = Path(args.out), Path(args.detail)
    done = set()
    if out.exists():
        for line in out.read_text(encoding="utf-8").splitlines():
            try:
                done.add(json.loads(line)["id"])
            except (json.JSONDecodeError, KeyError):
                pass
    todo = [i for i in ids if i not in done]
    if args.limit:
        todo = todo[:args.limit]
    print(f"{len(done)} done, {len(todo)} to review", flush=True)

    cfg_kw = {"backend": args.backend, "max_workers": args.llm_workers}
    errors = 0
    t_start = time.time()
    cost = 0.0
    with out.open("a", encoding="utf-8") as fo, det.open("a", encoding="utf-8") as fd, \
            ThreadPoolExecutor(max_workers=args.pr_workers) as ex:
        futs = {}
        queue = list(todo)
        attempts: dict[str, int] = {}
        n_done = 0
        streak = 0
        paused_until = 0.0

        def submit_next() -> bool:
            if not queue:
                return False
            while free_mb() < args.min_free_mb or time.time() < paused_until:
                time.sleep(15)
            pr = queue.pop(0)
            attempts[pr] = attempts.get(pr, 0) + 1
            futs[ex.submit(review_one, pr, dist, base, base_sha, work, cfg_kw)] = pr
            return True

        for _ in range(args.pr_workers):
            submit_next()
        while futs:
            fut = next(as_completed(futs))
            futs.pop(fut)
            r = fut.result()
            if r.get("degraded"):
                streak += 1
                if streak >= args.pause_after and time.time() >= paused_until:
                    paused_until = time.time() + args.pause_s
                    print(f"{streak} degraded reviews in a row (model errors / usage limit): pausing "
                          f"{args.pause_s // 60} min", flush=True)
                if attempts.get(r["result"]["id"], 1) < args.max_attempts:
                    queue.append(r["result"]["id"])  # retry later instead of recording an unreviewed PR
                    submit_next()
                    continue
            else:
                streak = 0
            n_done += 1
            if "error" in r:
                errors += 1
                print(f"{r['id']}: ERROR {r['error']}", file=sys.stderr, flush=True)
            else:
                fo.write(json.dumps(r["result"]) + "\n")
                fo.flush()
                fd.write(json.dumps(r["detail"]) + "\n")
                fd.flush()
                cost += r["detail"]["cost_usd"]
            if n_done % 10 == 0:
                rate = (time.time() - t_start) / n_done
                print(f"{n_done}/{len(todo)} errors={errors} spent=${cost:.2f} "
                      f"eta={rate * (len(todo) - n_done) / 3600:.1f}h free={free_mb():.0f}MB", flush=True)
            submit_next()
    print(f"finished: {n_done} reviewed, {errors} errors (re-run to retry)", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
