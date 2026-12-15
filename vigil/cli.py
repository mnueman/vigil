"""Command-line entry point.

    python -m vigil review --repo . --base origin/main --head HEAD --format text,json,sarif,md --out-dir vigil-out
    python -m vigil signals --repo . --base origin/main          # deterministic tripwires only, no LLM, no cost

Configuration is read only from --config (pass a file from the base branch or your CI repo). Vigil never reads
configuration from the pull request itself: a PR must not be able to turn the reviewer off.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys
import tomllib

from .pipeline import ReviewConfig, Reviewer
from .taxonomy import SEV_RANK


def _load_config(path: str | None, args: argparse.Namespace) -> ReviewConfig:
    cfg = ReviewConfig()
    if path:
        with open(path, "rb") as f:
            data = tomllib.load(f)
        data = data.get("vigil", data)
        for fld in dataclasses.fields(ReviewConfig):
            if fld.name in data:
                val = data[fld.name]
                if fld.name == "lenses":
                    val = tuple(val)
                setattr(cfg, fld.name, val)
    overrides = {
        "model": args.model, "backend": args.backend, "max_usd": args.max_usd, "samples": args.samples,
        "hunt_effort": args.effort, "verify_effort": args.verify_effort, "max_workers": args.workers,
        "min_confidence": args.min_confidence, "min_severity": args.min_severity,
    }
    for k, v in overrides.items():
        if v is not None:
            setattr(cfg, k, v)
    if args.lenses:
        cfg.lenses = tuple(x.strip() for x in args.lenses.split(",") if x.strip())
    if args.no_verify:
        cfg.verify = False
    if args.report_dos:
        cfg.report_dos = True
    if args.use_pr_text:
        cfg.use_pr_text = True
    return cfg


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vigil", description="Security-focused pull request review with a small LLM.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("review", "signals"):
        p = sub.add_parser(name)
        p.add_argument("--repo", help="path to a git checkout containing both revisions")
        p.add_argument("--base", help="base revision (target branch); the merge-base with --head is used")
        p.add_argument("--head", default="HEAD", help="head revision (the PR)")
        p.add_argument("--diff", help="review a unified diff file instead of computing one (repo optional, for context)")
        p.add_argument("--pr-title", default="")
        p.add_argument("--pr-body-file", help="file with the PR description (used only by deterministic checks unless --use-pr-text)")
        p.add_argument("--config", help="TOML config (trusted location only)")
        p.add_argument("--format", default="text", help="comma list of text,json,sarif,md")
        p.add_argument("--out-dir", help="write vigil.json / vigil.sarif / vigil.md here")
        p.add_argument("--debug", action="store_true", help="include dropped candidates, signals and call log in JSON")
    rp = sub.choices["review"]
    rp.add_argument("--model")
    rp.add_argument("--backend", choices=["auto", "anthropic", "claude-cli"])
    rp.add_argument("--max-usd", type=float)
    rp.add_argument("--samples", type=int)
    rp.add_argument("--lenses", help="comma list from: injection,access,crypto_secrets,malicious,general")
    rp.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "max"])
    rp.add_argument("--verify-effort", choices=["low", "medium", "high", "xhigh", "max"])
    rp.add_argument("--workers", type=int)
    rp.add_argument("--min-confidence", type=float)
    rp.add_argument("--no-verify", action="store_true")
    rp.add_argument("--report-dos", action="store_true")
    rp.add_argument("--min-severity", choices=["low", "medium", "high", "critical"], default=None,
                    help="drop non-malicious findings below this severity (default medium)")
    rp.add_argument("--use-pr-text", action="store_true", help="show the PR title/description to the malicious-intent pass")
    rp.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "never"], default="never",
                    help="exit 1 when a finding at or above this severity is reported")
    rp.add_argument("--fail-closed", action="store_true", help="exit 3 when the review is partial or degraded")
    args = ap.parse_args(argv)

    diff_text = None
    if args.diff:
        with open(args.diff, encoding="utf-8", errors="replace") as f:
            diff_text = f.read()
    pr_body = ""
    if args.pr_body_file:
        with open(args.pr_body_file, encoding="utf-8", errors="replace") as f:
            pr_body = f.read()

    if args.cmd == "signals":
        return _signals_only(args, diff_text, pr_body)

    cfg = _load_config(args.config, args)
    reviewer = Reviewer(cfg)
    res = reviewer.review(repo=args.repo, base=args.base, head=args.head, diff_text=diff_text,
                          pr_title=args.pr_title, pr_body=pr_body)
    from .report import to_json, to_markdown, to_sarif, to_text
    fmts = [x.strip() for x in args.format.split(",") if x.strip()]
    renders = {"text": lambda: to_text(res), "json": lambda: to_json(res, args.debug),
               "sarif": lambda: to_sarif(res), "md": lambda: to_markdown(res)}
    if args.out_dir:
        os.makedirs(args.out_dir, exist_ok=True)
        names = {"json": "vigil.json", "sarif": "vigil.sarif", "md": "vigil.md", "text": "vigil.txt"}
        for fm in fmts:
            with open(os.path.join(args.out_dir, names[fm]), "w", encoding="utf-8") as f:
                f.write(renders[fm]())
        print(to_text(res))
    else:
        for fm in fmts:
            print(renders[fm]())
    if args.fail_closed and res.status != "complete":
        return 3
    if args.fail_on != "never":
        th = SEV_RANK[args.fail_on]
        if any(SEV_RANK.get(f.severity, 0) >= th for f in res.findings):
            return 1
    return 0


def _signals_only(args, diff_text, pr_body) -> int:
    from . import gitutil
    from .diff import parse_unified_diff
    from .signals import scan_all
    repo = args.repo
    head_sha = base_sha = None
    if repo:
        head_sha = gitutil.rev_parse(repo, args.head)
        if args.base:
            base_sha = gitutil.merge_base(repo, gitutil.rev_parse(repo, args.base), head_sha)
        if diff_text is None:
            diff_text = gitutil.diff(repo, base_sha, head_sha)
    files = parse_unified_diff(diff_text or "")
    head = {fd.path: (gitutil.cat_file(repo, head_sha, fd.path) if repo and fd.status != "D" else None) for fd in files}
    sigs = scan_all(files, head, args.pr_title, pr_body)
    for s in sigs:
        if s.kind == "hint" and not args.debug:
            continue
        print(json.dumps({k: v for k, v in s.__dict__.items() if v not in ("", {}, None)}, ensure_ascii=False))
    return 1 if any(s.kind == "finding" for s in sigs) else 0


if __name__ == "__main__":
    sys.exit(main())
