"""Read-only git helpers.

Vigil reviews attacker-controlled pull requests, so every git call here is
read-only and switches off features that could run commands configured by the
repository or the environment: external diff drivers, textconv filters,
fsmonitor hooks and pagers. Blob contents are read with `git cat-file`, which
applies no filters.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass

_SAFE_CONFIG = [
    "-c", "core.fsmonitor=false",
    "-c", "core.untrackedCache=false",
    "-c", "core.quotePath=false",
    "-c", "core.pager=cat",
    "-c", "color.ui=never",
    "-c", "diff.noprefix=false",
    "-c", "diff.mnemonicPrefix=false",
    "-c", "diff.relative=false",
    "-c", "grep.fallbackToNoIndex=false",
]

_DROP_ENV = (
    "GIT_EXTERNAL_DIFF",
    "GIT_DIFF_OPTS",
    "GIT_PAGER",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
)


class GitError(RuntimeError):
    pass


def _env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _DROP_ENV and not k.startswith("GIT_CONFIG_KEY_") and not k.startswith("GIT_CONFIG_VALUE_")}
    env.update({
        "GIT_PAGER": "cat",
        "PAGER": "cat",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_ASKPASS": "",
        "SSH_ASKPASS": "",
    })
    return env


def run_git(repo: str, args: list[str], *, check: bool = True, input_bytes: bytes | None = None,
            timeout: float = 120.0) -> bytes:
    cmd = ["git", "-C", repo, *_SAFE_CONFIG, *args]
    proc = subprocess.run(cmd, input=input_bytes, capture_output=True, env=_env(), timeout=timeout)
    if check and proc.returncode != 0:
        raise GitError(f"git {' '.join(args[:3])} failed ({proc.returncode}): {proc.stderr.decode('utf-8', 'replace').strip()[:500]}")
    return proc.stdout


def decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def rev_parse(repo: str, ref: str) -> str:
    return decode(run_git(repo, ["rev-parse", "--verify", "--end-of-options", ref + "^{commit}"])).strip()


def merge_base(repo: str, a: str, b: str) -> str:
    return decode(run_git(repo, ["merge-base", "--end-of-options", a, b])).strip()


def diff(repo: str, base: str, head: str, unified: int = 3) -> str:
    """Unified diff of what `head` adds on top of `base` (merge-base semantics, like a PR)."""
    mb = merge_base(repo, base, head)
    out = run_git(repo, [
        "diff", "--no-color", "--no-ext-diff", "--no-textconv", "--find-renames",
        f"-U{unified}", "--src-prefix=a/", "--dst-prefix=b/", "--end-of-options", mb, head, "--",
    ])
    return decode(out)


def cat_file(repo: str, rev: str, path: str, max_bytes: int = 2_000_000) -> str | None:
    """Raw blob content at rev:path, or None if it does not exist or is too large."""
    try:
        size_out = run_git(repo, ["cat-file", "-s", f"{rev}:{path}"], check=True)
        if int(size_out.strip() or b"0") > max_bytes:
            return None
        return decode(run_git(repo, ["cat-file", "blob", f"{rev}:{path}"]))
    except (GitError, ValueError):
        return None


def ls_tree(repo: str, rev: str) -> list[str]:
    out = run_git(repo, ["ls-tree", "-r", "-z", "--name-only", "--full-tree", rev])
    return [p for p in decode(out).split("\0") if p]


@dataclass
class GrepHit:
    path: str
    line: int
    text: str


def grep(repo: str, rev: str, pattern: str, *, fixed: bool = False, word: bool = False,
         ignore_case: bool = False, pathspecs: list[str] | None = None,
         max_hits: int = 200) -> list[GrepHit]:
    """`git grep` over the tree at `rev` (not the working tree). Binary files are skipped."""
    args = ["grep", "-n", "-I", "--no-color", "--full-name", "-z"]
    args.append("-F" if fixed else "-E")
    if word:
        args.append("-w")
    if ignore_case:
        args.append("-i")
    args += ["-e", pattern, "--end-of-options", rev, "--"]
    if pathspecs:
        args += pathspecs
    try:
        out = run_git(repo, args, check=False, timeout=60)
    except subprocess.TimeoutExpired:
        return []
    hits: list[GrepHit] = []
    prefix = rev + ":"
    for raw in decode(out).split("\n"):
        if not raw:
            continue
        parts = raw.split("\0")
        if len(parts) < 3:
            continue
        path, lineno, text = parts[0], parts[1], "\0".join(parts[2:])
        if path.startswith(prefix):
            path = path[len(prefix):]
        try:
            hits.append(GrepHit(path=path, line=int(lineno), text=text))
        except ValueError:
            continue
        if len(hits) >= max_hits:
            break
    return hits
