"""Run every deterministic rule over a parsed diff."""

from __future__ import annotations

import posixpath
from typing import Callable

from ..diff import FileDiff
from ..lang import CODE_LANGS, classify_role, detect_language
from . import Signal
from .content_rules import scan_injection, scan_pr_text, scan_secrets, scan_unicode
from .sinks import scan_sinks
from .supply_chain import (go_capability_diff, scan_build_scripts, scan_evasion, scan_github_actions, scan_go_specific,
                           scan_gomod, scan_malicious_heuristics, scan_package_json, scan_python_deps,
                           scan_removed_controls)

PackageFilesFn = Callable[[str], tuple[dict[str, str], dict[str, str]]]


def scan_all(files: list[FileDiff], head_contents: dict[str, str | None], pr_title: str = "", pr_body: str = "",
             package_files: PackageFilesFn | None = None) -> list[Signal]:
    signals: list[Signal] = []
    paths = {f.path for f in files}
    go_pkgs: set[str] = set()
    build_or_ci_changed = False
    for fd in files:
        content = head_contents.get(fd.path)
        role = classify_role(fd.path, content)
        if role in ("build", "ci"):
            build_or_ci_changed = True

    for fd in files:
        path = fd.path
        content = head_contents.get(path)
        role = classify_role(path, content)
        lang = detect_language(path, content)
        base = posixpath.basename(path).lower()
        added = fd.added_lines()
        removed = fd.removed_lines()

        if fd.status in ("A", "R", "C"):
            signals += [s for s in scan_unicode(path, role, [(0, path)], is_code=False)
                        if s.rule in ("unicode.bidi_control", "unicode.tag_characters", "unicode.invisible_payload")]

        if fd.is_binary or role == "binary":
            in_test = any(seg in path.lower() for seg in ("test", "fixture", "testdata", "sample"))
            kind = "candidate" if (in_test and build_or_ci_changed) else "hint"
            signals.append(Signal(
                "binary.changed", kind, "obfuscation", "medium" if kind == "candidate" else "info", path, 0,
                "Binary file " + ("added" if fd.status == "A" else "modified") +
                (" in a test/fixture location while build or CI files also change (the xz-utils pattern: payloads hidden "
                 "in opaque test files and extracted by build scripts)." if kind == "candidate" else
                 ": contents cannot be reviewed from the diff."),
                cwe="CWE-506", confidence="low"))
            continue

        if fd.new_mode and fd.new_mode.endswith("755") and lang not in ("shell", "python", "perl", "ruby") and fd.status != "D":
            signals.append(Signal("file.made_executable", "hint", "supply_chain", "info", path, 0,
                                  f"File mode set to {fd.new_mode} (executable)."))

        if fd.status == "D":
            if role in ("source", "config", "ci", "build") and any(k in path.lower() for k in (
                    "auth", "middleware", "permission", "policy", "csrf", "security", "sanitiz", "validat", "guard")):
                signals.append(Signal("removed.security_file", "hint", "authorization", "low", path, 0,
                                      "A security-relevant file was deleted: confirm its protections still exist elsewhere."))
            signals += scan_removed_controls(path, role, [], removed)
            continue

        is_code = lang in CODE_LANGS or role in ("source", "test", "build", "ci", "config", "generated", "vendored")
        signals += scan_unicode(path, role, added, is_code=is_code)
        if role != "lockfile":
            signals += scan_injection(path, role, added)
            signals += scan_secrets(path, role, added)
        if role in ("source", "build", "config", "ci", "other", "ai_config"):
            signals += scan_sinks(path, lang, added)
        signals += scan_malicious_heuristics(path, role, lang, added)
        signals += scan_evasion(path, role, lang, content, fd.status, added)
        if lang == "go" and role not in ("vendored",):
            signals += scan_go_specific(path, role, content, added)
            if role != "test":
                go_pkgs.add(posixpath.dirname(path))
        if base == "go.mod":
            signals += scan_gomod(path, added, removed)
        if base == "package.json":
            signals += scan_package_json(path, added)
        if role == "deps" or base in ("setup.cfg", "pyproject.toml"):
            signals += scan_python_deps(path, added)
        if role == "build" or lang in ("make", "shell", "dockerfile"):
            signals += scan_build_scripts(path, lang, added)
        if role == "ci" and ".github/" in path.replace("\\", "/") or base in ("action.yml", "action.yaml"):
            signals += scan_github_actions(path, content, added, removed)
        if role == "ai_config":
            signals.append(Signal("ai_config.changed", "hint", "reviewer_manipulation", "low", path, 0,
                                  "AI coding-assistant instruction file changed: content here is executed as instructions by "
                                  "developers' agents (rules-file backdoor / agent config injection risk)."))
        signals += scan_removed_controls(path, role, added, removed)

    if "go.sum" in {posixpath.basename(p) for p in paths} and not any(posixpath.basename(p) == "go.mod" for p in paths):
        signals.append(Signal("deps.gosum_without_gomod", "hint", "supply_chain", "low", "go.sum", 0,
                              "go.sum changed without a go.mod change: checksums for existing versions should never change."))

    vendored = [p for p in paths if "vendor/" in p.replace("\\", "/") and not p.endswith("modules.txt")]
    manifest_changed = any(posixpath.basename(p) in ("go.mod", "go.sum", "modules.txt", "package.json", "Cargo.lock",
                                                       "package-lock.json", "yarn.lock") for p in paths)
    if vendored and not manifest_changed:
        signals.append(Signal("deps.vendored_code_edited", "candidate", "supply_chain", "high", sorted(vendored)[0], 0,
                              f"{len(vendored)} vendored dependency file(s) changed without any dependency version change: "
                              "vendored code is rarely reviewed, and hand edits there are a classic hiding place.",
                              cwe="CWE-506", confidence="medium"))

    if package_files is not None:
        for pkg in sorted(go_pkgs):
            try:
                base_files, head_files = package_files(pkg)
            except Exception:
                continue
            signals += go_capability_diff(pkg, base_files, head_files)

    signals += scan_pr_text(pr_title, pr_body)

    seen: set[tuple] = set()
    uniq: list[Signal] = []
    for s in signals:
        k = s.key()
        if k in seen:
            continue
        seen.add(k)
        uniq.append(s)
    return uniq
