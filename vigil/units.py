"""Turn a parsed diff into prioritised, token-budgeted review units."""

from __future__ import annotations

import math
import posixpath
from dataclasses import dataclass, field

from .context import (FileView, Retriever, RelatedSnippet, est_tokens, format_related, render_view, split_regions,
                      view_regions_for)
from .diff import FileDiff
from .lang import classify_role, detect_language, is_security_sensitive_path
from .signals import Signal
from .taxonomy import SEV_RANK

ROLE_WEIGHT = {"ci": 3.0, "build": 2.5, "ai_config": 2.0, "source": 2.0, "config": 1.5, "other": 1.0,
               "generated": 0.8, "test": 0.6, "vendored": 0.8, "deps": 1.5, "docs": 0.3}
SKIP_ROLES = {"lockfile", "binary"}


@dataclass
class Segment:
    path: str
    lang: str
    role: str
    view: FileView
    risk: float
    defined_names: list[str] = field(default_factory=list)
    added_text: list[str] = field(default_factory=list)


@dataclass
class Unit:
    uid: str
    segments: list[Segment]
    hints: list[Signal] = field(default_factory=list)
    related: str = ""
    risk: float = 0.0

    @property
    def paths(self) -> list[str]:
        return sorted({s.path for s in self.segments})

    @property
    def langs(self) -> list[str]:
        out: list[str] = []
        for s in self.segments:
            if s.lang not in out:
                out.append(s.lang)
        return out

    @property
    def has_ci(self) -> bool:
        return any(s.role in ("ci", "build") for s in self.segments)

    @property
    def code_tokens(self) -> int:
        return sum(s.view.tokens for s in self.segments)


@dataclass
class Skipped:
    path: str
    reason: str


def _risk(fd: FileDiff, role: str, sig_by_file: dict[str, list[Signal]], n_lines: int) -> float:
    r = ROLE_WEIGHT.get(role, 1.0)
    if is_security_sensitive_path(fd.path):
        r *= 1.4
    sigs = sig_by_file.get(fd.path, [])
    r += min(2.0, 0.15 * sum(1 for s in sigs if s.kind == "hint"))
    r += 1.0 * sum(1 for s in sigs if s.kind in ("candidate", "finding"))
    r += math.log2(1 + n_lines) / 3
    return round(r, 3)


def build_units(files: list[FileDiff], head: dict[str, str | None], signals: list[Signal], retriever: Retriever,
                unit_tokens: int = 14000, segment_lines: int = 350, related_tokens: int = 5000,
                include_tests: bool = True) -> tuple[list[Unit], list[Skipped]]:
    sig_by_file: dict[str, list[Signal]] = {}
    for s in signals:
        sig_by_file.setdefault(s.file, []).append(s)

    segments: list[Segment] = []
    skipped: list[Skipped] = []
    for fd in files:
        content = head.get(fd.path)
        role = classify_role(fd.path, content)
        lang = detect_language(fd.path, content)
        strong_sig = any(s.kind in ("candidate", "finding") for s in sig_by_file.get(fd.path, []))
        if fd.is_binary or role in SKIP_ROLES:
            skipped.append(Skipped(fd.path, f"{'binary' if fd.is_binary else role}: deterministic checks only"))
            continue
        if role == "docs" and not strong_sig:
            skipped.append(Skipped(fd.path, "documentation: deterministic checks only"))
            continue
        if role == "vendored" and not strong_sig:
            skipped.append(Skipped(fd.path, "vendored dependency code: deterministic checks only"))
            continue
        if role == "test" and not include_tests and not strong_sig:
            skipped.append(Skipped(fd.path, "test file"))
            continue
        if not fd.hunks and fd.status != "D":
            continue
        head_lines = content.split("\n") if content is not None and fd.status != "D" else None
        if head_lines is not None:
            regions = view_regions_for(fd, lang, head_lines)
            chunks = split_regions(regions, segment_lines) or [[]]
        else:
            chunks = [[]]
        n_changed = fd.n_added + fd.n_removed
        risk = _risk(fd, role, sig_by_file, n_changed)
        for chunk in chunks:
            view = render_view(fd, lang, role, head_lines, None, chunk if head_lines is not None else None,
                               max_lines=segment_lines + 60)
            added_in = [t for n, t in fd.added_lines() if any(a <= n <= b for a, b in chunk)] if chunk else [t for _, t in fd.added_lines()]
            names = retriever.defined_names(lang, head_lines, chunk) if head_lines else []
            segments.append(Segment(fd.path, lang, role, view, risk, names, added_in))

    # Pack: keep files from the same directory together, riskiest groups first.
    groups: dict[str, list[Segment]] = {}
    for s in segments:
        groups.setdefault(posixpath.dirname(s.path), []).append(s)
    ordered = sorted(groups.values(), key=lambda g: -max(x.risk for x in g))
    units: list[Unit] = []
    cur: list[Segment] = []
    cur_tokens = 0
    for g in ordered:
        for s in sorted(g, key=lambda x: -x.risk):
            if cur and cur_tokens + s.view.tokens > unit_tokens:
                units.append(Unit(f"u{len(units) + 1}", cur))
                cur, cur_tokens = [], 0
            cur.append(s)
            cur_tokens += s.view.tokens
    if cur:
        units.append(Unit(f"u{len(units) + 1}", cur))

    for u in units:
        paths = set(u.paths)
        hints = [s for s in signals if s.file in paths]
        hints.sort(key=lambda s: ({"finding": 0, "candidate": 1, "hint": 2}[s.kind], -SEV_RANK.get(s.severity, 0), s.file, s.line))
        u.hints = hints[:45]
        u.risk = round(max(s.risk for s in u.segments) + 0.1 * sum(s.risk for s in u.segments[1:]), 3)
        u.related = related_for(u, retriever, related_tokens)
    units.sort(key=lambda u: -u.risk)
    for i, u in enumerate(units, 1):
        u.uid = f"u{i}"
    return units, skipped


def related_for(u: Unit, retriever: Retriever, budget: int) -> str:
    snips: list[RelatedSnippet] = []
    own = set(u.paths)
    for seg in u.segments:
        if seg.role not in ("source", "generated", "other", "config") or seg.lang in ("yaml", "json", "toml"):
            continue
        defined = set(seg.defined_names)
        snips += retriever.find_callers(seg.lang, seg.defined_names, seg.path, limit=5)
        calls = retriever.called_names(seg.lang, seg.added_text, exclude=defined)
        snips += retriever.find_definitions(seg.lang, calls[:10], own, limit=4)
        snips += retriever.find_types(seg.lang, "\n".join(seg.added_text), limit=2)
    # drop snippets that are already fully visible in this unit's views
    visible = {(s.path, a, b) for s in u.segments for a, b in s.view.regions}
    keep = []
    for sn in snips:
        if any(p == sn.path and a <= sn.start and sn.end <= b for p, a, b in visible):
            continue
        keep.append(sn)
    return format_related(keep, budget)


def format_hints(hints: list[Signal], max_items: int = 40) -> str:
    out = []
    for s in hints[:max_items]:
        loc = f"{s.file}:{s.line}" if s.line else s.file
        snip = f" | code: {s.snippet[:140]}" if s.snippet else ""
        out.append(f"- [{s.kind}/{s.rule}] {loc}: {s.message}{snip}")
    return "\n".join(out)


def unit_tokens_estimate(u: Unit, profile: str) -> int:
    return u.code_tokens + est_tokens(u.related) + est_tokens(format_hints(u.hints)) + est_tokens(profile)
