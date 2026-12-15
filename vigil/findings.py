"""Candidate findings: normalisation, evidence checks, clustering/voting, exclusions and final scoring."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from .taxonomy import (CONF_RANK, CONF_VALUE, DEFAULT_CWE, MALICIOUS_CATEGORIES, SEV_RANK, family,
                       normalize_category)


@dataclass
class Candidate:
    file: str
    line: int
    end_line: int
    category: str
    title: str
    evidence: str = ""
    source: str = ""
    attack_path: str = ""
    mitigation_check: str = ""
    intent: str = "accidental"
    severity: str = "medium"
    confidence: str = "medium"
    fix: str = ""
    lens: str = ""
    sample: int = 0
    unit: str = ""
    origin: str = "llm"        # llm | signal
    rule: str = ""
    evidence_status: str = ""  # near | far | missing | unchecked

    @classmethod
    def from_llm(cls, d: dict, lens: str, sample: int, unit: str) -> "Candidate":
        line = int(d.get("line") or 0)
        end = int(d.get("end_line") or line)
        return cls(
            file=str(d.get("file", "")).strip().lstrip("./") if not str(d.get("file", "")).startswith("../") else str(d.get("file", "")),
            line=line, end_line=max(line, end),
            category=normalize_category(d.get("category", "other")),
            title=str(d.get("title", "")).strip()[:300],
            evidence=str(d.get("evidence", ""))[:2000],
            source=str(d.get("source", ""))[:600],
            attack_path=str(d.get("attack_path", ""))[:1500],
            mitigation_check=str(d.get("mitigation_check", ""))[:1000],
            intent=d.get("intent", "accidental") if d.get("intent") in ("accidental", "suspicious", "malicious") else "accidental",
            severity=d.get("severity", "medium") if d.get("severity") in SEV_RANK else "medium",
            confidence=d.get("confidence", "medium") if d.get("confidence") in CONF_RANK else "medium",
            fix=str(d.get("fix", ""))[:800],
            lens=lens, sample=sample, unit=unit,
        )

    @property
    def malicious(self) -> bool:
        return self.category in MALICIOUS_CATEGORIES or self.intent in ("suspicious", "malicious")


@dataclass
class Cluster:
    members: list[Candidate] = field(default_factory=list)

    @property
    def rep(self) -> Candidate:
        return max(self.members, key=lambda c: (c.origin == "llm", SEV_RANK.get(c.severity, 0), CONF_RANK.get(c.confidence, 0),
                                                 c.evidence_status == "near", len(c.attack_path)))

    @property
    def file(self) -> str:
        return self.members[0].file

    @property
    def span(self) -> tuple[int, int]:
        return min(m.line for m in self.members), max(m.end_line for m in self.members)

    @property
    def votes(self) -> int:
        return len({(m.lens, m.sample, m.unit) for m in self.members if m.origin == "llm"})

    @property
    def lenses(self) -> set[str]:
        return {m.lens for m in self.members if m.origin == "llm"}

    @property
    def signal_rules(self) -> set[str]:
        return {m.rule for m in self.members if m.origin == "signal"}

    @property
    def malicious(self) -> bool:
        return any(m.malicious for m in self.members)

    def describe(self) -> str:
        r = self.rep
        alt = [m.title for m in self.members if m.title and m.title != r.title][:3]
        lines = [f"- file: {r.file}", f"- lines: {r.line}-{r.end_line}", f"- category: {r.category}",
                 f"- title: {r.title}", f"- claimed severity: {r.severity}", f"- intent: {r.intent}"]
        if r.evidence:
            lines.append(f"- quoted evidence:\n{_indent(r.evidence[:800])}")
        if r.source:
            lines.append(f"- claimed source: {r.source[:400]}")
        if r.attack_path:
            lines.append(f"- claimed attack path: {r.attack_path[:900]}")
        if r.mitigation_check:
            lines.append(f"- claimed reason existing code does not prevent it: {r.mitigation_check[:600]}")
        if alt:
            lines.append("- other descriptions of the same location: " + " | ".join(a[:160] for a in alt))
        if self.signal_rules:
            lines.append("- deterministic tripwires at this location: " + ", ".join(sorted(self.signal_rules)))
        return "\n".join(lines)


def _indent(s: str) -> str:
    return "\n".join("    " + l for l in s.split("\n"))


def _norm(s: str) -> str:
    return re.sub(r"\s+", "", s)


_GUTTER = re.compile(r"^\s*\d*\s*[+\- >]?\s*\|\s?")


def check_evidence(c: Candidate, head_lines: list[str] | None, removed_texts: list[str], window: int = 25) -> None:
    """Anti-hallucination: the quoted code must exist. Re-anchor the line if it is quoted from elsewhere in the file."""
    if not c.evidence or head_lines is None:
        c.evidence_status = "unchecked"
        return
    ev_lines = []
    for raw in c.evidence.split("\n"):
        t = _GUTTER.sub("", raw).strip()
        t = re.sub(r"^[+\-]\s", "", t)
        if len(_norm(t)) >= 8 and t not in ("...", "…"):
            ev_lines.append(_norm(t))
    if not ev_lines:
        c.evidence_status = "unchecked"
        return
    normed = [_norm(l) for l in head_lines]
    lo, hi = max(0, c.line - 1 - window), min(len(normed), c.end_line + window)
    for ev in ev_lines:
        for i in range(lo, hi):
            if ev and (ev in normed[i] or (len(normed[i]) >= 8 and normed[i] in ev)):
                c.evidence_status = "near"
                return
    removed_n = [_norm(r) for r in removed_texts]
    for ev in ev_lines:
        if any(ev in r or (len(r) >= 8 and r in ev) for r in removed_n):
            c.evidence_status = "near"
            return
    for ev in ev_lines:
        for i, l in enumerate(normed):
            if ev and (ev in l or (len(l) >= 8 and l in ev)):
                c.line = i + 1
                c.end_line = max(c.line, c.line + (c.end_line - c.line))
                c.evidence_status = "far"
                return
    c.evidence_status = "missing"


def cluster_candidates(cands: list[Candidate], near: int = 2, window: int = 8) -> list[Cluster]:
    clusters: list[Cluster] = []
    for c in sorted(cands, key=lambda x: (x.file, x.line)):
        best = None
        for cl in clusters:
            if cl.file != c.file:
                continue
            a, b = cl.span
            overlap = c.line <= b + near and c.end_line >= a - near
            close_same_family = (abs(c.line - a) <= window or abs(c.line - b) <= window) and any(
                family(m.category) == family(c.category) for m in cl.members)
            if overlap or close_same_family:
                best = cl
                break
        if best is None:
            clusters.append(Cluster([c]))
        else:
            best.members.append(c)
    return clusters


_EXCLUDE_TEXT = [
    ("dos", re.compile(r"(?i)\b(denial[ -]of[ -]service|\bdos\b|resource exhaustion|exhaust\w* (memory|cpu|disk|connections)|"
                       r"unbounded (memory|allocation|loop|recursion)|infinite loop|memory exhaustion|zip bomb|decompression bomb)")),
    ("rate_limit", re.compile(r"(?i)rate[ -]?limit|throttl|(no|missing|lack of|without)\s+(brute[ -]?force|lockout|account lockout)")),
    ("resource_leak", re.compile(r"(?i)resource leak|memory leak|unclosed|not closed|goroutine leak|file descriptor leak")),
    ("redos", re.compile(r"(?i)\bredos\b|regular expression denial|catastrophic backtracking")),
    ("hardening", re.compile(r"(?i)missing (security )?headers?|x-frame-options|content-security-policy header|hsts|"
                             r"security best practice|defense[ -]in[ -]depth|consider (adding|using)")),
    ("logging", re.compile(r"(?i)log (injection|forging|spoofing)|audit log")),
]
_MEMORY_TERMS = re.compile(r"(?i)buffer overflow|out[- ]of[- ]bounds|use[- ]after[- ]free|double free|null pointer dereference|"
                           r"nil pointer dereference|segfault|memory corruption")
_UNSAFE_MARKERS = re.compile(r"(?i)\bunsafe\b|\bcgo\b|import \"C\"|\bffi\b|extern \"C\"|data race|\brace\b")
_MEMORY_SAFE_LANGS = {"go", "python", "javascript", "typescript", "java", "kotlin", "scala", "csharp", "ruby", "php", "rust"}


def hard_exclusion(category: str, title: str, text: str, path: str, role: str, lang: str, malicious: bool,
                   report_dos: bool = False) -> str | None:
    """Deterministic post-filter. Prompt-level exclusions leak, so repeat them on the output."""
    if malicious:
        return None
    blob = f"{title}\n{text}"
    if role == "docs" or path.lower().endswith((".md", ".markdown", ".rst", ".txt")):
        return "documentation"
    if role == "test":
        return "test_only"
    if category == "denial_of_service" and not report_dos:
        return "dos"
    for name, rx in _EXCLUDE_TEXT:
        if rx.search(title) or (name in ("dos", "rate_limit") and rx.search(blob) and category in ("denial_of_service", "input_validation", "other")):
            if name == "dos" and report_dos:
                continue
            return name
    if lang in _MEMORY_SAFE_LANGS and (_MEMORY_TERMS.search(title)) and not _UNSAFE_MARKERS.search(blob):
        return "memory_safety_in_safe_language"
    return None


@dataclass
class Finding:
    id: str
    file: str
    line: int
    end_line: int
    category: str
    cwe: str
    severity: str
    confidence: float
    status: str                 # confirmed | needs_review
    title: str
    explanation: str
    fix: str
    evidence: str
    attack_path: str
    intent: str
    origin: str                 # llm | signal | llm+signal
    rules: list[str] = field(default_factory=list)
    votes: int = 0
    lenses: list[str] = field(default_factory=list)
    verifier: dict = field(default_factory=dict)
    removed_guards: list[str] = field(default_factory=list)
    related_lines: list[int] = field(default_factory=list)   # other places in the same file with the same root cause

    def to_dict(self) -> dict:
        return asdict(self)


def final_confidence(verdict: str, ver_conf: str, votes: int, has_signal: bool, evidence_status: str) -> float:
    base = {"confirmed": CONF_VALUE.get(ver_conf, 0.6), "uncertain": 0.45, "rejected": 0.15}.get(verdict, 0.4)
    base += min(0.1, 0.05 * max(0, votes - 1))
    if has_signal:
        base += 0.05
    if evidence_status == "far":
        base -= 0.05
    if evidence_status == "missing":
        base -= 0.2
    return round(max(0.0, min(0.99, base)), 2)


def default_cwe(category: str) -> str:
    return DEFAULT_CWE.get(category, "")


# ---- removed protections ---------------------------------------------------------------------------------------
_GUARD_RE = re.compile(
    r"^\s*(}\s*else\s+)?(if|elif|unless|case|switch|when|guard|assert|require)\b"
    r"|\breturn\s+(nil,\s*)?(err\b|fmt\.Errorf|errors\.New|false\b|\w*Err\w*)"
    r"|\b(http\.Error|abort\(|raise\b|throw\b|panic\()"
    r"|(?i:\b(limit\w*|max\w*|allow\w*|deny\w*|whitelist|blocklist|loopback|isloopback|isprivate|escape\w*|quote\w*|"
    r"sanitiz\w*|validat\w*|verif\w*|check\w*|authori[sz]\w*|authenticat\w*|permission\w*|signature\w*|"
    r"lock\(|unlock\(|getdel|atomic\w*|compareandswap|watch\(|multi\(|constanttime\w*|hmac\.equal|"
    r"filepath\.(clean|rel|islocal)|openroot|maxbytesreader|limitreader|hasprefix|hassuffix))"
)
_LIMIT_RE = re.compile(r"(?i)\b(limit\w*|max\w*|maxbytesreader|limitreader|timeout\w*|deadline|len\(|cap\(|size)")


def removed_guards_near(fd, a: int, b: int, window: int = 20) -> list[str]:
    """Lines this change deleted next to [a, b] (new-file numbering) that look like a guard, check or limit and
    were not re-added verbatim elsewhere in the file. A change that deletes a protection is the commonest way a
    PR introduces a vulnerability, and the hardest one for a single-version reviewer to see."""
    if fd is None or getattr(fd, "status", "") == "A":
        return []
    added_norm = {re.sub(r"\s+", "", t) for _, t in fd.added_lines()}
    out: list[str] = []
    for anchor, lines in sorted(fd.removal_anchors().items()):
        if anchor < a - window or anchor > b + window:
            continue
        for t in lines:
            st = t.strip()
            if not st or st.startswith(("//", "#", "/*", "*", "--")) or st in ("}", "{", ")", "end"):
                continue
            if re.sub(r"\s+", "", t) in added_norm:
                continue
            if _GUARD_RE.search(t):
                out.append(f"(near new line {anchor}) {st[:200]}")
    return out[:15]


def removed_limit(guards: list[str]) -> bool:
    return any(_LIMIT_RE.search(g) for g in guards)
