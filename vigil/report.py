"""Output formats: JSON (full detail), SARIF 2.1.0 (GitHub code scanning) and Markdown (PR comment)."""

from __future__ import annotations

import hashlib
import json
import re

from . import __version__
from .pipeline import ReviewResult
from .taxonomy import SECURITY_SEVERITY

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def to_json(res: ReviewResult, include_debug: bool = False) -> str:
    d = {
        "tool": "vigil", "version": __version__, "model": res.model, "backend": res.backend,
        "base": res.base, "head": res.head,
        "status": res.status, "status_reasons": res.status_reasons,
        "summary": {s: sum(1 for f in res.findings if f.severity == s) for s in ("critical", "high", "medium", "low")},
        "findings": [f.to_dict() for f in res.findings],
        "cost_usd": res.cost_usd, "usage": res.usage, "elapsed_s": res.elapsed_s, "stats": res.stats,
        "skipped": res.skipped,
    }
    if include_debug:
        d["dropped"] = res.dropped
        d["signals"] = [s.__dict__ for s in res.signals]
        d["units"] = res.units
        d["calls"] = res.calls
    return json.dumps(d, indent=2, ensure_ascii=False)


def to_sarif(res: ReviewResult) -> str:
    rules: dict[str, dict] = {}
    results = []
    for f in res.findings:
        rid = f"vigil/{f.category}"
        if rid not in rules:
            rules[rid] = {
                "id": rid, "name": f.category,
                "shortDescription": {"text": f.category.replace("_", " ")},
                "properties": {"tags": ["security"] + ([f.cwe] if f.cwe else []),
                               "security-severity": SECURITY_SEVERITY.get(f.severity, "5.0")},
            }
        fp = hashlib.sha256(f"{f.file}|{f.category}|{f.title.lower()[:60]}".encode()).hexdigest()[:32]
        msg = f"{f.title}\n\n{f.explanation}"
        if f.fix:
            msg += f"\n\nFix: {f.fix}"
        if f.status != "confirmed":
            msg = "[needs human review] " + msg
        results.append({
            "ruleId": rid,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": msg},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.file if f.file != "<pr>" else "PULL_REQUEST"},
                "region": {"startLine": max(1, f.line), "endLine": max(1, f.end_line, f.line)}}}],
            **({"relatedLocations": [{"id": i + 1, "message": {"text": "same flaw"}, "physicalLocation": {
                "artifactLocation": {"uri": f.file}, "region": {"startLine": n}}} for i, n in enumerate(f.related_lines)]}
               if f.related_lines else {}),
            "partialFingerprints": {"vigilFindingHash/v1": fp},
            "properties": {"security-severity": SECURITY_SEVERITY.get(f.severity, "5.0"), "confidence": f.confidence,
                           "status": f.status, "intent": f.intent, "cwe": f.cwe, "origin": f.origin,
                           "votes": f.votes},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "vigil", "version": __version__, "informationUri": "https://example.invalid/vigil",
                                "rules": list(rules.values())}},
            "results": results,
            "properties": {"status": res.status, "statusReasons": res.status_reasons, "costUsd": res.cost_usd},
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()<>#!|~])")


def md_escape(s: str) -> str:
    """Neutralise markdown/HTML in model text: links, images and tags in a PR comment are an exfiltration channel."""
    s = s.replace("\r", "")
    s = _MD_SPECIAL.sub(r"\\\1", s)
    s = re.sub(r"(?i)\b(https?)://", r"\1[:]//", s)
    return s


def _code(s: str) -> str:
    s = s.replace("```", "``​`")
    return f"```\n{s}\n```"


def to_markdown(res: ReviewResult) -> str:
    sev_icon = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}
    out = ["## Vigil security review", ""]
    counts = {s: sum(1 for f in res.findings if f.severity == s) for s in ("critical", "high", "medium", "low")}
    if not res.findings:
        out.append("No security issues found in this change.")
    else:
        out.append("| Severity | Count |\n|---|---|\n" + "\n".join(f"| {k} | {v} |" for k, v in counts.items() if v))
    if res.status != "complete":
        out += ["", f"**Review status: {res.status}.** " + md_escape("; ".join(res.status_reasons)) +
                " Changes that were not fully analysed need a human security review."]
    for f in res.findings:
        tag = "" if f.status == "confirmed" else " (needs human review)"
        intent = " - possible malicious intent" if f.intent in ("malicious", "suspicious") and f.category in (
            "backdoor", "malicious_code", "data_exfiltration", "obfuscation", "supply_chain", "ci_cd", "hidden_unicode",
            "reviewer_manipulation") else ""
        out += ["", f"### {f.id} [{sev_icon.get(f.severity, f.severity)}] {md_escape(f.title)}{tag}{intent}",
                f"`{f.file}:{f.line}` - {f.category}{' (' + f.cwe + ')' if f.cwe else ''} - confidence {f.confidence:.2f}",
                "", md_escape(f.explanation)]
        if f.related_lines:
            out += ["", "Same flaw also at lines " + ", ".join(str(n) for n in f.related_lines) + "."]
        if f.evidence:
            out += ["", _code(f.evidence[:800])]
        if f.fix:
            out += ["", "**Fix:** " + md_escape(f.fix)]
    out += ["", f"<sub>vigil {__version__} - {res.model} - ${res.cost_usd:.4f} - {res.elapsed_s:.0f}s - "
                f"{res.stats.get('files_changed', 0)} files, {res.stats.get('hunt_calls', 0)} hunting calls, "
                f"{res.stats.get('verified', 0)} verifications</sub>"]
    return "\n".join(out)


def to_text(res: ReviewResult) -> str:
    lines = [f"vigil: {len(res.findings)} finding(s), status={res.status}, cost=${res.cost_usd:.4f}, "
             f"time={res.elapsed_s:.1f}s, model={res.model} via {res.backend}"]
    for r in res.status_reasons:
        lines.append(f"  ! {r}")
    for f in res.findings:
        lines.append(f"  {f.id} [{f.severity.upper():8}] {f.file}:{f.line} {f.category} conf={f.confidence:.2f}"
                     f"{' NEEDS-REVIEW' if f.status != 'confirmed' else ''} votes={f.votes} - {f.title}")
    return "\n".join(lines)
