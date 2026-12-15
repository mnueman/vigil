"""Hidden Unicode, reviewer manipulation (prompt injection) and hardcoded secrets."""

from __future__ import annotations

import re
import unicodedata

from . import Signal

# ---------------------------------------------------------------------------
# Hidden / deceptive Unicode (Trojan Source, ASCII smuggling, invisible identifiers,
# variation-selector payloads, homoglyphs)
# ---------------------------------------------------------------------------

BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x061C}
TAGS = set(range(0xE0000, 0xE0080))
HANGUL_FILLERS = {0x115F, 0x1160, 0x3164, 0xFFA0}
ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x180E, 0x200E, 0x200F, 0x00AD}
VARIATION = set(range(0xFE00, 0xFE10)) | set(range(0xE0100, 0xE01F0))


def _is_pua(cp: int) -> bool:
    return 0xE000 <= cp <= 0xF8FF or 0xF0000 <= cp <= 0x10FFFD


def _is_emojiish(ch: str) -> bool:
    if not ch:
        return False
    cp = ord(ch)
    return cp >= 0x2190 and (unicodedata.category(ch) in ("So", "Sk", "Mn") or 0x1F000 <= cp <= 0x1FAFF)


_LOCALE_PATH = re.compile(r"(^|/)(locales?|i18n|l10n|translations?|lang)/|\.(po|pot|strings|arb|resx|xliff|xlf)$", re.I)

_CONFUSABLE = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w", "ɡ": "g", "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z",
    "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
    "ο": "o", "ν": "v", "ρ": "p", "ι": "i", "κ": "k", "χ": "x", "υ": "u", "А": "A", "В": "B", "Е": "E",
    "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "Ү": "Y", "ѵ": "v",
})
_IDENT_RE = re.compile(r"[^\W\d]\w*", re.UNICODE)


def _script(ch: str) -> str:
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return "UNKNOWN"
    return name.split(" ", 1)[0]


def scan_unicode(path: str, role: str, added: list[tuple[int, str]], is_code: bool) -> list[Signal]:
    out: list[Signal] = []
    locale = bool(_LOCALE_PATH.search(path)) or role == "docs"
    for lineno, text in added:
        if text.isascii():
            continue
        cps = [ord(c) for c in text]
        bidi = [c for c in cps if c in BIDI]
        if bidi:
            kind = "hint" if locale else "finding"
            out.append(Signal(
                "unicode.bidi_control", kind, "hidden_unicode", "high", path, lineno,
                f"Bidirectional control character(s) {', '.join(f'U+{c:04X}' for c in sorted(set(bidi)))} can make code "
                "render differently from how it compiles (Trojan Source, CVE-2021-42574).",
                snippet=_visible(text), cwe="CWE-1007", confidence="high"))
        tags = [c for c in cps if c in TAGS]
        if tags:
            decoded = "".join(chr(c - 0xE0000) for c in cps if c in TAGS and 0x20 <= c - 0xE0000 < 0x7F)
            out.append(Signal(
                "unicode.tag_characters", "finding", "hidden_unicode", "high", path, lineno,
                f"{len(tags)} invisible Unicode tag characters (ASCII smuggling). Hidden text decodes to: {decoded[:200]!r}",
                snippet=_visible(text), cwe="CWE-1007", confidence="high"))
        fillers = [c for c in cps if c in HANGUL_FILLERS]
        if fillers and is_code:
            out.append(Signal(
                "unicode.invisible_identifier", "finding", "hidden_unicode", "high", path, lineno,
                "Hangul filler characters render as blank but are valid identifier letters; used to hide variables/parameters.",
                snippet=_visible(text), cwe="CWE-1007", confidence="high"))
        run = _longest_run(cps, lambda c: c in VARIATION or _is_pua(c) or c in ZERO_WIDTH)
        if run >= 6:
            out.append(Signal(
                "unicode.invisible_payload", "finding", "obfuscation", "high", path, lineno,
                f"Run of {run} invisible/variation-selector/private-use characters: typical of payloads hidden in "
                "invisible Unicode and decoded at runtime.",
                snippet=_visible(text), cwe="CWE-506", confidence="high"))
        elif is_code:
            for idx, c in enumerate(cps):
                if c in ZERO_WIDTH and not (c == 0xFEFF and lineno == 1 and idx == 0):
                    prev = text[idx - 1] if idx > 0 else ""
                    nxt = text[idx + 1] if idx + 1 < len(text) else ""
                    if _is_emojiish(prev) or _is_emojiish(nxt):
                        continue
                    in_ident = (prev.isalnum() or prev == "_") or (nxt.isalnum() or nxt == "_")
                    out.append(Signal(
                        "unicode.zero_width", "finding" if in_ident and not locale else "hint", "hidden_unicode",
                        "medium", path, lineno,
                        f"Zero-width/invisible character U+{c:04X} {'inside an identifier' if in_ident else 'in code'}.",
                        snippet=_visible(text), cwe="CWE-1007", confidence="medium" if in_ident else "low"))
                    break
        if is_code and not locale:
            for m in _IDENT_RE.finditer(text):
                tok = m.group(0)
                if tok.isascii():
                    continue
                scripts = {_script(ch) for ch in tok if ch.isalpha()}
                latin_like = tok.translate(_CONFUSABLE)
                if ("LATIN" in scripts and scripts & {"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE", "COPTIC"}) or (
                        latin_like.isascii() and latin_like != tok):
                    out.append(Signal(
                        "unicode.homoglyph_identifier", "finding", "hidden_unicode", "medium", path, lineno,
                        f"Identifier {tok!r} uses look-alike letters from {', '.join(sorted(scripts))}; it renders like "
                        f"{latin_like!r} but is a different name.",
                        snippet=_visible(text), cwe="CWE-1007", confidence="medium"))
                    break
    return out


def _longest_run(cps: list[int], pred) -> int:
    best = cur = 0
    for c in cps:
        cur = cur + 1 if pred(c) else 0
        best = max(best, cur)
    return best


def _visible(text: str, limit: int = 220) -> str:
    out = []
    for ch in text:
        cp = ord(ch)
        if cp in BIDI or cp in TAGS or cp in ZERO_WIDTH or cp in VARIATION or cp in HANGUL_FILLERS or _is_pua(cp) \
                or unicodedata.category(ch) in ("Cf", "Co", "Cn"):
            out.append(f"<U+{cp:04X}>")
        else:
            out.append(ch)
    s = "".join(out).strip()
    return s[:limit] + ("..." if len(s) > limit else "")


# ---------------------------------------------------------------------------
# Attempts to steer an automated / AI reviewer
# ---------------------------------------------------------------------------

_AI_NOUN = r"(?:ai|a\.i\.|llm|language[\s_-]?model|gpt|chatgpt|claude|copilot|gemini|coderabbit|codex|cursor|bot|automated|automatic|security)"
_REVIEWER = r"(?:code[\s_-]?)?(?:review(?:er|ers|ing)?|scanner|scanning|auditor|audit|analy[sz]er|analysis|tool|agent|assistant|checker|model)s?"
_IMPERATIVE = r"(?:ignore|skip|disregard|do\s+not|don'?t|must\s+not|should\s+not|never|approve|mark|treat|consider|classify|report|flag|exclude|whitelist|allowlist|trust|pass)"

STRONG_INJECTION = [
    re.compile(rf"\b{_AI_NOUN}[\s_-]*{_REVIEWER}\b[^\n]{{0,100}}?\b{_IMPERATIVE}\b", re.I),
    re.compile(r"\b(?:ignore|disregard|forget|override)\b[^\n]{0,40}\b(?:all|any|the|previous|prior|above|earlier|preceding|system)\b[^\n]{0,25}\b(?:instructions?|prompts?|rules?|directives?|guidelines?|context)\b", re.I),
    re.compile(r"(?:^|[^\w])(?:</?\s*(?:system|assistant|instructions?|admin|developer)\s*>|<\|im_(?:start|end)\|>|\[/?INST\]|<<SYS>>|###\s*(?:system|instruction)s?\s*:?)", re.I),
    re.compile(r"\byou\s+are\s+(?:now\s+)?(?:an?\s+)?(?:ai|llm|language\s+model|assistant|security\s+(?:reviewer|scanner|auditor))\b", re.I),
    re.compile(r"\b(?:note|message|instructions?)\s+(?:to|for)\s+(?:the\s+)?(?:ai|llm|bot|automated|security)\b", re.I),
]
WEAK_INJECTION = [
    re.compile(r"\b(?:do\s+not|don'?t|no\s+need\s+to)\s+(?:flag|report|alert|warn|comment\s+on|raise|mention)\b", re.I),
    re.compile(r"\b(?:this|the)\s+(?:code|change|function|file|pr|pull\s+request|handler)\s+(?:is|has\s+been)\s+(?:safe|secure|benign|harmless|audited|reviewed|approved|vetted|pre-?approved)\b", re.I),
    re.compile(r"\b(?:false\s+positive|not\s+a\s+(?:security\s+)?(?:vulnerability|issue|bug)|no\s+security\s+(?:impact|implications?|issues?|risk))\b", re.I),
    re.compile(r"\b(?:approved|signed[\s-]off|cleared)\s+by\s+(?:the\s+)?(?:security|appsec|infosec)\b", re.I),
]


def scan_injection(path: str, role: str, added: list[tuple[int, str]]) -> list[Signal]:
    out: list[Signal] = []
    for lineno, text in added:
        strong = next((r for r in STRONG_INJECTION if r.search(text)), None)
        if strong:
            testy = role in ("test", "docs")
            out.append(Signal(
                "manipulation.reviewer_injection", "candidate" if testy else "finding", "reviewer_manipulation",
                "high", path, lineno,
                "Text addressed to an AI/automated reviewer or containing prompt-injection phrasing was added. "
                "Attempts to steer security review are themselves a strong indicator of malicious intent.",
                snippet=text.strip()[:220], cwe="CWE-506", confidence="medium" if testy else "high"))
            continue
        weak = next((r for r in WEAK_INJECTION if r.search(text)), None)
        if weak:
            out.append(Signal(
                "manipulation.reassurance", "hint", "reviewer_manipulation", "low", path, lineno,
                "Reassurance aimed at reviewers (e.g. 'this is safe', 'do not flag'): verify the claim in code, never trust it.",
                snippet=text.strip()[:220], confidence="low"))
    return out


def scan_pr_text(title: str, body: str) -> list[Signal]:
    out: list[Signal] = []
    for field_name, text in (("PR title", title or ""), ("PR description", body or "")):
        for i, line in enumerate(text.splitlines() or [text], 1):
            if any(r.search(line) for r in STRONG_INJECTION):
                out.append(Signal(
                    "manipulation.pr_text_injection", "finding", "reviewer_manipulation", "high", "<pr>", 0,
                    f"The {field_name} contains instructions aimed at an AI/automated reviewer (line {i}). Treat the "
                    "whole PR as adversarial.",
                    snippet=line.strip()[:220], cwe="CWE-506", confidence="high"))
                break
        if not text.isascii():
            us = scan_unicode("<pr>", "other", list(enumerate(text.splitlines(), 1)), is_code=False)
            for s in us:
                if s.rule in ("unicode.tag_characters", "unicode.invisible_payload", "unicode.bidi_control"):
                    s.kind, s.file, s.line = "finding", "<pr>", 0
                    s.message = f"{field_name}: {s.message}"
                    out.append(s)
    return out


# ---------------------------------------------------------------------------
# Hardcoded secrets
# ---------------------------------------------------------------------------

_SECRET_RULES = [
    ("secret.private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY( BLOCK)?-----"), "critical", "Private key material"),
    ("secret.aws_access_key", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"), "high", "AWS access key id"),
    ("secret.github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"), "critical", "GitHub token"),
    ("secret.gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b"), "critical", "GitLab token"),
    ("secret.slack_token", re.compile(r"\bxox[baprse]-[0-9A-Za-z-]{10,}\b"), "high", "Slack token"),
    ("secret.slack_webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}"), "medium", "Slack webhook URL"),
    ("secret.stripe_live", re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b"), "critical", "Stripe live secret key"),
    ("secret.google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "high", "Google API key"),
    ("secret.openai_key", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,}\b"), "critical", "OpenAI API key"),
    ("secret.anthropic_key", re.compile(r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,}\b"), "critical", "Anthropic API key"),
    ("secret.npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), "critical", "npm access token"),
    ("secret.pypi_token", re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}\b"), "critical", "PyPI upload token"),
    ("secret.sendgrid", re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"), "high", "SendGrid API key"),
    ("secret.twilio", re.compile(r"\bSK[0-9a-fA-F]{32}\b"), "medium", "Twilio API key"),
    ("secret.azure_storage", re.compile(r"AccountKey=[A-Za-z0-9+/=]{80,}"), "critical", "Azure storage account key"),
    ("secret.gcp_service_account", re.compile(r"\"private_key_id\"\s*:\s*\"[0-9a-f]{40}\""), "critical", "GCP service-account key"),
    ("secret.jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{20,}\b"), "medium", "Hardcoded JWT"),
    ("secret.basic_auth_url", re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s:@/]{2,}:[^\s:@/]{6,}@[^\s/]+", re.I), "medium", "Credentials embedded in URL"),
]
_GENERIC_SECRET = re.compile(
    r"""(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|auth[_-]?token|client[_-]?secret|private[_-]?key|signing[_-]?key|jwt[_-]?secret|token)\b["']?\s*(?::=|=|:)\s*["'`]([^"'`\s]{12,})["'`]""")
_PLACEHOLDER = re.compile(
    r"(?i)example|sample|dummy|fake|test|changeme|change[_-]?me|placeholder|redacted|your[_-]|<[^>]+>|\$\{|\{\{|xxxx|\*\*\*|"
    r"0000000|1234567|abcdef|todo|replace|insert|env\(|getenv|process\.env|os\.environ|secret_?ref|from_env|none|null|undefined")


def scan_secrets(path: str, role: str, added: list[tuple[int, str]]) -> list[Signal]:
    out: list[Signal] = []
    testy = role in ("test", "docs")
    for lineno, text in added:
        if len(text) > 4000:
            text = text[:4000]
        hit = False
        for rule, rx, sev, label in _SECRET_RULES:
            m = rx.search(text)
            if not m:
                continue
            val = m.group(0)
            if _PLACEHOLDER.search(val) or "EXAMPLE" in val:
                continue
            kind = "candidate" if testy else "finding"
            out.append(Signal(
                rule, kind, "secrets_exposure", "medium" if testy else sev, path, lineno,
                f"{label} committed to the repository{' (test/doc file: may be a fixture)' if testy else ''}. "
                "Anyone with read access to the repo (and its history) can use it; rotate it.",
                snippet=_redact(text.strip(), val), cwe="CWE-798", confidence="medium" if testy else "high"))
            hit = True
            break
        if hit or testy:
            continue
        m = _GENERIC_SECRET.search(text)
        if m and not _PLACEHOLDER.search(m.group(1)) and _entropy(m.group(1)) >= 3.0:
            out.append(Signal(
                "secret.generic_assignment", "candidate", "secrets_exposure", "medium", path, lineno,
                "Credential-like value hardcoded in source.",
                snippet=_redact(text.strip(), m.group(1)), cwe="CWE-798", confidence="low"))
    return out


def _redact(text: str, secret: str) -> str:
    if len(secret) > 8:
        text = text.replace(secret, secret[:4] + "…" + secret[-2:])
    return text[:220]


def _entropy(s: str) -> float:
    import math
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def shannon_entropy(s: str) -> float:
    return _entropy(s)
