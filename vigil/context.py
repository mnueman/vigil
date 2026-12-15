"""Code context for the model: annotated diff views, enclosing definitions, targeted
cross-file retrieval (callers, callee definitions, types) and a repository profile.

Research consistently finds that *targeted* context (callees, types, data-flow slices)
improves LLM vulnerability judgments while *bulk* context hurts, and that program
analysis should pick the context rather than the model. Everything here is cheap and
deterministic (git grep + light parsing), and always reads the tree at a fixed revision.
"""

from __future__ import annotations

import posixpath
import re
from collections import Counter
from dataclasses import dataclass, field

from . import gitutil
from .diff import FileDiff
from .lang import detect_language

CHARS_PER_TOKEN = 3.0


def est_tokens(text: str) -> int:
    return int(len(text) / CHARS_PER_TOKEN) + 1


# ---------------------------------------------------------------------------
# Enclosing definitions
# ---------------------------------------------------------------------------

_GO_DECL = re.compile(r"^(func|type|var|const)\b")
_PY_DEF = re.compile(r"^(\s*)(async\s+def|def|class)\s+\w+")
_BRACE_SIG = {
    "javascript": re.compile(r"(\bfunction\b\s*\*?\s*\w*\s*\(|=>\s*\{\s*$|^\s*(export\s+)?(default\s+)?(async\s+)?(static\s+)?(get\s+|set\s+)?[A-Za-z_$][\w$]*\s*\([^;]*\)\s*(:\s*[^={]+)?\{\s*$|^\s*(export\s+)?class\s+\w+)"),
    "java": re.compile(r"^\s*((public|private|protected|static|final|synchronized|abstract|native|default|override|open|internal|suspend|inline|operator|async|virtual|sealed|partial|unsafe|extern)\s+)+[\w<>\[\],.?\s]*\s+\w+\s*\([^;]*$|^\s*(fun|def)\s+\w+|^\s*(public\s+|private\s+)?(class|interface|enum|record|object)\s+\w+"),
    "c": re.compile(r"^[A-Za-z_][\w\s\*&:<>,]*[\s\*&]+\**[A-Za-z_][\w:~]*\s*\([^;]*$"),
    "rust": re.compile(r"^\s*(pub(\([\w:]+\))?\s+)?(const\s+)?(async\s+)?(unsafe\s+)?(extern\s+\"\w+\"\s+)?fn\s+\w+|^\s*(pub\s+)?(impl|trait|struct|enum|mod)\b"),
    "php": re.compile(r"^\s*((public|private|protected|static|final|abstract)\s+)*function\s+&?\w+\s*\(|^\s*(abstract\s+|final\s+)?class\s+\w+"),
    "swift": re.compile(r"^\s*((public|private|internal|fileprivate|open|static|final|override|mutating|@\w+)\s+)*(func|init|deinit|subscript)\b"),
}
_BRACE_SIG["typescript"] = _BRACE_SIG["javascript"]
for _l in ("kotlin", "scala", "groovy", "csharp", "dart"):
    _BRACE_SIG[_l] = _BRACE_SIG["java"]
for _l in ("cpp", "objc"):
    _BRACE_SIG[_l] = _BRACE_SIG["c"]
_RUBY_DEF = re.compile(r"^(\s*)(def|class|module)\s+")

WHOLE_FILE_LANGS = {"yaml", "json", "toml", "ini", "xml", "dockerfile", "make", "shell", "gomod", "terraform", "hcl",
                    "html", "template", "sql", "cmake", "starlark", "autoconf", "powershell", "batch", "markdown", "text"}


def go_decl_spans(lines: list[str]) -> list[tuple[int, int]]:
    """Top-level declaration spans of a gofmt-formatted file (doc comments included)."""
    spans: list[tuple[int, int]] = []
    i, n = 1, len(lines)
    while i <= n:
        l = lines[i - 1]
        if _GO_DECL.match(l) or re.match(r"^import\s*\($", l):
            s = i
            while s > 1 and lines[s - 2].startswith("//"):
                s -= 1
            stripped = l.rstrip()
            if stripped.endswith("(") and not l.startswith("func"):
                closer = ")"
            elif stripped.endswith("{") or (l.startswith("func") and "{" in l and not stripped.endswith("}")):
                closer = "}"
            else:
                closer = None
            e = i
            if closer:
                while e < n and not lines[e - 1].startswith(closer):
                    e += 1
            spans.append((s, e))
            i = e + 1
        else:
            i += 1
    return spans


def _go_regions(lines: list[str], start: int, end: int, spans: list[tuple[int, int]]) -> list[tuple[int, int]] | None:
    hits = [(a, b) for a, b in spans if a <= end and b >= start]
    if not hits:
        return None
    return [(min(a for a, _ in hits), max(b for _, b in hits))]


def _py_region(lines: list[str], start: int, end: int) -> tuple[int, int] | None:
    first = lines[start - 1] if start - 1 < len(lines) else ""
    ind = len(first) - len(first.lstrip()) if first.strip() else 999
    s = start
    while s >= 1:
        m = _PY_DEF.match(lines[s - 1])
        if m and len(m.group(1)) < ind:
            break
        s -= 1
    if s < 1:
        return None
    def_ind = len(_PY_DEF.match(lines[s - 1]).group(1))
    while s > 1 and lines[s - 2].lstrip().startswith("@"):
        s -= 1
    e = max(start, end)
    while e < len(lines):
        nxt = lines[e]
        if nxt.strip() and (len(nxt) - len(nxt.lstrip())) <= def_ind and not nxt.lstrip().startswith(("#", ")", "]", "}")):
            break
        e += 1
    return (s, e)


def _brace_region(lines: list[str], start: int, end: int, sig: re.Pattern) -> tuple[int, int] | None:
    s = start
    limit = max(1, start - 400)
    while s >= limit:
        if sig.search(lines[s - 1]):
            break
        s -= 1
    if s < limit:
        return None
    depth = 0
    opened = False
    e = s
    while e <= len(lines):
        code = re.sub(r"\"(\\.|[^\"\\])*\"|'(\\.|[^'\\])*'|//.*$", "", lines[e - 1])
        for ch in code:
            if ch == "{":
                depth += 1
                opened = True
            elif ch == "}":
                depth -= 1
        if opened and depth <= 0:
            break
        if e - s > 1500:
            break
        e += 1
    if e < end:
        return None
    return (s, min(e, len(lines)))


def _ruby_region(lines: list[str], start: int, end: int) -> tuple[int, int] | None:
    s = start
    while s >= 1:
        m = _RUBY_DEF.match(lines[s - 1])
        if m:
            break
        s -= 1
    if s < 1:
        return None
    ind = len(_RUBY_DEF.match(lines[s - 1]).group(1))
    e = max(start, end)
    while e <= len(lines):
        l = lines[e - 1]
        if re.match(rf"^\s{{{ind}}}end\b", l) and e > s:
            break
        e += 1
    return (s, min(e, len(lines)))


def enclosing_regions(lang: str, lines: list[str], changed: list[tuple[int, int]], max_region: int = 160,
                      window: int = 25) -> list[tuple[int, int]]:
    n = len(lines)
    if n == 0:
        return []
    if lang in WHOLE_FILE_LANGS and n <= 300:
        return [(1, n)]
    regions: list[tuple[int, int]] = []
    spans = go_decl_spans(lines) if lang == "go" else []
    for a, b in changed:
        a, b = max(1, min(a, n)), max(1, min(b, n))
        r = None
        if lang == "go":
            rr = _go_regions(lines, a, b, spans)
            if rr:
                ra, rb = rr[0]
                if rb - ra + 1 <= max_region:
                    regions.append((max(1, ra - 1), min(n, rb + 1)))
                    continue
                r = (ra, rb)
        elif lang == "python":
            r = _py_region(lines, a, b)
        elif lang == "ruby":
            r = _ruby_region(lines, a, b)
        elif lang in _BRACE_SIG:
            r = _brace_region(lines, a, b, _BRACE_SIG[lang])
        if r is None or (r[1] - r[0] + 1) > max_region:
            if r is not None and (r[1] - r[0] + 1) > max_region:
                # huge definition: keep its signature plus a window around the change
                regions.append((r[0], min(r[0] + 3, n)))
            r = (max(1, a - window), min(n, b + window))
        else:
            r = (max(1, r[0] - 2), min(n, r[1] + 1))
        regions.append(r)
    return merge_ranges(regions, gap=4)


def merge_ranges(ranges: list[tuple[int, int]], gap: int = 0) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for a, b in sorted(ranges):
        if out and a <= out[-1][1] + gap + 1:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def header_region(lang: str, lines: list[str]) -> tuple[int, int] | None:
    """Package clause + imports: shows which capabilities a file uses."""
    if not lines:
        return None
    if lang == "go":
        end = 0
        in_block = False
        for i, l in enumerate(lines[:200], 1):
            if l.startswith("package "):
                end = i
            elif re.match(r"^import\s*\($", l):
                in_block = True
            elif in_block and l.startswith(")"):
                return (1, i)
            elif l.startswith("import "):
                end = i
            elif not in_block and end and l.startswith(("func ", "type ", "var ", "const ")):
                break
        return (1, end) if end else None
    if lang in ("python", "javascript", "typescript", "java", "kotlin", "scala", "csharp", "rust", "php", "ruby", "swift", "dart"):
        last = 0
        for i, l in enumerate(lines[:150], 1):
            if re.match(r"^\s*(import\b|from\s+\S+\s+import\b|using\s+[\w.]+;|use\s+[\w:{}, ]+;|require(_relative)?\b|package\s+[\w.]+;?|const\s+\w+\s*=\s*require\(|#\s*include|extern\s+crate|namespace\s)", l):
                last = i
        return (1, last) if last else None
    return None


# ---------------------------------------------------------------------------
# Annotated diff rendering
# ---------------------------------------------------------------------------

@dataclass
class FileView:
    path: str
    lang: str
    role: str
    status: str
    regions: list[tuple[int, int]]
    text: str
    tokens: int
    truncated: bool = False
    defined_names: list[str] = field(default_factory=list)


def render_view(fd: FileDiff, lang: str, role: str, head_lines: list[str] | None, base_lines: list[str] | None,
                regions: list[tuple[int, int]] | None = None, max_lines: int = 420) -> FileView:
    status_word = {"A": "added", "M": "modified", "D": "deleted", "R": "renamed", "C": "copied"}.get(fd.status, fd.status)
    title = f"FILE {fd.path} ({status_word}; language={lang}; role={role}; +{fd.n_added} -{fd.n_removed})"
    if fd.status == "R" and fd.old_path:
        title += f" renamed from {fd.old_path}"
    out = [title]
    truncated = False
    if fd.status == "D" or head_lines is None:
        # deleted file (or no head content): show removed lines with old numbering
        shown = 0
        for h in fd.hunks:
            for l in h.lines:
                if shown >= max_lines:
                    truncated = True
                    break
                if l.kind == "-":
                    out.append(f"{l.old_no:>5}- | {l.text}")
                elif l.kind == "+":
                    out.append(f"{l.new_no:>5}+ | {l.text}")
                else:
                    out.append(f"{l.new_no:>5}  | {l.text}")
                shown += 1
        if truncated:
            out.append("      ... (truncated)")
        text = "\n".join(out)
        return FileView(fd.path, lang, role, fd.status, [], text, est_tokens(text), truncated)

    n = len(head_lines)
    added = fd.added_set()
    anchors = fd.removal_anchors()
    if regions is None:
        regions = [(1, n)] if n else []
    shown = 0
    prev_end = 0
    for a, b in regions:
        a, b = max(1, a), min(n, b)
        if a > prev_end + 1:
            out.append(f"      ... (lines {prev_end + 1}-{a - 1} not shown)")
        for i in range(a, b + 1):
            if shown >= max_lines:
                truncated = True
                break
            for rem in anchors.get(i, []):
                out.append(f"     - | {rem}")
                shown += 1
            mark = "+" if i in added else " "
            out.append(f"{i:>5}{mark} | {head_lines[i - 1]}")
            shown += 1
        prev_end = b
        if truncated:
            break
    if not truncated:
        for rem in anchors.get(n + 1, []):
            out.append(f"     - | {rem}")
        if prev_end < n:
            out.append(f"      ... (lines {prev_end + 1}-{n} not shown)")
    else:
        out.append("      ... (view truncated: remaining changes are reviewed in another unit or were skipped)")
    text = "\n".join(out)
    return FileView(fd.path, lang, role, fd.status, regions, text, est_tokens(text), truncated)


def view_regions_for(fd: FileDiff, lang: str, head_lines: list[str]) -> list[tuple[int, int]]:
    changed = fd.changed_new_ranges()
    if fd.status == "A":
        return [(1, len(head_lines))] if head_lines else []
    regs = enclosing_regions(lang, head_lines, changed)
    hdr = header_region(lang, head_lines)
    if hdr:
        regs = merge_ranges(regs + [hdr], gap=4)
    return regs


def split_regions(regions: list[tuple[int, int]], max_lines: int) -> list[list[tuple[int, int]]]:
    """Split a long list of regions into chunks of at most max_lines lines each."""
    chunks: list[list[tuple[int, int]]] = []
    cur: list[tuple[int, int]] = []
    count = 0
    for a, b in regions:
        while b - a + 1 > max_lines:
            if cur:
                chunks.append(cur)
                cur, count = [], 0
            chunks.append([(a, a + max_lines - 1)])
            a += max_lines
        size = b - a + 1
        if count + size > max_lines and cur:
            chunks.append(cur)
            cur, count = [], 0
        cur.append((a, b))
        count += size
    if cur:
        chunks.append(cur)
    return chunks


# ---------------------------------------------------------------------------
# Cross-file retrieval
# ---------------------------------------------------------------------------

_GO_FUNC_NAME = re.compile(r"^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*[\[(]")
_GO_TYPE_NAME = re.compile(r"^type\s+([A-Za-z_]\w*)\b")
_PY_NAME = re.compile(r"^\s*(?:async\s+)?(?:def|class)\s+([A-Za-z_]\w*)")
_GENERIC_FN_NAME = re.compile(r"(?:function\s+|def\s+|fn\s+|func\s+|sub\s+)([A-Za-z_$][\w$]*)|^\s*(?:(?:public|private|protected|static|async|export|final|override|virtual)\s+)+[\w<>\[\],.?]+\s+([A-Za-z_]\w*)\s*\(")
_CALL_RE = re.compile(r"(?:\b([A-Za-z_]\w*)\.)?\b([A-Za-z_]\w*)\s*\(")
_TYPE_REF_RE = re.compile(r"\b([A-Z][A-Za-z0-9_]{2,})\s*\{|&([A-Z][A-Za-z0-9_]{2,})\{|\b(?:var|new)\s+([A-Z][A-Za-z0-9_]{2,})\b|\*?\b([A-Z][A-Za-z0-9_]{2,})\b")

_SEC_NAME = re.compile(r"(?i)valid|saniti|escape|auth|check|verify|allow|permit|clean|safe|guard|policy|tenant|owner|"
                       r"role|admin|token|sign|hash|encrypt|decrypt|crypt|parse|query|exec|path|url|redirect|template|"
                       r"render|session|login|perm|scope|acl|filter|resolve|normalize|load|open|read|write|fetch|request|"
                       r"upload|download|extract|unzip|decode|unmarshal|deserial|cookie|header|secret|key|password")

_KEYWORDS = {
    "if", "for", "switch", "return", "func", "go", "defer", "select", "case", "make", "new", "len", "cap", "append",
    "copy", "delete", "panic", "recover", "print", "println", "string", "int", "int64", "int32", "uint", "uint64",
    "uint32", "byte", "rune", "float64", "float32", "bool", "error", "close", "min", "max", "clear", "complex",
    "real", "imag", "while", "catch", "function", "typeof", "require", "import", "super", "this", "self", "def",
    "class", "lambda", "elif", "with", "assert", "isinstance", "range", "list", "dict", "set", "tuple", "str",
    "sizeof", "static_cast", "Some", "Ok", "Err", "None", "vec", "format", "println!", "Errorf", "Sprintf", "Printf",
    "Fprintf", "New", "Error", "String", "Unwrap", "Is", "As", "WithContext", "Context", "Background", "TODO",
}
_STDLIB_GO_PKGS = {
    "fmt", "strings", "strconv", "bytes", "errors", "time", "context", "sort", "sync", "atomic", "math", "io", "os",
    "bufio", "json", "xml", "base64", "hex", "http", "url", "filepath", "path", "log", "slog", "regexp", "unicode",
    "utf8", "reflect", "runtime", "exec", "sql", "rand", "crypto", "sha256", "sha1", "md5", "hmac", "subtle", "tls",
    "x509", "net", "template", "testing", "t", "b", "require", "assert", "zap", "slices", "maps", "binary", "gzip",
    "zip", "tar", "signal", "syscall", "unsafe", "ioutil", "mime", "multipart", "httptest", "httputil", "cookiejar",
}


@dataclass
class RelatedSnippet:
    kind: str          # caller | definition | type
    symbol: str
    path: str
    start: int
    end: int
    text: str
    score: float


class Retriever:
    """Targeted, budgeted cross-file context lookups against a fixed revision."""

    def __init__(self, repo: str | None, rev: str | None, file_cache: dict[str, list[str] | None] | None = None,
                 max_greps: int = 40):
        self.repo = repo
        self.rev = rev
        self.files = file_cache if file_cache is not None else {}
        self.grep_cache: dict[tuple, list[gitutil.GrepHit]] = {}
        self.greps_left = max_greps

    def lines_of(self, path: str) -> list[str] | None:
        if path in self.files:
            return self.files[path]
        content = gitutil.cat_file(self.repo, self.rev, path) if self.repo and self.rev else None
        self.files[path] = content.split("\n") if content is not None else None
        return self.files[path]

    def grep(self, pattern: str, *, fixed: bool = False, word: bool = False, pathspecs: tuple[str, ...] = ()) -> list[gitutil.GrepHit]:
        if not self.repo or not self.rev:
            return []
        key = (pattern, fixed, word, pathspecs)
        if key in self.grep_cache:
            return self.grep_cache[key]
        if self.greps_left <= 0:
            return []
        self.greps_left -= 1
        hits = gitutil.grep(self.repo, self.rev, pattern, fixed=fixed, word=word, pathspecs=list(pathspecs) or None, max_hits=60)
        self.grep_cache[key] = hits
        return hits

    # -- symbol helpers -----------------------------------------------------

    def defined_names(self, lang: str, lines: list[str], regions: list[tuple[int, int]]) -> list[str]:
        names: list[str] = []
        for a, b in regions:
            for i in range(a, min(b, len(lines)) + 1):
                l = lines[i - 1]
                m = (_GO_FUNC_NAME.match(l) if lang == "go" else _PY_NAME.match(l) if lang == "python" else _GENERIC_FN_NAME.search(l))
                if m:
                    nm = next((g for g in m.groups() if g), None)
                    if nm and nm not in names and nm not in _KEYWORDS and nm != "main" and nm != "init":
                        names.append(nm)
        return names

    def called_names(self, lang: str, added_text: list[str], exclude: set[str]) -> list[tuple[str, str | None]]:
        calls: list[tuple[str, str | None]] = []
        seen: set[str] = set()
        for t in added_text:
            for m in _CALL_RE.finditer(t):
                qual, name = m.group(1), m.group(2)
                if name in _KEYWORDS or name in exclude or name in seen or len(name) < 3:
                    continue
                if lang == "go" and qual in _STDLIB_GO_PKGS:
                    continue
                seen.add(name)
                calls.append((name, qual))
        calls.sort(key=lambda x: (0 if _SEC_NAME.search(x[0]) else 1))
        return calls

    def def_pattern(self, lang: str, name: str) -> tuple[str, tuple[str, ...]]:
        n = re.escape(name)
        if lang == "go":
            return rf"^func (\([^)]*\) )?{n}[\[(]", ("*.go",)
        if lang == "python":
            return rf"^\s*(async\s+)?def {n}\(|^\s*class {n}\b", ("*.py",)
        if lang in ("javascript", "typescript"):
            return rf"function\s+{n}\s*\(|\b{n}\s*[:=]\s*(async\s*)?(function|\([^)]*\)\s*=>|[A-Za-z_]\w*\s*=>)|^\s*(async\s+)?{n}\s*\([^)]*\)\s*\{{", ("*.js", "*.ts", "*.jsx", "*.tsx", "*.mjs", "*.cjs")
        if lang == "ruby":
            return rf"^\s*def (self\.)?{n}\b", ("*.rb",)
        if lang == "php":
            return rf"function\s+{n}\s*\(", ("*.php",)
        if lang == "rust":
            return rf"\bfn {n}\b", ("*.rs",)
        if lang in ("java", "kotlin", "scala", "csharp", "groovy", "dart"):
            return rf"\b{n}\s*\([^;]*\)\s*(throws [\w., ]+)?\s*\{{?\s*$|\bfun {n}\b|\bdef {n}\b", ("*.java", "*.kt", "*.scala", "*.cs", "*.groovy", "*.dart")
        if lang in ("c", "cpp", "objc"):
            return rf"^[A-Za-z_][\w\s\*&:<>,]*\b{n}\s*\([^;]*$", ("*.c", "*.h", "*.cc", "*.cpp", "*.hpp", "*.m", "*.mm")
        return rf"\b{n}\b", ()

    def definition_snippet(self, lang: str, path: str, line: int, max_lines: int = 60) -> tuple[int, int, str] | None:
        lines = self.lines_of(path)
        if not lines:
            return None
        regs = enclosing_regions(lang, lines, [(line, line)], max_region=max_lines, window=12)
        if not regs:
            return None
        a, b = regs[0]
        a = max(a, line - 3)
        b = min(b, a + max_lines - 1)
        body = "\n".join(f"{i:>5}  | {lines[i - 1]}" for i in range(a, b + 1))
        return a, b, body

    def find_definitions(self, lang: str, names: list[tuple[str, str | None]], skip_paths: set[str],
                         limit: int = 5) -> list[RelatedSnippet]:
        out: list[RelatedSnippet] = []
        for name, _qual in names:
            if len(out) >= limit:
                break
            pat, specs = self.def_pattern(lang, name)
            hits = [h for h in self.grep(pat, pathspecs=specs) if "vendor/" not in h.path and "node_modules/" not in h.path]
            if not hits or len(hits) > 6:
                continue
            for h in hits[:2]:
                if h.path in skip_paths and False:
                    continue
                hl = detect_language(h.path)
                snip = self.definition_snippet(hl, h.path, h.line)
                if snip:
                    a, b, body = snip
                    score = 2.0 if _SEC_NAME.search(name) else 1.0
                    out.append(RelatedSnippet("definition", name, h.path, a, b, body, score))
                    break
        return out

    def find_callers(self, lang: str, names: list[str], own_path: str, limit: int = 6) -> list[RelatedSnippet]:
        out: list[RelatedSnippet] = []
        exts = {"go": ("*.go",), "python": ("*.py",), "javascript": ("*.js", "*.ts", "*.jsx", "*.tsx", "*.mjs"),
                "typescript": ("*.ts", "*.tsx", "*.js")}.get(lang, ())
        for name in names[:6]:
            if len(out) >= limit or len(name) < 4:
                continue
            hits = self.grep(name, fixed=True, word=True, pathspecs=exts)
            hits = [h for h in hits if not re.match(r"^\s*(func|def|function|class|type)\b", h.text)
                    and "vendor/" not in h.path and "node_modules/" not in h.path]
            hits.sort(key=lambda h: (("_test." in h.path or "/test" in h.path), h.path != own_path))
            used = 0
            for h in hits:
                if used >= 3 or len(out) >= limit:
                    break
                lines = self.lines_of(h.path)
                if not lines:
                    continue
                a, b = max(1, h.line - 4), min(len(lines), h.line + 4)
                sig = ""
                hl = detect_language(h.path)
                regs = enclosing_regions(hl, lines, [(h.line, h.line)], max_region=400, window=4)
                if regs and regs[0][0] < a:
                    sig = f"{regs[0][0]:>5}  | {lines[regs[0][0] - 1]}\n      ...\n"
                body = sig + "\n".join(f"{i:>5}{'>' if i == h.line else ' '} | {lines[i - 1]}" for i in range(a, b + 1))
                out.append(RelatedSnippet("caller", name, h.path, a, b, body, 1.5 if "_test" not in h.path else 0.5))
                used += 1
        return out

    def find_types(self, lang: str, text: str, limit: int = 3) -> list[RelatedSnippet]:
        if lang != "go":
            return []
        out: list[RelatedSnippet] = []
        cands = Counter()
        for m in re.finditer(r"\b([A-Z][A-Za-z0-9_]{2,})\s*\{|\bvar\s+\w+\s+\*?([A-Z]\w{2,})\b|\(\s*\w+\s+\*?([A-Z]\w{2,})\s*\)|Decode\(&(\w+)\)", text):
            nm = next((g for g in m.groups() if g), None)
            if nm:
                cands[nm] += 1
        for nm, _ in cands.most_common(6):
            if len(out) >= limit:
                break
            hits = self.grep(rf"^type {re.escape(nm)} (struct|interface)", pathspecs=("*.go",))
            if len(hits) != 1:
                continue
            h = hits[0]
            snip = self.definition_snippet("go", h.path, h.line, max_lines=45)
            if snip:
                a, b, body = snip
                out.append(RelatedSnippet("type", nm, h.path, a, b, body, 1.2))
        return out


def format_related(snips: list[RelatedSnippet], budget_tokens: int) -> str:
    snips = sorted(snips, key=lambda s: -s.score)
    out: list[str] = []
    used = 0
    seen: set[tuple[str, int]] = set()
    for s in snips:
        key = (s.path, s.start)
        if key in seen:
            continue
        label = {"caller": f"call site / reference of `{s.symbol}`", "definition": f"definition of `{s.symbol}`",
                 "type": f"type `{s.symbol}`"}[s.kind]
        block = f"--- {label} in {s.path}:{s.start}-{s.end}\n{s.text}"
        t = est_tokens(block)
        if used + t > budget_tokens:
            continue
        seen.add(key)
        out.append(block)
        used += t
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Repository profile (computed at the BASE revision so the PR cannot rewrite it)
# ---------------------------------------------------------------------------

FRAMEWORK_HINTS = {
    "github.com/gin-gonic/gin": "gin (HTTP)", "github.com/labstack/echo": "echo (HTTP)", "github.com/go-chi/chi": "chi (HTTP router)",
    "github.com/gorilla/mux": "gorilla/mux (HTTP router)", "github.com/gofiber/fiber": "fiber (HTTP)",
    "google.golang.org/grpc": "gRPC", "github.com/grpc-ecosystem": "gRPC gateway/middleware", "gorm.io/gorm": "GORM (ORM)",
    "github.com/jmoiron/sqlx": "sqlx", "github.com/jackc/pgx": "pgx (PostgreSQL)", "github.com/lib/pq": "lib/pq (PostgreSQL)",
    "github.com/go-sql-driver/mysql": "MySQL driver", "github.com/mattn/go-sqlite3": "SQLite", "go.mongodb.org/mongo-driver": "MongoDB",
    "github.com/redis/go-redis": "Redis", "github.com/golang-jwt/jwt": "golang-jwt (JWT)", "github.com/lestrrat-go/jwx": "jwx (JWT/JWS)",
    "github.com/coreos/go-oidc": "OIDC", "golang.org/x/oauth2": "OAuth2 client", "github.com/casbin/casbin": "casbin (authz)",
    "github.com/aws/aws-sdk-go": "AWS SDK", "cloud.google.com/go": "GCP SDK", "k8s.io/client-go": "Kubernetes client",
    "github.com/spf13/cobra": "cobra (CLI)", "github.com/urfave/cli": "urfave/cli (CLI)", "github.com/gorilla/websocket": "websockets",
    "github.com/gorilla/sessions": "gorilla sessions", "github.com/gorilla/csrf": "gorilla csrf", "github.com/rs/cors": "rs/cors",
}


def repo_profile(repo: str | None, rev: str | None, max_chars: int = 3500) -> str:
    if not repo or not rev:
        return "(no repository checkout available: reviewing the diff alone)"
    try:
        paths = gitutil.ls_tree(repo, rev)
    except gitutil.GitError:
        return "(repository tree unavailable)"
    langs = Counter(detect_language(p) for p in paths)
    code_langs = [f"{l} ({c})" for l, c in langs.most_common(12) if l not in ("unknown", "markdown", "text", "json", "yaml")][:6]
    top = sorted({p.split("/", 1)[0] + ("/" if "/" in p else "") for p in paths})
    lines = [f"Files: {len(paths)}. Main languages: {', '.join(code_langs) or 'unknown'}.",
             f"Top-level entries: {', '.join(top[:40])}{' ...' if len(top) > 40 else ''}"]
    gomods = [p for p in paths if posixpath.basename(p) == "go.mod" and "vendor/" not in p][:3]
    for gm in gomods:
        content = gitutil.cat_file(repo, rev, gm) or ""
        mod = re.search(r"^module\s+(\S+)", content, re.M)
        gov = re.search(r"^go\s+(\S+)", content, re.M)
        fws = sorted({v for k, v in FRAMEWORK_HINTS.items() if k in content})
        lines.append(f"Go module {mod.group(1) if mod else '?'} ({gm}), go {gov.group(1) if gov else '?'}"
                     + (f"; libraries: {', '.join(fws)}" if fws else ""))
    pj = [p for p in paths if posixpath.basename(p) == "package.json" and "node_modules/" not in p][:2]
    for p in pj:
        c = gitutil.cat_file(repo, rev, p) or ""
        deps = re.findall(r"\"(express|koa|fastify|next|@nestjs/core|react|vue|angular|jsonwebtoken|passport|helmet|cors|"
                          r"sequelize|mongoose|prisma|typeorm|knex|pg|mysql2?|graphql|apollo-server)\"", c)
        if deps:
            lines.append(f"{p}: {', '.join(sorted(set(deps)))}")
    reqs = [p for p in paths if re.search(r"(^|/)(requirements[^/]*\.txt|pyproject\.toml)$", p)][:2]
    for p in reqs:
        c = (gitutil.cat_file(repo, rev, p) or "").lower()
        deps = re.findall(r"\b(django|flask|fastapi|starlette|sqlalchemy|pyjwt|authlib|celery|requests|httpx|jinja2|pydantic)\b", c)
        if deps:
            lines.append(f"{p}: {', '.join(sorted(set(deps)))}")
    mains = [h.path for h in gitutil.grep(repo, rev, r"^func main\(\)", pathspecs=["*.go"], max_hits=12) if "_test" not in h.path]
    if mains:
        lines.append("Go entry points (package main): " + ", ".join(mains[:10]))
    sec = gitutil.grep(repo, rev, r"^func (\([^)]*\) )?\w*(Auth|auth|Login|login|Session|Token|JWT|Jwt|Permission|Role|Admin|Tenant|CSRF|Csrf|Middleware|middleware|Authorize|RequireUser|Verify|Sanitize|Validate)\w*\(",
                          pathspecs=["*.go"], max_hits=40)
    if sec:
        names = []
        for h in sec:
            m = _GO_FUNC_NAME.match(h.text)
            if m and "_test" not in h.path:
                names.append(f"{m.group(1)} ({h.path})")
        if names:
            lines.append("Security-relevant functions: " + "; ".join(names[:25]))
    readme = next((p for p in paths if re.fullmatch(r"(?i)readme(\.md|\.rst|\.txt)?", p)), None)
    if readme:
        c = gitutil.cat_file(repo, rev, readme) or ""
        c = re.sub(r"\s+", " ", re.sub(r"[#*`>\[\]]", " ", c))[:600]
        lines.append(f"README (base branch, excerpt): {c}")
    text = "\n".join(lines)
    return text[:max_chars]
