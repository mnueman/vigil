"""Unified diff parsing (git and plain unified formats)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@ ?(.*)$")


@dataclass
class DiffLine:
    kind: str            # ' ' context, '+' added, '-' removed
    text: str
    old_no: int | None
    new_no: int | None


@dataclass
class Hunk:
    old_start: int
    old_len: int
    new_start: int
    new_len: int
    header: str
    lines: list[DiffLine] = field(default_factory=list)


@dataclass
class FileDiff:
    old_path: str | None
    new_path: str | None
    status: str = "M"            # A added, M modified, D deleted, R renamed, C copied
    is_binary: bool = False
    old_mode: str | None = None
    new_mode: str | None = None
    similarity: int | None = None
    hunks: list[Hunk] = field(default_factory=list)

    @property
    def path(self) -> str:
        return self.new_path or self.old_path or "?"

    def added_lines(self) -> list[tuple[int, str]]:
        return [(l.new_no, l.text) for h in self.hunks for l in h.lines if l.kind == "+" and l.new_no is not None]

    def removed_lines(self) -> list[tuple[int, str]]:
        return [(l.old_no, l.text) for h in self.hunks for l in h.lines if l.kind == "-" and l.old_no is not None]

    @property
    def n_added(self) -> int:
        return sum(1 for h in self.hunks for l in h.lines if l.kind == "+")

    @property
    def n_removed(self) -> int:
        return sum(1 for h in self.hunks for l in h.lines if l.kind == "-")

    def added_set(self) -> set[int]:
        return {n for n, _ in self.added_lines()}

    def removal_anchors(self) -> dict[int, list[str]]:
        """Removed lines keyed by the new-file line they used to sit in front of."""
        anchors: dict[int, list[str]] = {}
        for h in self.hunks:
            pending: list[str] = []
            new_no = h.new_start
            for l in h.lines:
                if l.kind == "-":
                    pending.append(l.text)
                    continue
                if pending:
                    anchors.setdefault(new_no, []).extend(pending)
                    pending = []
                new_no += 1
            if pending:
                anchors.setdefault(new_no, []).extend(pending)
        return anchors

    def changed_new_ranges(self, merge_gap: int = 3) -> list[tuple[int, int]]:
        """Ranges of new-file lines touched by the change (added lines and removal anchors)."""
        pts = sorted(self.added_set() | set(self.removal_anchors().keys()))
        ranges: list[tuple[int, int]] = []
        for p in pts:
            if ranges and p <= ranges[-1][1] + merge_gap:
                ranges[-1] = (ranges[-1][0], p)
            else:
                ranges.append((p, p))
        return ranges


def _unquote(path: str) -> str:
    """Undo git's C-style quoting of unusual paths."""
    if len(path) >= 2 and path[0] == '"' and path[-1] == '"':
        body = path[1:-1]
        out = bytearray()
        i = 0
        simple = {"n": 10, "t": 9, '"': 34, "\\": 92, "a": 7, "b": 8, "f": 12, "r": 13, "v": 11}
        while i < len(body):
            c = body[i]
            if c == "\\" and i + 1 < len(body):
                nxt = body[i + 1]
                if nxt in simple:
                    out.append(simple[nxt])
                    i += 2
                    continue
                if nxt.isdigit() and i + 3 < len(body) + 1:
                    try:
                        out.append(int(body[i + 1:i + 4], 8))
                        i += 4
                        continue
                    except ValueError:
                        pass
            out.extend(c.encode("utf-8"))
            i += 1
        return out.decode("utf-8", errors="replace")
    return path


def _strip_prefix(path: str) -> str | None:
    path = _unquote(path.strip())
    if path == "/dev/null":
        return None
    if path.startswith(("a/", "b/")):
        return path[2:]
    return path


def _parse_git_header(rest: str) -> tuple[str | None, str | None]:
    rest = rest.rstrip("\n")
    if rest.startswith('"'):
        # quoted first path
        m = re.match(r'^("(?:[^"\\]|\\.)*")\s+(.*)$', rest)
        if m:
            return _strip_prefix(m.group(1)), _strip_prefix(m.group(2))
    n = len(rest)
    if (n - 5) % 2 == 0 and rest.startswith("a/"):
        lp = (n - 5) // 2
        a, b = rest[2:2 + lp], rest[5 + lp:]
        if rest[2 + lp:5 + lp] == " b/" and a == b:
            return a, b
    idx = rest.find(" b/")
    if idx > 0:
        return _strip_prefix(rest[:idx]), _strip_prefix(rest[idx + 1:])
    return None, None


def parse_unified_diff(text: str) -> list[FileDiff]:
    files: list[FileDiff] = []
    cur: FileDiff | None = None
    hunk: Hunk | None = None
    old_left = new_left = 0
    old_no = new_no = 0
    lines = text.splitlines()
    i = 0

    def finish_file() -> None:
        nonlocal cur, hunk
        if cur is not None:
            files.append(cur)
        cur, hunk = None, None

    while i < len(lines):
        line = lines[i]
        if hunk is not None and (old_left > 0 or new_left > 0):
            if line.startswith("\\"):
                i += 1
                continue
            tag = line[:1] if line else " "
            body = line[1:] if line else ""
            if tag == "+":
                hunk.lines.append(DiffLine("+", body, None, new_no))
                new_no += 1
                new_left -= 1
            elif tag == "-":
                hunk.lines.append(DiffLine("-", body, old_no, None))
                old_no += 1
                old_left -= 1
            elif tag == " ":
                hunk.lines.append(DiffLine(" ", body, old_no, new_no))
                old_no += 1
                new_no += 1
                old_left -= 1
                new_left -= 1
            else:
                # malformed hunk: stop consuming as hunk body
                hunk = None
                continue
            i += 1
            continue

        if line.startswith("diff --git "):
            finish_file()
            a, b = _parse_git_header(line[len("diff --git "):])
            cur = FileDiff(old_path=a, new_path=b, status="M")
        elif line.startswith("--- ") and (i + 1 < len(lines) and lines[i + 1].startswith("+++ ")):
            if cur is None or cur.hunks:
                finish_file()
                cur = FileDiff(old_path=None, new_path=None)
            old = _strip_prefix(line[4:].split("\t")[0])
            new = _strip_prefix(lines[i + 1][4:].split("\t")[0])
            cur.old_path = old
            cur.new_path = new
            if old is None:
                cur.status = "A"
            elif new is None:
                cur.status = "D"
            i += 2
            continue
        elif cur is not None and line.startswith("new file mode"):
            cur.status = "A"
            cur.new_mode = line.split()[-1]
            cur.old_path = None
        elif cur is not None and line.startswith("deleted file mode"):
            cur.status = "D"
            cur.old_mode = line.split()[-1]
            cur.new_path = None
        elif cur is not None and line.startswith("old mode"):
            cur.old_mode = line.split()[-1]
        elif cur is not None and line.startswith("new mode"):
            cur.new_mode = line.split()[-1]
        elif cur is not None and line.startswith("rename from "):
            cur.old_path = _unquote(line[len("rename from "):])
            cur.status = "R"
        elif cur is not None and line.startswith("rename to "):
            cur.new_path = _unquote(line[len("rename to "):])
            cur.status = "R"
        elif cur is not None and line.startswith("copy from "):
            cur.old_path = _unquote(line[len("copy from "):])
            cur.status = "C"
        elif cur is not None and line.startswith("copy to "):
            cur.new_path = _unquote(line[len("copy to "):])
            cur.status = "C"
        elif cur is not None and line.startswith("similarity index "):
            try:
                cur.similarity = int(line.split()[-1].rstrip("%"))
            except ValueError:
                pass
        elif cur is not None and (line.startswith("Binary files ") or line.startswith("GIT binary patch")):
            cur.is_binary = True
        elif line.startswith("@@ "):
            m = _HUNK_RE.match(line)
            if m and cur is not None:
                old_start = int(m.group(1))
                old_len = int(m.group(2)) if m.group(2) is not None else 1
                new_start = int(m.group(3))
                new_len = int(m.group(4)) if m.group(4) is not None else 1
                hunk = Hunk(old_start, old_len, new_start, new_len, m.group(5).strip())
                cur.hunks.append(hunk)
                old_left, new_left = old_len, new_len
                old_no, new_no = old_start, new_start
        i += 1
    finish_file()
    return [f for f in files if f.old_path or f.new_path]
