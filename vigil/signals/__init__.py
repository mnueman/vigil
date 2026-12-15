"""Deterministic tripwires.

Signals come in three kinds:
  finding   - precise enough to report without an LLM (e.g. bidi control characters,
              live-looking private keys, GitHub Actions script injection)
  candidate - worth a look by the LLM verifier even if no hunting pass raises it
              (e.g. a typosquat-like dependency, credential-file access in new code)
  hint      - context for the hunting passes only (dangerous sinks, removed checks,
              dependency changes); never reported on their own

Hints are how cheap static knowledge steers a small model's attention, in the spirit
of LLM+static hybrids such as IRIS and LLift.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Signal:
    rule: str
    kind: str                 # finding | candidate | hint
    category: str
    severity: str             # critical | high | medium | low | info
    file: str
    line: int
    message: str
    snippet: str = ""
    cwe: str = ""
    confidence: str = "medium"
    extra: dict = field(default_factory=dict)

    def key(self) -> tuple:
        return (self.rule, self.file, self.line)


from .scan import scan_all  # noqa: E402

__all__ = ["Signal", "scan_all"]
