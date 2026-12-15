"""LLM backends, pricing and per-PR budget enforcement.

Two interchangeable backends:
  anthropic   - the official Anthropic Python SDK (production; needs ANTHROPIC_API_KEY or an `ant auth login` profile)
  claude-cli  - headless Claude Code (`claude -p`) with tools disabled; handy for local runs on a Claude login

Every call is a single structured-output request: system prompt + untrusted shared context + task, answered as
JSON that must match a schema. No tools are exposed to the model, so nothing in a pull request can make the
reviewer read files, environment variables or secrets it was not explicitly given.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field

# USD per million tokens. Haiku 5.5 has two rate cards split at a 100K-token prompt.
PRICES = {
    "claude-haiku-5-5": {"input": 0.10, "output": 0.50, "cache_read": 0.01, "long_threshold": 100_000,
                         "long_input": 0.50, "long_output": 2.50, "long_cache_read": 0.05},
    "claude-haiku-4-5": {"input": 1.00, "output": 5.00, "cache_read": 0.10},
    "claude-sonnet-5-5": {"input": 2.00, "output": 10.00, "cache_read": 0.10},
    "claude-sonnet-5": {"input": 2.00, "output": 10.00, "cache_read": 0.20},
    "claude-opus-5-5": {"input": 4.00, "output": 20.00, "cache_read": 0.20},
}
CACHE_WRITE_5M = 1.25
CACHE_WRITE_1H = 2.0


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_write_5m: int = 0
    cache_write_1h: int = 0
    cache_read: int = 0

    def __iadd__(self, o: "Usage") -> "Usage":
        self.input_tokens += o.input_tokens
        self.output_tokens += o.output_tokens
        self.cache_write_5m += o.cache_write_5m
        self.cache_write_1h += o.cache_write_1h
        self.cache_read += o.cache_read
        return self

    @property
    def prompt_tokens(self) -> int:
        return self.input_tokens + self.cache_write_5m + self.cache_write_1h + self.cache_read

    def to_dict(self) -> dict:
        return {"input_tokens": self.input_tokens, "output_tokens": self.output_tokens,
                "cache_write_5m_tokens": self.cache_write_5m, "cache_write_1h_tokens": self.cache_write_1h,
                "cache_read_tokens": self.cache_read}


def cost_usd(model: str, u: Usage) -> float:
    p = PRICES.get(model) or PRICES["claude-haiku-5-5"]
    long = "long_threshold" in p and u.prompt_tokens > p["long_threshold"]
    inp = p["long_input"] if long else p["input"]
    out = p["long_output"] if long else p["output"]
    cr = p.get("long_cache_read" if long else "cache_read", inp * 0.1)
    return (u.input_tokens * inp + u.cache_write_5m * inp * CACHE_WRITE_5M + u.cache_write_1h * inp * CACHE_WRITE_1H
            + u.cache_read * cr + u.output_tokens * out) / 1_000_000


def estimate_cost(model: str, prompt_tokens: int, output_tokens: int) -> float:
    return cost_usd(model, Usage(input_tokens=prompt_tokens, output_tokens=output_tokens))


@dataclass
class LLMRequest:
    label: str
    system: str
    shared: str
    task: str
    schema: dict
    effort: str = "medium"
    max_tokens: int = 16000
    expected_output_tokens: int = 4000
    stage: str = ""


@dataclass
class LLMResult:
    data: dict | None
    usage: Usage
    cost: float
    latency_s: float
    stop_reason: str = ""
    error: str | None = None
    raw_text: str = ""


@dataclass
class CallRecord:
    label: str
    stage: str
    model: str
    backend: str
    prompt_tokens: int
    output_tokens: int
    cost: float
    latency_s: float
    error: str | None


class Backend:
    name = "base"

    def __init__(self, model: str):
        self.model = model

    def complete(self, req: LLMRequest) -> LLMResult:  # pragma: no cover - interface
        raise NotImplementedError


class AnthropicBackend(Backend):
    name = "anthropic"

    def __init__(self, model: str, max_retries: int = 4, timeout: float = 600.0):
        super().__init__(model)
        import anthropic  # imported lazily so the CLI backend works without the SDK installed

        self._anthropic = anthropic
        self.client = anthropic.Anthropic(max_retries=max_retries, timeout=timeout)

    def complete(self, req: LLMRequest) -> LLMResult:
        a = self._anthropic
        content = []
        if req.shared:
            content.append({"type": "text", "text": req.shared, "cache_control": {"type": "ephemeral"}})
        content.append({"type": "text", "text": req.task})
        t0 = time.time()
        try:
            resp = self.client.messages.create(
                model=self.model,
                max_tokens=req.max_tokens,
                system=[{"type": "text", "text": req.system, "cache_control": {"type": "ephemeral"}}],
                messages=[{"role": "user", "content": content}],
                thinking={"type": "adaptive"},
                output_config={"format": {"type": "json_schema", "schema": req.schema}, "effort": req.effort},
            )
        except a.BadRequestError as e:
            return LLMResult(None, Usage(), 0.0, time.time() - t0, error=f"bad_request: {e.message}"[:500])
        except a.AuthenticationError:
            return LLMResult(None, Usage(), 0.0, time.time() - t0, error="authentication_failed")
        except a.RateLimitError:
            return LLMResult(None, Usage(), 0.0, time.time() - t0, error="rate_limited")
        except a.APIStatusError as e:
            return LLMResult(None, Usage(), 0.0, time.time() - t0, error=f"api_error_{e.status_code}")
        except a.APIConnectionError:
            return LLMResult(None, Usage(), 0.0, time.time() - t0, error="connection_error")
        u = resp.usage
        usage = Usage(input_tokens=u.input_tokens or 0, output_tokens=u.output_tokens or 0,
                      cache_write_5m=getattr(u, "cache_creation_input_tokens", 0) or 0,
                      cache_read=getattr(u, "cache_read_input_tokens", 0) or 0)
        cost = cost_usd(self.model, usage)
        latency = time.time() - t0
        if resp.stop_reason == "refusal":
            cat = getattr(getattr(resp, "stop_details", None), "category", None)
            return LLMResult(None, usage, cost, latency, stop_reason="refusal", error=f"refusal:{cat}")
        text = next((b.text for b in resp.content if getattr(b, "type", "") == "text"), "")
        if resp.stop_reason == "max_tokens":
            return LLMResult(None, usage, cost, latency, stop_reason="max_tokens", error="max_tokens", raw_text=text)
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return LLMResult(None, usage, cost, latency, stop_reason=resp.stop_reason or "", error="invalid_json", raw_text=text[:2000])
        return LLMResult(data, usage, cost, latency, stop_reason=resp.stop_reason or "")


class ClaudeCLIBackend(Backend):
    """Runs `claude -p` headless with every built-in tool disabled and customizations off (--safe-mode)."""

    name = "claude-cli"

    def __init__(self, model: str, claude_path: str | None = None, timeout: float = 900.0):
        super().__init__(model)
        self.claude = claude_path or shutil.which("claude") or os.path.expanduser("~/.local/bin/claude")
        self.workdir = tempfile.mkdtemp(prefix="vigil-cli-")
        self.timeout = timeout
        self._sys_lock = threading.Lock()
        self._sys_files: dict[str, str] = {}

    def _system_file(self, text: str) -> str:
        h = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
        with self._sys_lock:
            if h not in self._sys_files:
                p = os.path.join(self.workdir, f"system-{h}.txt")
                with open(p, "w", encoding="utf-8") as f:
                    f.write(text)
                self._sys_files[h] = p
            return self._sys_files[h]

    def complete(self, req: LLMRequest) -> LLMResult:
        sysfile = self._system_file(req.system)
        cmd = [self.claude, "-p", "--model", self.model, "--effort", req.effort, "--safe-mode", "--tools", "",
               "--strict-mcp-config", "--no-session-persistence", "--system-prompt-file", sysfile,
               "--output-format", "json", "--json-schema", json.dumps(req.schema, separators=(",", ":"))]
        prompt = (req.shared + "\n\n" + req.task) if req.shared else req.task
        t0 = time.time()
        try:
            proc = subprocess.run(cmd, input=prompt.encode("utf-8"), capture_output=True, timeout=self.timeout,
                                  cwd=self.workdir)
        except subprocess.TimeoutExpired:
            return LLMResult(None, Usage(), 0.0, time.time() - t0, error="timeout")
        latency = time.time() - t0
        try:
            out = json.loads(proc.stdout.decode("utf-8", "replace") or "{}")
        except json.JSONDecodeError:
            return LLMResult(None, Usage(), 0.0, latency, error=f"cli_bad_output rc={proc.returncode}: "
                             + proc.stderr.decode("utf-8", "replace")[:300])
        u = out.get("usage") or {}
        cc = u.get("cache_creation") or {}
        w1h = cc.get("ephemeral_1h_input_tokens", 0) or 0
        w5m = cc.get("ephemeral_5m_input_tokens", None)
        if w5m is None:
            w5m = max(0, (u.get("cache_creation_input_tokens", 0) or 0) - w1h)
        usage = Usage(input_tokens=u.get("input_tokens", 0) or 0, output_tokens=u.get("output_tokens", 0) or 0,
                      cache_write_5m=w5m, cache_write_1h=w1h, cache_read=u.get("cache_read_input_tokens", 0) or 0)
        cost = cost_usd(self.model, usage)
        stop = out.get("stop_reason") or ""
        if out.get("is_error") or out.get("subtype") not in (None, "success"):
            return LLMResult(None, usage, cost, latency, stop_reason=stop,
                             error=f"cli_error:{out.get('subtype')}:{str(out.get('result'))[:300]}")
        if stop == "refusal":
            return LLMResult(None, usage, cost, latency, stop_reason=stop, error="refusal")
        data = out.get("structured_output")
        if data is None:
            try:
                data = json.loads(out.get("result") or "")
            except (json.JSONDecodeError, TypeError):
                return LLMResult(None, usage, cost, latency, stop_reason=stop, error="invalid_json",
                                 raw_text=str(out.get("result"))[:2000])
        return LLMResult(data, usage, cost, latency, stop_reason=stop)


def make_backend(kind: str, model: str) -> Backend:
    if kind == "auto":
        kind = "anthropic" if (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")
                               or os.path.exists(os.path.expanduser("~/.config/anthropic"))) else "claude-cli"
    if kind == "anthropic":
        return AnthropicBackend(model)
    if kind in ("claude-cli", "cli"):
        return ClaudeCLIBackend(model)
    raise ValueError(f"unknown backend {kind!r}")


class Budget:
    """Hard per-PR spend cap. Calls reserve an estimate up front and settle with the actual cost."""

    def __init__(self, max_usd: float):
        self.max_usd = max_usd
        self.spent = 0.0
        self.reserved = 0.0
        self._lock = threading.Lock()

    def try_reserve(self, est: float) -> bool:
        with self._lock:
            if self.spent + self.reserved + est > self.max_usd:
                return False
            self.reserved += est
            return True

    def settle(self, est: float, actual: float) -> None:
        with self._lock:
            self.reserved = max(0.0, self.reserved - est)
            self.spent += actual

    @property
    def remaining(self) -> float:
        with self._lock:
            return self.max_usd - self.spent - self.reserved


@dataclass
class LLMClient:
    """Backend + budget + accounting. Thread-safe."""

    backend: Backend
    budget: Budget
    records: list[CallRecord] = field(default_factory=list)
    usage: Usage = field(default_factory=Usage)
    overhead_tokens: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        if isinstance(self.backend, ClaudeCLIBackend):
            self.overhead_tokens = 1300  # Claude Code's wrapper around the system prompt + structured-output tool

    def estimate(self, req: LLMRequest) -> float:
        chars = len(req.system) + len(req.shared) + len(req.task) + len(json.dumps(req.schema))
        prompt_tokens = int(chars / 3.0) + self.overhead_tokens
        return estimate_cost(self.backend.model, prompt_tokens, req.expected_output_tokens)

    def call(self, req: LLMRequest) -> LLMResult:
        est = self.estimate(req)
        if not self.budget.try_reserve(est):
            return LLMResult(None, Usage(), 0.0, 0.0, error="budget_exhausted")
        res = self.backend.complete(req)
        self.budget.settle(est, res.cost)
        with self._lock:
            self.usage += res.usage
            self.records.append(CallRecord(req.label, req.stage, self.backend.model, self.backend.name,
                                           res.usage.prompt_tokens, res.usage.output_tokens, res.cost,
                                           res.latency_s, res.error))
        return res
