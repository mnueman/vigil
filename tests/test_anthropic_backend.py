"""Offline checks of the Anthropic SDK backend: request shape, parsing, refusal and cost accounting."""
import json
from types import SimpleNamespace as NS

import pytest

pytest.importorskip("anthropic")

from vigil.llm import AnthropicBackend, LLMRequest  # noqa: E402


class _Messages:
    def __init__(self, resp):
        self.resp, self.kwargs = resp, None

    def create(self, **kw):
        self.kwargs = kw
        return self.resp


def _backend(resp, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-not-real")
    b = AnthropicBackend("claude-haiku-5-5")
    b.client = NS(messages=_Messages(resp))
    return b


def _resp(text, stop="end_turn", **usage):
    u = dict(input_tokens=1000, output_tokens=200, cache_creation_input_tokens=0, cache_read_input_tokens=5000)
    u.update(usage)
    return NS(content=[NS(type="thinking", thinking=""), NS(type="text", text=text)], stop_reason=stop,
              usage=NS(**u), stop_details=None)


REQ = LLMRequest(label="t", system="SYS", shared="SHARED", task="TASK",
                 schema={"type": "object", "properties": {"findings": {"type": "array"}}, "required": ["findings"],
                         "additionalProperties": False}, effort="medium", max_tokens=8000)


def test_request_shape(monkeypatch):
    b = _backend(_resp('{"findings": []}'), monkeypatch)
    res = b.complete(REQ)
    kw = b.client.messages.kwargs
    assert kw["model"] == "claude-haiku-5-5"
    assert kw["thinking"] == {"type": "adaptive"}
    assert kw["output_config"]["format"]["type"] == "json_schema"
    assert kw["output_config"]["effort"] == "medium"
    assert "temperature" not in kw and "top_p" not in kw  # rejected on Haiku 5.5
    assert kw["system"][0]["cache_control"] == {"type": "ephemeral"}
    blocks = kw["messages"][0]["content"]
    assert blocks[0]["text"] == "SHARED" and "cache_control" in blocks[0]
    assert blocks[1]["text"] == "TASK" and "cache_control" not in blocks[1]
    assert res.data == {"findings": []} and res.error is None
    # 1000 in @0.10 + 200 out @0.50 + 5000 cache-read @0.01 per M
    assert res.cost == pytest.approx((1000 * 0.10 + 200 * 0.50 + 5000 * 0.01) / 1e6)


def test_refusal_is_an_error(monkeypatch):
    r = _resp("", stop="refusal")
    r.stop_details = NS(category="cyber")
    res = _backend(r, monkeypatch).complete(REQ)
    assert res.data is None and res.error == "refusal:cyber"


def test_truncated_output(monkeypatch):
    res = _backend(_resp('{"findings": [', stop="max_tokens"), monkeypatch).complete(REQ)
    assert res.error == "max_tokens"
