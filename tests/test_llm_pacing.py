"""Pacing and rate-limit waits for low-quota keys (e.g. Gemini free tier)."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from autopwn.config import LLMConfig, apply_env_overrides, load_config
from autopwn.llm import provider as prov
from autopwn.llm.provider import LLMError, LLMProvider, Message


class RateLimitError(Exception):
    """Same class name LiteLLM uses — the provider matches on the name."""


def _ok():
    msg = SimpleNamespace(content="hi", tool_calls=None)
    return SimpleNamespace(choices=[SimpleNamespace(message=msg, finish_reason="stop")], usage=None)


class FakeClock:
    def __init__(self):
        self.t = 1000.0
        self.slept: list[float] = []

    def clock(self):
        return self.t

    def sleep(self, s):
        self.slept.append(s)
        self.t += s


def _provider(monkeypatch, outcomes, **cfg):
    p = LLMProvider(LLMConfig(model="gemini/test-model", **cfg))
    clock = FakeClock()
    p._clock, p._sleep = clock.clock, clock.sleep
    calls = []

    def completion(**kw):
        calls.append(clock.t)
        out = outcomes.pop(0)
        if isinstance(out, Exception):
            raise out
        return out

    monkeypatch.setattr(p, "_litellm", SimpleNamespace(completion=completion))
    monkeypatch.setattr(prov, "_LAST_REQUEST", {})
    return p, clock, calls


def test_min_interval_spaces_requests(monkeypatch):
    p, clock, calls = _provider(monkeypatch, [_ok(), _ok(), _ok()], min_interval=13)
    for _ in range(3):
        p.complete([Message.user("x")])
    assert calls[1] - calls[0] >= 13 and calls[2] - calls[1] >= 13


def test_no_pacing_by_default(monkeypatch):
    p, clock, _ = _provider(monkeypatch, [_ok(), _ok()])
    p.complete([Message.user("x")])
    p.complete([Message.user("x")])
    assert clock.slept == []


def test_rate_limit_waits_for_provider_hint_then_succeeds(monkeypatch):
    err = RateLimitError('quota exceeded {"retryDelay": "20s"}')
    p, clock, calls = _provider(monkeypatch, [err, _ok()])
    assert p.complete([Message.user("x")]).content == "hi"
    assert clock.slept == [21.0]


def test_rate_limit_backoff_without_hint_and_gives_up(monkeypatch):
    errs = [RateLimitError("slow down") for _ in range(3)]
    p, clock, _ = _provider(monkeypatch, errs, rate_limit_waits=2)
    with pytest.raises(LLMError, match="rate limited"):
        p.complete([Message.user("x")])
    assert clock.slept == [15.0, 30.0]


def test_wait_is_capped(monkeypatch):
    err = RateLimitError("Please retry in 500s")
    p, clock, _ = _provider(monkeypatch, [err, _ok()], rate_limit_max_wait=60)
    p.complete([Message.user("x")])
    assert clock.slept == [60]


def test_daily_quota_fails_fast(monkeypatch):
    err = RateLimitError("quotaId: GenerateRequestsPerDayPerProjectPerModel-FreeTier")
    p, clock, _ = _provider(monkeypatch, [err])
    with pytest.raises(LLMError, match="daily quota"):
        p.complete([Message.user("x")])
    assert clock.slept == []


def test_other_errors_are_not_retried(monkeypatch):
    p, clock, _ = _provider(monkeypatch, [ValueError("boom")])
    with pytest.raises(LLMError):
        p.complete([Message.user("x")])
    assert clock.slept == []


def test_env_override(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AUTOPWN_LLM_MIN_INTERVAL", "12.5")
    cfg = load_config()            # no config.toml here, like the console worker
    apply_env_overrides(cfg)       # what the engine does after the app-settings layer
    assert cfg.llm.min_interval == 12.5
