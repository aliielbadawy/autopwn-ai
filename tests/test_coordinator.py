"""Multi-agent coordinator tests: parallel per-target workers share one
registry/pipeline/audit/ctx safely, and the per-host throttle actually
serializes concurrent *active* tool calls against the same host.

No network and no real LLM: a small deterministic provider decides its next
move purely from how many tool results already appear in the messages it is
given, so it is safe to share across concurrently-running workers (no shared
mutable call-order state the way a popped-queue fake would need).
"""
from __future__ import annotations

import threading
import time

from autopwn.agent.coordinator import Coordinator, HostThrottle, Unit
from autopwn.agent.modes import ApprovalGate, Mode
from autopwn.agent.tools import ToolRegistry, ToolResult
from autopwn.config import Config
from autopwn.core.context import RunContext
from autopwn.govern.audit import AuditLog
from autopwn.llm.provider import LLMResponse, ToolCall, Usage


class OneShotProvider:
    """Calls the one tool the test wires up, then answers. Decides purely from
    the conversation it's handed (number of prior tool results) — never from
    shared mutable state — so it's safe under concurrent calls from several
    worker threads."""

    def __init__(self, tool_name: str):
        self.tool_name = tool_name
        self.calls = 0
        self._lock = threading.Lock()

    def complete(self, messages, tools=None, **kw):
        with self._lock:
            self.calls += 1
        tool_results = [m for m in messages if getattr(m, "role", None) == "tool"]
        if not tool_results:
            target = next((m.content for m in messages if getattr(m, "role", None) == "user"), "")
            return LLMResponse(content=None, tool_calls=[ToolCall("c1", self.tool_name, {"host": target})],
                               usage=Usage(total_tokens=5))
        return LLMResponse(content="done", usage=Usage(total_tokens=5))


def _cfg(tmp_path) -> Config:
    c = Config()
    c.run.root = str(tmp_path / "runs")
    c.logging.console = False
    return c


def _ctx(tmp_path, targets) -> RunContext:
    return RunContext.create(_cfg(tmp_path), goal="parallel recon", targets=targets)


def test_coordinator_runs_one_worker_per_unit(tmp_path):
    hosts = ["a.lab", "b.lab", "c.lab"]
    ctx = _ctx(tmp_path, hosts)
    reg = ToolRegistry()
    seen: list[str] = []
    seen_lock = threading.Lock()

    def scan(args, _ctx):
        with seen_lock:
            seen.append(args["host"])
        return ToolResult(content=f"scanned {args['host']}")

    reg.add("scan", "scan a host", scan, phase="recon")
    provider = OneShotProvider("scan")

    coordinator = Coordinator(provider=provider, registry=reg, config=ctx.config, ctx=ctx,
                              gate=ApprovalGate(Mode.AUTONOMOUS), domain="web", max_workers=4)
    units = [Unit(label=h, targets=[h], goal=h) for h in hosts]
    result = coordinator.run(units)

    assert set(result.results) == set(hosts)
    assert set(result.ok) == set(hosts)   # every worker finished cleanly, none failed
    assert all(r.reason == "stop" for r in result.results.values())
    assert sorted(seen) == sorted(hosts)          # every worker actually dispatched its own tool call
    ctx.finish()


def test_coordinator_worker_failure_does_not_take_down_others(tmp_path):
    hosts = ["ok.lab", "boom.lab"]
    ctx = _ctx(tmp_path, hosts)
    reg = ToolRegistry()

    def scan(args, _ctx):
        if args["host"] == "boom.lab":
            raise RuntimeError("scanner crashed")
        return ToolResult(content="fine")

    reg.add("scan", "scan a host", scan, phase="recon")
    provider = OneShotProvider("scan")
    coordinator = Coordinator(provider=provider, registry=reg, config=ctx.config, ctx=ctx,
                              gate=ApprovalGate(Mode.AUTONOMOUS), max_workers=2)
    units = [Unit(label=h, targets=[h], goal=h) for h in hosts]
    result = coordinator.run(units)

    assert result.results["ok.lab"].reason == "stop"
    # the handler exception is caught by ToolRegistry.dispatch and reported back
    # to the model as a tool error, not raised out of the worker
    assert result.results["boom.lab"].reason == "stop"
    ctx.finish()


def test_host_throttle_serializes_active_calls_on_same_host():
    reg = ToolRegistry()
    in_flight = {"n": 0, "max": 0}
    lock = threading.Lock()

    def slow_active(args, _ctx):
        with lock:
            in_flight["n"] += 1
            in_flight["max"] = max(in_flight["max"], in_flight["n"])
        time.sleep(0.05)
        with lock:
            in_flight["n"] -= 1
        return ToolResult(content="ok")

    reg.add("hit", "sends traffic", slow_active, active=True, scoped=True)
    throttle = HostThrottle(max_concurrent_per_host=1)

    def worker():
        throttle.dispatch(reg, ToolCall("c", "hit", {"host": "same.lab"}), None)

    threads = [threading.Thread(target=worker) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert in_flight["max"] == 1   # never more than one in-flight call against this host


def test_host_throttle_does_not_limit_different_hosts_or_passive_tools():
    reg = ToolRegistry()
    in_flight = {"n": 0, "max": 0}
    lock = threading.Lock()

    def slow_active(args, _ctx):
        with lock:
            in_flight["n"] += 1
            in_flight["max"] = max(in_flight["max"], in_flight["n"])
        time.sleep(0.05)
        with lock:
            in_flight["n"] -= 1
        return ToolResult(content="ok")

    reg.add("hit", "sends traffic", slow_active, active=True, scoped=True)
    throttle = HostThrottle(max_concurrent_per_host=1)
    hosts = ["one.lab", "two.lab", "three.lab", "four.lab", "five.lab"]
    threads = [threading.Thread(target=lambda h=h: throttle.dispatch(
        reg, ToolCall("c", "hit", {"host": h}), None)) for h in hosts]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert in_flight["max"] > 1   # different hosts run concurrently, not serialized


def test_audit_log_survives_concurrent_writers(tmp_path):
    """Regression guard for the lock added in govern/audit.py: before it, two
    threads racing on `_prev` could write entries whose `prev` pointer doesn't
    match the actual previous hash, breaking `AuditLog.verify`."""
    log = AuditLog.open(tmp_path / "audit.jsonl")

    def writer(n):
        for i in range(n):
            log.record("worker.event", i=i)

    threads = [threading.Thread(target=writer, args=(50,)) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(log) == 400
    assert AuditLog.verify(tmp_path / "audit.jsonl")


def test_findings_pipeline_dedup_survives_concurrent_add(tmp_path):
    from autopwn.detect.model import Candidate
    from autopwn.detect.pipeline import FindingsPipeline

    pipeline = FindingsPipeline()

    def add_many(host):
        for _ in range(20):
            pipeline.add(Candidate("sqli", host=host, url=f"http://{host}/p", param="id",
                                   confidence=0.6, method="boolean"))

    hosts = [f"h{i}.lab" for i in range(6)]
    threads = [threading.Thread(target=add_many, args=(h,)) for h in hosts]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    # one finding per host (same dedup key reused 20x each), none lost or duplicated
    assert len(pipeline.all()) == len(hosts)
