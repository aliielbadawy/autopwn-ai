"""Multi-agent coordination: split recon/detection across parallel per-target
workers while the single-agent think -> act -> observe loop stays untouched.

Design notes (why this is safe to bolt on rather than rewriting the loop):

- Each worker gets its OWN `Agent`, with its own `Planner` (phase), `Conversation`
  (history/tokens) and `Budget` (steps/tokens/time). Nothing about a single
  worker's control flow changes from a normal `Agent.run()`.
- Workers SHARE the heavier, already-thread-safe pieces assembled once by the
  session: the `LLMProvider` (stateless HTTP calls), the `ToolRegistry` (reads a
  dict, no mutation during dispatch), the `RunContext` (its `StateStore` takes an
  `RLock` per call), the `FindingsPipeline` (now lock-protected, see
  `detect/pipeline.py`) and the `AuditLog` (now lock-protected, see
  `govern/audit.py`). A worker never gets its own copy of these — that would
  silently fork the dedup table / audit chain / scope state.
- The hard scope gate (`ScopeGuard`) is unaffected: it already reads scope from
  callables closed over the session's config, not from anything per-agent, so
  every worker is scoped exactly as strictly as the single-agent session is.
- What this module adds beyond "run N agents in threads": a per-host throttle,
  because today's rate limiting (`RATE` passed to nuclei/httpx/ffuf/etc. in
  `recon/scanners.py`) is per *scanner invocation*, not shared across
  concurrently running invocations. Without a cap, N workers hitting the same
  host each spin up a scanner at the configured rate, so the host sees N times
  the intended traffic. `HostThrottle` bounds how many *active* (traffic-sending)
  tool calls against the same host may run at once; it does not change passive
  tools or the configured per-tool rate itself.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from ..config import Config
from ..core.context import RunContext
from ..govern.scope import host_of, targets_in
from ..llm.provider import LLMProvider
from ..llm.tokens import context_window, make_counter
from .conversation import Conversation
from .loop import Agent, AgentResult, Budget
from .modes import ApprovalGate
from .planner import Planner
from .tools import ToolCall, ToolRegistry, ToolResult


@dataclass
class Unit:
    """One worker's slice of the engagement: its own target(s) and goal."""
    label: str                 # usually the host; used as the results key
    targets: list[str]
    goal: str
    domain: str | None = None  # defaults to the coordinator's domain if unset


@dataclass
class CoordinatorResult:
    results: dict[str, AgentResult]
    elapsed: float

    @property
    def ok(self) -> list[str]:
        return [k for k, r in self.results.items() if r.reason in ("stop", "finish")]

    @property
    def failed(self) -> list[str]:
        return [k for k, r in self.results.items() if r.reason in ("error", "max_steps", "max_tokens",
                                                                    "max_seconds", "cancelled")]


class HostThrottle:
    """Caps concurrent *active* tool calls against the same host.

    Wraps a `ToolRegistry.dispatch` call; passive (read-only, non-traffic)
    tools are never throttled, since they are not what the per-host rate
    limit in `recon/scanners.py` is protecting against.
    """

    def __init__(self, max_concurrent_per_host: int = 1):
        self._max = max_concurrent_per_host
        self._locks: dict[str, threading.Semaphore] = {}
        self._lock = threading.Lock()

    def _sem(self, host: str) -> threading.Semaphore:
        with self._lock:
            sem = self._locks.get(host)
            if sem is None:
                sem = self._locks[host] = threading.Semaphore(self._max)
            return sem

    def dispatch(self, registry: ToolRegistry, call: ToolCall, ctx: RunContext | None) -> ToolResult:
        tool = registry.get(call.name)
        if tool is None or not tool.active:
            return registry.dispatch(call, ctx)
        hosts = {host_of(h) for h in targets_in(call.arguments or {})} - {""}
        if not hosts:
            return registry.dispatch(call, ctx)
        sems = [self._sem(h) for h in sorted(hosts)]
        for sem in sems:
            sem.acquire()
        try:
            return registry.dispatch(call, ctx)
        finally:
            for sem in sems:
                sem.release()


class Coordinator:
    """Runs several per-target `Agent`s concurrently against one shared engine.

    Build it from the pieces an `EngineSession` already assembles — do not
    give it its own `ToolRegistry`/`FindingsPipeline`/`AuditLog`, or workers
    stop seeing each other's findings and the scope gate stops meaning
    anything. `EngineSession.run_parallel` (engine.py) is the normal entry
    point; construct this directly only for tests or a custom front-end.
    """

    def __init__(
        self,
        *,
        provider: LLMProvider,
        registry: ToolRegistry,
        config: Config,
        ctx: RunContext,
        gate: ApprovalGate,
        domain: str | None = None,
        prompt_context: Callable[[], dict] | None = None,
        max_workers: int = 4,
        max_concurrent_per_host: int = 1,
    ):
        self.provider = provider
        self.registry = registry
        self.config = config
        self.ctx = ctx
        self.gate = gate
        self.domain = domain
        self.prompt_context = prompt_context or (lambda: {})
        self.max_workers = max_workers
        self.throttle = HostThrottle(max_concurrent_per_host)

    def _build_agent(self, unit: Unit) -> Agent:
        model = self.config.llm.model
        planner = Planner(domain=unit.domain or self.domain)
        conversation = Conversation(window=context_window(model),
                                     reserve=self.config.llm.max_tokens + 512,
                                     counter=make_counter(model))
        throttled_registry = _ThrottledRegistry(self.registry, self.throttle)
        return Agent(self.provider, throttled_registry, config=self.config, planner=planner,
                     conversation=conversation, gate=self.gate, budget=Budget.from_config(self.config),
                     ctx=self.ctx, targets=unit.targets, context=self.prompt_context)

    def run(self, units: list[Unit]) -> CoordinatorResult:
        """Run every unit's goal to completion (or its own budget limit), in
        parallel, bounded by `max_workers`. A unit's own `targets` scope what it
        focuses on in its prompt; the scope *gate* still checks every tool call
        against the full authorized scope, same as a single-agent run."""
        started = time.time()
        results: dict[str, AgentResult] = {}
        with ThreadPoolExecutor(max_workers=max(1, self.max_workers)) as pool:
            futures = {pool.submit(self._run_one, u): u.label for u in units}
            for fut in as_completed(futures):
                label = futures[fut]
                try:
                    results[label] = fut.result()
                except Exception as e:   # a worker must never take the whole run down
                    results[label] = AgentResult(final=None, reason="error", steps=0, tokens=0,
                                                 phase="", error=f"{type(e).__name__}: {e}")
        return CoordinatorResult(results=results, elapsed=round(time.time() - started, 2))

    def _run_one(self, unit: Unit) -> AgentResult:
        agent = self._build_agent(unit)
        self.ctx.logger.info("coordinator.worker.start", label=unit.label, targets=unit.targets)
        result = agent.run(unit.goal)
        self.ctx.logger.info("coordinator.worker.done", label=unit.label, reason=result.reason,
                             steps=result.steps, tool_calls=result.tool_calls)
        return result


class _ThrottledRegistry:
    """Delegates everything to the shared `ToolRegistry` except `dispatch`,
    which goes through the `HostThrottle` first. Not a subclass, so it can
    never accidentally diverge from the registry it wraps (same `_tools`
    dict, same `guard`, just one extra step before a call touches a host)."""

    def __init__(self, inner: ToolRegistry, throttle: HostThrottle):
        self._inner = inner
        self._throttle = throttle

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def dispatch(self, call: ToolCall, ctx: RunContext | None = None) -> ToolResult:
        return self._throttle.dispatch(self._inner, call, ctx)
