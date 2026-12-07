"""Rule-based prioritization: explicit, ordered, explainable overrides applied on
top of the weighted score.

The weighted score answers "how bad, in general, for this asset". Rules encode
what a human triager would insist on regardless of the arithmetic ("an
internet-facing SQL injection is Critical, full stop"). Every rule that changes
a finding's level is recorded on the result, so the ranking is never a black box.

Rules run in list order against the *current* level; each can
  * floor  - raise the level to at least `level`
  * cap    - lower the level to at most `level`
  * boost  - raise the level by `steps`
Put caps last so they win over floors/boosts.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from ..core.findings import Finding, Severity
from .context import ResolvedAsset
from .cvss import CvssScore

# order used to compare / move levels
LEVELS: tuple[Severity, ...] = (Severity.INFO, Severity.LOW, Severity.MEDIUM,
                                Severity.HIGH, Severity.CRITICAL)


def level_index(level: Severity) -> int:
    return LEVELS.index(level)


def level_at(index: int) -> Severity:
    return LEVELS[max(0, min(index, len(LEVELS) - 1))]


@dataclass(frozen=True)
class RuleContext:
    """Everything a rule condition may look at."""
    finding: Finding
    cvss: CvssScore | None
    asset: ResolvedAsset
    risk_score: float
    level: Severity
    exploit_known: bool = False

    @property
    def cvss_score(self) -> float:
        return self.cvss.base_score if self.cvss else self.finding.severity.cvss_score

    @property
    def cwe_number(self) -> int | None:
        cwe = (self.finding.cwe or "").upper().replace("CWE-", "").strip()
        return int(cwe) if cwe.isdigit() else None


@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    when: Callable[[RuleContext], bool]
    action: str                       # "floor" | "cap" | "boost"
    level: Severity | None = None     # for floor / cap
    steps: int = 1                    # for boost

    def apply(self, current: Severity) -> Severity:
        i = level_index(current)
        if self.action == "floor":
            return level_at(max(i, level_index(self.level)))
        if self.action == "cap":
            return level_at(min(i, level_index(self.level)))
        if self.action == "boost":
            return level_at(i + self.steps)
        raise ValueError(f"unknown rule action {self.action!r}")


@dataclass(frozen=True)
class RuleHit:
    rule_id: str
    description: str
    before: Severity
    after: Severity


# CWEs where one verified finding is already a likely full compromise:
# OS-command / command / SQL / code injection, unsafe deserialization,
# missing or broken authentication, unrestricted upload. (Exposed secrets, CWE-798,
# are deliberately NOT here - they are often low-privilege keys; R4 floors them at High.)
CRITICAL_CLASS_CWES = frozenset({77, 78, 89, 94, 95, 287, 306, 434, 502})


def _internet(c: RuleContext) -> bool:
    return c.asset.exposure == "internet"


DEFAULT_RULES: tuple[Rule, ...] = (
    Rule("R1-critical-class-internet",
         "Injection / missing-auth / deserialization class on an internet-facing asset is Critical.",
         lambda c: _internet(c) and c.cwe_number in CRITICAL_CLASS_CWES and c.cvss_score >= 7.0,
         "floor", Severity.CRITICAL),
    Rule("R2-known-exploited",
         "A publicly known / actively exploited issue moves up one level and is at least High.",
         lambda c: c.exploit_known, "boost", steps=1),
    Rule("R2b-known-exploited-floor",
         "Known-exploited issues are never below High.",
         lambda c: c.exploit_known, "floor", Severity.HIGH),
    Rule("R3-crown-jewel",
         "Anything scored High+ by CVSS on a critical-criticality asset is at least High.",
         lambda c: c.asset.criticality == "critical" and c.cvss_score >= 7.0,
         "floor", Severity.HIGH),
    Rule("R4-exposed-secret-internet",
         "Hard-coded or exposed secrets / sensitive files reachable from the internet are at least High.",
         lambda c: _internet(c) and c.cwe_number in {200, 312, 522, 538, 540, 798} and c.cvss_score >= 5.0,
         "floor", Severity.HIGH),
    Rule("R5-local-only-cap",
         "Issues needing local/physical access on a non-critical asset never exceed Medium.",
         lambda c: c.asset.exposure == "local" and c.asset.criticality != "critical",
         "cap", Severity.MEDIUM),
)
