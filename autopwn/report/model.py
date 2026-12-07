"""Report data: verified findings, severity counts and priorities."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

from .. import __version__
from ..core.findings import Finding, Severity
from ..risk import RiskItem, summarize

# severity → priority label + sort rank
_PRIORITY = {
    Severity.CRITICAL: ("P1", 0),
    Severity.HIGH: ("P2", 1),
    Severity.MEDIUM: ("P3", 2),
    Severity.LOW: ("P4", 3),
    Severity.INFO: ("P5", 4),
}

_SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


def priority_of(finding: Finding) -> str:
    return _PRIORITY.get(finding.severity.rating, ("P5", 4))[0]


@dataclass
class ReportMeta:
    title: str = "AutoPwn AI — Security Assessment"
    run_id: str = ""
    goal: str = ""
    targets: list[str] = field(default_factory=list)
    profile: str = "safe"
    tool: str = "AutoPwn AI"
    version: str = __version__
    generated_at: str = ""

    def __post_init__(self):
        if not self.generated_at:
            self.generated_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")


@dataclass
class ReportData:
    meta: ReportMeta
    findings: list[Finding]                       # VERIFIED, severity-sorted
    style: str = "technical"                      # technical | executive
    suspected_count: int = 0                      # for transparency in the summary
    risk: dict[str, RiskItem] = field(default_factory=dict)   # Stage 7: finding id -> assessment

    @property
    def risk_counts(self) -> dict[str, int]:
        """Findings per Stage-7 risk level (empty when no risk assessment was run)."""
        return summarize(self.risk.values()) if self.risk else {}

    def priority_for(self, f: Finding) -> str:
        """Risk-based priority when assessed, else the CVSS-severity priority."""
        r = self.risk.get(f.id)
        return r.priority if r else priority_of(f)

    @property
    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in _SEVERITY_ORDER}
        for f in self.findings:
            out[f.severity.rating.value] += 1
        return out

    @property
    def total(self) -> int:
        return len(self.findings)

    @property
    def top_severity(self) -> str:
        for s in _SEVERITY_ORDER:
            if self.counts.get(s.value):
                return s.value
        return "none"

    @property
    def by_owasp(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            key = f.owasp or "Uncategorized"
            out[key] = out.get(key, 0) + 1
        return out

    def rows(self) -> list[dict]:
        """Flat, render-ready rows (one per finding) with derived fields."""
        rows = []
        for f in self.findings:
            d = f.to_dict()
            d["priority"] = self.priority_for(f)
            if f.id in self.risk:
                d["risk"] = self.risk[f.id].to_dict()
            rows.append(d)
        return rows


def build_report_data(findings: list[Finding], meta: ReportMeta, *,
                      style: str = "technical", suspected_count: int = 0,
                      risk: list[RiskItem] | None = None) -> ReportData:
    """Wrap verified findings with metadata. Sorted by CVSS (desc), or - when a
    Stage-7 risk assessment is supplied - by risk rank (fix-first order)."""
    verified = [f for f in findings if f.is_reportable]
    by_id = {r.finding_id: r for r in (risk or [])}
    if by_id:
        # assessed findings in rank order; any unassessed ones after, by CVSS
        verified.sort(key=lambda f: (by_id[f.id].rank if f.id in by_id else len(by_id) + 1,
                                     -f.severity.cvss_score))
    else:
        verified.sort(key=lambda f: f.severity.cvss_score, reverse=True)
    return ReportData(meta=meta, findings=verified, style=style,
                      suspected_count=suspected_count, risk=by_id)
