"""Weighted risk scoring and the Stage-7 entry point.

    Risk = CVSS x AssetCriticality x Exposure         (0 - 10)

then map the score to Critical / High / Medium / Low, apply the prioritization
rules, and rank. Only VERIFIED findings are assessed by default - the same
false-positive filter the report uses.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Iterable, Sequence
from dataclasses import asdict, dataclass, field

from ..core.findings import Finding, Severity
from .context import AssetInventory, ResolvedAsset
from .cvss import CvssScore, score_or_none
from .rules import DEFAULT_RULES, Rule, RuleContext, RuleHit, level_index

_PRIORITY = {Severity.CRITICAL: "P1", Severity.HIGH: "P2", Severity.MEDIUM: "P3",
             Severity.LOW: "P4", Severity.INFO: "P5"}


@dataclass(frozen=True)
class RiskThresholds:
    """Risk-score cut-offs. Risk is compressed below CVSS by the two factors, so
    these sit lower than CVSS's own 9.0 / 7.0 / 4.0 bands."""
    critical: float = 8.0
    high: float = 6.0
    medium: float = 3.5

    def level(self, score: float) -> Severity:
        if score <= 0:
            return Severity.INFO
        if score >= self.critical:
            return Severity.CRITICAL
        if score >= self.high:
            return Severity.HIGH
        if score >= self.medium:
            return Severity.MEDIUM
        return Severity.LOW


DEFAULT_THRESHOLDS = RiskThresholds()


def weighted_risk(cvss_score: float, criticality_factor: float, exposure_factor: float) -> float:
    """The documented project model. Factors must be in (0, 1]."""
    for name, v in (("criticality_factor", criticality_factor), ("exposure_factor", exposure_factor)):
        if not 0 < v <= 1:
            raise ValueError(f"{name} must be in (0, 1], got {v}")
    return round(max(0.0, min(cvss_score, 10.0)) * criticality_factor * exposure_factor, 2)


@dataclass
class RiskItem:
    """The Stage-7 output row for one finding."""
    finding_id: str
    title: str
    host: str
    url: str
    param: str
    cvss_version: str          # "3.1" | "4.0" | "" when only a bare score was available
    cvss_vector: str
    cvss_score: float
    cvss_source: str           # "vector" (recomputed) | "stored" (score taken as given)
    cvss_stored: float         # the score the finding carried before Stage 7
    criticality: str
    exposure: str
    criticality_factor: float
    exposure_factor: float
    risk_score: float
    score_level: Severity      # level from the weighted score alone
    level: Severity            # final level after rules
    priority: str              # P1..P5
    rules: list[RuleHit] = field(default_factory=list)
    asset_source: str = "default"
    confidence: float = 0.0
    rank: int = 0

    @property
    def cvss_mismatch(self) -> bool:
        """True when the finding's stored score disagrees with its own vector."""
        return self.cvss_source == "vector" and abs(self.cvss_score - self.cvss_stored) > 0.05

    def to_dict(self) -> dict:
        d = asdict(self)
        d["cvss_mismatch"] = self.cvss_mismatch
        d["score_level"] = self.score_level.value
        d["level"] = self.level.value
        for h in d["rules"]:
            h["before"] = h["before"].value if hasattr(h["before"], "value") else h["before"]
            h["after"] = h["after"].value if hasattr(h["after"], "value") else h["after"]
        return d


def _cvss_for(f: Finding) -> tuple[CvssScore | None, float, str]:
    """CVSS to use: recompute from the vector when there is a valid one, else
    trust the stored score."""
    scored = score_or_none(f.severity.cvss_vector)
    if scored is not None:
        return scored, scored.base_score, "vector"
    return None, float(f.severity.cvss_score), "stored"


def assess_finding(f: Finding, asset: ResolvedAsset, *,
                   rules: Sequence[Rule] = DEFAULT_RULES,
                   thresholds: RiskThresholds = DEFAULT_THRESHOLDS,
                   exploit_known: bool = False) -> RiskItem:
    cvss, cvss_score, source = _cvss_for(f)
    risk = weighted_risk(cvss_score, asset.criticality_factor, asset.exposure_factor)
    score_level = thresholds.level(risk)

    level, hits = score_level, []
    for rule in rules:
        ctx = RuleContext(f, cvss, asset, risk, level, exploit_known)
        if rule.when(ctx):
            new = rule.apply(level)
            if new != level:
                hits.append(RuleHit(rule.id, rule.description, level, new))
                level = new

    return RiskItem(
        finding_id=f.id, title=f.title, host=f.target.host or asset.host,
        url=f.target.url or "", param=f.target.param or "",
        cvss_version=cvss.version if cvss else "", cvss_vector=cvss.vector if cvss else f.severity.cvss_vector,
        cvss_score=cvss_score, cvss_source=source, cvss_stored=float(f.severity.cvss_score),
        criticality=asset.criticality, exposure=asset.exposure,
        criticality_factor=asset.criticality_factor, exposure_factor=asset.exposure_factor,
        risk_score=risk, score_level=score_level, level=level, priority=_PRIORITY[level],
        rules=hits, asset_source=asset.source, confidence=f.confidence)


def assess_findings(findings: Iterable[Finding], inventory: AssetInventory | None = None, *,
                    rules: Sequence[Rule] = DEFAULT_RULES,
                    thresholds: RiskThresholds = DEFAULT_THRESHOLDS,
                    exploit_known: Collection[str] = (),
                    include_unverified: bool = False) -> list[RiskItem]:
    """Stage 7: score, level, prioritize and rank. Returns items best-first
    (rank 1 = fix first). Ties break on risk score, then CVSS, then confidence,
    then id, so the order is deterministic."""
    inv = inventory or AssetInventory()
    known = set(exploit_known)
    items = []
    for f in findings:
        if not (f.is_reportable or include_unverified):
            continue
        asset = inv.resolve(f.target.host or f.target.url or "")
        items.append(assess_finding(f, asset, rules=rules, thresholds=thresholds,
                                    exploit_known=f.id in known))
    items.sort(key=lambda i: (-level_index(i.level), -i.risk_score, -i.cvss_score,
                              -i.confidence, i.finding_id))
    for n, it in enumerate(items, 1):
        it.rank = n
    return items


def summarize(items: Iterable[RiskItem]) -> dict[str, int]:
    """Counts per final level, always with all four Stage-7 levels present."""
    c = Counter(i.level.value for i in items)
    out = {lvl: c.get(lvl, 0) for lvl in ("critical", "high", "medium", "low")}
    if c.get("info"):
        out["info"] = c["info"]
    return out
