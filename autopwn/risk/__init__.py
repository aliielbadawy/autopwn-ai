"""Stage 7 - Risk assessment and prioritization.

    validated findings + asset info + exposure
        -> CVSS scoring (v3.1 / v4.0)
        -> weighted risk   Risk = CVSS x AssetCriticality x Exposure
        -> rule-based prioritization
        -> ranked findings with Critical / High / Medium / Low

See docs/RISK_ASSESSMENT.md for the scales and rules.
"""
from .context import (
    CRITICALITY_FACTORS,
    EXPOSURE_FACTORS,
    Asset,
    AssetInventory,
    ResolvedAsset,
    infer_exposure,
)
from .cvss import CvssError, CvssScore, score_v3, score_v4, score_vector
from .rules import DEFAULT_RULES, Rule, RuleContext, RuleHit
from .scoring import (
    DEFAULT_THRESHOLDS,
    RiskItem,
    RiskThresholds,
    assess_finding,
    assess_findings,
    summarize,
    weighted_risk,
)

__all__ = [
    "Asset", "AssetInventory", "ResolvedAsset", "CRITICALITY_FACTORS", "EXPOSURE_FACTORS",
    "infer_exposure", "CvssError", "CvssScore", "score_v3", "score_v4", "score_vector",
    "Rule", "RuleContext", "RuleHit", "DEFAULT_RULES", "RiskItem", "RiskThresholds",
    "DEFAULT_THRESHOLDS", "assess_finding", "assess_findings", "summarize", "weighted_risk",
]
