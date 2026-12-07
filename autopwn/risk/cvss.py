"""CVSS scoring.

* **v3.1** (and v3.0) — implemented here from the FIRST specification, so it
  works offline with no extra dependency and every number is traceable.
* **v4.0** — delegated to the maintained `cvss` package (the v4.0 score comes
  from a 270-entry macro-vector lookup table that is not worth re-typing).

`score_vector()` dispatches on the `CVSS:x.y/` prefix and always returns the
same `CvssScore` shape, so callers never care which version a finding uses.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

from ..core.findings import Severity


class CvssError(ValueError):
    """The vector is malformed, unsupported, or incomplete."""


@dataclass(frozen=True)
class CvssScore:
    version: str                    # "3.0" | "3.1" | "4.0"
    vector: str                     # normalized vector string
    base_score: float               # 0.0 – 10.0
    severity: Severity              # NVD/FIRST qualitative rating of the base score
    exploitability: float | None = None   # v3.x sub-score (None for v4.0)
    impact: float | None = None           # v3.x sub-score (None for v4.0)


# ---------------------------------------------------------------- v3.x ----

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}

_V3_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_V3_ALLOWED = {"AV": _AV, "AC": _AC, "PR": _PR_UNCHANGED, "UI": _UI, "S": {"U": 0, "C": 0},
               "C": _CIA, "I": _CIA, "A": _CIA}


def _roundup_31(x: float) -> float:
    """CVSS 3.1 Roundup: smallest 1-decimal number >= x, immune to float error."""
    i = round(x * 100000)
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def _roundup_30(x: float) -> float:
    return math.ceil(x * 10) / 10.0


def rating(score: float) -> Severity:
    """Qualitative rating (identical bands for v3.x and v4.0)."""
    return Severity.from_cvss(score)


def _split(vector: str) -> tuple[str, dict[str, str]]:
    parts = (vector or "").strip().split("/")
    if not parts or not parts[0].upper().startswith("CVSS:"):
        raise CvssError(f"not a CVSS vector (missing 'CVSS:x.y' prefix): {vector!r}")
    version = parts[0].split(":", 1)[1]
    metrics: dict[str, str] = {}
    for p in parts[1:]:
        if ":" not in p:
            raise CvssError(f"bad metric {p!r} in {vector!r}")
        k, v = p.split(":", 1)
        if k in metrics:
            raise CvssError(f"duplicate metric {k!r} in {vector!r}")
        metrics[k] = v
    return version, metrics


def score_v3(vector: str) -> CvssScore:
    """Base score of a CVSS v3.1 / v3.0 vector (temporal/environmental metrics
    are accepted in the string but not used)."""
    version, m = _split(vector)
    if version not in ("3.1", "3.0"):
        raise CvssError(f"not a v3.x vector: {vector!r}")
    for key in _V3_REQUIRED:
        if key not in m:
            raise CvssError(f"missing base metric {key} in {vector!r}")
        if m[key] not in _V3_ALLOWED[key]:
            raise CvssError(f"invalid value {key}:{m[key]} in {vector!r}")

    changed = m["S"] == "C"
    pr = (_PR_CHANGED if changed else _PR_UNCHANGED)[m["PR"]]
    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]

    roundup = _roundup_31 if version == "3.1" else _roundup_30
    if impact <= 0:
        base = 0.0
    elif changed:
        base = roundup(min(1.08 * (impact + exploitability), 10))
    else:
        base = roundup(min(impact + exploitability, 10))

    clean = f"CVSS:{version}/" + "/".join(f"{k}:{m[k]}" for k in _V3_REQUIRED)
    return CvssScore(version, clean, base, rating(base),
                     exploitability=round(exploitability, 1), impact=round(impact, 1))


# ---------------------------------------------------------------- v4.0 ----

def score_v4(vector: str) -> CvssScore:
    """Base score of a CVSS v4.0 vector (needs the `cvss` package)."""
    try:
        from cvss import CVSS4
    except ImportError as e:                                   # pragma: no cover
        raise CvssError("CVSS v4.0 scoring needs the 'cvss' package: pip install cvss") from e
    try:
        c = CVSS4(vector.strip())
    except Exception as e:
        raise CvssError(f"invalid CVSS v4.0 vector {vector!r}: {e}") from e
    base = float(c.base_score)
    return CvssScore("4.0", c.clean_vector(), base, rating(base))


# ------------------------------------------------------------- dispatch ----

def score_vector(vector: str) -> CvssScore:
    """Score any supported vector (v3.0, v3.1 or v4.0)."""
    version, _ = _split(vector)
    if version in ("3.1", "3.0"):
        return score_v3(vector)
    if version == "4.0":
        return score_v4(vector)
    raise CvssError(f"unsupported CVSS version {version!r} (supported: 3.0, 3.1, 4.0)")


def score_or_none(vector: str) -> CvssScore | None:
    """Like `score_vector` but returns None for an empty or invalid vector."""
    if not vector:
        return None
    try:
        return score_vector(vector)
    except CvssError:
        return None
