import pandas as pd
import pytest
from pydantic import ValidationError

from app.analytics import classify, summarize
from app.schemas import FindingIn, FindingPatch, Filters
from app.security import RateLimiter


@pytest.mark.parametrize("score,sev", [(10, "critical"), (9.0, "critical"), (8.9, "high"), (7.0, "high"),
                                       (6.9, "medium"), (4.0, "medium"), (3.9, "low"), (0.1, "low"), (0, "info")])
def test_classify(score, sev):
    assert classify(score) == sev


@pytest.mark.parametrize("extra", ["role", "owner_id", "severity", "isAdmin", "id"])
def test_mass_assignment_rejected(extra):
    base = {"target": "a.lab", "title": "t", "category": "xss", "cvss": 5}
    with pytest.raises(ValidationError):
        FindingIn(**base, **{extra: "admin"})
    with pytest.raises(ValidationError):
        FindingPatch(**{extra: "admin"})


def test_sort_and_filter_allowlists():
    with pytest.raises(ValidationError):
        Filters(sort="password_hash")
    with pytest.raises(ValidationError):
        Filters(order="asc; DROP TABLE findings")
    with pytest.raises(ValidationError):
        Filters(severity=["critical' OR 1=1 --"])


def test_summarize():
    assert summarize(pd.DataFrame())["total"] == 0
    df = pd.DataFrame({"severity": ["high", "info"], "status": ["open", "fixed"], "category": ["xss", "xss"],
                       "cvss": [7.5, 0.0], "created_at": ["2026-11-02T10:00:00Z", "2026-11-20T10:00:00Z"]})
    s = summarize(df)
    assert (s["total"], s["open"], s["by_severity"]["high"], s["mean_cvss"]) == (2, 1, 1, 3.8)
    assert sum(w["count"] for w in s["weekly"]) == 2


def test_rate_limiter():
    r = RateLimiter()
    assert all(r.hit("k", 3, 60) for _ in range(3)) and not r.hit("k", 3, 60)


def test_ingest_carries_stage5_fingerprint():
    from app.ingest import parse_findings
    fp = "0123456789abcdef01234567"
    out = parse_findings({"findings": [
        {"title": "OpenSSH regreSSHion", "target": {"host": "10.0.5.7"}, "fingerprint": fp,
         "cves": ["cve-2024-6387", "junk"], "sources": ["openvas", "version-rules"], "cvss": 8.1},
        {"title": "No fingerprint", "host": "a.lab", "fingerprint": "'; DROP TABLE findings; --"}]})
    assert out[0]["fingerprint"] == fp and out[0]["cves"] == ["CVE-2024-6387"]
    assert out[0]["sources"] == ["openvas", "version-rules"]
    assert len(out[1]["fingerprint"]) == 24 and out[1]["fingerprint"].isalnum()     # hostile value replaced
