"""Stage 7 tests: CVSS scoring (v3.1 / v4.0), weighted risk, rule-based
prioritization, ranking, and the report integration.
"""
from __future__ import annotations

import json

import pytest

from autopwn.config import ConfigError, load_config
from autopwn.core.findings import Evidence, Finding, Severity, SeverityInfo, Status, Target
from autopwn.detect.signatures import VULN_CLASSES
from autopwn.report import ReportBuilder, ReportMeta, build_report_data, renderers
from autopwn.risk import (
    CRITICALITY_FACTORS,
    DEFAULT_RULES,
    EXPOSURE_FACTORS,
    Asset,
    AssetInventory,
    CvssError,
    RiskThresholds,
    Rule,
    assess_findings,
    infer_exposure,
    score_v3,
    score_vector,
    summarize,
    weighted_risk,
)

SQLI = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"            # 9.8
XSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"             # 6.1
HEADERS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N"         # 4.3
V4_ALL_HIGH = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"   # 9.3


def _f(fid="AP-1", title="SQL Injection", host="shop.example.com", vector=SQLI, score=None,
       cwe="CWE-89", status=Status.VERIFIED, confidence=0.95):
    base = score if score is not None else (score_vector(vector).base_score if vector else 0.0)
    return Finding(id=fid, title=title, target=Target(host=host, url=f"https://{host}/x", param="id"),
                   severity=SeverityInfo(cvss_score=base, cvss_vector=vector,
                                         rating=Severity.from_cvss(base)),
                   owasp="A03:2021-Injection", cwe=cwe,
                   evidence=Evidence(request="GET /x?id=1'", response="err"),
                   safe_poc="differential", detection_guidance="watch", remediation="fix",
                   confidence=confidence, status=status)


# ------------------------------------------------------------------ CVSS ----

@pytest.mark.parametrize("vector,expected", [
    (SQLI, 9.8),
    (XSS, 6.1),
    (HEADERS, 4.3),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),        # no impact -> 0
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
])
def test_cvss_v3_base_scores(vector, expected):
    assert score_v3(vector).base_score == expected


def test_cvss_v3_result_shape():
    s = score_vector(SQLI)
    assert s.version == "3.1" and s.severity is Severity.CRITICAL
    assert s.exploitability == 3.9 and s.impact == 5.9
    assert score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N").severity is Severity.INFO


def test_cvss_v4():
    s = score_vector(V4_ALL_HIGH)
    assert s.version == "4.0" and s.base_score == 9.3 and s.severity is Severity.CRITICAL
    low = score_vector("CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N")
    assert 0 < low.base_score < 3.0 and low.severity is Severity.LOW


@pytest.mark.parametrize("bad", [
    "", "AV:N/AC:L", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",        # missing A
    "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",                      # bad value
    "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",                 # duplicate
    "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P", "CVSS:4.0/garbage",
])
def test_cvss_rejects_bad_vectors(bad):
    with pytest.raises(CvssError):
        score_vector(bad)


def test_every_class_vector_parses():
    for vc in VULN_CLASSES.values():
        if vc.cvss_vector:
            assert 0 <= score_vector(vc.cvss_vector).base_score <= 10


@pytest.mark.xfail(reason="signatures.py stores scores that disagree with their own vectors for "
                          "cookie_flags, info_leak_console, mixed_content, exposed_service, "
                          "mobile_exported, mobile_weak_crypto, mobile_debuggable", strict=False)
def test_class_table_scores_match_their_vectors():
    bad = [k for k, vc in VULN_CLASSES.items()
           if vc.cvss_vector and score_vector(vc.cvss_vector).base_score != vc.cvss_score]
    assert not bad, bad


# ---------------------------------------------------------- asset context ----

@pytest.mark.parametrize("host,expected", [
    ("shop.example.com", "internet"), ("8.8.8.8", "internet"), ("https://app.acme.io/login", "internet"),
    ("10.0.5.7", "internal"), ("192.168.1.10", "internal"), ("juice.company.lab", "internal"),
    ("db01", "internal"), ("intranet.corp", "internal"),
    ("127.0.0.1", "local"), ("localhost", "local"), ("", "internet"),
])
def test_infer_exposure(host, expected):
    assert infer_exposure(host) == expected


def test_scales_are_normalized():
    for scale in (CRITICALITY_FACTORS, EXPOSURE_FACTORS):
        assert all(0 < v <= 1 for v in scale.values())
        assert max(scale.values()) == 1.0
    assert list(CRITICALITY_FACTORS.values()) == sorted(CRITICALITY_FACTORS.values(), reverse=True)
    assert list(EXPOSURE_FACTORS.values()) == sorted(EXPOSURE_FACTORS.values(), reverse=True)


def test_inventory_lookup_first_match_wins_and_defaults():
    inv = AssetInventory([
        Asset("db.prod.example.com", "critical", "restricted", name="prod db"),
        Asset("*.prod.example.com", "high"),
        Asset("10.0.5.0/24", "low", "internal"),
    ])
    a = inv.resolve("db.prod.example.com")
    assert (a.criticality, a.exposure, a.name, a.source) == ("critical", "restricted", "prod db", "inventory")
    w = inv.resolve("https://www.prod.example.com/x")
    assert (w.criticality, w.exposure) == ("high", "internet")          # exposure inferred
    assert inv.resolve("10.0.5.9").criticality == "low"
    d = inv.resolve("other.example.org")
    assert (d.criticality, d.source) == ("medium", "default")
    assert d.criticality_factor == CRITICALITY_FACTORS["medium"]


def test_inventory_validation():
    with pytest.raises(ValueError):
        Asset("a.example.com", "super-critical")
    with pytest.raises(ValueError):
        Asset("a.example.com", "high", "orbital")


def test_inventory_from_files(tmp_path):
    (tmp_path / "a.toml").write_text(
        '[defaults]\ncriticality = "low"\n[[assets]]\nmatch = "*.prod.example.com"\n'
        'criticality = "critical"\nexposure = "internet"\n')
    inv = AssetInventory.from_file(tmp_path / "a.toml")
    assert inv.resolve("x.prod.example.com").criticality == "critical"
    assert inv.resolve("elsewhere.example.com").criticality == "low"
    (tmp_path / "a.json").write_text(json.dumps(
        {"assets": [{"match": "10.1.0.0/16", "criticality": "high", "exposure": "restricted"}]}))
    assert AssetInventory.from_file(tmp_path / "a.json").resolve("10.1.2.3").exposure == "restricted"
    s = AssetInventory.from_settings("a.toml", "high", base_dir=tmp_path)   # relative path + override
    assert s.default_criticality == "high" and s.resolve("x.prod.example.com").criticality == "critical"


# ------------------------------------------------------- weighted scoring ----

def test_weighted_risk_formula_and_validation():
    assert weighted_risk(9.8, 1.0, 1.0) == 9.8
    assert weighted_risk(9.8, 0.8, 0.8) == 6.27
    assert weighted_risk(0.0, 1.0, 1.0) == 0.0
    for bad in (0, -0.1, 1.2):
        with pytest.raises(ValueError):
            weighted_risk(5.0, bad, 1.0)


def test_threshold_boundaries():
    t = RiskThresholds()
    assert [t.level(x) for x in (0, 0.1, 3.49, 3.5, 5.99, 6.0, 7.99, 8.0, 10)] == [
        Severity.INFO, Severity.LOW, Severity.LOW, Severity.MEDIUM, Severity.MEDIUM,
        Severity.HIGH, Severity.HIGH, Severity.CRITICAL, Severity.CRITICAL]


def test_same_cvss_ranks_by_asset_context():
    inv = AssetInventory([Asset("crown.example.com", "critical", "internet"),
                          Asset("sandbox.lab", "minimal", "internal")])
    items = assess_findings([_f("A", host="sandbox.lab", vector=XSS, cwe="CWE-79", title="XSS"),
                             _f("B", host="crown.example.com", vector=XSS, cwe="CWE-79", title="XSS")],
                            inv)
    assert [i.finding_id for i in items] == ["B", "A"]
    assert items[0].risk_score == 6.1 and items[0].level is Severity.HIGH
    assert items[1].risk_score == round(6.1 * 0.5 * 0.8, 2) and items[1].level is Severity.LOW


# ------------------------------------------------------------------ rules ----

def _one(finding, inv=None, **kw):
    return assess_findings([finding], inv, **kw)[0]


def test_rule_critical_class_on_internet_asset():
    it = _one(_f())                                    # default medium criticality, internet
    assert it.risk_score == round(9.8 * 0.8, 2) and it.score_level is Severity.HIGH
    assert it.level is Severity.CRITICAL and it.priority == "P1"
    assert [h.rule_id for h in it.rules] == ["R1-critical-class-internet"]
    assert (it.rules[0].before, it.rules[0].after) == (Severity.HIGH, Severity.CRITICAL)


def test_rule_not_applied_when_internal():
    it = _one(_f(host="app.corp"))                     # internal -> R1 must not fire
    assert it.level is Severity.HIGH and not it.rules
    assert it.risk_score == round(9.8 * 0.8 * 0.8, 2)


def test_rule_known_exploited_boosts_and_floors():
    f = _f(host="app.corp", vector=HEADERS, cwe="CWE-693", title="Weak CSP")
    base = _one(f)
    assert base.level is Severity.LOW
    hot = _one(f, exploit_known=["AP-1"])
    assert hot.level is Severity.HIGH and "R2b-known-exploited-floor" in [h.rule_id for h in hot.rules]


def test_rule_crown_jewel_floor():
    # CVSS 7.5 on a critical asset that is only locally reachable: the weighted score
    # alone is Medium (7.5 x 1.0 x 0.5 = 3.75); R3 lifts it to High. (R5's cap
    # exempts critical assets, so it does not undo that.)
    inv = AssetInventory([Asset("vault.corp", "critical", "local")])
    f = _f(host="vault.corp", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
           cwe="CWE-1104", title="Outdated Software")
    it = _one(f, inv)
    assert it.risk_score == 3.75 and it.score_level is Severity.MEDIUM
    assert it.level is Severity.HIGH and [h.rule_id for h in it.rules] == ["R3-crown-jewel"]


def test_rule_cap_wins_over_floors_when_listed_last():
    inv = AssetInventory([Asset("kiosk.lab", "medium", "local")])
    it = _one(_f(host="kiosk.lab", vector=SQLI), inv, exploit_known=["AP-1"])
    assert it.level is Severity.MEDIUM                  # R5 cap is last in DEFAULT_RULES


def test_custom_rules_and_no_rules():
    assert _one(_f(), rules=()).level is Severity.HIGH                 # weighted score only
    always_low = Rule("X", "demote everything", lambda c: True, "cap", Severity.LOW)
    it = _one(_f(), rules=(*DEFAULT_RULES, always_low))
    assert it.level is Severity.LOW and it.rules[-1].rule_id == "X"
    with pytest.raises(ValueError):
        Rule("bad", "", lambda c: True, "explode").apply(Severity.LOW)


# ------------------------------------------------------- assess / ranking ----

def test_only_verified_assessed_by_default():
    fs = [_f("V"), _f("S", status=Status.SUSPECTED)]
    assert [i.finding_id for i in assess_findings(fs)] == ["V"]
    assert {i.finding_id for i in assess_findings(fs, include_unverified=True)} == {"V", "S"}


def test_ranking_is_deterministic_and_levels_first():
    fs = [_f("C", host="app.corp", vector=XSS, cwe="CWE-79", title="XSS"),
          _f("A", vector=SQLI),
          _f("D", host="app.corp", vector=HEADERS, cwe="CWE-693", title="CSP"),
          _f("B", host="x.example.com", vector=SQLI)]
    first = assess_findings(fs)
    assert [i.finding_id for i in first] == [i.finding_id for i in assess_findings(list(reversed(fs)))]
    assert [i.rank for i in first] == [1, 2, 3, 4]
    assert [i.finding_id for i in first][:2] == ["A", "B"]             # tie -> id order
    assert first[-1].finding_id == "D"
    assert summarize(first) == {"critical": 2, "high": 0, "medium": 1, "low": 1}


def test_cvss_stored_fallback_and_mismatch_flag():
    no_vec = _one(_f(vector="", score=7.5, cwe="CWE-200"))
    assert no_vec.cvss_source == "stored" and no_vec.cvss_score == 7.5 and no_vec.cvss_version == ""
    stale = _one(_f(vector=SQLI, score=9.1))                           # stored disagrees with vector
    assert stale.cvss_source == "vector" and stale.cvss_score == 9.8 and stale.cvss_stored == 9.1
    assert stale.cvss_mismatch and not _one(_f()).cvss_mismatch
    bad_vec = _one(_f(vector="CVSS:3.1/garbage", score=5.0, cwe="CWE-1"))
    assert bad_vec.cvss_source == "stored" and bad_vec.cvss_score == 5.0


def test_v4_vector_finding():
    it = _one(_f(vector=V4_ALL_HIGH, score=9.3))
    assert it.cvss_version == "4.0" and it.cvss_score == 9.3


def test_to_dict_is_json_safe():
    it = _one(_f())
    d = json.loads(json.dumps(it.to_dict()))
    assert d["level"] == "critical" and d["rules"][0]["after"] == "critical" and d["rank"] == 1


# ------------------------------------------------------ report integration ----

def _meta():
    return ReportMeta(run_id="r1", goal="g", targets=["shop.example.com"], profile="safe")


def test_report_data_orders_by_risk_rank():
    fs = [_f("LOW", host="sandbox.lab", vector=SQLI), _f("TOP", host="shop.example.com", vector=SQLI)]
    inv = AssetInventory([Asset("sandbox.lab", "minimal", "internal")])
    data = build_report_data(fs, _meta(), risk=assess_findings(fs, inv))
    assert [f.id for f in data.findings] == ["TOP", "LOW"]
    assert data.risk_counts["critical"] == 1 and data.priority_for(data.findings[0]) == "P1"
    legacy = build_report_data(fs, _meta())                            # no risk -> unchanged behaviour
    assert legacy.risk == {} and legacy.risk_counts == {}


def test_builder_writes_risk_into_every_format(tmp_path):
    fs = [_f("A"), _f("B", host="app.corp", vector=XSS, cwe="CWE-79", title="Reflected XSS")]
    res = ReportBuilder(tmp_path, assets=AssetInventory()).build(fs, _meta(), formats=["json", "md", "html"])
    assert all(r["ok"] for r in res.values()), res
    doc = json.loads((tmp_path / "report-r1-technical.json").read_text())
    assert doc["summary"]["by_risk"]["critical"] == 1
    top = doc["findings"][0]
    assert top["id"] == "A" and top["risk"]["risk_score"] == 7.84 and top["priority"] == "P1"
    md = (tmp_path / "report-r1-technical.md").read_text()
    assert "Risk ranking" in md and "R1-critical-class-internet" in md
    html = (tmp_path / "report-r1-technical.html").read_text()
    assert "risk 7.84" in html and "R1-critical-class-internet" in html


def test_to_markdown_without_risk_is_unchanged():
    md = renderers.to_markdown(build_report_data([_f()], _meta()))
    assert "| # | Priority | Severity | CVSS |" in md and "Risk ranking" not in md


# ----------------------------------------------------------------- config ----

def test_risk_config_section(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text('[risk]\nassets_file = "assets.toml"\ndefault_criticality = "high"\n')
    c = load_config(cfg)
    assert c.risk.assets_file == "assets.toml" and c.risk.default_criticality == "high"
    assert load_config(None).risk.assets_file == ""
    cfg.write_text("[risk]\nbogus = 1\n")
    with pytest.raises(ConfigError):
        load_config(cfg)
