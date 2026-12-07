# Stage 7 — Risk Assessment and Prioritization

**Input:** verified findings (with CVSS vector/score), asset information, exposure context.
**Output:** findings ranked fix-first, each with a risk level — **Critical / High / Medium / Low**.
**Code:** `autopwn/risk/` · **Tests:** `tests/test_risk.py`

```
verified findings ──► 1. CVSS scoring ──► 2. weighted risk ──► 3. rule-based prioritization ──► ranked list
                      (v3.1 / v4.0)       CVSS × C × E          floors / caps / boosts
```

Only **verified** findings are assessed (the same false-positive filter the report uses).

## 1. CVSS scoring

`autopwn.risk.score_vector(vector)` dispatches on the `CVSS:x.y/` prefix.

| Version | Implementation |
|---|---|
| 3.1 (and 3.0) | Native, from the FIRST specification (`Roundup` included). Cross-checked against the reference `cvss` package. |
| 4.0 | Delegated to the `cvss` package (the score comes from a 270-entry macro-vector lookup table). |

The score is **recomputed from the vector** when the finding has a valid one; otherwise the stored
score is used (`cvss_source` = `vector` / `stored`). If the two disagree, `cvss_mismatch` is set and
the report says so.

## 2. Weighted risk score

> **Risk = CVSS × Asset Criticality × Exposure**  (0 – 10)

This is a **proposed prioritization model, not an official CVSS formula.** Both factors are
normalized to (0, 1] so Risk stays on CVSS's 0–10 scale. Scales live in `autopwn/risk/context.py`.

**Asset criticality** — what breaks if the asset is owned

| Level | Factor | Typical asset |
|---|---|---|
| critical | 1.00 | crown jewels: production data stores, identity/auth, payments |
| high | 0.90 | customer-facing production, admin consoles |
| medium | 0.80 | standard internal / business-supporting systems **(default)** |
| low | 0.65 | non-sensitive systems, marketing sites |
| minimal | 0.50 | lab, sandbox, test |

**Exposure** — how reachable the asset is

| Level | Factor | Meaning |
|---|---|---|
| internet | 1.00 | reachable from the public internet |
| extranet | 0.90 | partner / DMZ |
| internal | 0.80 | corporate or lab network (needs a foothold) |
| restricted | 0.65 | segmented, jump-host-only, admin VLAN |
| local | 0.50 | same host or physical access only |

If exposure isn't stated it is **inferred from the host**: public IP / public FQDN → internet;
private ranges, single-label names, `.lab` `.local` `.internal` `.corp` `.lan`… → internal;
loopback / `localhost` → local.

**Risk score → level** (`RiskThresholds`, tunable): **Critical ≥ 8.0 · High ≥ 6.0 · Medium ≥ 3.5 · Low > 0**.
The cut-offs sit below CVSS's own 9 / 7 / 4 because the two factors compress the score.

## 3. Rule-based prioritization

Ordered, explainable overrides applied on top of the weighted level. Every rule that changes a level
is recorded on the result (`rules`) and printed in the report. Rules can **floor**, **cap** or **boost**.

| Rule | Effect |
|---|---|
| R1-critical-class-internet | Injection / missing-auth / deserialization / upload CWE (77, 78, 89, 94, 95, 287, 306, 434, 502) on an internet-facing asset, CVSS ≥ 7 → **Critical** |
| R2-known-exploited | Known / actively-exploited issue → **+1 level** |
| R2b-known-exploited-floor | …and never below **High** |
| R3-crown-jewel | CVSS ≥ 7 on a *critical* asset → at least **High** |
| R4-exposed-secret-internet | Secrets / sensitive-data CWEs (200, 312, 522, 538, 540, 798) on the internet, CVSS ≥ 5 → at least **High** |
| R5-local-only-cap | Local-only exposure on a non-critical asset → at most **Medium** (last, so it wins) |

Custom rules: `Rule(id, description, when=lambda ctx: ..., action="floor"|"cap"|"boost", level=...)`
and pass `rules=(*DEFAULT_RULES, my_rule)` to `assess_findings`.
`exploit_known` takes finding ids (there is no built-in KEV/EPSS feed).

## Ranking

Level (critical → low), then risk score, then CVSS, then confidence, then finding id — deterministic.
`rank 1` = fix first; `priority` is P1 (critical) … P4 (low).

## Using it

**Describe your assets** (optional) in `assets.toml` (or `.json`), first match wins — list specific entries first:

```toml
[defaults]
criticality = "medium"

[[assets]]
match = "db.prod.example.com"      # host, *.wildcard, IP, CIDR or URL — same syntax as the scope gate
criticality = "critical"
exposure = "restricted"
name = "production database"

[[assets]]
match = "*.example.com"
criticality = "high"
```

and point to it from `config.toml`:

```toml
[risk]
assets_file = "assets.toml"
default_criticality = "medium"
```

Reports (`json`, `md`, `html`, `pdf`) then include the risk level, score, the arithmetic, and any rule that fired,
and list findings in risk-rank order. From Python:

```python
from autopwn.risk import AssetInventory, assess_findings

items = assess_findings(pipeline.reportable(), AssetInventory.from_file("assets.toml"),
                        exploit_known={"AP-1A2B3C4D"})
for it in items:
    print(it.rank, it.level.value, it.risk_score, it.title, [r.rule_id for r in it.rules])
```
