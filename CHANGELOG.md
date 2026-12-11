# Changelog

## Unreleased

- **Stages 2–6 of the scanning pipeline** (`docs/PIPELINE.md`):
  - *Asset discovery* — `host_discovery`: TCP probing, ICMP and ARP (Scapy or nmap), CIDR
    iteration with a per-address scope check and a range cap.
  - *Port and service enumeration* — `port_scan`: connect or SYN scans, nmap `-sV`
    fingerprints with CPEs (XML), banner grabbing fallback, safe NSE configuration scripts.
  - *Vulnerability scanning* — `vuln_scan` (version → CVE rules, configuration checks),
    Greenbone/OpenVAS (`greenbone_scan`, `greenbone_results`, `greenbone_import`), and nuclei
    CVE templates now carry their CVEs and vectors.
  - *Normalization and dedup* (`autopwn/normalize`) — CPE 2.3 mapping, CVE normalization,
    fingerprints and correlation rules C1–C4 across sources; console PostgreSQL migration
    `schema_normalize.sql` dedups imports by fingerprint.
  - *Safe validation* — nuclei single-template re-check, configuration re-check, and
    version findings verified only when an independent source corroborates; the verifier
    re-checks scope before contacting anything.
  - Stage 7 now receives known-exploited flags (rule R2) and source CVSS vectors.
  - Scope: a CIDR range is in scope only when fully covered by an in-scope range.
  - New `[scan]` config section; optional extras `discovery` (Scapy) and `greenbone` (python-gvm).

- **Stage 7 — risk assessment and prioritization** (`autopwn/risk`, `docs/RISK_ASSESSMENT.md`):
  CVSS v3.1 (native) and v4.0 scoring, weighted risk `CVSS × asset criticality × exposure`
  with documented scales, an explainable rule engine (floors / caps / boosts), and a
  deterministic fix-first ranking with Critical / High / Medium / Low levels. Reports now
  list findings in risk order and show the arithmetic and any rule that fired. New
  `[risk]` config section (`assets_file`, `default_criticality`); new dependency `cvss`.

## 0.1.0

First public release.

- Chat-driven purple-team agent with a methodology planner (recon → detection →
  verification → report) for web, network, server and Android targets.
- Provider-agnostic through LiteLLM: 15 providers including OpenRouter free models,
  local Ollama / LM Studio and any OpenAI-compatible server; keys verified with the
  provider and stored encrypted.
- Hard scope gate enforced in code (hosts, wildcards, CIDR, exclusions, authorization).
- Real browser for the agent (headless Chromium/Chrome): one tool per DevTools tab —
  Elements, Console, Sources, Network, Performance/Memory, Application, Security —
  plus a JS-aware crawler, a passive client-side audit, safe DOM-XSS proofs, login
  with vaulted credentials, and `web_deep_scan`; navigation and every redirect hop
  are scope-checked. Nine new client-side vulnerability classes.
- `autopwnai mcp-serve --toolset browser|web|all`.
- Scanner integration: nuclei, httpx, subfinder, katana, dnsx, naabu, ffuf, gau, nmap;
  `autopwnai tools` installs them from official releases with SHA-256 verification.
- Safe, non-destructive verification; only verified findings are reported.
- Reports: PDF, HTML, Markdown, JSON, SARIF; technical and executive styles.
- MCP client (presets + stdio / HTTP / SSE) and MCP server mode (`autopwnai mcp-serve`).
- Short- and long-term memory; resumable sessions; chat export and copy.
- OpenCode-style terminal app with a first-run setup wizard.
- One-line installer, Docker image, CI on Python 3.12–3.14.
