# Scanning pipeline — stages 1 to 7

How AutoPwn goes from an authorized scope to a ranked list of verified findings
on network and server targets. Web targets follow the same stages with the
browser and web tools (see the web playbook).

```
1 scope ─► 2 asset discovery ─► 3 port/service enum ─► 4 vuln scanning ─► 5 normalize & dedup ─► 6 safe validation ─► 7 risk
  /scope     host_discovery        port_scan              vuln_scan            (automatic in the        verify_findings        generate_report
                                                          template_scan         findings pipeline;
                                                          greenbone_*           correlation_log)
```

Every stage obeys the same three rules: **authorized targets only** (the scope
gate is code, not prompt), **non-destructive** (curated tools and flags), and
**only verified findings are reported**.

| Stage | Techniques | Tools | Code |
|---|---|---|---|
| 1. Scope | hosts, `*.wildcards`, CIDR, URLs, exclusions, authorization ack | — | `govern/scope.py` |
| 2. Asset discovery | ICMP echo, TCP probing, ARP, CIDR iteration | Python sockets, Scapy, nmap `-sn` | `recon/discovery.py` |
| 3. Port & service enumeration | TCP connect, SYN, service fingerprinting, banner grabbing | nmap `-sT/-sS -sV`, Python fallback | `recon/portscan.py`, `recon/nmap_xml.py` |
| 4. Vulnerability scanning | signature-based, CVE matching, version-based, configuration checks | nuclei, Greenbone/OpenVAS, CVE rules, safe NSE scripts | `detect/vulnscan.py`, `detect/greenbone.py`, `recon/scanners.py` |
| 5. Normalization & dedup | CVE/CPE mapping, hash fingerprints, rule-based correlation | Python; PostgreSQL in the console | `normalize/`, `detect/pipeline.py`, `console/backend/schema_normalize.sql` |
| 6. Safe validation | non-destructive PoC, response and configuration verification | nuclei (one template, safe tags), custom Python checks | `detect/verify.py` |
| 7. Risk assessment | CVSS v3.1/v4.0, weighted risk, rule-based prioritization | Python | `risk/` — see [RISK_ASSESSMENT.md](RISK_ASSESSMENT.md) |

## 1. Scope

Unchanged; see the user guide. One addition: a **CIDR range** passed to a tool is
in scope only when an in-scope range covers *all* of it (a `/16` is refused when
only a `/24` is authorized). Out-of-scope single addresses inside an authorized
range are skipped address by address. `port_scan`, `network_scan` and
`greenbone_scan` take single hosts only; ranges go through `host_discovery` first.

## 2. Asset discovery — `host_discovery`

| Method | How | Needs |
|---|---|---|
| `tcp` (default) | connect to 80, 443, 22, 445, 3389, 8080; a SYN-ACK **or** a RST proves the host is up | nothing |
| `icmp` (default) | one echo request | root + Scapy, else nmap `-sn -PE` |
| `arp` | who-has on the local segment, returns MAC | root, Scapy or nmap `-sn -PR` |
| `nmap` | nmap's default ping sweep | nmap |

Ranges are expanded here (network and broadcast addresses skipped) and capped at
`[scan] max_hosts` (1024). Every address is scope-checked **before** a packet is
sent. Live hosts are added to the target model for the next stage.

## 3. Port and service enumeration — `port_scan`

- `scan_type: connect` (default, no root) or `syn` (root; falls back to connect and says so).
- `-sV` service fingerprinting; nmap's XML gives product, version and CPE.
- Without nmap: a threaded connect scan plus **banner grabbing** — read what the
  service volunteers, and for HTTP(S) ports send one `HEAD /`. Banners are matched
  against a fingerprint table (OpenSSH, vsftpd, ProFTPD, Exim, Apache, nginx, IIS, PHP…).
- `config_checks: true` runs an allow-list of NSE scripts from nmap's **safe**
  category: `ftp-anon, ssh2-enum-algos, sshv1, ssl-enum-ciphers, smb2-security-mode,
  smb-security-mode, http-security-headers, http-methods, rdp-enum-encryption, ssl-cert`.

## 4. Vulnerability scanning

| Source | Tool | Emits |
|---|---|---|
| Version-based CVE rules | `vuln_scan` | `known_vulnerability`, method `version` |
| Configuration checks (NSE output) | `vuln_scan` | anonymous FTP, SSHv1, weak SSH algorithms, weak TLS, SMB signing, TRACE |
| Signatures / templates | `template_scan` (nuclei, safe tags) | `known_vulnerability` when the template has a CVE, else `template_finding` |
| Greenbone / OpenVAS | `greenbone_scan` → `greenbone_results`, or `greenbone_import <xml>` | per NVT result, QoD ≥ 70 |

**CVE rules** live in `autopwn/detect/data/version_rules.json` (product, version
ranges in NVD's start/end including/excluding form, CVEs, CVSS vector, known-
exploited flag). Add your own with `[scan] rules_file`.

**Greenbone** needs a running gvmd and `pip install 'autopwn-ai[greenbone]'`.
Credentials come from `GVM_USERNAME` / `GVM_PASSWORD`. Only the *Full and fast*
config is allowed (safe_checks on, so no DoS NVTs). Results for out-of-scope
hosts are dropped on import.

## 5. Normalization and deduplication

Automatic in `FindingsPipeline.add`. Each candidate gets a canonical identity:

- **asset** = canonical host (hostname ↔ IP aliases from discovery and DNS) + port + protocol;
  the port comes from the URL when a web tool reported it.
- **issue** = the sorted CVE set when there is one, else class + key + path + param.
- **CPE**: nmap's 2.2 URIs and product names are normalized to CPE 2.3.
- **fingerprint** = SHA-256 of asset + issue (stored on the finding and in the console).

Correlation rules (in order, each merge is logged — `correlation_log`):

| Rule | Merges |
|---|---|
| C1-same-fingerprint | identical asset and issue from any source |
| C2-shared-cve | same asset, at least one CVE in common (e.g. nuclei + OpenVAS + version rule) |
| C3-host-alias | `app.lab` and `10.0.5.7` are one asset when they resolve to each other |
| C4-generic-superseded | a generic "outdated software" banner note is dropped once a CVE finding exists for that asset |

A merged finding keeps the union of sources and CVEs and the strongest evidence.
In the console (PostgreSQL), `schema_normalize.sql` adds `fingerprint`, `cves`,
`cpe`, `sources` and a unique `(owner_id, fingerprint)` index; re-imports update
the existing row instead of adding a duplicate.

## 6. Safe validation — `verify_findings`

Every method is read-only, and the verifier checks scope again before it sends anything.

| Method | Proof |
|---|---|
| `template` | re-run **only** the matching nuclei template against the matched URL, intrusive tags still excluded |
| `config` | re-run the one safe NSE script and match the same output; for anonymous FTP without nmap, log in as `anonymous` and quit (nothing listed or read) |
| `version` | verified only when an **independent** source agrees on the CVE (Stage 5) and the banner still shows the affected version — distributions backport fixes without changing banners |
| `direct` | Greenbone results with QoD ≥ 95 (active remote check or authenticated package check) |
| existing | `reflection`, `boolean`, `time`, `protocol` (web and datastore checks) |

Anything that cannot be proven safely stays **suspected** and is not reported.

## 7. Risk assessment

Unchanged (see [RISK_ASSESSMENT.md](RISK_ASSESSMENT.md)), with one new input:
CVE rules and scanners can flag a finding **known exploited** (e.g. listed in CISA
KEV), which triggers rule R2 (+1 level, never below High). Source CVSS vectors
(OpenVAS, nuclei, CVE rules) are kept on the finding, so Stage 7 scores from the
vector.
