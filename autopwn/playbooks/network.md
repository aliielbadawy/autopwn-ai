# Network Playbook — PTES (safe, non-destructive)

Discover hosts/services, then flag weak exposure. No exploitation, no brute-force,
no destructive checks. "Default creds" means a *safe* single documented-default
probe only where protocol allows an unauthenticated banner — never a credential
spray.

## Flow (stages 2-7)
1. **Asset discovery** — `host_discovery` on the in-scope hosts/CIDRs (TCP probe + ICMP;
   add `arp` on a local LAN when running as root). Only live hosts go further.
2. **Port & service enumeration** — `port_scan` each live host (connect scan by default,
   `scan_type: syn` as root; `config_checks: true` adds the read-only NSE scripts).
3. **Vulnerability scanning** — `vuln_scan` (version→CVE rules + configuration checks),
   `template_scan` with `tags: ["cve"]` for HTTP services, and `greenbone_scan` /
   `greenbone_results` (or `greenbone_import`) when a Greenbone server is available.
4. **Normalization** is automatic: the same CVE on the same host:port from several
   sources becomes ONE finding (`correlation_log` shows what merged).
5. **Safe validation** — `verify_findings`. Version-only matches stay suspected unless an
   independent scanner agreed; say so in the report rather than forcing them.
6. **Risk** — `generate_report` ranks verified findings (CVSS × asset × exposure + rules;
   known-exploited CVEs are boosted).

## Classes to cover (v1)
- **Unauthenticated exposed datastore** — Redis, MongoDB, Elasticsearch,
  Memcached, Docker API open to the network. Verify by a read-only, no-auth
  protocol hello (e.g. Redis `PING`/`INFO`, Mongo `ismaster`) that returns data
  without credentials. Never write, never dump datasets.
- **Cleartext service** — Telnet, FTP, plain HTTP on sensitive hosts, unencrypted
  DB ports reachable. The open cleartext port is the proof.
- **Anonymous FTP** — connect, try the documented `anonymous` login, list nothing;
  the accepted anonymous banner is the proof. No file retrieval.
- **Known-vulnerable version** — map service banner/version → known CVE class
  (heuristic, advisory). Mark SUSPECTED unless a safe behavioural check confirms.

## Safe-verification rules
- Connect + read-only protocol query only. If confirming needs a write, an auth
  attempt beyond a documented default, or any payload — do NOT do it; leave it
  SUSPECTED and note what a human should check.
