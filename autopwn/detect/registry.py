"""Detection and verification tools for the agent."""
from __future__ import annotations

from typing import Any

from .. import playbooks
from ..agent.tools import ToolRegistry, ToolResult
from . import greenbone as gvm
from . import mobile as dmob
from . import network as dnet
from . import server as dsrv
from . import vulnscan
from . import web as dweb
from .signatures import VULN_CLASSES


def _summarize(findings, redactor) -> dict:
    by_class: dict[str, int] = {}
    rows = []
    for f in findings:
        by_class[f.title] = by_class.get(f.title, 0) + 1
        row = {"id": f.id, "title": f.title, "severity": f.severity.rating.value,
               "cvss": f.severity.cvss_score, "status": f.status.value,
               "where": f.target.url or f.target.host,
               "param": f.target.param or "", "note": f.safe_poc}
        if f.cves:
            row["cves"] = f.cves
        if len(f.sources) > 1:
            row["sources"] = f.sources
        rows.append(row)
    safe = redactor.scrub_obj(rows) if redactor else rows
    return {"count": len(findings), "by_class": by_class, "findings": safe}


def register_detection_tools(
    registry: ToolRegistry,
    *,
    ctx=None,
    pipeline,
    verifier,
    coverage,
    target_model,
    redactor=None,
    scan_config=None,
) -> None:
    rules_file = getattr(scan_config, "rules_file", "") or None
    _rules: list = []

    def rules():
        if not _rules:
            _rules.extend(vulnscan.load_rules(rules_file))
        return _rules

    def greenbone_client():
        settings = gvm.GreenboneSettings(
            socket_path=getattr(scan_config, "greenbone_socket", gvm.GreenboneSettings.socket_path),
            host=getattr(scan_config, "greenbone_host", ""),
            port=int(getattr(scan_config, "greenbone_port", 9390)))
        return gvm.GreenboneClient(settings)

    def _ingest(cands, label: str) -> ToolResult:
        guard = registry.guard
        kept, dropped = [], 0
        for c in cands:
            if guard is not None and not guard.check_host(c.host).allowed:
                dropped += 1                  # never import results for hosts outside scope
                continue
            kept.append(c)
        before = len(pipeline.all())
        findings = pipeline.add_all(kept)
        new = len(pipeline.all()) - before
        hosts = sorted({c.host for c in kept})
        for h in hosts:
            coverage.mark_checked_many(h, "network", ["known_vulnerability", "insecure_configuration"])
        tail = f"; {dropped} result(s) for out-of-scope hosts dropped" if dropped else ""
        return ToolResult(content=f"{label}: {len(kept)} result(s) -> {new} new finding(s), "
                                  f"{len(kept) - new} merged with existing ones{tail}",
                          data=_summarize(findings, redactor))

    def get_playbook(args: dict[str, Any], _ctx) -> ToolResult:
        domain = args.get("domain", "")
        text = playbooks.load(domain)
        if not text:
            return ToolResult.fail(f"no playbook for '{domain}'", available=playbooks.available())
        return ToolResult(content=text, data={"domain": domain})

    registry.add("get_playbook",
                 "Load the methodology playbook for a domain (web/network/server/mobile).",
                 get_playbook, phase="planning",
                 parameters={"type": "object",
                             "properties": {"domain": {"type": "string",
                                            "enum": playbooks.available()}},
                             "required": ["domain"]})

    def detect_web(args: dict[str, Any], _ctx) -> ToolResult:
        url = args.get("url")
        if not url:
            return ToolResult.fail("'url' is required")
        cands = dweb.detect_all(url, params=args.get("params"))
        findings = pipeline.add_all([c for c in cands if c.class_id in VULN_CLASSES])
        from urllib.parse import urlparse
        host = cands[0].host if cands else (urlparse(url if '://' in url else 'https://' + url).hostname or url)
        coverage.mark_checked_many(host, "web")
        return ToolResult(content=f"web detection: {len(findings)} suspected on {host}",
                          data=_summarize(findings, redactor))

    registry.add("detect_web",
                 "Run safe web vulnerability detection against a URL (missing "
                 "headers, cookie flags, exposed files/panels, reflected XSS, "
                 "SQLi error probe). Produces SUSPECTED findings; verify them next.",
                 detect_web, phase="detection",
                 parameters={"type": "object",
                             "properties": {"url": {"type": "string"},
                                            "params": {"type": "array", "items": {"type": "string"},
                                                       "description": "optional parameter names to test"}},
                             "required": ["url"]})

    def _need_surface(host):
        s = target_model.get(host)
        if s is None:
            return None, ToolResult.fail(f"no recon surface for '{host}' — run recon first")
        return s, None

    def detect_network(args: dict[str, Any], _ctx) -> ToolResult:
        host = args.get("host")
        if not host:
            return ToolResult.fail("'host' is required")
        surface, err = _need_surface(host)
        if err:
            return err
        findings = pipeline.add_all(dnet.detect_from_surface(surface))
        coverage.mark_checked_many(host, "network")
        return ToolResult(content=f"network detection: {len(findings)} suspected on {host}",
                          data=_summarize(findings, redactor))

    registry.add("detect_network",
                 "Flag weak/exposed services from a host's recon surface "
                 "(cleartext services, unauthenticated datastores). SUSPECTED until verified.",
                 detect_network, phase="detection",
                 parameters={"type": "object", "properties": {"host": {"type": "string"}},
                             "required": ["host"]})

    def detect_server(args: dict[str, Any], _ctx) -> ToolResult:
        host = args.get("host")
        if not host:
            return ToolResult.fail("'host' is required")
        surface, err = _need_surface(host)
        if err:
            return err
        findings = pipeline.add_all(dsrv.detect_from_surface(surface))
        coverage.mark_checked_many(host, "server")
        return ToolResult(content=f"server detection: {len(findings)} suspected on {host}",
                          data=_summarize(findings, redactor))

    registry.add("detect_server",
                 "Flag server/infra issues from recon (weak/expired TLS, outdated "
                 "software banner). SUSPECTED until verified.",
                 detect_server, phase="detection",
                 parameters={"type": "object", "properties": {"host": {"type": "string"}},
                             "required": ["host"]})

    def detect_mobile(args: dict[str, Any], _ctx) -> ToolResult:
        path = args.get("path")
        if not path:
            return ToolResult.fail("'path' to an APK is required")
        from ..recon import mobile as rmobile
        _surface, raw = rmobile.apk_inventory(path)
        host = _surface.host
        findings = pipeline.add_all(dmob.detect_from_inventory(raw, host))
        coverage.mark_checked_many(host, "mobile")
        return ToolResult(content=f"mobile detection: {len(findings)} suspected in {host}",
                          data=_summarize(findings, redactor))

    registry.add("detect_mobile",
                 "Static Android detection from an APK (hardcoded secrets, cleartext "
                 "traffic, debuggable, exported components). SUSPECTED until verified.",
                 detect_mobile, phase="detection",
                 parameters={"type": "object", "properties": {"path": {"type": "string"}},
                             "required": ["path"]})

    def vuln_scan(args: dict[str, Any], _ctx) -> ToolResult:
        host = args.get("host")
        if not host:
            return ToolResult.fail("'host' is required")
        surface, err = _need_surface(host)
        if err:
            return err
        if not surface.services:
            return ToolResult.fail(f"no services known for '{host}' — run port_scan first")
        summary = vulnscan.scan_surface(surface, rules())
        res = _ingest(summary.all, f"vuln_scan {host} ({len(summary.version)} version, "
                                   f"{len(summary.config)} configuration)")
        coverage.mark_checked_many(host, "network")
        return res

    registry.add("vuln_scan",
                 "Stage 4 vulnerability scanning over a host's port_scan results: version-based CVE "
                 "matching (fingerprint/CPE -> CVE rules) and configuration checks (anonymous FTP, SSHv1, "
                 "weak SSH/TLS algorithms, SMB signing, TRACE) from read-only NSE output. Sends no traffic. "
                 "Use template_scan (nuclei) and greenbone_scan for signature-based detection.",
                 vuln_scan, phase="detection",
                 parameters={"type": "object", "properties": {"host": {"type": "string"}},
                             "required": ["host"]})

    def greenbone_scan(args: dict[str, Any], _ctx) -> ToolResult:
        hosts = args.get("hosts") or []
        if isinstance(hosts, str):
            hosts = hosts.replace(",", " ").split()
        if not hosts:
            return ToolResult.fail("'hosts' is required")
        from ..govern.scope import network_of
        if any(network_of(h) for h in hosts):
            return ToolResult.fail("give single hosts (run host_discovery on ranges first)")
        try:
            started = greenbone_client().start_scan(hosts, name=f"autopwn {getattr(ctx, 'run_id', '')}".strip())
        except gvm.GreenboneError as e:
            return ToolResult.fail(str(e))
        except Exception as e:
            return ToolResult.fail(f"gvmd: {type(e).__name__}: {e}")
        return ToolResult(content=f"Greenbone scan started ({started['config']}) on {len(hosts)} host(s); "
                                  f"call greenbone_results with task_id {started['task_id']} to import it",
                          data=started)

    registry.add("greenbone_scan",
                 "Start a Greenbone/OpenVAS scan of in-scope hosts on a running gvmd (allow-listed safe "
                 "config 'Full and fast', safe_checks on). Returns a task id; import with greenbone_results.",
                 greenbone_scan, phase="detection",
                 parameters={"type": "object", "properties": {
                     "hosts": {"type": "array", "items": {"type": "string"}}}, "required": ["hosts"]})

    def greenbone_results(args: dict[str, Any], _ctx) -> ToolResult:
        task_id = (args.get("task_id") or "").strip()
        if not task_id:
            return ToolResult.fail("'task_id' is required")
        try:
            client = greenbone_client()
            status, progress, report_id = client.status(task_id)
            if status not in ("Done", "Stopped", "Interrupted"):
                return ToolResult(content=f"Greenbone task {status} ({progress}%) — check again later",
                                  data={"status": status, "progress": progress})
            if not report_id:
                return ToolResult.fail(f"task {status} without a report")
            cands = gvm.parse_report(client.report_xml(report_id))
        except gvm.GreenboneError as e:
            return ToolResult.fail(str(e))
        except Exception as e:
            return ToolResult.fail(f"gvmd: {type(e).__name__}: {e}")
        return _ingest(cands, f"Greenbone report {report_id}")

    registry.add("greenbone_results",
                 "Check a Greenbone scan started with greenbone_scan; when done, import its results "
                 "(QoD >= 70, in-scope hosts only) into findings.",
                 greenbone_results, phase="detection",
                 parameters={"type": "object", "properties": {"task_id": {"type": "string"}},
                             "required": ["task_id"]})

    def greenbone_import(args: dict[str, Any], _ctx) -> ToolResult:
        from pathlib import Path
        path = Path(str(args.get("path") or "")).expanduser()
        if not path.is_file():
            return ToolResult.fail(f"no report file at '{path}'")
        if path.stat().st_size > 50_000_000:
            return ToolResult.fail("report is larger than 50 MB")
        try:
            cands = gvm.parse_report(path.read_text("utf-8", "replace"))
        except ValueError as e:
            return ToolResult.fail(str(e))
        return _ingest(cands, f"Greenbone import {path.name}")

    registry.add("greenbone_import",
                 "Import a Greenbone/OpenVAS report exported as XML. Results for hosts outside scope are "
                 "dropped; the rest are normalized and merged with other sources.",
                 greenbone_import, phase="detection",
                 parameters={"type": "object", "properties": {"path": {"type": "string"}},
                             "required": ["path"]})

    def correlation_log(args: dict[str, Any], _ctx) -> ToolResult:
        log = list(pipeline.correlations)[-100:]
        return ToolResult(content=f"{len(pipeline.correlations)} correlation(s)", data={"correlations": log})

    registry.add("correlation_log",
                 "Stage 5: show which findings were merged across sources and by which rule "
                 "(same fingerprint, shared CVE, host alias, generic superseded).",
                 correlation_log, phase="verify",
                 parameters={"type": "object", "properties": {}})

    def verify_findings(args: dict[str, Any], _ctx) -> ToolResult:
        promoted = pipeline.verify_all(verifier)
        coverage.record_round(len(promoted))
        return ToolResult(
            content=f"verified {len(promoted)} finding(s) non-destructively; "
                    f"{len(pipeline.suspected())} remain suspected",
            data={"verified": _summarize(promoted, redactor),
                  "still_suspected": len(pipeline.suspected()),
                  "coverage": coverage.status()})

    registry.add("verify_findings",
                 "Safely (non-destructively) verify all suspected findings. "
                 "Promotes confirmed ones to VERIFIED — the false-positive filter. "
                 "Only verified findings are reportable.",
                 verify_findings, phase="verify",
                 parameters={"type": "object", "properties": {}})

    def list_findings(args: dict[str, Any], _ctx) -> ToolResult:
        status = args.get("status")
        if status == "verified":
            fs = pipeline.reportable()
        elif status == "suspected":
            fs = pipeline.suspected()
        else:
            fs = pipeline.all()
        return ToolResult(content=f"{len(fs)} finding(s)", data=_summarize(fs, redactor))

    registry.add("list_findings",
                 "List findings, optionally filtered by status (verified/suspected).",
                 list_findings, phase="verify",
                 parameters={"type": "object",
                             "properties": {"status": {"type": "string",
                                            "enum": ["verified", "suspected", "all"]}}})

    def coverage_status(args: dict[str, Any], _ctx) -> ToolResult:
        return ToolResult(content="coverage " + ("COMPLETE" if coverage.is_complete() else "in progress"),
                          data=coverage.status())

    registry.add("coverage_status",
                 "Report scan coverage and whether the 'coverage-complete' signal "
                 "is met (checklist done + plateau, or budget).",
                 coverage_status, phase="verify",
                 parameters={"type": "object", "properties": {}})

    registry.mark_scoped(active=("detect_web", "detect_network", "detect_server", "greenbone_scan"),
                         passive=("vuln_scan",))
