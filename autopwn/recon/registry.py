"""Recon tools for the agent. Raw output is stored locally; the model only sees
the scrubbed attack-surface summary.
"""
from __future__ import annotations

import json
from typing import Any

from ..agent.tools import ToolRegistry, ToolResult
from ..govern import Redactor, Vault
from ..govern.scope import network_of
from . import discovery, mobile, network, portscan, server, web
from .target_model import Surface, TargetModel

ACTIVE_RECON = ("web_recon", "network_scan", "tls_inspect", "host_discovery", "port_scan")
PASSIVE_RECON = ("dns_lookup",)


def register_recon_tools(
    registry: ToolRegistry,
    *,
    ctx=None,
    vault: Vault,
    redactor: Redactor,
    target_model: TargetModel,
    aliases=None,
    scan_config=None,
) -> None:
    max_hosts = getattr(scan_config, "max_hosts", discovery.DEFAULT_MAX_HOSTS)
    default_methods = list(getattr(scan_config, "discovery_methods", ["tcp", "icmp"]))

    def _single_host(value: str) -> ToolResult | None:
        if network_of(value) is not None:
            return ToolResult.fail(f"'{value}' is a range — run host_discovery on it first, then scan "
                                   "the live hosts one by one")
        return None

    def _link_alias(host: str) -> None:
        if aliases is None or discovery._is_ip(host):
            return
        import socket
        try:
            ip = socket.gethostbyname(host)
        except OSError:
            return
        aliases.link(host, ip)

    def _store_raw(name: str, host: str, raw: dict, finding_id=None) -> None:
        if ctx is None:
            return
        # raw output may hold secrets: scrub before writing it
        safe_raw = redactor.scrub_obj(raw)
        path = ctx.artifact_path(f"{name}-{host}-{ctx.run_id}.json".replace("/", "_"))
        path.write_text(json.dumps(safe_raw, indent=2, default=str), encoding="utf-8")
        rel = str(path.relative_to(ctx.run_dir))
        ctx.store.add_artifact(ctx.run_id, kind="recon", path=rel,
                               finding_id=finding_id, meta={"tool": name, "host": host})

    def _emit(name: str, surface, raw: dict) -> ToolResult:
        merged = target_model.observe(surface)
        _store_raw(name, surface.host, raw)
        # the agent sees the scrubbed surface only
        safe = redactor.scrub_obj(merged.to_dict())
        return ToolResult(content=merged.summary(), data=safe)

    def web_recon(args: dict[str, Any], _ctx) -> ToolResult:
        url = args.get("url") or args.get("target")
        if not url:
            return ToolResult.fail("'url' is required")
        surface, raw = web.http_probe(url, vault=vault, redactor=redactor)
        return _emit("web_recon", surface, raw)

    registry.add(
        "web_recon",
        "Safe HTTP recon of a web target (GET only): server, tech fingerprint, "
        "title, security-header posture, cookies (vaulted), DNS. Non-destructive.",
        web_recon, phase="recon",
        parameters={"type": "object",
                    "properties": {"url": {"type": "string", "description": "target URL or host"}},
                    "required": ["url"]},
    )

    def dns_lookup(args: dict[str, Any], _ctx) -> ToolResult:
        host = args.get("host")
        if not host:
            return ToolResult.fail("'host' is required")
        return ToolResult(content=f"DNS {host}", data=web.dns_lookup(host))

    registry.add("dns_lookup", "Resolve A/AAAA records for a host.", dns_lookup,
                 phase="recon",
                 parameters={"type": "object", "properties": {"host": {"type": "string"}},
                             "required": ["host"]})

    def network_scan(args: dict[str, Any], _ctx) -> ToolResult:
        host = args.get("host")
        if not host:
            return ToolResult.fail("'host' is required")
        if (bad := _single_host(host)) is not None:
            return bad
        ports = args.get("ports")
        if isinstance(ports, str):
            ports = [int(p) for p in ports.replace(",", " ").split() if p.strip().isdigit()]
        surface, raw = network.scan_host(host, ports=ports, vault=vault)
        return _emit("network_scan", surface, raw)

    registry.add(
        "network_scan",
        "Non-destructive service discovery on a host (nmap -sV if present, else a "
        "TCP connect scan). Returns open ports/services with banners. Supports "
        "local/LAN hosts.",
        network_scan, phase="recon",
        parameters={"type": "object",
                    "properties": {"host": {"type": "string"},
                                   "ports": {"type": "string", "description": "optional comma/space list of ports"}},
                    "required": ["host"]},
    )

    def host_discovery(args: dict[str, Any], _ctx) -> ToolResult:
        targets = args.get("targets") or []
        if isinstance(targets, str):
            targets = targets.replace(",", " ").split()
        if not targets:
            return ToolResult.fail("'targets' is required (hosts, IPs or CIDR ranges)")
        methods = args.get("methods") or default_methods
        if isinstance(methods, str):
            methods = methods.replace(",", " ").split()
        bad = [m for m in methods if m not in discovery.METHODS]
        if bad:
            return ToolResult.fail(f"unknown method(s) {bad}; use {list(discovery.METHODS)}")
        res = discovery.discover(targets, guard=registry.guard, methods=methods,
                                 max_hosts=min(int(args.get("max_hosts") or max_hosts), max_hosts), vault=vault)
        for h in res.alive:
            target_model.observe(Surface(host=h.address, domain="network",
                                         notes=[f"alive via {'/'.join(h.methods)}"]))
            if aliases is not None and h.hostname:
                aliases.link(h.hostname, h.address)
        _store_raw("host_discovery", "_".join(targets)[:60], res.to_dict())
        skipped = len(res.skipped_out_of_scope)
        tail = f"; {skipped} address(es) outside scope were skipped" if skipped else ""
        return ToolResult(content=f"{len(res.alive)} live host(s) of {res.probed} probed "
                                  f"({', '.join(res.methods_run) or 'no method ran'}){tail}",
                          data=redactor.scrub_obj(res.to_dict()))

    registry.add(
        "host_discovery",
        "Stage 2 asset discovery: find live hosts in hosts/IPs/CIDR ranges with TCP probing, ICMP echo "
        "and ARP (LAN, root). Each address is scope-checked before it is probed; ranges are capped. "
        "Run port_scan on the live hosts next.",
        host_discovery, phase="recon",
        parameters={"type": "object", "properties": {
            "targets": {"type": "array", "items": {"type": "string"},
                        "description": "hosts, IPs or CIDR ranges (e.g. 10.0.5.0/24), all in scope"},
            "methods": {"type": "array", "items": {"type": "string", "enum": list(discovery.METHODS)},
                        "description": "default: tcp + icmp"},
            "max_hosts": {"type": "integer", "description": "lower the range cap for this call"}},
            "required": ["targets"]},
    )

    def port_scan(args: dict[str, Any], _ctx) -> ToolResult:
        host = (args.get("host") or "").strip()
        if not host:
            return ToolResult.fail("'host' is required")
        if (bad := _single_host(host)) is not None:
            return bad
        _link_alias(host)
        surface, result = portscan.enumerate_services(
            host, ports=args.get("ports"), scan_type=args.get("scan_type") or "connect",
            version=args.get("version", True) is not False, scripts=bool(args.get("config_checks")), vault=vault)
        raw = {"host": host, "tool": result.tool, "scan_type": result.scan_type, "notes": result.notes,
               "services": [vars(s) for s in result.services], "nmap_xml": result.raw[:20000]}
        out = _emit("port_scan", surface, raw)
        out.data = {**out.data, "scan": {"tool": result.tool, "scan_type": result.scan_type, "notes": result.notes}}
        return out

    registry.add(
        "port_scan",
        "Stage 3 port and service enumeration on ONE host: TCP connect (default) or SYN scan (root), "
        "service/version fingerprinting with CPEs (nmap -sV, banner grabbing without nmap). "
        "config_checks=true also runs read-only NSE scripts from nmap's safe category for the "
        "configuration checks in vuln_scan.",
        port_scan, phase="recon",
        parameters={"type": "object", "properties": {
            "host": {"type": "string"},
            "ports": {"type": "string", "description": "e.g. '22,80,443,8000-8100' (default: top ports)"},
            "scan_type": {"type": "string", "enum": list(portscan.SCAN_TYPES)},
            "version": {"type": "boolean", "description": "service/version detection (default true)"},
            "config_checks": {"type": "boolean", "description": "run the safe NSE configuration scripts"}},
            "required": ["host"]},
    )

    def tls_inspect(args: dict[str, Any], _ctx) -> ToolResult:
        host = args.get("host")
        if not host:
            return ToolResult.fail("'host' is required")
        port = int(args.get("port", 443))
        surface, raw = server.inspect(host, port)
        return _emit("tls_inspect", surface, raw)

    registry.add(
        "tls_inspect",
        "Inspect a host's TLS: negotiated protocol/cipher, certificate subject/"
        "issuer/validity/SAN, and flags (expired, self-signed, weak protocol). "
        "Read-only single handshake.",
        tls_inspect, phase="recon",
        parameters={"type": "object",
                    "properties": {"host": {"type": "string"}, "port": {"type": "integer"}},
                    "required": ["host"]},
    )

    def apk_inventory(args: dict[str, Any], _ctx) -> ToolResult:
        path = args.get("path")
        if not path:
            return ToolResult.fail("'path' to an APK is required")
        surface, raw = mobile.apk_inventory(path, vault=vault)
        return _emit("apk_inventory", surface, raw)

    registry.add(
        "apk_inventory",
        "Static inventory of an Android APK (read-only): dex/libs/assets, "
        "permissions, package, embedded URLs, and hardcoded secrets (vaulted). "
        "Groundwork for mobile detection.",
        apk_inventory, phase="recon",
        parameters={"type": "object",
                    "properties": {"path": {"type": "string", "description": "local path to the .apk"}},
                    "required": ["path"]},
    )

    registry.mark_scoped(active=ACTIVE_RECON, passive=PASSIVE_RECON)
