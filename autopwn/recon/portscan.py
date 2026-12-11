"""Stage 3 - port and service enumeration.

    connect  full TCP handshake (nmap -sT, or a pure-Python fallback). No root.
    syn      half-open scan (nmap -sS). Needs root; falls back to connect
             without it and says so.

Service fingerprinting uses nmap -sV when installed (product, version and
CPE from nmap's probe database). Without nmap, banners are grabbed directly:
first whatever the service volunteers (SSH/FTP/SMTP/...), then, for HTTP-like
ports only, a single `HEAD / HTTP/1.0`. Banners are matched against a small
fingerprint table to recover product + version + CPE for Stage 4/5.

Optional NSE scripts are restricted to an allow-list of scripts in nmap's
"safe" category, used for Stage 4 configuration checks.
"""
from __future__ import annotations

import re
import socket
import ssl
from dataclasses import dataclass, field

from ..normalize import cpe as cpe_mod
from . import nmap_xml
from .discovery import is_root
from .network import _PORT_NAMES, TOP_PORTS
from .runner import available, run
from .target_model import Service, Surface

MAX_PORTS = 4096
SCAN_TYPES = ("connect", "syn")

# NSE scripts from nmap's "safe" category only: they read configuration, they
# never attack. Each feeds a Stage-4 configuration check (detect/config_checks.py).
SAFE_SCRIPTS = ("ftp-anon", "ssh2-enum-algos", "sshv1", "ssl-enum-ciphers", "smb2-security-mode",
                "smb-security-mode", "http-security-headers", "http-methods", "rdp-enum-encryption",
                "ssl-cert")

HTTP_PORTS = {80, 81, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000}
TLS_PORTS = {443, 8443, 9443, 4443, 993, 995, 465, 636}

# banner regex -> product label (version = group 1). Order matters: first match wins.
_BANNER_RULES: list[tuple[re.Pattern, str]] = [
    (re.compile(r"SSH-[\d.]+-OpenSSH[_-]([\w.]+)", re.I), "OpenSSH"),
    (re.compile(r"SSH-[\d.]+-dropbear[_-]([\w.]+)", re.I), "Dropbear sshd"),
    (re.compile(r"\(vsFTPd ([\d.]+)\)", re.I), "vsftpd"),
    (re.compile(r"ProFTPD ([\d.]+\w*)", re.I), "ProFTPD"),
    (re.compile(r"Pure-FTPd(?: ([\d.]+))?", re.I), "Pure-FTPd"),
    (re.compile(r"Exim ([\d.]+)", re.I), "Exim"),
    (re.compile(r"Postfix", re.I), "Postfix"),
    (re.compile(r"Server:\s*Apache/([\d.]+)", re.I), "Apache httpd"),
    (re.compile(r"Server:\s*nginx/([\d.]+)", re.I), "nginx"),
    (re.compile(r"Server:\s*Microsoft-IIS/([\d.]+)", re.I), "Microsoft-IIS"),
    (re.compile(r"Server:\s*lighttpd/([\d.]+)", re.I), "lighttpd"),
    (re.compile(r"X-Powered-By:\s*PHP/([\d.]+)", re.I), "PHP"),
    (re.compile(r"redis_version:([\d.]+)", re.I), "Redis"),
    (re.compile(r"([\d.]+)-MariaDB", re.I), "MariaDB"),
]


def parse_ports(spec: str | list | None, *, cap: int = MAX_PORTS) -> list[int]:
    """'22,80,8000-8100' -> sorted unique ports, at most `cap` of them."""
    if spec in (None, "", []):
        return list(TOP_PORTS)
    items = spec if isinstance(spec, list) else str(spec).replace(" ", ",").split(",")
    ports: set[int] = set()
    for it in items:
        it = str(it).strip()
        if not it:
            continue
        if "-" in it:
            a, _, b = it.partition("-")
            if a.isdigit() and b.isdigit():
                lo, hi = sorted((int(a), int(b)))
                ports.update(range(max(1, lo), min(65535, hi) + 1))
        elif it.isdigit() and 0 < int(it) <= 65535:
            ports.add(int(it))
        if len(ports) > cap:
            break
    return sorted(ports)[:cap]


def _compress(ports: list[int]) -> str:
    out, i = [], 0
    while i < len(ports):
        j = i
        while j + 1 < len(ports) and ports[j + 1] == ports[j] + 1:
            j += 1
        out.append(str(ports[i]) if i == j else f"{ports[i]}-{ports[j]}")
        i = j + 1
    return ",".join(out)


def fingerprint_banner(banner: str) -> tuple[str, str]:
    """(product, version) recovered from a banner, or ('', '')."""
    for rx, product in _BANNER_RULES:
        m = rx.search(banner or "")
        if m:
            ver = (m.group(1) or "") if m.groups() else ""
            return product, ver
    return "", ""


def grab_banner(host: str, port: int, *, timeout: float = 2.0) -> str:
    """Banner grabbing: read what the service volunteers; for HTTP(S) ports send
    one HEAD request. Nothing else is ever sent."""
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return ""
    sock = raw
    try:
        if port in TLS_PORTS:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                sock = ctx.wrap_socket(raw, server_hostname=host)
            except (ssl.SSLError, OSError):
                return ""
        sock.settimeout(timeout)
        data = b""
        if port not in HTTP_PORTS and port not in (443, 8443, 9443, 4443):
            try:
                data = sock.recv(512)
            except (TimeoutError, OSError):
                data = b""
        if not data and (port in HTTP_PORTS or port in (443, 8443, 9443, 4443)):
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: AutoPwn-Recon\r\n\r\n".encode())
            try:
                data = sock.recv(2048)
            except (TimeoutError, OSError):
                data = b""
        return data.decode("utf-8", "replace").strip()[:1000]
    finally:
        try:
            sock.close()
        except OSError:
            pass


@dataclass
class EnumResult:
    host: str
    tool: str
    scan_type: str
    services: list[Service] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    raw: str = ""


def _enrich(svc: Service) -> Service:
    """Fill product/version from the banner and normalize CPEs to 2.3."""
    if not svc.product and svc.banner:
        product, ver = fingerprint_banner(svc.banner)
        svc.product = product
        svc.version = svc.version or ver
    svc.name = svc.name or _PORT_NAMES.get(svc.port, "")
    svc.cpe = cpe_mod.normalize(svc.cpe, svc.product, svc.version)
    return svc


def nmap_enumerate(host: str, ports: list[int], *, scan_type: str, version: bool, scripts: bool,
                   vault=None, timeout: float = 600.0) -> EnumResult | None:
    flag = "-sS" if scan_type == "syn" else "-sT"
    argv = [flag, "-Pn", "-n", "-T3", "--max-retries", "2", "-p", _compress(ports), "-oX", "-"]
    if version:
        argv[1:1] = ["-sV", "--version-intensity", "5"]
    if scripts:
        argv += ["--script", ",".join(SAFE_SCRIPTS)]
    argv.append(host)
    res = run("nmap", argv, timeout=timeout, vault=vault)
    hosts = nmap_xml.parse(res.stdout)
    if not hosts and not res.ok:
        return None
    services = [_enrich(s) for h in hosts for s in h.services]
    return EnumResult(host=host, tool="nmap", scan_type=scan_type, services=services, raw=res.stdout[:20000])


def python_enumerate(host: str, ports: list[int], *, timeout: float = 1.0) -> EnumResult:
    from .network import tcp_connect_scan
    services = tcp_connect_scan(host, ports, timeout=timeout)
    for s in services:
        if not s.banner:
            s.banner = grab_banner(host, s.port)
        _enrich(s)
    return EnumResult(host=host, tool="python-connect", scan_type="connect", services=services)


def enumerate_services(host: str, *, ports=None, scan_type: str = "connect", version: bool = True,
                       scripts: bool = False, vault=None) -> tuple[Surface, EnumResult]:
    """Scan one host. Returns its surface and the raw result. `host` must be a
    single host (ranges go through discovery first)."""
    port_list = parse_ports(ports)
    notes: list[str] = []
    if scan_type not in SCAN_TYPES:
        scan_type = "connect"
    if scan_type == "syn" and not is_root():
        notes.append("SYN scan needs root; ran a TCP connect scan instead")
        scan_type = "connect"
    result = None
    if available("nmap"):
        result = nmap_enumerate(host, port_list, scan_type=scan_type, version=version,
                                scripts=scripts, vault=vault)
        if result is None:
            notes.append("nmap failed; fell back to the built-in connect scan")
    elif scan_type == "syn":
        notes.append("SYN scan needs nmap; ran the built-in connect scan instead")
    if result is None:
        result = python_enumerate(host, port_list)
        if scripts:
            notes.append("configuration scripts need nmap; skipped")
    # banner-grab what nmap left without a fingerprint
    for s in result.services:
        if not s.product and not s.banner:
            s.banner = grab_banner(host, s.port)
            _enrich(s)
    result.notes = notes + result.notes
    surface = Surface(host=host, domain="network", services=result.services,
                      notes=[f"{result.tool} {result.scan_type}: {len(result.services)} open port(s)", *result.notes])
    return surface, result
