"""Stage 2 - asset discovery: which hosts in an authorized range are alive.

Methods (all non-destructive; one small probe per host and method):

    tcp   TCP connect "ping" to a few common ports; an answer either way
          (SYN-ACK or RST) proves the host is up. Works without root.
    icmp  ICMP echo. Scapy when running as root, else `nmap -sn -PE`.
    arp   ARP who-has on the local segment (Scapy, or `nmap -sn -PR`); root only,
          and only meaningful on a directly attached LAN.
    nmap  one `nmap -sn` ping sweep using nmap's own default probes.

CIDR ranges are expanded here, and EVERY address passes the scope gate before
anything is sent to it; addresses outside scope are counted and skipped. Range
size is capped (max_hosts) so a typo like /8 cannot turn into a sweep of
millions of hosts.
"""
from __future__ import annotations

import errno
import ipaddress
import os
import socket
import time
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field

from . import nmap_xml
from .runner import available, run

DEFAULT_MAX_HOSTS = 1024
TCP_PING_PORTS = (80, 443, 22, 445, 3389, 8080)
METHODS = ("tcp", "icmp", "arp", "nmap")


@dataclass
class DiscoveredHost:
    address: str
    hostname: str = ""
    mac: str = ""
    vendor: str = ""
    methods: list[str] = field(default_factory=list)       # which probes answered
    open_ports: list[int] = field(default_factory=list)    # ports that accepted the TCP ping

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class DiscoveryResult:
    alive: list[DiscoveredHost] = field(default_factory=list)
    probed: int = 0
    skipped_out_of_scope: list[str] = field(default_factory=list)
    truncated: bool = False
    methods_run: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"alive": [h.to_dict() for h in self.alive], "probed": self.probed,
                "skipped_out_of_scope": len(self.skipped_out_of_scope), "truncated": self.truncated,
                "methods_run": self.methods_run, "notes": self.notes}


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def scapy_available() -> bool:
    try:
        import scapy  # noqa: F401
    except Exception:
        return False
    return True


def expand(targets: Iterable[str], *, max_hosts: int = DEFAULT_MAX_HOSTS) -> tuple[list[str], bool]:
    """CIDR iteration: expand ranges and single hosts into a de-duplicated list
    of addresses/hostnames (network and broadcast addresses skipped). Returns
    (addresses, truncated)."""
    out: list[str] = []
    seen: set[str] = set()
    truncated = False
    for t in targets:
        t = (t or "").strip()
        if not t:
            continue
        try:
            net = ipaddress.ip_network(t, strict=False)
        except ValueError:
            net = None
        if net is not None and net.num_addresses > 1:
            addrs = net.hosts()
        else:
            addrs = [net.network_address] if net is not None else [t.lower()]
        for a in addrs:
            s = str(a)
            if s in seen:
                continue
            if len(out) >= max_hosts:
                truncated = True
                break
            seen.add(s)
            out.append(s)
        if truncated:
            break
    return out, truncated


def tcp_ping(host: str, ports: Iterable[int] = TCP_PING_PORTS, timeout: float = 0.8) -> list[int] | None:
    """Return the ports that accepted, [] if the host answered only with RSTs
    (up, nothing open), or None if nothing answered (down or filtered)."""
    answered, open_ports = False, []
    for port in ports:
        s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            rc = s.connect_ex((host, port))
        except (socket.gaierror, OSError):
            rc = -1
        finally:
            s.close()
        if rc == 0:
            answered = True
            open_ports.append(port)
        elif rc == errno.ECONNREFUSED:
            answered = True                         # a RST is a live host saying "closed"
    return open_ports if answered else None


def _nmap_sweep(hosts: list[str], extra: list[str], vault=None, timeout: float = 300.0):
    if not hosts or not available("nmap"):
        return None
    res = run("nmap", ["-sn", "-n", "-T3", "--max-retries", "1", *extra, "-oX", "-", *hosts],
              timeout=timeout, vault=vault)
    if not res.ok and not res.stdout:
        return None
    return [h for h in nmap_xml.parse(res.stdout) if h.status == "up"]


def _scapy_icmp(hosts: list[str], timeout: float = 2.0) -> set[str]:
    from scapy.all import ICMP, IP, conf, sr  # type: ignore
    conf.verb = 0
    ans, _ = sr([IP(dst=h) / ICMP() for h in hosts], timeout=timeout, retry=0, inter=0.005)
    return {r.src for _s, r in ans}


def _scapy_arp(cidr_hosts: list[str], timeout: float = 2.0) -> dict[str, str]:
    from scapy.all import ARP, Ether, conf, srp  # type: ignore
    conf.verb = 0
    ans, _ = srp([Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=h) for h in cidr_hosts],
                 timeout=timeout, retry=0, inter=0.002)
    return {r.psrc: r.hwsrc for _s, r in ans}


def discover(
    targets: Iterable[str],
    *,
    guard=None,
    methods: Iterable[str] = ("tcp", "icmp"),
    max_hosts: int = DEFAULT_MAX_HOSTS,
    tcp_ports: Iterable[int] = TCP_PING_PORTS,
    workers: int = 32,
    rate: float = 50.0,
    vault=None,
) -> DiscoveryResult:
    """Find live hosts among `targets` (hosts, IPs, CIDRs). `guard` is the
    session's ScopeGuard: out-of-scope addresses are never probed."""
    methods = [m for m in dict.fromkeys(methods) if m in METHODS]
    result = DiscoveryResult()
    candidates, result.truncated = expand(targets, max_hosts=max_hosts)
    if result.truncated:
        result.notes.append(f"range capped at {max_hosts} addresses — narrow the CIDR or raise max_hosts")
    if guard is not None:
        inside, outside = guard.filter_hosts(candidates)
    else:
        inside, outside = candidates, []
    result.skipped_out_of_scope = outside
    result.probed = len(inside)
    found: dict[str, DiscoveredHost] = {}

    def mark(addr: str, method: str, **kw) -> None:
        h = found.setdefault(addr, DiscoveredHost(address=addr))
        if method not in h.methods:
            h.methods.append(method)
        for k, v in kw.items():
            if v and not getattr(h, k):
                setattr(h, k, v)

    if not inside:
        return result

    if "tcp" in methods:
        result.methods_run.append("tcp")
        delay = 1.0 / rate if rate > 0 else 0.0

        def one(addr: str):
            if delay:
                time.sleep(delay)
            return addr, tcp_ping(addr, tcp_ports)

        with ThreadPoolExecutor(max_workers=max(1, min(workers, 128))) as ex:
            for addr, ports in ex.map(one, inside):
                if ports is not None:
                    mark(addr, "tcp")
                    found[addr].open_ports = sorted(set(found[addr].open_ports) | set(ports))

    ips = [a for a in inside if _is_ip(a)]
    if "icmp" in methods:
        if is_root() and scapy_available():
            result.methods_run.append("icmp")
            for addr in _scapy_icmp(ips):
                if addr in inside:
                    mark(addr, "icmp")
        else:
            up = _nmap_sweep(inside, ["-PE"], vault=vault)
            if up is None:
                result.notes.append("icmp skipped: needs root + scapy, or nmap")
            else:
                result.methods_run.append("icmp")
                for h in up:
                    if h.address in inside:
                        mark(h.address, "icmp", hostname=h.hostname)

    if "arp" in methods:
        if not is_root():
            result.notes.append("arp skipped: ARP discovery needs root (raw sockets) on the local segment")
        elif scapy_available():
            result.methods_run.append("arp")
            for addr, mac in _scapy_arp(ips).items():
                if addr in inside:
                    mark(addr, "arp", mac=mac)
        else:
            up = _nmap_sweep(ips, ["-PR"], vault=vault)
            if up is None:
                result.notes.append("arp skipped: needs scapy or nmap")
            else:
                result.methods_run.append("arp")
                for h in up:
                    if h.address in inside and h.mac:
                        mark(h.address, "arp", mac=h.mac, vendor=h.vendor)

    if "nmap" in methods:
        up = _nmap_sweep(inside, [], vault=vault)
        if up is None:
            result.notes.append("nmap sweep skipped: nmap is not installed")
        else:
            result.methods_run.append("nmap")
            for h in up:
                if h.address in inside:
                    mark(h.address, "nmap", hostname=h.hostname, mac=h.mac, vendor=h.vendor)

    order = {a: i for i, a in enumerate(inside)}
    result.alive = sorted(found.values(), key=lambda h: order.get(h.address, 1 << 30))
    return result


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True
