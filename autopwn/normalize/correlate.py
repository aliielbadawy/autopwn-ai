"""Stage 5 - normalization and deduplication.

Every candidate from every source (our own detectors, nuclei, Greenbone/OpenVAS,
version rules) is reduced to a canonical identity:

    asset   = canonical host (IP and hostname aliases folded) + port/proto
    issue   = sorted CVE ids when there are any, else class + key + path + param

and hashed into a stable fingerprint. Then ordered, explainable rules decide
what merges:

    C1-same-fingerprint     identical asset + issue -> one finding
    C2-shared-cve           same asset and at least one CVE in common -> one finding
    C3-host-alias           an IP and a hostname that resolve to each other are the same asset
    C4-generic-superseded   a generic "outdated software" banner note is dropped once a
                            specific CVE finding exists for the same asset

Merged findings keep the union of sources and CVEs. Two *independent* sources
agreeing on the same CVE mark the finding corroborated, which Stage 6 uses to
promote version-only matches.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_DEFAULT_PORTS = {"http": 80, "https": 443}

# sources that only infer from a version string; agreement among these is not corroboration
VERSION_ONLY_SOURCES = frozenset({"version-rules", "banner"})


def normalize_cves(values) -> list[str]:
    out = []
    for v in values or []:
        out += [m.upper() for m in CVE_RE.findall(str(v))]
    return sorted(set(out))


def port_of(url: str = "", port: int | str | None = None, param: str = "") -> int | None:
    if port not in (None, "", 0):
        try:
            return int(port)
        except (TypeError, ValueError):
            return None
    if url:
        try:
            parts = urlsplit(url if "://" in url else "//" + url)
            return parts.port or _DEFAULT_PORTS.get(parts.scheme or "")
        except ValueError:
            return None
    if param and param.isdigit():
        return int(param)              # network detectors put the port in `param`
    return None


@dataclass
class Identity:
    host: str
    port: int | None
    proto: str
    cves: tuple[str, ...]
    issue: str

    @property
    def asset(self) -> tuple:
        return (self.host, self.port, self.proto)

    def fingerprint(self) -> str:
        raw = "|".join([self.host, str(self.port or ""), self.proto, self.issue])
        return hashlib.sha256(raw.encode()).hexdigest()[:24]


@dataclass
class HostAliases:
    """C3: fold hostnames and IPs that are the same machine onto one name."""
    _canon: dict[str, str] = field(default_factory=dict)

    def link(self, name: str, *others: str) -> None:
        name = (name or "").lower()
        root = self.canonical(name)
        for o in others:
            o = (o or "").lower()
            if o and o != root:
                self._canon[o] = root

    def canonical(self, host: str) -> str:
        h = (host or "").lower().rstrip(".")
        seen = set()
        while h in self._canon and h not in seen:
            seen.add(h)
            h = self._canon[h]
        return h

    @classmethod
    def from_surfaces(cls, surfaces) -> HostAliases:
        a = cls()
        for s in surfaces or []:
            dns = getattr(s, "dns", {}) or {}
            ips = []
            for k in ("a", "aaaa", "A", "AAAA", "addresses"):
                v = dns.get(k)
                ips += v if isinstance(v, list) else ([v] if v else [])
            a.link(s.host, *[str(i) for i in ips])
        return a


def identity(candidate, aliases: HostAliases | None = None) -> Identity:
    host = (aliases or HostAliases()).canonical(candidate.host)
    port = port_of(candidate.url, getattr(candidate, "port", None), candidate.param)
    proto = getattr(candidate, "proto", "") or "tcp"
    cves = tuple(normalize_cves(getattr(candidate, "cves", [])))
    if cves:
        issue = "cve:" + ",".join(cves)
    else:
        path = urlsplit(candidate.url).path if candidate.url else ""
        issue = "|".join([candidate.class_id, candidate.key, path, candidate.param])
    return Identity(host, port, proto, cves, issue)


def independent(sources) -> bool:
    """True when at least one source did more than read a version string, and
    there are at least two distinct sources."""
    s = set(sources)
    return len(s) >= 2 and bool(s - VERSION_ONLY_SOURCES)


GENERIC_CLASSES = frozenset({"outdated_software"})
