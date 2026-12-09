"""Console-side scope policy. The engine enforces its own gate too; this is the first layer."""
import ipaddress
import re

_HOST = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")


def _net(s: str):
    try:
        return ipaddress.ip_network(s, strict=False)
    except ValueError:
        return None


def normalize_target(raw: str) -> str | None:
    """A bare hostname, IPv4/IPv6 address or CIDR. No URLs, no spaces, nothing starting with '-'."""
    t = raw.strip().lower()
    n = _net(t)
    if n is not None:
        return str(n) if "/" in t else str(n.network_address)
    return t if _HOST.match(t) else None


def normalize_pattern(raw: str) -> str | None:
    p = raw.strip().lower()
    return "*." + h if p.startswith("*.") and (h := normalize_target(p[2:])) and _net(h) is None else normalize_target(p)


def matches(target: str, pattern: str) -> bool:
    t, p = _net(target), _net(pattern)
    if t is not None or p is not None:
        return t is not None and p is not None and t.version == p.version and t.subnet_of(p)
    if pattern.startswith("*."):  # like the engine: *.lab.local also matches lab.local
        suf = pattern[2:]
        return target == suf or target.endswith("." + suf)
    return target == pattern


def _overlaps(target: str, pattern: str) -> bool:
    t, p = _net(target), _net(pattern)
    return t is not None and p is not None and t.version == p.version and t.overlaps(p)


def in_scope(target: str, includes: list[str], excludes: list[str]) -> bool:
    """Deny by default. Exclusions win, and a CIDR target that overlaps any exclusion is refused."""
    if any(matches(target, x) or _overlaps(target, x) for x in excludes):
        return False
    return any(matches(target, i) for i in includes)


def clean_goal(raw: str) -> str | None:
    g = " ".join(raw.split())
    if not (3 <= len(g) <= 600) or g.startswith("-") or not g.isprintable():
        return None
    return g
