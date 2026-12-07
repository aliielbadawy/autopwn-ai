"""Asset context: how critical an asset is and how exposed it is.

These are the two normalized factors in the Stage-7 model

    Risk = CVSS x AssetCriticality x Exposure

Both scales are documented here (and in docs/RISK_ASSESSMENT.md), live in the
open in plain dicts so a team can tune them, and stay in (0, 1] so Risk keeps
the 0-10 range of CVSS. This is a proposed prioritization model, **not** an
official CVSS formula.
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path

from ..govern.scope import host_of, matches

# --- Scale 1: business criticality of the asset (what breaks if it is owned) --
CRITICALITY_FACTORS: dict[str, float] = {
    "critical": 1.00,   # crown jewels: production data stores, identity/auth, payments
    "high":     0.90,   # customer-facing production systems, admin consoles
    "medium":   0.80,   # standard internal / business-supporting systems  (default)
    "low":      0.65,   # non-sensitive systems, marketing sites
    "minimal":  0.50,   # lab, sandbox, throw-away or test systems
}
DEFAULT_CRITICALITY = "medium"

# --- Scale 2: exposure (how reachable the asset is for an attacker) ---------
EXPOSURE_FACTORS: dict[str, float] = {
    "internet":   1.00,   # reachable from the public internet
    "extranet":   0.90,   # partner / DMZ / VPN-for-third-parties
    "internal":   0.80,   # corporate or lab network, needs a foothold first
    "restricted": 0.65,   # segmented / jump-host-only / admin VLAN
    "local":      0.50,   # same host or physical access only
}

_INTERNAL_SUFFIXES = (".lab", ".local", ".internal", ".intranet", ".corp", ".lan",
                      ".home.arpa", ".localdomain", ".test", ".example")


def normalize_criticality(value: str | None) -> str:
    v = (value or DEFAULT_CRITICALITY).strip().lower()
    if v not in CRITICALITY_FACTORS:
        raise ValueError(f"unknown criticality {value!r} (use one of: {', '.join(CRITICALITY_FACTORS)})")
    return v


def normalize_exposure(value: str | None) -> str | None:
    if value is None or not str(value).strip():
        return None
    v = str(value).strip().lower()
    if v not in EXPOSURE_FACTORS:
        raise ValueError(f"unknown exposure {value!r} (use one of: {', '.join(EXPOSURE_FACTORS)})")
    return v


def infer_exposure(host: str) -> str:
    """Best-effort exposure from the host alone: public IP / public FQDN ->
    internet, private ranges and internal-looking names -> internal, loopback ->
    local. Anything the operator states explicitly overrides this."""
    h = host_of(host) or (host or "").strip().lower()
    if not h:
        return "internet"                      # unknown: assume the worst
    if h == "localhost" or h.endswith(".localhost"):
        return "local"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        if "." not in h or h.endswith(_INTERNAL_SUFFIXES):
            return "internal"
        return "internet"
    if ip.is_loopback:
        return "local"
    if ip.is_private or ip.is_link_local:
        return "internal"
    return "internet"


@dataclass
class Asset:
    """One inventory entry. `match` uses the same syntax as the scope gate:
    host, `*.wildcard`, IP, CIDR or URL."""
    match: str
    criticality: str = DEFAULT_CRITICALITY
    exposure: str | None = None          # None -> inferred from the host
    name: str = ""
    tags: tuple[str, ...] = ()

    def __post_init__(self):
        self.criticality = normalize_criticality(self.criticality)
        self.exposure = normalize_exposure(self.exposure)
        self.tags = tuple(self.tags or ())


@dataclass(frozen=True)
class ResolvedAsset:
    """What the risk model actually uses for one finding."""
    host: str
    name: str
    criticality: str
    exposure: str
    criticality_factor: float
    exposure_factor: float
    source: str            # "inventory" | "default"
    tags: tuple[str, ...] = ()


@dataclass
class AssetInventory:
    """Operator-supplied asset facts. First matching entry wins, so list the
    most specific entries first. Hosts that match nothing get the defaults."""
    assets: list[Asset] = field(default_factory=list)
    default_criticality: str = DEFAULT_CRITICALITY

    def lookup(self, host: str) -> Asset | None:
        h = host_of(host) or (host or "").strip().lower()
        for a in self.assets:
            if matches(h, a.match):
                return a
        return None

    def resolve(self, host: str) -> ResolvedAsset:
        a = self.lookup(host)
        h = host_of(host) or (host or "").strip().lower()
        if a is not None:
            crit = a.criticality
            exp = a.exposure or infer_exposure(h)
            name, src, tags = a.name or a.match, "inventory", a.tags
        else:
            crit, exp = normalize_criticality(self.default_criticality), infer_exposure(h)
            name, src, tags = h, "default", ()
        return ResolvedAsset(h, name, crit, exp, CRITICALITY_FACTORS[crit],
                             EXPOSURE_FACTORS[exp], src, tags)

    # --- loading -----------------------------------------------------------
    @classmethod
    def from_dict(cls, d: dict) -> AssetInventory:
        items = d.get("assets", d if isinstance(d, list) else [])
        assets = [Asset(match=i["match"], criticality=i.get("criticality", DEFAULT_CRITICALITY),
                        exposure=i.get("exposure"), name=i.get("name", ""),
                        tags=tuple(i.get("tags", ()))) for i in items]
        return cls(assets, normalize_criticality((d.get("defaults") or {}).get("criticality")
                                                 if isinstance(d, dict) else None))

    @classmethod
    def from_settings(cls, assets_file: str = "", default_criticality: str = DEFAULT_CRITICALITY,
                      base_dir: str | Path | None = None) -> AssetInventory:
        """Build the inventory from the `[risk]` config: an optional file (relative
        paths resolve against `base_dir`) plus the default criticality."""
        inv = cls()
        if assets_file:
            p = Path(assets_file).expanduser()
            if not p.is_absolute() and base_dir is not None:
                p = Path(base_dir) / p
            inv = cls.from_file(p)
        if default_criticality:
            inv.default_criticality = normalize_criticality(default_criticality)
        return inv

    @classmethod
    def from_file(cls, path: str | Path) -> AssetInventory:
        """Load a `.json` or `.toml` inventory:

            [defaults]
            criticality = "medium"
            [[assets]]
            match = "*.prod.example.com"
            criticality = "critical"
            exposure = "internet"
        """
        p = Path(path)
        text = p.read_text(encoding="utf-8")
        if p.suffix.lower() == ".json":
            return cls.from_dict(json.loads(text))
        import tomllib
        return cls.from_dict(tomllib.loads(text))
