"""Stage 5 - normalization and deduplication (CVE/CPE mapping, fingerprints,
rule-based correlation). The FindingsPipeline applies it to every candidate."""
from . import cpe, versions
from .correlate import (
    GENERIC_CLASSES,
    HostAliases,
    Identity,
    identity,
    independent,
    normalize_cves,
    port_of,
)

__all__ = ["cpe", "versions", "HostAliases", "Identity", "identity", "independent",
           "normalize_cves", "port_of", "GENERIC_CLASSES"]
