"""CPE 2.3 handling: parse, build, convert nmap's CPE 2.2 URIs, and map a
fingerprinted product name to its vendor:product pair."""
from __future__ import annotations

import re
from dataclasses import dataclass

# product label as banners/nmap print it -> (vendor, product) in the NVD dictionary
PRODUCT_ALIASES: dict[str, tuple[str, str]] = {
    "openssh": ("openbsd", "openssh"),
    "apache httpd": ("apache", "http_server"),
    "apache": ("apache", "http_server"),
    "apache tomcat": ("apache", "tomcat"),
    "nginx": ("f5", "nginx"),
    "microsoft-iis": ("microsoft", "internet_information_services"),
    "microsoft iis httpd": ("microsoft", "internet_information_services"),
    "vsftpd": ("beasts", "vsftpd"),
    "proftpd": ("proftpd", "proftpd"),
    "pure-ftpd": ("pureftpd", "pure-ftpd"),
    "exim": ("exim", "exim"),
    "exim smtpd": ("exim", "exim"),
    "postfix": ("postfix", "postfix"),
    "postfix smtpd": ("postfix", "postfix"),
    "mysql": ("oracle", "mysql"),
    "mariadb": ("mariadb", "mariadb"),
    "postgresql": ("postgresql", "postgresql"),
    "redis": ("redis", "redis"),
    "redis key-value store": ("redis", "redis"),
    "samba": ("samba", "samba"),
    "samba smbd": ("samba", "samba"),
    "openssl": ("openssl", "openssl"),
    "php": ("php", "php"),
    "lighttpd": ("lighttpd", "lighttpd"),
    "dropbear sshd": ("dropbear_ssh_project", "dropbear_ssh"),
    "elasticsearch": ("elastic", "elasticsearch"),
    "memcached": ("memcached", "memcached"),
    "mongodb": ("mongodb", "mongodb"),
    "jenkins": ("jenkins", "jenkins"),
    "grafana": ("grafana", "grafana"),
}


@dataclass(frozen=True)
class Cpe:
    part: str = "a"
    vendor: str = ""
    product: str = ""
    version: str = "*"

    def __str__(self) -> str:
        return f"cpe:2.3:{self.part}:{self.vendor}:{self.product}:{self.version or '*'}:*:*:*:*:*:*:*"

    @property
    def base(self) -> str:
        """vendor:product — what correlation and the CVE rules key on."""
        return f"{self.vendor}:{self.product}"


def _clean(s: str) -> str:
    return re.sub(r"[^a-z0-9_.\-]", "_", (s or "").strip().lower())


def parse(text: str) -> Cpe | None:
    """Parse a CPE 2.3 formatted string or a 2.2 URI (nmap prints cpe:/a:...)."""
    t = (text or "").strip()
    if t.startswith("cpe:2.3:"):
        f = t.split(":")
        if len(f) < 5:
            return None
        return Cpe(f[2], f[3], f[4], f[5] if len(f) > 5 and f[5] not in ("", "-") else "*")
    if t.startswith("cpe:/"):
        f = t[5:].split(":")
        if len(f) < 3:
            return None
        return Cpe(f[0] or "a", f[1], f[2], f[3] if len(f) > 3 and f[3] else "*")
    return None


def from_product(product: str, version: str = "") -> Cpe | None:
    """Best-effort CPE for a fingerprinted product name."""
    key = (product or "").strip().lower()
    pair = PRODUCT_ALIASES.get(key)
    if pair is None:
        # nmap often appends a role ("Apache httpd", "Postfix smtpd"); try the first word
        pair = PRODUCT_ALIASES.get(key.split(" ")[0]) if key else None
    if pair is None:
        return None
    ver = _clean(version.split(" ")[0]) if version else "*"
    return Cpe("a", pair[0], pair[1], ver or "*")


def normalize(values, product: str = "", version: str = "") -> list[str]:
    """Normalize any mix of 2.2/2.3 CPE strings to 2.3, filling in the version
    from the fingerprint when the CPE has none; derive one from the product
    when none is given."""
    out: list[str] = []
    for v in values or []:
        c = parse(str(v))
        if c is None:
            continue
        if c.version in ("*", "") and version:
            c = Cpe(c.part, c.vendor, c.product, _clean(version.split(" ")[0]))
        out.append(str(c))
    if not out and product:
        c = from_product(product, version)
        if c is not None:
            out.append(str(c))
    return list(dict.fromkeys(out))
