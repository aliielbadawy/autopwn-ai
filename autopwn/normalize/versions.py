"""Version parsing and comparison for version-based detection.

Service banners use many shapes ("7.4p1", "2.4.49", "1.3.5rc3", "5.7.33-0ubuntu0.18.04.1").
Versions are compared as tuples of numeric and alphabetic parts so that
7.4 < 7.4p1 < 7.5 and 1.3.5rc3 < 1.3.5. Distro suffixes after "-" or "+" are
ignored: they mark a packaged build, whose backported fixes a banner cannot
show, which is why version matches alone stay SUSPECTED (see detect/verify.py).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

_TOKEN = re.compile(r"\d+|[a-z]+")
_PRE = {"dev": -4, "alpha": -3, "a": -3, "beta": -2, "b": -2, "rc": -1, "pre": -1}


def _key(version: str) -> tuple:
    v = (version or "").strip().lower().lstrip("v")
    v = re.split(r"[-+~ ]", v, maxsplit=1)[0]
    parts: list[tuple[int, int]] = []
    for tok in _TOKEN.findall(v):
        if tok.isdigit():
            parts.append((0, int(tok)))
        elif tok in _PRE:
            parts.append((-1, _PRE[tok]))           # pre-release sorts before the release
        else:
            parts.append((1, sum(ord(c) for c in tok)))   # "p1" patch letters sort after
    while parts and parts[-1] == (0, 0):            # 2.4 == 2.4.0
        parts.pop()
    return tuple(parts)


def parse(version: str) -> tuple:
    return _key(version)


def compare(a: str, b: str) -> int:
    ka, kb = _key(a), _key(b)
    n = max(len(ka), len(kb))
    ka += ((0, 0),) * (n - len(ka))
    kb += ((0, 0),) * (n - len(kb))
    return (ka > kb) - (ka < kb)


def is_version(text: str) -> bool:
    return bool(re.match(r"^v?\d+(\.\d+)*", (text or "").strip()))


@dataclass(frozen=True)
class VersionRange:
    """Inclusive/exclusive bounds as NVD uses them; empty bound = unbounded."""
    start_including: str = ""
    start_excluding: str = ""
    end_including: str = ""
    end_excluding: str = ""
    exact: str = ""

    def contains(self, version: str) -> bool:
        if not is_version(version):
            return False
        if self.exact:
            return compare(version, self.exact) == 0
        if self.start_including and compare(version, self.start_including) < 0:
            return False
        if self.start_excluding and compare(version, self.start_excluding) <= 0:
            return False
        if self.end_including and compare(version, self.end_including) > 0:
            return False
        if self.end_excluding and compare(version, self.end_excluding) >= 0:
            return False
        return bool(self.start_including or self.start_excluding or self.end_including or self.end_excluding)

    @classmethod
    def from_dict(cls, d: dict) -> VersionRange:
        return cls(**{k: str(d.get(k) or "") for k in
                      ("start_including", "start_excluding", "end_including", "end_excluding", "exact")})
