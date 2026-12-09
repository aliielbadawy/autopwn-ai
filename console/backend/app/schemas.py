"""Strict allowlist schemas. extra="forbid" means a payload containing role, owner_id,
severity or any other unlisted field is rejected, never silently applied."""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Sev = Literal["critical", "high", "medium", "low", "info"]
Category = Literal["injection", "xss", "auth", "misconfiguration", "exposure", "crypto", "other"]
Status = Literal["open", "verified", "fixed"]
SortKey = Literal["created_at", "severity", "cvss", "title", "target", "status", "category"]
Order = Literal["asc", "desc"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginIn(Strict):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)


class FindingIn(Strict):
    target: str = Field(min_length=1, max_length=255)
    title: str = Field(min_length=1, max_length=200)
    category: Category
    cvss: float = Field(ge=0, le=10)
    status: Status = "open"
    detection: str = Field("", max_length=4000)
    remediation: str = Field("", max_length=4000)


class FindingPatch(Strict):
    target: str | None = Field(None, min_length=1, max_length=255)
    title: str | None = Field(None, min_length=1, max_length=200)
    category: Category | None = None
    cvss: float | None = Field(None, ge=0, le=10)
    status: Status | None = None
    detection: str | None = Field(None, max_length=4000)
    remediation: str | None = Field(None, max_length=4000)


class Filters(Strict):
    severity: list[Sev] = []
    status: Status | None = None
    category: Category | None = None
    q: str | None = Field(None, max_length=100)
    sort: SortKey = "created_at"
    order: Order = "desc"
    limit: int = Field(50, ge=1, le=200)
    offset: int = Field(0, ge=0, le=100000)


class AdminUserIn(Strict):  # only reachable through admin-only routes
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=256)
    role: Literal["analyst", "admin"] = "analyst"


class AdminUserPatch(Strict):
    role: Literal["analyst", "admin"] | None = None
    is_active: bool | None = None


class JobIn(Strict):
    target: str = Field(min_length=1, max_length=253)
    goal: str = Field(min_length=3, max_length=600)
    domain: Literal["web", "network", "server", "mobile"] = "web"
    dry_run: bool = False                      # maps to the engine's --no-llm (no model calls)
    authorized: Literal[True]                  # explicit acknowledgement is mandatory


class ScopeIn(Strict):
    pattern: str = Field(min_length=1, max_length=260)
    excluded: bool = False
