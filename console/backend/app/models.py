"""SQLAlchemy Core table definitions. All queries are built from these objects,
so every value reaches the database as a bound parameter."""
from sqlalchemy import Boolean, Column, DateTime, ForeignKey, MetaData, Numeric, Table, Text
from sqlalchemy.dialects.postgresql import ARRAY, UUID

md = MetaData()
_id = lambda: Column("id", UUID(as_uuid=True), primary_key=True)

users = Table(
    "users", md, _id(),
    Column("email", Text), Column("password_hash", Text), Column("role", Text),
    Column("is_active", Boolean), Column("created_at", DateTime(timezone=True)),
)
sessions = Table(
    "sessions", md,
    Column("token_hash", Text, primary_key=True),
    Column("user_id", UUID(as_uuid=True), ForeignKey("users.id")),
    Column("expires_at", DateTime(timezone=True)), Column("created_at", DateTime(timezone=True)),
)
findings = Table(
    "findings", md, _id(),
    Column("owner_id", UUID(as_uuid=True), ForeignKey("users.id")),
    Column("target", Text), Column("title", Text), Column("category", Text),
    Column("cvss", Numeric(3, 1)), Column("severity", Text), Column("status", Text),
    Column("detection", Text), Column("remediation", Text),
    Column("created_at", DateTime(timezone=True)), Column("updated_at", DateTime(timezone=True)),
    # schema_normalize.sql (Stage 5)
    Column("fingerprint", Text), Column("cves", ARRAY(Text)), Column("cpe", Text), Column("sources", ARRAY(Text)),
)

from sqlalchemy import Integer  # noqa: E402

scope_entries = Table(
    "scope_entries", md, _id(),
    Column("pattern", Text), Column("excluded", Boolean),
    Column("created_by", UUID(as_uuid=True), ForeignKey("users.id")), Column("created_at", DateTime(timezone=True)),
)
scan_jobs = Table(
    "scan_jobs", md, _id(),
    Column("owner_id", UUID(as_uuid=True), ForeignKey("users.id")),
    Column("target", Text), Column("goal", Text), Column("domain", Text), Column("dry_run", Boolean),
    Column("status", Text), Column("authorized_at", DateTime(timezone=True)),
    Column("exit_code", Integer), Column("error", Text), Column("imported", Integer),
    Column("created_at", DateTime(timezone=True)), Column("started_at", DateTime(timezone=True)),
    Column("finished_at", DateTime(timezone=True)),
)
