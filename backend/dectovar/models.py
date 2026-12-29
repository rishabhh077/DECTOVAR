"""Database models. See docs/DATABASE.md for the reasoning behind each table."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Identity,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

NAMING = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

ORIGINS = ("live", "replay", "simulation")
SEVERITIES = ("info", "low", "medium", "high", "critical")


def utcnow() -> datetime:
    return datetime.now(UTC)


def _in(col: str, values: tuple[str, ...]) -> str:
    return f"{col} IN ({', '.join(repr(v) for v in values)})"


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING)


def pk() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)


def tscol(nullable: bool = False, default: bool = False) -> Mapped[Any]:
    return mapped_column(DateTime(timezone=True), nullable=nullable, default=utcnow if default else None)


# ---------------------------------------------------------------- identity


class User(Base):
    __tablename__ = "users"
    __table_args__ = (CheckConstraint(_in("role", ("admin", "analyst", "viewer")), name="role"),)

    id: Mapped[uuid.UUID] = pk()
    email: Mapped[str] = mapped_column(String(320), unique=True)  # stored lower-case
    name: Mapped[str] = mapped_column(String(120))
    role: Mapped[str] = mapped_column(String(16))
    password_hash: Mapped[str] = mapped_column(String(255))
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = tscol(default=True)
    last_login_at: Mapped[datetime | None] = tscol(nullable=True)


class AuthSession(Base):
    """A signed-in session. Access tokens carry its id (`sid`) and are refused once it is revoked."""

    __tablename__ = "auth_sessions"

    id: Mapped[uuid.UUID] = pk()
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(16), default="cookie")  # cookie | bearer
    created_at: Mapped[datetime] = tscol(default=True)
    expires_at: Mapped[datetime] = tscol()
    revoked_at: Mapped[datetime | None] = tscol(nullable=True)
    revoked_reason: Mapped[str | None] = mapped_column(String(32), nullable=True)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(300), nullable=True)


class RefreshToken(Base):
    """One row per issued refresh token. Rotation links tokens by session; reuse revokes the session."""

    __tablename__ = "refresh_tokens"

    id: Mapped[uuid.UUID] = pk()
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("auth_sessions.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)  # sha256 hex of the token
    created_at: Mapped[datetime] = tscol(default=True)
    expires_at: Mapped[datetime] = tscol()
    used_at: Mapped[datetime | None] = tscol(nullable=True)


class Sensor(Base):
    __tablename__ = "sensors"

    id: Mapped[uuid.UUID] = pk()
    name: Mapped[str] = mapped_column(String(120))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)  # sha256 hex; keys are 256-bit random
    key_prefix: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = tscol(default=True)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    last_seen_at: Mapped[datetime | None] = tscol(nullable=True)
    deleted_at: Mapped[datetime | None] = tscol(nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[uuid.UUID] = pk()
    ts: Mapped[datetime] = tscol(default=True)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action: Mapped[str] = mapped_column(String(64), index=True)
    target_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    target_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    detail: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)

    actor: Mapped[User | None] = relationship(lazy="joined")

    __table_args__ = (Index("ix_audit_log_ts", "ts"),)


# ---------------------------------------------------------------- runs


class Run(Base):
    __tablename__ = "runs"
    __table_args__ = (
        CheckConstraint(_in("kind", ("simulation", "replay")), name="kind"),
        CheckConstraint(_in("status", ("running", "completed", "stopped", "failed")), name="status"),
    )

    id: Mapped[uuid.UUID] = pk()
    scenario_id: Mapped[str] = mapped_column(String(64))
    scenario_name: Mapped[str] = mapped_column(String(120))
    kind: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), default="running")
    speed: Mapped[int] = mapped_column(Integer)
    seed: Mapped[int] = mapped_column(BigInteger)
    progress: Mapped[float] = mapped_column(Float, default=0.0)
    events_emitted: Mapped[int] = mapped_column(Integer, default=0)
    alerts_created: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[datetime] = tscol(default=True)
    finished_at: Mapped[datetime | None] = tscol(nullable=True)
    started_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    # recordings (contract v1.8): the sensor whose import created this replay run
    sensor_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("sensors.id", ondelete="SET NULL"), nullable=True, index=True
    )

    started_by: Mapped[User | None] = relationship(lazy="joined")


def run_fk() -> Mapped[uuid.UUID | None]:
    return mapped_column(ForeignKey("runs.id", ondelete="CASCADE"), nullable=True, index=True)


def origin_col() -> Mapped[str]:
    return mapped_column(String(16), default="live")


# ---------------------------------------------------------------- telemetry


class Flow(Base):
    __tablename__ = "flows"
    __table_args__ = (
        CheckConstraint(_in("origin", ORIGINS), name="origin"),
        CheckConstraint(_in("protocol", ("tcp", "udp", "icmp", "other")), name="protocol"),
        Index("ix_flows_ts", "ts"),
        Index("ix_flows_origin_ts", "origin", "ts"),
        Index("ix_flows_src_ip_ts", "src_ip", "ts"),
        Index("ix_flows_dst_ip_ts", "dst_ip", "ts"),
    )

    id: Mapped[uuid.UUID] = pk()
    ts: Mapped[datetime] = tscol()
    src_ip: Mapped[str] = mapped_column(String(45))
    dst_ip: Mapped[str] = mapped_column(String(45))
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(8))
    service: Mapped[str | None] = mapped_column(String(32), nullable=True)
    duration_ms: Mapped[float] = mapped_column(Float)
    bytes_out: Mapped[int] = mapped_column(BigInteger)
    bytes_in: Mapped[int] = mapped_column(BigInteger)
    packets_out: Mapped[int] = mapped_column(BigInteger)
    packets_in: Mapped[int] = mapped_column(BigInteger)
    conn_state: Mapped[str] = mapped_column(String(8))
    origin: Mapped[str] = origin_col()
    run_id: Mapped[uuid.UUID | None] = run_fk()
    sensor_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("sensors.id", ondelete="SET NULL"), nullable=True, index=True
    )
    received_at: Mapped[datetime] = tscol(default=True)
    anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)


class AuthEvent(Base):
    __tablename__ = "auth_events"
    __table_args__ = (
        CheckConstraint(_in("origin", ORIGINS), name="origin"),
        CheckConstraint(_in("outcome", ("success", "failure")), name="outcome"),
        Index("ix_auth_events_ts", "ts"),
        Index("ix_auth_events_src_ip_ts", "src_ip", "ts"),
    )

    id: Mapped[uuid.UUID] = pk()
    ts: Mapped[datetime] = tscol()
    src_ip: Mapped[str] = mapped_column(String(45))
    dst_ip: Mapped[str] = mapped_column(String(45))
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    service: Mapped[str] = mapped_column(String(32))
    username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    outcome: Mapped[str] = mapped_column(String(8))
    origin: Mapped[str] = origin_col()
    run_id: Mapped[uuid.UUID | None] = run_fk()
    sensor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("sensors.id", ondelete="SET NULL"), nullable=True)
    received_at: Mapped[datetime] = tscol(default=True)


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (
        CheckConstraint(_in("kind", ("server", "workstation", "network", "iot", "unknown")), name="kind"),
        CheckConstraint("criticality BETWEEN 1 AND 5", name="criticality"),
        CheckConstraint(_in("origin", ORIGINS), name="origin"),
        UniqueConstraint("ip", "origin", name="uq_assets_ip_origin"),
    )

    id: Mapped[uuid.UUID] = pk()
    ip: Mapped[str] = mapped_column(String(45))
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    kind: Mapped[str] = mapped_column(String(16), default="unknown")
    criticality: Mapped[int] = mapped_column(Integer, default=3)
    first_seen: Mapped[datetime] = tscol()
    last_seen: Mapped[datetime] = tscol()
    # one asset per (ip, origin), so simulated activity never changes a live asset
    origin: Mapped[str] = origin_col()


# ---------------------------------------------------------------- detection


class RuleConfig(Base):
    __tablename__ = "rules"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    severity: Mapped[str] = mapped_column(String(16))
    params: Mapped[dict[str, float]] = mapped_column(JSONB, default=dict)
    allowlist: Mapped[list[str]] = mapped_column(JSONB, default=list)
    updated_at: Mapped[datetime] = tscol(default=True)
    updated_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        CheckConstraint(_in("status", ("open", "investigating", "contained", "resolved", "closed")), name="status"),
        CheckConstraint(_in("severity", SEVERITIES), name="severity"),
        CheckConstraint(_in("origin", ORIGINS), name="origin"),
        CheckConstraint(_in("created_by", ("correlation", "analyst")), name="created_by"),
        Index("ix_incidents_created_at", "created_at"),
    )

    id: Mapped[uuid.UUID] = pk()
    number: Mapped[int] = mapped_column(Integer, Identity(always=False), unique=True)
    title: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(16))
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(16), default="open")
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = tscol(default=True)
    updated_at: Mapped[datetime] = tscol(default=True)
    resolved_at: Mapped[datetime | None] = tscol(nullable=True)
    created_by: Mapped[str] = mapped_column(String(16))
    creator_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    origin: Mapped[str] = origin_col()
    run_id: Mapped[uuid.UUID | None] = run_fk()
    src_ips: Mapped[list[str]] = mapped_column(ARRAY(String(45)), default=list)
    correlation: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    summary_text: Mapped[str] = mapped_column(Text, default="")
    summary_generated_at: Mapped[datetime] = tscol(default=True)
    # last event time of any member alert; correlation keeps an incident open for new alerts within a gap
    last_activity: Mapped[datetime] = tscol(default=True)

    assignee: Mapped[User | None] = relationship(foreign_keys=[assignee_id], lazy="joined")


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        CheckConstraint(_in("module", ("ares", "phantom", "cipher")), name="module"),
        CheckConstraint(_in("severity", SEVERITIES), name="severity"),
        CheckConstraint(
            _in("status", ("open", "acknowledged", "escalated", "resolved", "false_positive")), name="status"
        ),
        CheckConstraint(_in("origin", ORIGINS), name="origin"),
        Index("ix_alerts_created_at", "created_at"),
        Index("ix_alerts_dedupe", "dedupe_key", "last_seen"),
        Index("ix_alerts_src_ip", "src_ip"),
    )

    id: Mapped[uuid.UUID] = pk()
    rule_id: Mapped[str] = mapped_column(String(64), index=True)
    module: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16))
    risk_score: Mapped[int] = mapped_column(Integer)
    confidence: Mapped[float] = mapped_column(Float)
    status: Mapped[str] = mapped_column(String(16), default="open")
    src_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    dst_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    first_seen: Mapped[datetime] = tscol()
    last_seen: Mapped[datetime] = tscol()
    created_at: Mapped[datetime] = tscol(default=True)
    updated_at: Mapped[datetime] = tscol(default=True)
    acknowledged_at: Mapped[datetime | None] = tscol(nullable=True)
    triaged_at: Mapped[datetime | None] = tscol(nullable=True)
    event_count: Mapped[int] = mapped_column(Integer, default=1)
    detection_latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    mitre: Mapped[dict[str, str] | None] = mapped_column(JSONB, nullable=True)
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    origin: Mapped[str] = origin_col()
    run_id: Mapped[uuid.UUID | None] = run_fk()
    dedupe_key: Mapped[str] = mapped_column(String(300))
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    recommendations: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list)


class AlertNote(Base):
    __tablename__ = "alert_notes"

    id: Mapped[uuid.UUID] = pk()
    alert_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), index=True)
    author_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = tscol(default=True)

    author: Mapped[User | None] = relationship(lazy="joined")


class IncidentEvent(Base):
    """The incident timeline. Notes are timeline entries of kind `note`."""

    __tablename__ = "incident_events"
    __table_args__ = (CheckConstraint(_in("kind", ("alert", "status", "note", "action", "assignment")), name="kind"),)

    id: Mapped[uuid.UUID] = pk()
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    ts: Mapped[datetime] = tscol(default=True)
    kind: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(300))
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    alert_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True)
    severity: Mapped[str | None] = mapped_column(String(16), nullable=True)

    actor: Mapped[User | None] = relationship(lazy="joined")


class ResponseAction(Base):
    __tablename__ = "response_actions"
    __table_args__ = (CheckConstraint(_in("status", ("proposed", "approved", "rejected", "completed")), name="status"),)

    id: Mapped[uuid.UUID] = pk()
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(200))
    rationale: Mapped[str] = mapped_column(Text)
    target: Mapped[str | None] = mapped_column(String(200), nullable=True)
    disruptive: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(16), default="proposed")
    requested_by_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    decided_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    decided_at: Mapped[datetime | None] = tscol(nullable=True)
    decision_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    completed_at: Mapped[datetime | None] = tscol(nullable=True)
    completed_by_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    completion_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = tscol(default=True)

    incident: Mapped[Incident] = relationship(lazy="joined")
    requested_by: Mapped[User | None] = relationship(foreign_keys=[requested_by_id], lazy="joined")
    decided_by: Mapped[User | None] = relationship(foreign_keys=[decided_by_id], lazy="joined")


# ---------------------------------------------------------------- intelligence


class IntelProvider(Base):
    __tablename__ = "intel_providers"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_attempt_at: Mapped[datetime | None] = tscol(nullable=True)
    last_success_at: Mapped[datetime | None] = tscol(nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    indicators: Mapped[int | None] = mapped_column(Integer, nullable=True)
    source_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)


class Indicator(Base):
    __tablename__ = "indicators"
    __table_args__ = (
        UniqueConstraint("provider_id", "value", name="uq_indicators_provider_value"),
        CheckConstraint(_in("type", ("ip", "cidr")), name="type"),
        Index("ix_indicators_value", "value"),
    )

    id: Mapped[uuid.UUID] = pk()
    value: Mapped[str] = mapped_column(String(64))
    type: Mapped[str] = mapped_column(String(8))
    provider_id: Mapped[str] = mapped_column(ForeignKey("intel_providers.id", ondelete="CASCADE"), index=True)
    categories: Mapped[list[str]] = mapped_column(ARRAY(String(64)), default=list)
    first_seen: Mapped[datetime | None] = tscol(nullable=True)
    as_of: Mapped[datetime] = tscol()


class IntelLookup(Base):
    """Cache of keyed lookups (AbuseIPDB). Never holds internal addresses."""

    __tablename__ = "intel_lookups"
    __table_args__ = (UniqueConstraint("provider_id", "ip", name="uq_intel_lookups_provider_ip"),)

    id: Mapped[uuid.UUID] = pk()
    provider_id: Mapped[str] = mapped_column(String(64))
    ip: Mapped[str] = mapped_column(String(45))
    listed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    score: Mapped[float | None] = mapped_column(Float, nullable=True)
    categories: Mapped[list[str]] = mapped_column(ARRAY(String(64)), default=list)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    fetched_at: Mapped[datetime] = tscol(default=True)


# ---------------------------------------------------------------- reports


class Report(Base):
    __tablename__ = "reports"
    __table_args__ = (CheckConstraint(_in("kind", ("summary", "incident")), name="kind"),)

    id: Mapped[uuid.UUID] = pk()
    kind: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(200))
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = tscol(default=True)
    window: Mapped[str | None] = mapped_column(String(8), nullable=True)
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True
    )
    origin_filter: Mapped[str | None] = mapped_column(String(16), nullable=True)
    origins: Mapped[list[str]] = mapped_column(ARRAY(String(16)), default=list)
    content: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)

    created_by: Mapped[User | None] = relationship(lazy="joined")
