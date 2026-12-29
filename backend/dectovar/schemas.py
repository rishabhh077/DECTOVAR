"""Pydantic models for every type in docs/CONTRACT.md. Field names and types follow the contract exactly."""

from __future__ import annotations

import ipaddress
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Generic, Literal, TypeVar

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    PlainSerializer,
    WithJsonSchema,
    field_validator,
)

# ---------------------------------------------------------------- shared


def _utc(v: datetime) -> datetime:
    if v.tzinfo is None:
        raise ValueError("timestamp must include a timezone, e.g. 2026-12-29T10:00:00Z")
    return v.astimezone(UTC)


def _ser_dt(v: datetime) -> str:
    """UTC with milliseconds and Z, e.g. 2026-12-29T10:00:00.000Z."""
    return v.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


UtcDatetime = Annotated[
    datetime,
    AfterValidator(_utc),
    PlainSerializer(_ser_dt, return_type=str, when_used="json"),
    WithJsonSchema({"type": "string", "format": "date-time"}),
]


def _ip(v: str) -> str:
    try:
        return ipaddress.ip_address(v.strip()).compressed
    except ValueError as e:
        raise ValueError("not a valid IPv4 or IPv6 address") from e


IpStr = Annotated[str, AfterValidator(_ip)]


def _uuid(v: str) -> str:
    try:
        return str(uuid.UUID(v))
    except (ValueError, AttributeError, TypeError) as e:
        raise ValueError("not a valid UUID") from e


def _to_str(v: Any) -> Any:
    return str(v) if isinstance(v, uuid.UUID) else v


Id = Annotated[str, BeforeValidator(_to_str)]
UuidIn = Annotated[str, AfterValidator(_uuid)]
Port = Annotated[int, Field(ge=0, le=65535)]

Origin = Literal["live", "replay", "simulation"]
Severity = Literal["info", "low", "medium", "high", "critical"]
Role = Literal["admin", "analyst", "viewer"]
Module = Literal["ghost", "ares", "phantom", "cipher", "titan", "oracle", "levi"]
Protocol = Literal["tcp", "udp", "icmp", "other"]
ConnState = Literal["S0", "SF", "REJ", "RSTO", "RSTR", "OTH"]
Window = Literal["15m", "1h", "6h", "24h", "7d", "30d"]

SEVERITY_ORDER: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class Schema(BaseModel):
    # Every output field is listed as required in OpenAPI, so generated types have no accidental optionals.
    model_config = ConfigDict(
        from_attributes=True, populate_by_name=True, json_schema_serialization_defaults_required=True
    )


class StrictIn(BaseModel):
    """Request bodies reject unknown fields, so typos are reported instead of ignored."""

    model_config = ConfigDict(extra="forbid")


T = TypeVar("T")


class Page(Schema, Generic[T]):
    items: list[T]
    total: int
    limit: int
    offset: int


class Items(Schema, Generic[T]):
    items: list[T]


class ErrorBody(Schema):
    # optional in the contract (`x?`): not listed as required in OpenAPI
    model_config = ConfigDict(
        from_attributes=True, populate_by_name=True, json_schema_serialization_defaults_required=False
    )
    code: Literal[
        "validation_error",
        "unauthenticated",
        "forbidden",
        "not_found",
        "method_not_allowed",
        "conflict",
        "rate_limited",
        "internal",
        "not_implemented",
        "payload_too_large",
    ]
    message: str
    details: Any | None = None
    request_id: str


class ErrorResponse(Schema):
    error: ErrorBody


class User(Schema):
    id: Id
    email: str
    name: str
    role: Role
    is_demo: bool
    is_active: bool
    created_at: UtcDatetime
    last_login_at: UtcDatetime | None


class UserRef(Schema):
    id: Id
    name: str


class BySeverity(Schema):
    info: int = 0
    low: int = 0
    medium: int = 0
    high: int = 0
    critical: int = 0


class ByOrigin(Schema):
    live: int = 0
    replay: int = 0
    simulation: int = 0


class Mitre(Schema):
    tactic: str
    technique_id: str
    technique: str


# ---------------------------------------------------------------- auth


class LoginIn(StrictIn):
    email: Annotated[str, Field(min_length=3, max_length=320)]
    password: Annotated[str, Field(min_length=1, max_length=1024)]


class AuthUser(Schema):
    user: User


class TokenOut(Schema):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int


class WsTicket(Schema):
    ticket: str
    expires_in: int = 30


class MePatch(StrictIn):
    name: Annotated[str, Field(min_length=1, max_length=120)]


class ChangePasswordIn(StrictIn):
    current_password: Annotated[str, Field(min_length=1, max_length=1024)]
    new_password: Annotated[str, Field(min_length=12, max_length=128)]


# ---------------------------------------------------------------- telemetry


class FlowIn(StrictIn):
    ts: UtcDatetime
    src_ip: IpStr
    dst_ip: IpStr
    src_port: Port | None
    dst_port: Port | None
    protocol: Protocol
    service: Annotated[str, Field(max_length=32)] | None = None
    duration_ms: Annotated[float, Field(ge=0, le=86_400_000 * 7)]
    bytes_out: Annotated[int, Field(ge=0)]
    bytes_in: Annotated[int, Field(ge=0)]
    packets_out: Annotated[int, Field(ge=0)]
    packets_in: Annotated[int, Field(ge=0)]
    conn_state: ConnState


class AuthIn(StrictIn):
    ts: UtcDatetime
    src_ip: IpStr
    dst_ip: IpStr
    dst_port: Port | None
    service: Annotated[str, Field(min_length=1, max_length=32)]
    username: Annotated[str, Field(max_length=128)] | None
    outcome: Literal["success", "failure"]


class RecordingIn(StrictIn):
    id: uuid.UUID = Field(description="chosen by the importer, the same for every batch of one import")
    name: str = Field(min_length=1, max_length=120, description="the file's base name, not its path")


class IngestIn(StrictIn):
    flows: list[FlowIn] | None = None
    auth_events: list[AuthIn] | None = None
    recording: RecordingIn | None = Field(
        default=None, description="pcap or Zeek import: stored as its own replay run, never as live (v1.8)"
    )
    batch_id: uuid.UUID | None = Field(
        default=None, description="resending a batch with the same id returns the first answer; it is not stored twice"
    )


class IngestRejection(Schema):
    index: int
    kind: Literal["flow", "auth_event"]
    reason: str


class IngestResult(Schema):
    accepted: int
    rejected: list[IngestRejection]


class Flow(Schema):
    id: Id
    ts: UtcDatetime
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    protocol: Protocol
    service: str | None = None
    duration_ms: float
    bytes_out: int
    bytes_in: int
    packets_out: int
    packets_in: int
    conn_state: ConnState
    origin: Origin
    run_id: Id | None
    sensor_id: Id | None
    received_at: UtcDatetime
    anomaly_score: float | None


class AuthEvent(Schema):
    id: Id
    ts: UtcDatetime
    src_ip: str
    dst_ip: str
    dst_port: int | None
    service: str
    username: str | None
    outcome: Literal["success", "failure"]
    origin: Origin
    run_id: Id | None
    sensor_id: Id | None
    received_at: UtcDatetime


class SeriesPoint(Schema):
    ts: UtcDatetime
    flows: int
    bytes_in: int
    bytes_out: int


class ProtocolStat(Schema):
    protocol: Protocol
    flows: int
    bytes: int


class PortStat(Schema):
    port: int
    service: str | None
    flows: int


class Talker(Schema):
    ip: str
    is_internal: bool
    flows: int
    bytes: int


class ConnStateStat(Schema):
    state: ConnState
    flows: int


class NetworkStats(Schema):
    window: str
    flows: int
    bytes: int
    packets: int
    unique_sources: int
    unique_destinations: int
    series: list[SeriesPoint]
    protocols: list[ProtocolStat]
    top_ports: list[PortStat]
    top_talkers: list[Talker]
    conn_states: list[ConnStateStat]


class TopologyNode(Schema):
    id: Id
    ip: str
    label: str | None
    kind: Literal["internal", "external", "aggregate"]
    asset_id: Id | None
    flows: int
    bytes: int
    open_alerts: int
    risk_score: int


class TopologyEdge(Schema):
    id: Id
    source: str
    target: str
    flows: int
    bytes: int
    protocols: list[Protocol]
    max_severity: Severity | None


class Topology(Schema):
    nodes: list[TopologyNode]
    edges: list[TopologyEdge]
    truncated: bool


# ---------------------------------------------------------------- assets

AssetKind = Literal["server", "workstation", "network", "iot", "unknown"]


class Asset(Schema):
    id: Id
    ip: str
    hostname: str | None
    kind: AssetKind
    criticality: Literal[1, 2, 3, 4, 5]
    first_seen: UtcDatetime
    last_seen: UtcDatetime
    open_alerts: int
    risk_score: int
    origin: Origin


class AssetPatch(StrictIn):
    hostname: Annotated[str, Field(max_length=255)] | None = None
    kind: AssetKind | None = None
    criticality: Literal[1, 2, 3, 4, 5] | None = None


# ---------------------------------------------------------------- alerts

AlertStatus = Literal["open", "acknowledged", "escalated", "resolved", "false_positive"]


class Alert(Schema):
    id: Id
    rule_id: str
    module: Literal["ares", "phantom", "cipher"]
    title: str
    description: str
    severity: Severity
    risk_score: int = Field(ge=0, le=100)
    confidence: float = Field(ge=0, le=1)
    status: AlertStatus
    src_ip: str | None
    dst_ip: str | None
    dst_port: int | None
    first_seen: UtcDatetime
    last_seen: UtcDatetime
    created_at: UtcDatetime
    event_count: int
    detection_latency_ms: float
    mitre: Mitre | None
    incident_id: Id | None
    origin: Origin
    run_id: Id | None


class Observation(Schema):
    model_config = ConfigDict(
        from_attributes=True, populate_by_name=True, json_schema_serialization_defaults_required=False
    )
    key: str
    label: str
    observed: float | str
    threshold: float | str | None
    unit: str | None
    # optional (v1.4): the rule fires when observed is at least / at most the threshold; null without a threshold
    comparison: Literal["at_least", "at_most"] | None = None


class RiskFactor(Schema):
    label: str
    points: int


class FeatureAttribution(Schema):
    name: str
    value: float
    baseline_median: float
    contribution: float


class Evidence(Schema):
    # optional in the contract (`x?`): not listed as required in OpenAPI
    model_config = ConfigDict(
        from_attributes=True, populate_by_name=True, json_schema_serialization_defaults_required=False
    )
    summary: str
    observations: list[Observation]
    risk_factors: list[RiskFactor]
    features: list[FeatureAttribution] | None = None
    # distributed attacks: the sources, most active first (alert src_ip is then null)
    sources: list[str] | None = None
    sample_flow_ids: list[str]
    sample_auth_event_ids: list[str]


class Recommendation(Schema):
    id: Id
    title: str
    rationale: str
    disruptive: bool


class Note(Schema):
    id: Id
    author: UserRef
    body: str
    created_at: UtcDatetime


class AlertDetail(Alert):
    evidence: Evidence
    recommendations: list[Recommendation]
    notes: list[Note]


class AssetDetail(Asset):
    recent_alerts: list[Alert]


class AlertPatch(StrictIn):
    status: AlertStatus


class NoteIn(StrictIn):
    body: Annotated[str, Field(min_length=1, max_length=10_000)]


class EscalateIn(StrictIn):
    incident_id: UuidIn | None = None


class RuleParam(Schema):
    key: str
    label: str
    value: float
    min: float
    max: float
    unit: str | None


class Rule(Schema):
    id: Id
    module: Module
    name: str
    description: str
    enabled: bool
    severity: Severity
    params: list[RuleParam]
    mitre: Mitre | None
    allowlist: list[str]
    alerts_24h: int
    false_positives_24h: int
    updated_at: UtcDatetime | None  # null until someone changes the rule (contract v1.11)


class RulePatch(StrictIn):
    enabled: bool | None = None
    severity: Severity | None = None
    params: dict[str, float] | None = None
    allowlist: Annotated[list[str], Field(max_length=500)] | None = None

    @field_validator("allowlist")
    @classmethod
    def _cidrs(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return v
        out = []
        for c in v:
            try:
                out.append(str(ipaddress.ip_network(c.strip(), strict=False)))
            except ValueError as e:
                raise ValueError(f"not a CIDR: {c!r}") from e
        return out


# ---------------------------------------------------------------- incidents

IncidentStatus = Literal["open", "investigating", "contained", "resolved", "closed"]
ActionStatus = Literal["proposed", "approved", "rejected", "completed"]


class Incident(Schema):
    id: Id
    ref: str
    title: str
    severity: Severity
    risk_score: int
    status: IncidentStatus
    assignee: UserRef | None
    alert_count: int
    asset_count: int
    src_ips: list[str]
    created_at: UtcDatetime
    updated_at: UtcDatetime
    resolved_at: UtcDatetime | None
    created_by: Literal["correlation", "analyst"]
    origin: Origin
    run_id: Id | None


class IncidentSummary(Schema):
    text: str
    method: Literal["template"] = "template"
    generated_at: UtcDatetime


class Correlation(Schema):
    reason: str
    keys: list[str]


class TimelineEntry(Schema):
    id: Id
    ts: UtcDatetime
    kind: Literal["alert", "status", "note", "action", "assignment"]
    title: str
    detail: str | None
    actor: UserRef | None
    alert_id: Id | None
    severity: Severity | None


class ResponseAction(Schema):
    id: Id
    incident_id: Id
    incident_ref: str
    title: str
    rationale: str
    target: str | None
    disruptive: bool
    status: ActionStatus
    requested_by: UserRef | None
    decided_by: UserRef | None
    decided_at: UtcDatetime | None
    decision_note: str | None
    completed_at: UtcDatetime | None
    execution: Literal["manual"] = "manual"
    created_at: UtcDatetime
    origin: Origin  # always its incident's origin (contract v1.12)


class IncidentDetail(Incident):
    summary: IncidentSummary
    correlation: Correlation | None
    alerts: list[Alert]
    assets: list[Asset]
    timeline: list[TimelineEntry]
    actions: list[ResponseAction]


class IncidentCreate(StrictIn):
    title: Annotated[str, Field(min_length=1, max_length=200)]
    severity: Severity
    alert_ids: Annotated[list[UuidIn], Field(max_length=500)]


class IncidentPatch(StrictIn):
    status: IncidentStatus | None = None
    severity: Severity | None = None
    assignee_id: UuidIn | None = None
    title: Annotated[str, Field(min_length=1, max_length=200)] | None = None


class RelatedIncident(Schema):
    incident: Incident
    reason: str


class ActionCreate(StrictIn):
    title: Annotated[str, Field(min_length=1, max_length=200)]
    rationale: Annotated[str, Field(min_length=1, max_length=5000)]
    target: Annotated[str, Field(max_length=200)] | None = None
    disruptive: bool


class ActionDecision(StrictIn):
    decision: Literal["approve", "reject"]
    note: Annotated[str, Field(max_length=5000)] | None = None


class ActionComplete(StrictIn):
    note: Annotated[str, Field(max_length=5000)] | None = None


# ---------------------------------------------------------------- intelligence

ProviderState = Literal["ok", "stale", "unconfigured", "error", "never_synced"]


class Provider(Schema):
    model_config = ConfigDict(
        from_attributes=True, populate_by_name=True, json_schema_serialization_defaults_required=False
    )
    id: Id
    name: str
    kind: Literal["feed", "lookup"]
    state: ProviderState
    indicators: int | None
    last_success_at: UtcDatetime | None
    last_error: str | None
    stale_after_hours: int
    homepage: str
    # optional: the credit the provider asks for, and the date of the list as the provider dated it
    attribution: str | None = None
    data_as_of: UtcDatetime | None = None


class IpSource(Schema):
    provider_id: str
    provider: str
    state: ProviderState
    listed: bool | None
    score: float | None
    categories: list[str]
    detail: str | None
    as_of: UtcDatetime | None


class IpActivity(Schema):
    flows: int
    alerts: int
    first_seen: UtcDatetime | None
    last_seen: UtcDatetime | None


class IpReport(Schema):
    ip: str
    is_internal: bool
    verdict: Literal["malicious", "suspicious", "no_match", "unavailable"]
    sources: list[IpSource]
    activity: IpActivity
    related_alerts: list[Alert]
    related_incidents: list[Incident]


class Indicator(Schema):
    id: Id
    value: str
    type: Literal["ip", "cidr"]
    provider_id: str
    categories: list[str]
    first_seen: UtcDatetime | None
    as_of: UtcDatetime


class IntelMatch(Schema):
    indicator: Indicator
    ip: str
    flows: int
    last_seen: UtcDatetime
    alert_id: Id | None


# ---------------------------------------------------------------- behavioural analysis


class ModelFeature(Schema):
    name: str
    description: str


class ConfusionMatrix(Schema):
    tp: int
    fp: int
    tn: int
    fn: int


class CategoryRecall(Schema):
    category: str
    rows: int
    recall: float


class LatencySummary(Schema):
    p50: float
    p95: float
    n: int


class RuleCounts(Schema):
    rule_id: str
    tp: int
    fp: int
    fn: int


class Evaluation(Schema):
    # optional in the contract (`x?`): not listed as required in OpenAPI
    model_config = ConfigDict(
        from_attributes=True, populate_by_name=True, json_schema_serialization_defaults_required=False
    )
    dataset: str
    split: str
    rows: int
    positives: int
    precision: float
    recall: float
    f1: float
    false_positive_rate: float
    false_negative_rate: float
    roc_auc: float | None
    confusion: ConfusionMatrix
    per_category: list[CategoryRecall]
    evaluated_at: UtcDatetime
    limitations: list[str]
    latency_ms: LatencySummary | None = None
    per_rule: list[RuleCounts] | None = None


class ModelInfo(Schema):
    model_config = ConfigDict(
        from_attributes=True, populate_by_name=True, json_schema_serialization_defaults_required=False
    )
    status: Literal["ready", "not_trained"]
    name: str
    version: str
    trained_at: UtcDatetime | None
    training_rows: int | None
    dataset: str | None
    features: list[ModelFeature]
    threshold: float | None
    evaluation: Evaluation | None
    # optional: why the model is not trained, and the command that trains it (null when ready)
    reason: str | None = None
    train_command: str | None = None


class Anomaly(Schema):
    flow: Flow
    score: float
    threshold: float
    features: list[FeatureAttribution] | None
    alert_id: Id | None


class ScoreBin(Schema):
    from_: float = Field(alias="from", serialization_alias="from")
    to: float
    count: int


class ScoreDistribution(Schema):
    bins: list[ScoreBin]
    threshold: float | None


# ---------------------------------------------------------------- analytics and reports


class Posture(Schema):
    score: int = Field(ge=0, le=100)
    level: Severity
    drivers: list[str]


class ModuleState(Schema):
    module: Module
    state: Literal["operational", "degraded", "idle"]
    detail: str


class Overview(Schema):
    window: str
    posture: Posture
    open_alerts: BySeverity
    open_incidents: int
    events: int
    events_per_second: float
    mean_time_to_acknowledge_s: float | None
    alerts_previous_window: int
    alerts_window: int
    top_incidents: list[Incident]
    recent_alerts: list[Alert]
    modules: list[ModuleState]
    origins: ByOrigin


class TrendPoint(Schema):
    ts: UtcDatetime
    info: int
    low: int
    medium: int
    high: int
    critical: int


class Trends(Schema):
    series: list[TrendPoint]


class RuleDetectionStat(Schema):
    rule_id: str
    name: str
    alerts: int
    resolved: int
    false_positives: int
    false_positive_rate: float | None
    median_latency_ms: float | None


class Detections(Schema):
    rules: list[RuleDetectionStat]


class Throughput(Schema):
    events_per_second: float
    p50_latency_ms: float
    p95_latency_ms: float
    hardware: str
    measured_at: UtcDatetime


class DetectionLimitRow(Schema):
    attack: str
    rule: str
    unit: str
    value: float
    trials: int
    detected: int
    recall: float
    other_rules_on_misses: list[str]


class DetectionLimits(Schema):
    """qa/limits/results/limits.json, served as the sweep wrote it (contract v1.10)."""

    generated_at: UtcDatetime
    note: str
    seeds: list[int]
    rows: list[DetectionLimitRow]


class EvaluationSummary(Schema):
    rules: Evaluation | None
    model: Evaluation | None
    throughput: Throughput | None
    detection_limits: DetectionLimits | None


class ReportCreate(StrictIn):
    kind: Literal["summary", "incident"]
    title: Annotated[str, Field(min_length=1, max_length=200)] | None = None
    window: Window | None = None
    incident_id: UuidIn | None = None
    origin: Origin | None = None


class Report(Schema):
    id: Id
    kind: Literal["summary", "incident"]
    title: str
    created_by: UserRef
    created_at: UtcDatetime
    window: str | None
    incident_id: Id | None
    origins: list[Origin]


class ReportDetail(Report):
    content: dict[str, Any]


# ---------------------------------------------------------------- simulation and replay


class Scenario(Schema):
    id: Id
    name: str
    description: str
    kind: Literal["simulation", "replay"]
    duration_s: float
    events: int
    expected_rules: list[str]
    attack: bool
    source: str


class Run(Schema):
    id: Id
    scenario_id: str
    scenario_name: str
    kind: Literal["simulation", "replay"]
    status: Literal["running", "completed", "stopped", "failed"]
    speed: int
    progress: float
    events_emitted: int
    alerts_created: int
    started_at: UtcDatetime
    finished_at: UtcDatetime | None
    started_by: UserRef
    error: str | None


class RunCreate(StrictIn):
    scenario_id: str
    speed: Literal[1, 5, 10, 20]
    seed: Annotated[int, Field(ge=0, le=2**53)] | None = None


# ---------------------------------------------------------------- administration


class UserCreate(StrictIn):
    email: Annotated[str, Field(min_length=3, max_length=320, pattern=r"^[^@\s]+@[^@\s]+$")]
    name: Annotated[str, Field(min_length=1, max_length=120)]
    role: Role
    password: Annotated[str, Field(min_length=12, max_length=128)]


class UserPatch(StrictIn):
    role: Role | None = None
    is_active: bool | None = None
    name: Annotated[str, Field(min_length=1, max_length=120)] | None = None


class Sensor(Schema):
    id: Id
    name: str
    created_at: UtcDatetime
    last_seen_at: UtcDatetime | None
    events_24h: int
    state: Literal["online", "offline", "never_seen"]


class SensorCreated(Sensor):
    key: str = Field(description="Shown once. Send it as the X-Sensor-Key header.")


class SensorCreate(StrictIn):
    name: Annotated[str, Field(min_length=1, max_length=120)]


class AuditEntry(Schema):
    id: Id
    ts: UtcDatetime
    actor: UserRef | None
    action: str
    target_type: str | None
    target_id: str | None
    ip: str | None
    detail: dict[str, Any] | None


class Health(Schema):
    status: Literal["ok", "degraded"]
    database: bool
    version: str


class PublicConfig(Schema):
    demo_mode: bool
    version: str


# ---------------------------------------------------------------- pages (named, so generated types read well)


class FlowPage(Page[Flow]):
    pass


class AuthEventPage(Page[AuthEvent]):
    pass


class AssetPage(Page[Asset]):
    pass


class AlertPage(Page[Alert]):
    pass


class RulePage(Page[Rule]):
    pass


class IncidentPage(Page[Incident]):
    pass


class ActionPage(Page[ResponseAction]):
    pass


class ProviderPage(Page[Provider]):
    pass


class IndicatorPage(Page[Indicator]):
    pass


class IntelMatchPage(Page[IntelMatch]):
    pass


class AnomalyPage(Page[Anomaly]):
    pass


class ReportPage(Page[Report]):
    pass


class ScenarioPage(Page[Scenario]):
    pass


class RunPage(Page[Run]):
    pass


class UserPage(Page[User]):
    pass


class SensorPage(Page[Sensor]):
    pass


class AuditPage(Page[AuditEntry]):
    pass


class UserRefList(Items[UserRef]):
    pass


class RelatedIncidents(Items[RelatedIncident]):
    pass


# ---------------------------------------------------------------- WebSocket messages (published in OpenAPI components)


class WsHelloData(Schema):
    user: User
    server_version: str


class WsFlowsData(Schema):
    flows: list[Flow]
    dropped: int


class WsStatsData(Schema):
    events_per_second: float
    bytes_per_second: float
    open_alerts: BySeverity
    open_incidents: int
    origins: ByOrigin


class _Env(Schema):
    seq: int
    ts: UtcDatetime


class WsHello(_Env):
    type: Literal["hello"]
    data: WsHelloData


class WsFlows(_Env):
    type: Literal["flows"]
    data: WsFlowsData


class WsStats(_Env):
    type: Literal["stats"]
    data: WsStatsData


class WsAlert(_Env):
    type: Literal["alert.created", "alert.updated"]
    data: Alert


class WsIncident(_Env):
    type: Literal["incident.created", "incident.updated"]
    data: Incident


class WsAction(_Env):
    type: Literal["action.updated"]
    data: ResponseAction


class WsRun(_Env):
    type: Literal["run.updated"]
    data: Run


class WsPing(_Env):
    type: Literal["ping"]
    data: dict[str, Any]


class WsServerMessage(BaseModel):
    """Union of every message the server sends on /api/v1/ws (documentation only)."""

    message: Annotated[
        WsHello | WsFlows | WsStats | WsAlert | WsIncident | WsAction | WsRun | WsPing, Field(discriminator="type")
    ]


def now() -> datetime:
    return datetime.now(UTC)
