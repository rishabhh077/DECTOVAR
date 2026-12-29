"""Reports: a snapshot built at creation, stored as JSON, rendered to PDF, CSV or JSON on download.

Every report states the origins of the data it contains, and says so plainly when any of it is simulated or
replayed. CSV cells are escaped against formula injection.
"""

from __future__ import annotations

import csv
import io
import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any
from xml.sax.saxutils import escape

from fastapi.responses import Response
from sqlalchemy import any_, func, literal, select, union_all
from sqlalchemy.ext.asyncio import AsyncSession

from dectovar import __version__, models
from dectovar.api.common import window_start
from dectovar.core import audit
from dectovar.core.errors import not_found, validation
from dectovar.core.paging import paginate
from dectovar.schemas import Alert, Report, ReportCreate, ReportDetail, ReportPage, UserRef

AVAILABLE = True
DEFAULT_WINDOW = "24h"
ORIGIN_NOTE = {
    "live": "live sensor data",
    "replay": "replayed recordings",
    "simulation": "simulated scenarios (synthetic traffic, not observed on a network)",
}
SEV = ("critical", "high", "medium", "low", "info")


def _iso(dt: datetime | None) -> str | None:
    return dt.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z") if dt else None


def origin_statement(origins: list[str]) -> str:
    if not origins:
        return "This report contains no events."
    parts = [ORIGIN_NOTE[o] for o in origins]
    s = "Data in this report: " + "; ".join(parts) + "."
    if any(o != "live" for o in origins):
        s += " Figures from simulated or replayed data do not describe real activity on your network."
    return s


# ---------------------------------------------------------------------- content


def _o(stmt: Any, col: Any, origin: str | None) -> Any:
    return stmt.where(col == origin) if origin else stmt


async def _summary_content(db: AsyncSession, window: str, origin: str | None) -> tuple[dict[str, Any], list[str]]:
    from dectovar.oracle.analytics import detections
    from dectovar.titan.views import counts, incident_out

    A, F, Au, Inc = models.Alert, models.Flow, models.AuthEvent, models.Incident
    start = window_start(window)
    u = union_all(
        _o(select(F.origin.label("o")).where(F.ts >= start), F.origin, origin),
        _o(select(Au.origin.label("o")).where(Au.ts >= start), Au.origin, origin),
        _o(select(A.origin.label("o")).where(A.created_at >= start), A.origin, origin),
    ).subquery()
    by_origin = dict((await db.execute(select(u.c.o, func.count()).group_by(u.c.o))).all())
    flows = (
        await db.execute(_o(select(func.count()).select_from(F).where(F.ts >= start), F.origin, origin))
    ).scalar_one()
    auths = (
        await db.execute(_o(select(func.count()).select_from(Au).where(Au.ts >= start), Au.origin, origin))
    ).scalar_one()
    sev = dict(
        (
            await db.execute(
                _o(select(A.severity, func.count()).where(A.created_at >= start), A.origin, origin).group_by(A.severity)
            )
        ).all()
    )
    status = dict(
        (
            await db.execute(
                _o(select(A.status, func.count()).where(A.created_at >= start), A.origin, origin).group_by(A.status)
            )
        ).all()
    )
    notable = (
        (
            await db.execute(
                _o(select(A).where(A.created_at >= start, A.severity.in_(("critical", "high"))), A.origin, origin)
                .order_by(A.risk_score.desc(), A.created_at.desc())
                .limit(50)
            )
        )
        .scalars()
        .all()
    )
    incs = (
        (
            await db.execute(
                _o(select(Inc).where(Inc.updated_at >= start), Inc.origin, origin)
                .order_by(Inc.risk_score.desc(), Inc.created_at.desc())
                .limit(25)
            )
        )
        .scalars()
        .all()
    )
    notable_total = (
        await db.execute(
            _o(
                select(func.count()).select_from(A).where(A.created_at >= start, A.severity.in_(("critical", "high"))),
                A.origin,
                origin,
            )
        )
    ).scalar_one()
    inc_rows = (
        await db.execute(
            _o(select(Inc.origin, func.count()).where(Inc.updated_at >= start), Inc.origin, origin).group_by(Inc.origin)
        )
    ).all()
    incidents_total = sum(int(c) for _, c in inc_rows)
    # D10: the origins of everything the report shows: events, alerts and incidents
    present = {o for o, c in by_origin.items() if c} | {o for o, c in inc_rows if c}
    origins = [o for o in ("live", "replay", "simulation") if o in present]
    n = await counts(db, [i.id for i in incs])
    det = await detections(db, window, origin)
    content = {
        "kind": "summary",
        "window": window,
        "window_start": _iso(start),
        "origin_filter": origin,
        "origins": origins,
        "origin_statement": origin_statement(origins),
        "events": {
            "flows": int(flows),
            "auth_events": int(auths),
            "by_origin": {k: int(v) for k, v in by_origin.items()},
        },
        "alerts": {
            "total": int(sum(sev.values())),
            "by_severity": {s: int(sev.get(s, 0)) for s in SEV},
            "by_status": {k: int(v) for k, v in status.items()},
        },
        "incidents": [incident_out(i, n[i.id]).model_dump(mode="json") for i in incs],
        "incidents_total": int(incidents_total),
        "notable_alerts": [Alert.model_validate(a).model_dump(mode="json") for a in notable],
        "notable_alerts_total": int(notable_total),
        "detections": [r.model_dump(mode="json") for r in det.rules if r.alerts],
    }
    return content, origins


async def _incident_content(db: AsyncSession, incident_id: uuid.UUID) -> tuple[dict[str, Any], list[str], Any]:
    from dectovar.titan.incidents import get_incident_detail

    d = await get_incident_detail(db, incident_id)
    origins = [d.origin]
    content = {
        "kind": "incident",
        "origins": origins,
        "origin_statement": origin_statement(origins),
        "incident": d.model_dump(mode="json"),
    }
    return content, origins, d


# ---------------------------------------------------------------------- API


def _out(r: models.Report) -> Report:
    return Report(
        id=str(r.id),
        kind=r.kind,
        title=r.title,  # type: ignore[arg-type]
        created_by=UserRef(id=str(r.created_by.id), name=r.created_by.name)
        if r.created_by
        else UserRef(id=str(uuid.UUID(int=0)), name="(deleted user)"),
        created_at=r.created_at,
        window=r.window,
        incident_id=str(r.incident_id) if r.incident_id else None,
        origins=list(r.origins or []),  # type: ignore[arg-type]
    )


async def list_reports(session: AsyncSession, *, origin: str | None, limit: int, offset: int) -> ReportPage:
    R = models.Report
    stmt = select(R)
    if origin:
        stmt = stmt.where(literal(origin) == any_(R.origins))
    stmt = stmt.order_by(R.created_at.desc(), R.id.desc())
    rows, total = await paginate(session, stmt, limit, offset)
    return ReportPage(items=[_out(r) for r in rows], total=total, limit=limit, offset=offset)


async def create_report(session: AsyncSession, user: models.User, body: ReportCreate) -> Report:
    if body.kind == "incident":
        if body.incident_id is None:
            raise validation(
                "an incident report needs incident_id",
                [{"loc": ["body", "incident_id"], "msg": "required for kind=incident"}],
            )
        if body.window is not None or body.origin is not None:
            raise validation(
                "window and origin apply to summary reports only",
                [{"loc": ["body", "window" if body.window else "origin"], "msg": "not for incidents"}],
            )
        content, origins, d = await _incident_content(session, body.incident_id)
        title = body.title or f"Incident report {d.ref}: {d.title}"
        window = None
    else:
        if body.incident_id is not None:
            raise validation(
                "a summary report takes no incident_id",
                [{"loc": ["body", "incident_id"], "msg": "only for kind=incident"}],
            )
        window = body.window or DEFAULT_WINDOW
        content, origins = await _summary_content(session, window, body.origin)
        scope = f"{body.origin} data" if body.origin else "all origins"
        title = body.title or f"Security summary, last {window} ({scope})"
    content["title"] = title
    content["generated_at"] = _iso(datetime.now(UTC))
    content["generated_by"] = user.name
    content["server_version"] = __version__
    r = models.Report(
        kind=body.kind,
        title=title[:200],
        created_by_id=user.id,
        window=window,
        incident_id=body.incident_id,
        origin_filter=body.origin,
        origins=origins,
        content=content,
    )
    session.add(r)
    await session.flush()
    audit.record(session, "report.create", actor=user, target_type="report", target_id=r.id, detail={"kind": body.kind})
    await session.commit()
    await session.refresh(r, ["created_by"])
    return _out(r)


async def _get(session: AsyncSession, report_id: uuid.UUID) -> models.Report:
    r = await session.get(models.Report, report_id)
    if r is None:
        raise not_found("report")
    return r


async def get_report(session: AsyncSession, report_id: uuid.UUID) -> ReportDetail:
    r = await _get(session, report_id)
    return ReportDetail(**_out(r).model_dump(), content=r.content)


def _filename(r: models.Report, ext: str) -> str:
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", r.title).strip("-")[:80] or "report"
    return f"dectovar-{base}-{r.created_at.strftime('%Y%m%d-%H%M%S')}.{ext}"


async def download(session: AsyncSession, report_id: uuid.UUID, fmt: str) -> Response:
    r = await _get(session, report_id)
    if fmt == "json":
        body = json.dumps({"report": _out(r).model_dump(mode="json"), "content": r.content}, indent=2).encode()
        media = "application/json"
    elif fmt == "csv":
        body = render_csv(r.content).encode("utf-8-sig")
        media = "text/csv; charset=utf-8"
    else:
        body = render_pdf(r.content)
        media = "application/pdf"
    return Response(
        body,
        media_type=media,
        headers={
            "Content-Disposition": f'attachment; filename="{_filename(r, fmt)}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


# ---------------------------------------------------------------------- CSV

_FORMULA = ("=", "+", "-", "@", "\t", "\r", "\n", "|", "%")


def safe_cell(v: Any) -> str:
    """Spreadsheet-safe text: a cell that a spreadsheet could read as a formula gets a leading apostrophe."""
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    s = str(v) if not isinstance(v, (dict, list)) else json.dumps(v, separators=(",", ":"))
    if s and (s[0] in _FORMULA or s.lstrip()[:1] in _FORMULA):
        s = "'" + s
    return s


def _alert_rows(alerts: list[dict[str, Any]]) -> list[list[Any]]:
    return [
        [
            a["id"],
            a["created_at"],
            a["rule_id"],
            a["title"],
            a["severity"],
            a["risk_score"],
            a["status"],
            a["src_ip"],
            a["dst_ip"],
            a["dst_port"],
            a["event_count"],
            a["origin"],
            a.get("incident_id"),
        ]
        for a in alerts
    ]


ALERT_HEADER = [
    "alert_id",
    "created_at",
    "rule_id",
    "title",
    "severity",
    "risk_score",
    "status",
    "src_ip",
    "dst_ip",
    "dst_port",
    "event_count",
    "origin",
    "incident_id",
]


def render_csv(c: dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")

    def row(*cells: Any) -> None:
        w.writerow([safe_cell(x) for x in cells])

    row("report", c.get("title"))
    row("generated_at", c.get("generated_at"))
    row("origins", ";".join(c.get("origins") or []) or "none")
    row("note", c.get("origin_statement"))
    row()
    if c["kind"] == "summary":
        row("window", c["window"], "from", c["window_start"])
        row("flows", c["events"]["flows"], "auth_events", c["events"]["auth_events"])
        for s, n in c["alerts"]["by_severity"].items():
            row(f"alerts_{s}", n)
        row()
        row("section", "notable_alerts", "shown", len(c["notable_alerts"]), "of", c.get("notable_alerts_total", 0))
        row(*ALERT_HEADER)
        for r in _alert_rows(c["notable_alerts"]):
            row(*r)
        row()
        row("section", "incidents", "shown", len(c["incidents"]), "of", c.get("incidents_total", 0))
        row("incident_id", "ref", "title", "severity", "status", "risk_score", "alert_count", "src_ips", "origin")
        for i in c["incidents"]:
            row(
                i["id"],
                i["ref"],
                i["title"],
                i["severity"],
                i["status"],
                i["risk_score"],
                i["alert_count"],
                " ".join(i["src_ips"]),
                i["origin"],
            )
    else:
        inc = c["incident"]
        row("incident", inc["ref"], inc["title"])
        row("severity", inc["severity"], "status", inc["status"], "risk_score", inc["risk_score"])
        row("summary", inc["summary"]["text"])
        row()
        row("section", "alerts")
        row(*ALERT_HEADER)
        for r in _alert_rows(inc["alerts"]):
            row(*r)
        row()
        row("section", "timeline")
        row("ts", "kind", "title", "detail", "actor")
        for e in inc["timeline"]:
            row(e["ts"], e["kind"], e["title"], e["detail"], (e.get("actor") or {}).get("name"))
        row()
        row("section", "actions")
        row("title", "status", "disruptive", "requested_by", "decided_by", "completed_at", "rationale", "origin")
        for a in inc["actions"]:
            row(
                a["title"],
                a["status"],
                a["disruptive"],
                (a.get("requested_by") or {}).get("name"),
                (a.get("decided_by") or {}).get("name"),
                a["completed_at"],
                a["rationale"],
                a.get("origin") or inc.get("origin"),  # snapshots before v1.12 have it on the incident only
            )
    return buf.getvalue()


# ---------------------------------------------------------------------- PDF


def shown(items: list[Any], total: int | None) -> str:
    """' (50 of 210, highest risk first)' when a list was cut short, else ''."""
    if total is None or total <= len(items):
        return ""
    return f" ({len(items)} of {total}, highest risk first)"


def when(ts: str | None) -> str:
    """ISO timestamp → '2026-12-29 13:34:47 UTC' for print."""
    if not ts:
        return ""
    return ts[:19].replace("T", " ") + " UTC"


def render_pdf(c: dict[str, Any]) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    styles = getSampleStyleSheet()
    small = styles["BodyText"].clone("small", fontSize=8, leading=10)

    def p(text: Any, style: Any = None) -> Paragraph:
        return Paragraph(escape(str(text if text is not None else "")), style or styles["BodyText"])

    def table(header: list[str], rows: list[list[Any]], widths: list[float] | None = None) -> Table:
        data = [[p(h, small) for h in header]] + [[p(x, small) for x in r] for r in rows]
        t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8eaee")),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#b8bcc4")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        return t

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=str(c.get("title", "DECTOVAR report")),
        author="DECTOVAR",
    )
    story: list[Any] = [
        p(c.get("title"), styles["Title"]),
        p(
            f"Generated {when(c.get('generated_at'))} by {c.get('generated_by')}, DECTOVAR {c.get('server_version')}",
            small,
        ),
        Spacer(1, 4 * mm),
    ]
    origins = c.get("origins") or []
    banner = Table([[p(c.get("origin_statement"))]], colWidths=[178 * mm])
    banner.setStyle(
        TableStyle(
            [
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, -1),
                    colors.HexColor("#fff4d6") if any(o != "live" for o in origins) else colors.HexColor("#eef3f8"),
                ),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#9a8a5a")),
            ]
        )
    )
    story += [banner, Spacer(1, 5 * mm)]
    alert_cols = [27 * mm, 50 * mm, 16 * mm, 10 * mm, 21 * mm, 27 * mm, 27 * mm]

    def alert_table(alerts: list[dict[str, Any]]) -> Table:
        return table(
            ["Created", "Title", "Severity", "Risk", "Status", "Source", "Target"],
            [
                [
                    when(a["created_at"]),
                    a["title"],
                    a["severity"],
                    a["risk_score"],
                    a["status"],
                    a["src_ip"] or "multiple",
                    a["dst_ip"],
                ]
                for a in alerts
            ],
            alert_cols,
        )

    if c["kind"] == "summary":
        story.append(
            p(
                f"Window: last {c['window']} (from {when(c['window_start'])})"
                + (f", origin filter: {c['origin_filter']}" if c.get("origin_filter") else "")
            )
        )
        story.append(Spacer(1, 2 * mm))
        ev, al = c["events"], c["alerts"]
        story.append(
            table(
                ["Flows", "Auth events", "Alerts", "Critical", "High", "Medium", "Low"],
                [
                    [
                        ev["flows"],
                        ev["auth_events"],
                        al["total"],
                        al["by_severity"]["critical"],
                        al["by_severity"]["high"],
                        al["by_severity"]["medium"],
                        al["by_severity"]["low"],
                    ]
                ],
            )
        )
        h2 = styles["Heading2"]
        story += [Spacer(1, 5 * mm), p("Incidents" + shown(c["incidents"], c.get("incidents_total")), h2)]
        story.append(
            table(
                ["Ref", "Title", "Severity", "Status", "Alerts", "Origin"],
                [
                    [i["ref"], i["title"], i["severity"], i["status"], i["alert_count"], i["origin"]]
                    for i in c["incidents"]
                ]
                or [["-", "No incidents in this window", "", "", "", ""]],
                [18 * mm, 80 * mm, 18 * mm, 22 * mm, 14 * mm, 26 * mm],
            )
        )
        story += [
            Spacer(1, 5 * mm),
            p("High and critical alerts" + shown(c["notable_alerts"], c.get("notable_alerts_total")), h2),
        ]
        story.append(alert_table(c["notable_alerts"]) if c["notable_alerts"] else p("None in this window."))
        if c["detections"]:
            story += [Spacer(1, 5 * mm), p("Detections by rule", styles["Heading2"])]
            story.append(
                table(
                    ["Rule", "Alerts", "Resolved", "False positives"],
                    [[d["name"], d["alerts"], d["resolved"], d["false_positives"]] for d in c["detections"]],
                )
            )
    else:
        inc = c["incident"]
        story.append(
            p(
                f"{inc['ref']} · severity {inc['severity']} · status {inc['status']} · risk "
                f"{inc['risk_score']} · {inc['alert_count']} alerts · created by {inc['created_by']}"
            )
        )
        story += [Spacer(1, 3 * mm), p("Summary", styles["Heading2"]), p(inc["summary"]["text"])]
        story += [Spacer(1, 4 * mm), p("Alerts", styles["Heading2"]), alert_table(inc["alerts"])]
        story += [Spacer(1, 4 * mm), p("Timeline", styles["Heading2"])]
        story.append(
            table(
                ["Time", "Kind", "Entry", "By"],
                [
                    [
                        when(e["ts"]),
                        e["kind"],
                        e["title"] + (f": {e['detail']}" if e.get("detail") else ""),
                        (e.get("actor") or {}).get("name", ""),
                    ]
                    for e in inc["timeline"]
                ],
                [27 * mm, 16 * mm, 111 * mm, 24 * mm],
            )
        )
        story += [
            Spacer(1, 4 * mm),
            p("Response actions", styles["Heading2"]),
            p("DECTOVAR executes no action. These are decisions and records of work people did.", small),
        ]
        story.append(
            table(
                ["Action", "Status", "Disruptive", "Requested by", "Decided by", "Origin"],
                [
                    [
                        a["title"],
                        a["status"],
                        "yes" if a["disruptive"] else "no",
                        (a.get("requested_by") or {}).get("name", ""),
                        (a.get("decided_by") or {}).get("name", ""),
                        a.get("origin") or inc.get("origin", ""),
                    ]
                    for a in inc["actions"]
                ]
                or [["None", "", "", "", "", ""]],
            )
        )
    doc.build(story)
    return buf.getvalue()
