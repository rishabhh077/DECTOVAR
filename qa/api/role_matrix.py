"""Who may call what, from docs/CONTRACT.md v1.1 (Authentication, "Roles" and the route tables).

Access levels:
  public          no session needed
  sensor          `X-Sensor-Key` only; a user session is not enough
  any             any signed-in role (viewer, analyst, admin, demo)
  analyst         analyst or admin (the demo user is an analyst)
  admin           admin only
  owner_or_admin  analyst who started the object, or an admin (runs)
Object-level rules that a role alone cannot express are in `OBJECT_RULES` and tested separately.
"""

from __future__ import annotations

from typing import Literal

Access = Literal["public", "sensor", "any", "analyst", "admin", "owner_or_admin"]
Role = Literal["anonymous", "viewer", "analyst", "admin", "demo", "deactivated"]

ROUTES: list[tuple[str, str, Access]] = [
    # auth
    ("POST", "/auth/login", "public"),
    ("POST", "/auth/demo", "public"),
    ("POST", "/auth/refresh", "public"),     # needs a refresh cookie, not an access session
    ("POST", "/auth/logout", "public"),
    ("POST", "/auth/token", "public"),
    ("POST", "/auth/ws-ticket", "any"),
    ("GET", "/auth/me", "any"),
    ("PATCH", "/auth/me", "any"),            # demo: 403
    ("POST", "/auth/change-password", "any"),  # demo: 403
    # telemetry
    ("POST", "/ingest", "sensor"),
    ("GET", "/flows", "any"),
    ("GET", "/flows/{id}", "any"),
    ("GET", "/auth-events", "any"),
    ("GET", "/network/stats", "any"),
    ("GET", "/network/topology", "any"),
    # assets
    ("GET", "/assets", "any"),
    ("GET", "/assets/{id}", "any"),
    ("PATCH", "/assets/{id}", "analyst"),
    # alerts and rules
    ("GET", "/alerts", "any"),
    ("GET", "/alerts/{id}", "any"),
    ("PATCH", "/alerts/{id}", "analyst"),
    ("POST", "/alerts/{id}/notes", "analyst"),
    ("POST", "/alerts/{id}/escalate", "analyst"),
    ("GET", "/rules", "any"),
    ("PATCH", "/rules/{id}", "admin"),
    # incidents and response
    ("GET", "/incidents", "any"),
    ("POST", "/incidents", "analyst"),
    ("GET", "/incidents/{id}", "any"),
    ("PATCH", "/incidents/{id}", "analyst"),
    ("POST", "/incidents/{id}/notes", "analyst"),
    ("GET", "/incidents/{id}/related", "any"),
    ("POST", "/incidents/{id}/actions", "analyst"),
    ("GET", "/actions", "any"),
    ("POST", "/actions/{id}/decision", "admin"),
    ("POST", "/actions/{id}/complete", "analyst"),
    ("GET", "/users/assignable", "analyst"),
    # intel
    ("GET", "/intel/providers", "any"),
    ("POST", "/intel/providers/{id}/sync", "admin"),
    ("GET", "/intel/ip/{ip}", "any"),
    ("GET", "/intel/indicators", "any"),
    ("GET", "/intel/matches", "any"),
    # analysis
    ("GET", "/analysis/model", "any"),
    ("GET", "/analysis/anomalies", "any"),
    ("GET", "/analysis/score-distribution", "any"),
    # analytics and reports
    ("GET", "/overview", "any"),
    ("GET", "/analytics/trends", "any"),
    ("GET", "/analytics/detections", "any"),
    ("GET", "/analytics/evaluation", "any"),
    ("GET", "/reports", "any"),
    ("POST", "/reports", "analyst"),
    ("GET", "/reports/{id}", "any"),
    ("GET", "/reports/{id}/download", "any"),
    # simulation
    ("GET", "/scenarios", "any"),
    ("GET", "/runs", "any"),
    ("POST", "/runs", "analyst"),
    ("GET", "/runs/{id}", "any"),
    ("POST", "/runs/{id}/stop", "owner_or_admin"),
    ("DELETE", "/runs/{id}", "owner_or_admin"),
    # administration
    ("GET", "/users", "admin"),
    ("POST", "/users", "admin"),
    ("PATCH", "/users/{id}", "admin"),
    ("GET", "/sensors", "admin"),
    ("POST", "/sensors", "admin"),
    ("DELETE", "/sensors/{id}", "admin"),
    ("GET", "/audit", "admin"),
    ("GET", "/health", "public"),
    ("GET", "/config", "public"),
]

OBJECT_RULES: list[str] = [
    "demo user: PATCH /auth/me and POST /auth/change-password are 403",
    "disruptive action: the requester cannot approve it (403), even as admin",
    "runs: an analyst who did not start the run gets 403 on stop and delete; admin may",
    "PATCH /users/{id}: 409 if it would leave no active admin",
    "deactivated user, logged-out session, changed password (other sessions), role change: 401 at once",
    "/ingest: a user cookie or Bearer token without X-Sensor-Key is 401; origin is always live",
]

RANK = {"viewer": 1, "analyst": 2, "demo": 2, "admin": 3}


def expected(access: Access, role: Role) -> Literal["allow", 401, 403]:
    """Expected authorisation outcome. `allow` means anything except 401/403."""
    if access == "public":
        return "allow"
    if role in ("anonymous", "deactivated"):
        return 401
    if access == "sensor":
        return 401
    need = {"any": 1, "analyst": 2, "owner_or_admin": 2, "admin": 3}[access]
    return "allow" if RANK[role] >= need else 403
