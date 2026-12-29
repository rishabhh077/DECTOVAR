"""Static checks on the role matrix. The live matrix test (every route by every role) is in
test_roles_live.py and runs once the API is up on 127.0.0.1:8001."""

from __future__ import annotations

import re
from pathlib import Path

from api.role_matrix import ROUTES, expected

CONTRACT = Path(__file__).resolve().parents[2] / "docs" / "CONTRACT.md"
# table rows: | GET / POST | `/path` |   and inline: `GET /path`
ROUTE = re.compile(r"(GET|POST|PATCH|DELETE)(?: / (GET|POST|PATCH|DELETE))?\s*(?:\|\s*`|\s)(/[a-z0-9_\-/{}]+)")


def contract_routes() -> set[tuple[str, str]]:
    text = CONTRACT.read_text()
    found: set[tuple[str, str]] = set()
    for m in ROUTE.finditer(text):
        path = m.group(3).rstrip("/")
        if path.startswith("/api/") or path == "/":
            continue
        for meth in filter(None, (m.group(1), m.group(2))):
            found.add((meth, path))
    return found


def test_matrix_covers_every_contract_route() -> None:
    ours = {(m, p) for m, p, _ in ROUTES}
    missing = contract_routes() - ours
    assert not missing, f"routes in CONTRACT.md without a role: {sorted(missing)}"


def test_matrix_has_no_unknown_routes() -> None:
    extra = {(m, p) for m, p, _ in ROUTES} - contract_routes()
    assert not extra, f"routes in the matrix that the contract does not name: {sorted(extra)}"


def test_no_duplicates() -> None:
    keys = [(m, p) for m, p, _ in ROUTES]
    assert len(keys) == len(set(keys))


def test_expected_examples() -> None:
    assert expected("admin", "analyst") == 403
    assert expected("admin", "anonymous") == 401
    assert expected("any", "viewer") == "allow"
    assert expected("analyst", "viewer") == 403
    assert expected("analyst", "demo") == "allow"
    assert expected("sensor", "admin") == 401
    assert expected("any", "deactivated") == 401
    assert expected("public", "anonymous") == "allow"
