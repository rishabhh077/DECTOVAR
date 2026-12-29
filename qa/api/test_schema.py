"""The generated OpenAPI agrees with docs/CONTRACT.md: routes, interfaces, error body."""

from __future__ import annotations

import re
from typing import Any

from api.contract_types import interfaces
from api.role_matrix import ROUTES

# Interfaces that are TypeScript-only helpers, not API bodies.
NOT_A_BODY = {"Envelope"}


def test_every_contract_route_is_in_openapi(spec: dict[str, Any]) -> None:
    def norm(p: str) -> str:
        return re.sub(r"\{[^}]+\}", "{}", p)

    ops = {(m.upper(), norm(p.removeprefix("/api/v1"))) for p, o in spec["paths"].items() for m in o}
    ours = {(m, norm(p)) for m, p, _ in ROUTES}
    missing = sorted(ours - ops)
    extra = sorted(ops - ours - {("GET", "/openapi.json")})
    assert not missing, missing
    assert not extra, extra


def _request_schemas(spec: dict[str, Any]) -> set[str]:
    names = set()
    for ops in spec["paths"].values():
        for op in ops.values():
            for media in op.get("requestBody", {}).get("content", {}).values():
                ref = media.get("schema", {}).get("$ref", "")
                names.add(ref.rsplit("/", 1)[-1])
    return names


def test_interfaces_match_components(spec: dict[str, Any]) -> None:
    """Field sets must be equal. Optional-vs-required is enforced for request bodies only: a response
    schema that always sends a field is stricter than the contract, and live responses are validated."""
    comps = spec["components"]["schemas"]
    inputs = _request_schemas(spec)
    problems = []
    for name, fields in interfaces().items():
        if name in NOT_A_BODY:
            continue
        s = comps.get(name)
        if s is None:
            problems.append(f"{name}: no component")
            continue
        props, req = set(s.get("properties", {})), set(s.get("required", []))
        if set(fields) != props:
            problems.append(f"{name}: missing {sorted(set(fields) - props)}, extra {sorted(props - set(fields))}")
        optional_in_contract = {k for k, opt in fields.items() if opt}
        if name in inputs and (wrongly := sorted(req & optional_in_contract)):
            problems.append(f"{name}: optional in contract but required in OpenAPI: {wrongly}")
    assert not problems, "\n".join(problems)


def test_error_body_matches_contract(spec: dict[str, Any]) -> None:
    """Contract: { error: { code, message, details?: unknown, request_id } } (D4)."""
    s = spec["components"]["schemas"]["ErrorBody"]
    assert set(s["properties"]) == {"code", "message", "details", "request_id"}
    assert set(s.get("required", [])) == {"code", "message", "request_id"}
