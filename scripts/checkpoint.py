#!/usr/bin/env python3
"""Integration checkpoint: the ten-step user journey, over the real API.

Written from docs/CONTRACT.md. Standard library only. Needs a running API with DEMO_MODE=true.
It starts one simulation run and deletes that run afterwards unless --keep is given.

    python3 scripts/checkpoint.py [--base http://127.0.0.1:8000] [--scenario multi_stage] [--keep]

Pass --base http://127.0.0.1:3000 to check the same journey through the web app's proxy.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Any


class Failed(Exception):
    pass


class Api:
    def __init__(self, base: str) -> None:
        self.root = base.rstrip("/") + "/api/v1"
        # Outside ENV=development the cookies are Secure. Browsers such as Chrome still send them to this machine over
        # plain http; do the same here, and only for this machine.
        local = urllib.parse.urlsplit(self.root).hostname in ("localhost", "127.0.0.1", "::1")
        policy = DefaultCookiePolicy(secure_protocols=("https", "wss", "http") if local else ("https", "wss"))
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar(policy)))

    def raw(self, method: str, path: str, body: Any = None) -> tuple[int, bytes, str]:
        headers = {"X-Requested-With": "dectovar", "Accept": "*/*"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.root + path, data=data, method=method, headers=headers)
        try:
            with self.opener.open(request, timeout=10) as response:
                return response.status, response.read(), response.headers.get("Content-Type", "")
        except urllib.error.HTTPError as error:
            return error.code, error.read(), error.headers.get("Content-Type", "")
        except (urllib.error.URLError, TimeoutError) as error:
            raise Failed(f"{method} {path}: no response ({error})") from error

    def call(self, method: str, path: str, body: Any = None) -> Any:
        status, content, _ = self.raw(method, path, body)
        if status >= 400:
            raise Failed(f"{method} {path}: HTTP {status} {content[:300].decode(errors='replace')}")
        return json.loads(content) if content else None


def need(condition: Any, message: str) -> None:
    if not condition:
        raise Failed(message)


def wait_for(check: Callable[[], Any], what: str, timeout: float) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(0.25)
    raise Failed(f"timed out after {timeout:.0f}s waiting for {what}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", default="http://127.0.0.1:8000")
    parser.add_argument("--scenario", default="multi_stage")
    parser.add_argument("--timeout", type=float, default=50, help="seconds to wait for the run")
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()

    api = Api(args.base)
    run: dict[str, Any] | None = None
    step = "1 application is up"

    def done(note: str = "") -> None:
        print(f"PASS  {step}" + (f"  ({note})" if note else ""), flush=True)

    code = 0
    try:
        health = api.call("GET", "/health")
        need(health["status"] == "ok" and health["database"] is True, f"unhealthy: {health}")
        done(f"version {health['version']}")

        step = "2 sign in"
        need(api.raw("GET", "/overview")[0] == 401, "/overview is readable without signing in")
        user = api.call("POST", "/auth/demo")["user"]
        need(user["is_demo"] and user["role"] == "analyst", f"unexpected demo user: {user}")
        done(user["role"])

        step = "3 dashboard data"
        overview = api.call("GET", "/overview?window=1h")
        need({m["module"] for m in overview["modules"]} >= {"ghost", "ares", "phantom", "cipher", "titan"}, "modules missing")
        done(f"{overview['events']} events in window")

        step = "4 run a labelled simulation"
        scenario = next((s for s in api.call("GET", "/scenarios")["items"] if s["id"] == args.scenario), None)
        need(scenario, f"scenario {args.scenario} not offered")
        run = api.call("POST", "/runs", {"scenario_id": args.scenario, "speed": 20, "seed": 7})
        run_id = run["id"]

        def finished() -> Any:
            state = api.call("GET", f"/runs/{run_id}")
            need(state["status"] not in ("failed", "stopped"), f"run {state['status']}: {state['error']}")
            return state if state["status"] == "completed" else None

        result = wait_for(finished, "the run to complete", args.timeout)
        need(result["events_emitted"] > 0, "the run emitted no events")
        done(f"{result['events_emitted']} events")

        step = "5 detection results"
        alerts = api.call("GET", f"/alerts?run_id={run_id}&window=24h&sort=risk_score&order=desc&limit=200")["items"]
        need(alerts, "no alerts for the run")
        need(all(a["origin"] == "simulation" for a in alerts), "an alert lost its simulation label")
        missing = set(scenario["expected_rules"]) - {a["rule_id"] for a in alerts}
        need(not missing, f"expected rules did not fire: {sorted(missing)}")
        done(f"{len(alerts)} alerts, {len({a['rule_id'] for a in alerts})} rules")

        step = "6 open an alert"
        alert = api.call("GET", f"/alerts/{alerts[0]['id']}")
        done(alert["title"])

        step = "7 supporting evidence"
        evidence = alert["evidence"]
        need(evidence["observations"], "no observed values")
        samples = [f"/flows/{i}" for i in evidence["sample_flow_ids"][:3]]
        need(samples or evidence["sample_auth_event_ids"], "no sample events")
        for path in samples:
            need(api.call("GET", path)["run_id"] == run_id, f"{path} belongs to another run")
        done(f"{len(evidence['observations'])} observations")

        step = "8 severity and recommendations"
        points = min(100, sum(f["points"] for f in evidence["risk_factors"]))
        need(abs(points - alert["risk_score"]) <= 1, f"risk factors give {points}, score is {alert['risk_score']}")
        need(alert["recommendations"], "no recommendations")
        done(f"{alert['severity']}, risk {alert['risk_score']}")

        step = "9 incident status"
        incident_id = next((a["incident_id"] for a in alerts if a["incident_id"]), None)
        if incident_id is None:
            incident_id = api.call("POST", f"/alerts/{alert['id']}/escalate", {})["id"]
        api.call("PATCH", f"/incidents/{incident_id}", {"status": "investigating"})
        incident = api.call("GET", f"/incidents/{incident_id}")
        need(incident["status"] == "investigating", "the status change was not stored")
        need(any(t["kind"] == "status" for t in incident["timeline"]), "the status change is not on the timeline")
        done(incident["ref"])

        step = "10 report"
        report = api.call("POST", "/reports", {"kind": "incident", "incident_id": incident_id})
        need("simulation" in report["origins"], "the report does not say it contains simulated data")
        status, content, _ = api.raw("GET", f"/reports/{report['id']}/download?format=pdf")
        need(status == 200 and content.startswith(b"%PDF-"), f"PDF download failed: HTTP {status}")
        done(f"PDF, {len(content)} bytes")
    except Failed as error:
        print(f"FAIL  {step}: {error}")
        code = 1
    except (KeyError, TypeError, json.JSONDecodeError) as error:
        print(f"FAIL  {step}: response does not match the contract ({type(error).__name__}: {error})")
        code = 1

    if run and not args.keep:
        try:
            api.call("DELETE", f"/runs/{run['id']}")
            need(api.raw("GET", f"/runs/{run['id']}")[0] == 404, "the run still exists")
            print("PASS  clean-up")
        except Failed as error:
            print(f"FAIL  clean-up: {error}")
            code = 1
    return code


if __name__ == "__main__":
    sys.exit(main())
