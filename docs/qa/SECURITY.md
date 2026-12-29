# A7 security assessment

ARMIN, 2026-12-29. API and web from clean `git archive` exports. Most checks ran on b9bded2; the D27 retest and
the capture import ran on fe90e88, which includes MIKASA's 119488d. Both servers ran on ARMIN's own copies (API
127.0.0.1:8001, web 127.0.0.1:3001, database `dectovar_test`). No real network or host was scanned or probed.
Every capture file was built with Scapy, written to disk and never sent.

## Findings

| ID | Severity | Status | Finding |
|---|---|---|---|
| D27 | low | fixed in 119488d, verified | Responses that carry a secret (`/auth/token`, `/auth/login`, `/auth/ws-ticket`, `POST /sensors`) had no `Cache-Control`. The API on its own port sent no `nosniff` or `X-Frame-Options` and announced `server: uvicorn`. Now every API answer is `no-store`, the four headers are on every answer, and there is no server line |
| D28 | low | fixed in 767c383, verified on 285228c | `dectovar.sensor pcap` imported a capture cut mid-packet as a whole recording and exited 0, with only Scapy's generic warning. Now the complete records are imported as "<file> (partial)", with its own warning and exit 2 (LEVI's decision: no flag) |
| – | low | known, not reachable | pillow 13.0.0 (via reportlab), CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9: an ImageMath divide or modulo of INT32_MIN by -1 crashes the process. No fixed version exists. DECTOVAR accepts no images, and neither backend/dectovar nor the installed reportlab uses ImageMath (LEVI checked). Listed in the README limitations. No defect opened |
| – | info | accepted | `style-src 'unsafe-inline'` in the CSP (scripts are nonce plus `strict-dynamic`). Cookies have no `Secure` flag on plain-HTTP development. Outside development they are `Secure`: LEVI exercised this on cd4ec4e (ENV=production behind the standalone web build, `Set-Cookie` carried Secure, HttpOnly and SameSite=Strict, the ten steps passed in Brave on http://localhost) |

The earlier security defects (D1, D3, D6, D7, D9) are recorded on the board with their retests.

## What was tested, and how

| Area | Result | Test |
|---|---|---|
| Web headers and CSP | pass. `default-src 'self'`; script nonce plus `strict-dynamic`, no `unsafe-eval`; `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`, `frame-ancestors 'none'`; connect-src limited to self and the WS origin; XFO DENY, nosniff, COOP/CORP same-origin, strict referrer, restrictive Permissions-Policy; pages are `no-store` | `curl -D -` on /, /login, /command |
| Cookies | pass. `dv_access` is HttpOnly, SameSite=Strict, Path=/api/v1, 15 min; `dv_refresh` is HttpOnly, SameSite=Strict, Path=/api/v1/auth, 7 days | login response |
| Secret responses | D27, fixed and verified | `qa/api/test_security_live.py -k cacheable` |
| Stored text (XSS) | pass, 11 pages. The user name, incident title and notes, alert note, action title, rationale and target, sensor name, report title, recording name and asset hostname all carry `<img onerror>` and `<b>` markup. On /command, /incidents, /incidents/<id>, /alerts/<id>, /response, /reports, /reports/<id>, /live, /settings (Users, Sensors), /network and /profile, none runs, none becomes markup, and each shows as text | `qa/e2e/test_stored_xss.py` (2 runs) |
| CSV formula injection | pass | `qa/api/test_reports_live.py` |
| IDs across roles and users | pass. Another analyst cannot stop or delete my run (403) but can read it. A viewer cannot read or patch users, cannot raise their own role (also not through `/auth/me`), and gets 403 on /sensors and /audit. Incident refs are not ids (422); unknown ids are 404. The full route × role matrix is in A3 | `qa/api/test_security_live.py`, `qa/api/test_roles_live.py` |
| Sensor key | pass. Shown once; stored as `key_hash` and `key_prefix` only (absent from the database dump); never in `GET /sensors` or the audit log; a one-character change is 401; refused after the sensor is deleted | `test_sensor_key_shown_once_and_hashed_at_rest` |
| Passwords in the audit log | pass. The old, new and a failed password appear nowhere in `audit_log` or `GET /audit` | `test_passwords_never_in_audit_log` |
| Recordings across sensors | pass. Another sensor's recording id is 409; a recording is one completed `replay` run with only `replay` events and does not make its sensor online; a row that names its own `origin` is rejected per row | `test_recording_*` |
| `batch_id` across sensors | pass. A resend by the same sensor gets the first answer and is stored once; sensor B reusing A's id is stored and gets its own answer | `test_batch_id_is_per_sensor` |
| Capture import (CLI, ARMIN's own files) | pass (D28 fixed). Ethernet, pcapng, 802.1Q, DLT_RAW, BSD loopback, IPv6 and Zeek TSV give exactly the flows built, with exact bytes (IP bytes in both pcap and Zeek), durations and states. Empty and non-pcap files exit 1 with a clear message; no key exits 2; a bad key or an unreachable API exits 1 and says how many flows were sent. A real import is a replay recording that never appears as live, and its scan raises a `replay` alert | `qa/capture/test_capture_cli.py` |
| WebSocket | pass (A4). Ticket single use and 30 s; Origin checked; 4401 on logout, deactivation, role change and password change | `qa/api/test_ws_live.py` |
| Sessions, CSRF, throttles, enumeration | pass (A3) | `qa/api/test_auth_live.py` |
| Dependencies | npm: 0 vulnerabilities (`npm audit`, frontend export b9bded2). Python: 57 packages, 1 known (pillow, above) (`pip-audit --no-deps` on the backend venv's freeze) | `qa/security/results/` |

LEVI also checked on d4a111a: sessions ended after a role change, deactivation or password change; the last admin is
protected; a deleted sensor's key is refused; no key or password in the audit log; HTML in a user name is shown as
text. Where those overlap with the rows above, ARMIN repeated them.

## Not tested

- Docker deployment, and TLS or HTTPS behaviour (no Docker on this machine; plain-HTTP development only). `Secure`
  cookies were exercised by LEVI on http://localhost only, not over HTTPS and not in Safari.
- Live capture (`dectovar.sensor live` needs root, and `sudo` is not allowed).
- Denial of service beyond the documented limits (413 at 2 MB, 1000 events per batch, the WS 4408 slow client).
  No load testing against the throttles.
- Browsers other than Chromium; screen-reader output.
- Supply chain beyond advisory databases (no review of package contents).
- Threat-intel feed downloads (`sync-intel` reaches the internet and was not run).
