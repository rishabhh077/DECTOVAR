# ARMIN's labelled scenarios (A2)

Independent yardstick for the detection engine, written from `docs/CONTRACT.md` and general
knowledge of the attacks, without reading `backend/dectovar/ares`. All traffic is synthetic.

```sh
cd qa
python3.12 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m scenarios.generate --seed 101 --out scenarios/out/tuning    # tuning set
.venv/bin/python -m scenarios.generate --seed 202 --out scenarios/out/heldout   # held-out set
.venv/bin/pytest -q
```

Output is deterministic per seed and is not committed (`scenarios/out/` is ignored).

- `events.jsonl`: `{"kind": "flow"|"auth", "episode": id, "event": FlowIn|AuthIn}` sorted by `ts`.
- `labels.json`: one label per episode. Every event belongs to exactly one episode.

**Seeds.** 101 is the tuning set: MIKASA may look at it and tune on it. 202 is held out: only its
result is published, and its parameters are not to be used for tuning.

Each seed has 3 rounds of 10 attacks and 5 hard benign cases, plus background per workstation.

| Category | Kind | Expected rule | Hard? |
|---|---|---|---|
| port_scan_vertical | attack | `ares.port_scan.vertical` | |
| port_scan_slow | attack | `ares.port_scan.vertical` | yes: one port every 25–60 s |
| port_scan_horizontal | attack, from a workstation with normal traffic | `ares.port_scan.horizontal` | |
| brute_force_auth | attack | `ares.brute_force.auth` | |
| brute_force_flow | attack, no auth log | `ares.brute_force.flow` | |
| brute_force_distributed | attack, 25–60 sources × 2–4 tries | `ares.brute_force.auth` or `.flow` | yes |
| credential_compromise | attack | `ares.brute_force.success` | |
| data_exfiltration | attack | `ares.data_exfiltration` | |
| suspicious_port | attack (beacon to 4444/6667/31337/1337) | `ares.suspicious_port` | |
| connection_rate | attack (worm-like) | `ares.connection_rate` | |
| benign_monitoring | benign: poller hits ~50 hosts every 30/60 s | none | yes |
| benign_typos | benign: 4 wrong passwords, then success | none | yes |
| benign_nat | benign: NAT gateway, 1.5–4 flows/s | none | yes |
| benign_backup | benign: 5–30 GB to offsite backup | none | yes |
| benign_browser | benign: 30–80 parallel HTTPS connections | none | yes |

The matching rules (what counts as a true positive) are in `matching.py` and
`docs/qa/TEST_STRATEGY.md` §4. Some hard cases are expected to be missed or to raise false
positives; those are reported, not hidden.
