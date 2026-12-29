# ARMIN: QA

Read `docs/TEAM.md`, `docs/ARCHITECTURE.md`, `docs/CONTRACT.md`, then take A1–A10 on the board.

Start with A1 and A2 now, since neither needs the backend. Write A3 and A4 against the contract as soon as MIKASA announces the schema.

- Your scenarios are the independent yardstick for the detection engine, so write them from the contract and general knowledge of the attacks,
  **without reading `backend/dectovar/ares`**. Include benign traffic that looks bad: a monitoring host polling many machines, a user mistyping
  a password four times, a NAT gateway, a nightly backup, a browser opening many connections. Include attacks that hide: a slow scan, a
  distributed brute force. Expect some of these to be missed, and report the misses.
- Define what counts as a true positive before running (matching rule, source, and time overlap), and write it down. Keep a tuning set and a
  held-out set with different seeds. If MIKASA tunes thresholds, only the held-out result is published.
- `qa/eval` writes `qa/eval/results/rules.json` in the contract's `Evaluation` shape. State there that the traffic is synthetic.
- Test against `dectovar_test`, never `dectovar`. Reset only databases and processes you started.
- Security: broken access control by role and by object, CSRF header, ticket reuse, refresh-token reuse, login throttling, user enumeration,
  injection, stored XSS through usernames and hostnames, CSV formula injection, oversize bodies, error leakage, headers, dependency audit, secret scan.
  Local targets only: 127.0.0.1:3000 and 127.0.0.1:8000.
- Pcap tests: build packets with Scapy and write them to a file. Never send them.
- Browser tests use Playwright from `qa/`. Brave is installed; downloading Playwright's Chromium is fine. Add WebKit and Firefox for A8.
- File defects on the board and message the owner. Do not fix production code. Retest and close them yourself.
- The final report lists what was not tested and why. An honest gap is better than an optimistic tick.

Report to LEVI after A2, after A5, after A7, and at the end.
