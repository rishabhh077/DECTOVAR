# Decision log

| # | Decision | Why |
|---|---|---|
| 1 | Own git repository in this folder, local commits only | The parent repo is the user's home directory with an unrelated remote. Nothing is pushed without the user asking |
| 2 | Python 3.12 virtualenv at `backend/.venv` | 3.15 is the system default, but scientific wheels are more dependable on 3.12 |
| 3 | httpOnly cookies through a same-origin proxy, single-use tickets for WebSocket | Keeps tokens out of JavaScript; browsers cannot set headers on a WebSocket |
| 4 | No open registration | It is an internal security tool: an admin creates users, a CLI creates the first admin |
| 5 | PHANTOM uses only features that DECTOVAR flows can supply | So the model that is evaluated is the model that is served |
| 6 | ARMIN writes the labelled evaluation scenarios independently | MIKASA should not mark their own work |
| 7 | Live capture is a separate sensor process | Capture needs root on macOS; the API must never run as root |
| 8 | No LLM in "AI Analysis" | The page shows model scores and feature attributions. Calling a template "AI" would be a false claim |
| 9 | Intelligence starts from keyless public blocklists; keyed lookups are optional | Works on first run, and no address leaves the machine unless a key is configured |
| 10 | Native local services are the supported way to run and test. Docker is packaging only and is not installed during development (user decision, 2026-12-29) | 8 GB machine with four agents. No feature, test or script may depend on Docker |
| 11 | The web app strips client-supplied forwarding headers unless `DECTOVAR_TRUST_FORWARDED=1` | Next passes them through unchanged, so they can be forged. Cost: without a reverse proxy, all browsers share the 20-per-IP login limit, so 20 failures block web sign-in for up to 15 minutes, and 5 wrong passwords block one account there. Acceptable on loopback; a deployment needs a reverse proxy that sets the header |
| 12 | The published detection latency is measured by a client, not taken from the engine | The engine's own figure (about 0.2 ms) leaves out storage and delivery, so quoting it would mislead |
| 13 | Detection metrics are always quoted with "synthetic traffic" and next to the detection-limits table (A11) | Tuning and held-out sets come from one generator, so their near-equal scores show consistency, not coverage of unseen attacks |
| 14 | PHANTOM is trained only from the official UNSW-NB15 files. Until they are installed it says `not_trained` and shows no metrics | On 2026-12-29 the official site returned 503. The copies on Hugging Face and GitHub can't be checked against the originals, and the terms of use could not be read |
| 15 | PHANTOM's threshold targets 1 % false positives on normal validation rows, not the best F1 | About two thirds of the UNSW-NB15 training rows are attacks. Maximising F1 on that mix favours a low threshold that would flag much harmless traffic on a real network. Decided before any result was seen |
| 16 | CICIDS2017 is not used as a replacement for UNSW-NB15 | Checked on 2026-12-29: the only download link on the official page ends in a 404. Using it later would also need its own loader and evaluation, since its columns differ |
| 17 | Docker runs through Colima (2 CPUs, 3 GB memory, 40 GB disk), not Docker Desktop, and only after the other tasks are finished | The user decided this on 2026-12-29 for a Mac with 8 GB. Their rules: never delete volumes or run `docker compose down -v`, never overwrite environment files, no published database port, no privileged capture without approval, ask before any administrator password, claim only what was tested |
| 18 | *Replaced by 19.* PHANTOM is trained only on the official UNSW-NB15 files, after the UNSW site returns on 4 January 2027 | The user decided this on 2026-12-30. Copies on other sites cannot be checked against the original while the official site is offline |
| 19 | PHANTOM is trained on an unofficial copy of UNSW-NB15, and every place that shows its results says so. The files are compared with the official ones after 4 January 2027, and the model is retrained if they differ | The user chose this on 2026-12-30 instead of waiting. The training file is byte-identical on Hugging Face and GitHub, the test file on GitHub, Figshare and Hugging Face, and both have the published row counts |
| 20 | The model's alert rule is off by default; its scores are still shown | On our own simulated harmless traffic it flagged 324 of 362 flows, so its alerts would bury the real ones. Its threshold was not changed after seeing this |
| 21 | The public website offers a recorded demo (`demo/`), not a public server | The user chose this on 2026-12-30. Visitors need no installation, and there is no server to attack or pay for. It is built from the normal web app plus a small overlay (`web-demo/`), says on every page that it is a recording, and refuses changes. The app and its Docker setup are unchanged |
