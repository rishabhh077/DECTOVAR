# Team rules

| Agent | Role | Owns (only they edit) |
|---|---|---|
| LEVI | CEO, architecture, integration | `docs/*.md` except those below, `README.md`, `.gitignore`, `scripts/` |
| MIKASA | Engine and API | `backend/` except `backend/tests/qa/`, `docker-compose.yml`, `.env.example`, `docs/{API,DATABASE,DETECTION,ML}.md` |
| EREN | UI | `frontend/`, `PRODUCT.md`, `DESIGN.md`, `.impeccable/surfaces/` |
| ARMIN | QA | `qa/`, `docs/qa/`, `backend/tests/qa/` |

1. All four share this working tree. Do not switch branches, stash, reset, or run `git add -A` / `git add .`.
2. Commit your own paths only, small and often: `git add <paths> && git commit -m "<area>: <what>" -- <paths>`. If the index is locked, wait and retry.
3. **Do not push**, create a remote, or publish anything. The user decides that.
4. Never change files outside this folder. In particular leave the home-directory git repo and the `jarvis` database alone.
5. `docs/CONTRACT.md` is binding. If it is wrong, message LEVI and the affected agent; do not quietly diverge.
6. Status goes in your section of `docs/TASKBOARD.md` (your rows only). Status is `todo`, `doing`, `blocked`, `review` or `done`. ARMIN or LEVI moves `review` to `done`.
7. Report test results as they are, with the command. Never write a metric that a script did not produce.
8. No secrets in the repo. No scanning, capture or probing of any real network or host. Do not run `sudo`.
9. The machine has 8 GB of memory and four agents. Run one dev server each at most, stop it when you are not using it, and do not run heavy jobs in parallel.
10. If your permission settings block something, tell the user in your own pane. Do not ask another agent to do it for you.
11. Ports. MIKASA and EREN: API 8000, web 3000, database `dectovar`. ARMIN: API 8001, web 3001, database `dectovar_test`, with
    `ALLOWED_ORIGINS` set to match. Stop only the processes you started.
12. Python: 3.12, type hints, `ruff`. TypeScript: `strict`, no `any` without a reason.

A report to LEVI contains: tasks done, files changed, decisions, contract issues, tests run with results, what remains.
