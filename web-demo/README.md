# The recorded browser demo

<https://rishabhh077.github.io/DECTOVAR/demo/> shows DECTOVAR's own screens without a server. One real run of the multi-stage
scenario was recorded over the API and the WebSocket, and the page plays it back.

**What is real:** every alert, score, incident, chart and report file is an answer the API gave during the recording. The traffic
is simulated, and stamped so, as in the full app.
Before the recording, `record.py` seeded three demo runs and worked on one incident through the API (a note, two proposed actions, one
approval, two reports), so those pages are not empty.

**What is not:** nothing is detected or monitored in the browser. Times are moved to the present, except inside downloaded
report files and for the dates of the model and the rule tests. Changes are refused with an explanation. Only the multi-stage run
at 20× speed was recorded. The page sends no data anywhere.

| Path | What it is |
|---|---|
| `overlay/` | The files that differ from the normal web app. `src/demo/server.ts` answers in place of the API |
| `overlay/public/recording/` | The recording |
| `build.mjs` | Copies `frontend/`, puts `overlay/` on top and exports static files to `/demo`. `frontend/` is only read |
| `record.sh`, `record.py` | Make a new recording from a throwaway backend whose database is in memory |
| `check.mjs` | Browser test: plays the attack and opens every page at desktop and phone width |

After a change to the web app, rebuild and test:

```sh
(cd frontend && npm ci)                # once
node web-demo/build.mjs
node web-demo/check.mjs https://rishabhh077.github.io/DECTOVAR/demo/    # after publishing, or a local address before
```

`demo/` is the published result. Do not edit it by hand. The full app and its Docker setup use neither folder.
