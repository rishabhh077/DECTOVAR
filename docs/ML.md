# Machine learning (PHANTOM)

PHANTOM scores every flow for how unusual it is. Its rule `phantom.flow_anomaly`, off by default, raises an alert
above a threshold. The API shapes
(`ModelInfo`, `Anomaly`, `Evaluation`) are in [CONTRACT.md](CONTRACT.md). Code: `backend/dectovar/phantom/`.

## Status

**Trained on unofficial copies of UNSW-NB15** (decision 19, the user's choice on 2026-12-30). The official UNSW
download page was offline for UNSW's end-of-year shutdown (HTTP 503; its notice says it returns on Monday,
4 January 2027), so the files come from other sites. They are compared with the official files once that page is
back, and the model is retrained if they differ.

| File | Rows | SHA-256 | Identical copies found on |
|---|---|---|---|
| `UNSW_NB15_training-set.csv` | 175,341 | `bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa` | Hugging Face, GitHub |
| `UNSW_NB15_testing-set.csv` | 82,332 | `734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559` | GitHub, Figshare, two Hugging Face accounts |

Both row counts are the published ones. Source recorded with the model:
<https://github.com/TahiatFarhana/cse-466-unsw-nb15/releases/tag/v1.0-data>.

### Test results

From `backend/data/models/evaluation.json`, written by the training command (seed 0; the test file was scored once,
after the threshold was fixed). The command was run twice on 30 December 2026 and gave identical figures.

| Recall | False positive rate | Precision | F1 | ROC AUC | Test rows (attacks) |
|---|---|---|---|---|---|
| 0.2149 | 0.0179 | 0.9362 | 0.3495 | 0.7809 | 82,332 (45,332) |

Confusion: 9,740 true positives, 664 false positives, 36,336 true negatives, 35,592 false negatives.

| Attack category | Test rows | Recall |
|---|---|---|
| Analysis | 677 | 0.9143 |
| Backdoor | 583 | 0.9022 |
| DoS | 4,089 | 0.7263 |
| Exploits | 11,132 | 0.3389 |
| Fuzzers | 6,062 | 0.2357 |
| Reconnaissance | 3,496 | 0.0935 |
| Worms | 44 | 0.0455 |
| Generic | 18,871 | 0.0050 |
| Shellcode | 378 | 0.0000 |

### The alert rule is off by default

On DECTOVAR's own simulated harmless traffic the model flagged most flows: in the `baseline` scenario, 324 of 362
flows (LEVI, 30 December 2026). On the held-out evaluation traffic (seed 202), ARMIN measured 80.1% of the harmless flows
flagged (47,618 of 59,426) against 40.7% of the attack flows, so here a high score says nothing about an attack. Rerunning `baseline` with seeds 1, 2, 3 and 42 gave 312 to 323 of 362. With the rule
on, one harmless run raised 176 alerts and a false incident, which would bury the real alerts. So
`phantom.flow_anomaly` is **off by default** (decision 20). The threshold and features were not changed after
seeing this.

With the rule off, every flow is still scored. The score is stored on the flow and shown under AI Analysis (the
anomaly list and the score distribution). An admin can turn the rule on under Settings → Rules.

### Limitations

Also recorded in the evaluation file:

* **The model does not transfer to DECTOVAR's traffic.** It was fitted on 2015 testbed flows recorded with
  Argus/Bro, and scores DECTOVAR's simulated harmless flows as unusual (above).
* **The test is not fully independent of training.** 24% of the normal and 59% of the attack rows in the test file
  have the same six input values (duration, bytes and packets each way, protocol) as some row in the training file.
  The trainer computes these shares from the files.
* **The files are unofficial copies.** They have not yet been compared with the official download.

## Training

1. Download `UNSW_NB15_training-set.csv` and `UNSW_NB15_testing-set.csv` from the official page
   <https://research.unsw.edu.au/projects/unsw-nb15-dataset> (free for academic research; commercial use needs the
   authors' agreement; cite their papers; the current model used copies, see Status) into `backend/data/raw/unsw/`, which git ignores.
2. `cd backend && .venv/bin/python -m dectovar.phantom.train --source-url <where the files came from>`
   **If the files are not from the official page, add `--note`.** The note is shown with the results and kept in
   `training.json` (`notes`). The trainer refuses a `--source-url` outside `research.unsw.edu.au` or
   `unsworks.unsw.edu.au` without a `--note` (exit 2, nothing written), so a retrain cannot drop it silently (D38). **Always give
   `--source-url`:** without it, this check is skipped (D40).
   It cannot check what the files are; the note must say. The current model was trained from `backend/` with exactly
   this:

   ```sh
   .venv/bin/python -m dectovar.phantom.train \
     --source-url "https://github.com/TahiatFarhana/cse-466-unsw-nb15/releases/tag/v1.0-data" \
     --note "The files are unofficial copies: the official UNSW site was offline when the model was trained (30 December 2026). Each file is byte-identical in independent copies on GitHub and Hugging Face and has the published row count, but neither has been compared with the official download yet."
   ```

3. Restart the API. It loads `backend/data/models/phantom.joblib` at start.

The command fails, and writes nothing, if a file is missing, lacks a needed column, or has a row count other than
the published 175,341 (training) and 82,332 (testing). `--allow-row-count-mismatch` overrides the count check and
records the mismatch in the evaluation's limitations.

## Method

Fixed before any result was seen (decision 15), and not changed after the test file is scored:

* **Features**: only what DECTOVAR's own flows carry, so the model can score live traffic: log duration, log bytes
  and packets each way, log mean bytes per packet each way, log out/in byte ratio, and protocol (TCP, UDP, ICMP,
  other). UNSW-NB15's state, service, TTL, jitter, window and connection-count fields are not used.
* **Split**: the training file is split 80/20, stratified by label, seed 0.
* **Fit**: IsolationForest (200 trees, up to 4,096 samples per tree, seed 0) on the *normal* rows of the 80% part only.
  The score is `-score_samples`; higher is more unusual.
* **Threshold**: the score at which at most 1% of the normal rows of the 20% validation part are flagged. F1 is
  not used, because two thirds of the training rows are attacks and the best F1 there would pick a threshold that
  flags far too much harmless traffic on a real network. The target and the achieved validation rate are recorded
  in `backend/data/models/training.json`.
* **Test**: the testing file is scored once, with that threshold, and written to `MODEL_EVALUATION_PATH`, with the
  files' SHA-256, row counts and source URL recorded alongside.

## Reading the results

* Quote **recall** (overall and per attack category) and the **false positive rate**. The test file's attack share
  is far higher than on any real network, so its precision and F1 do not carry over to live traffic.
* UNSW-NB15 was recorded on a 2015 testbed with Argus/Bro flows; DECTOVAR's flows come from its own sensor or Zeek,
  so live score distributions can differ from the evaluation.
* An unsupervised model flags *unusual* flows, not attacks as such: rare but harmless traffic scores high too.
* **Feature attribution** in an alert (`evidence.features`) is each feature's distance from the median of the normal
  training rows, in interquartile ranges, as shares that sum to 1. It is a distance from the median, not the model's
  own reasoning.

## Intelligence data

No model is trained on threat-intelligence data. The abuse.ch terms (§7.3) forbid using their data for "AI Training"
without Spamhaus' written consent ([DETECTION.md](DETECTION.md)).
