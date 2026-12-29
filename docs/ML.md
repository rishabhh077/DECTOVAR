# Machine learning (PHANTOM)

PHANTOM scores every flow for how unusual it is and raises `phantom.flow_anomaly` above a threshold. The API shapes
(`ModelInfo`, `Anomaly`, `Evaluation`) are in [CONTRACT.md](CONTRACT.md). Code: `backend/dectovar/phantom/`.

## Status

**Not trained. There are no evaluation results.** The official UNSW-NB15 download page is
offline (HTTP 503) for UNSW's end-of-year shutdown. Its notice, read on 2026-12-30, says the system is restored on
Monday, 4 January 2027. The UNSWorks entry answered 403. Unofficial mirrors were not used: their terms could
not be read and their files could not be checked against the originals. Until a model is trained,
`GET /analysis/model` returns `status: "not_trained"` with a `reason` and the `train_command`, no flow gets a score,
and the rule is idle. The tests train on small synthetic files in the UNSW-NB15 layout to check the code path only;
nothing from them is written to the evaluation file or shown anywhere.

## Training

1. Download `UNSW_NB15_training-set.csv` and `UNSW_NB15_testing-set.csv` from
   <https://research.unsw.edu.au/projects/unsw-nb15-dataset> (free for academic research; commercial use needs the
   authors' agreement; cite their papers) into `backend/data/raw/unsw/`, which git ignores.
2. `cd backend && .venv/bin/python -m dectovar.phantom.train --source-url <where the files came from>`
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
