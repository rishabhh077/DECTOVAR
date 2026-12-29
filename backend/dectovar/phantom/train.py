"""Train and evaluate PHANTOM on UNSW-NB15.

    python -m dectovar.phantom.train --train data/raw/unsw/UNSW_NB15_training-set.csv \\
                                     --test  data/raw/unsw/UNSW_NB15_testing-set.csv

Method (docs/ML.md):
1. Record each file's sha256 and row count.
2. Split the training file 80/20, stratified by label, with a fixed seed: a fitting part and a validation part.
3. Fit IsolationForest on the *normal* rows of the fitting part only.
4. Set the threshold at a 1% false positive rate on the normal rows of the validation part (decision 15, fixed
   before any result was seen). F1 is not used: two thirds of the training rows are attacks, so the best F1 there
   would pick a threshold that flags far too much harmless traffic on a real network.
5. Score the test file once, with that threshold, and write the evaluation.
The dataset is never committed (backend/data/raw/ is ignored by git).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np

from dectovar.phantom.model import FEATURE_NAMES, MODEL_FILE, MODEL_NAME, MODEL_VERSION, PhantomModel, save, vector

REQUIRED = ("dur", "proto", "spkts", "dpkts", "sbytes", "dbytes", "label")
PUBLISHED_ROWS = {"train": 175_341, "test": 82_332}
SEED = 0


class DatasetError(RuntimeError):
    pass


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


INPUTS = ("dur", "sbytes", "dbytes", "spkts", "dpkts", "proto")  # the six raw values the features come from


def input_overlap(train_csv: Path, test_csv: Path) -> tuple[float, float]:
    """Shares of the test file's normal and attack rows whose six raw inputs equal those of some training row."""
    import pandas as pd

    def load(p: Path) -> pd.DataFrame:
        df = pd.read_csv(p, low_memory=False)
        df.columns = [c.strip().lower() for c in df.columns]
        return df

    tr, te = load(train_csv), load(test_csv)
    seen = set(map(tuple, tr[list(INPUTS)].astype(str).to_numpy()))
    hit = np.asarray([tuple(r) in seen for r in te[list(INPUTS)].astype(str).to_numpy()], dtype=bool)
    lab = te["label"].astype(int).to_numpy()
    share = [float(hit[lab == v].mean()) if (lab == v).any() else 0.0 for v in (0, 1)]
    return share[0], share[1]


OFFICIAL_HOSTS = ("research.unsw.edu.au", "unsworks.unsw.edu.au")


class NoteRequired(Exception):
    """Files from anywhere but the official page need a --note, which is shown with the results (D38)."""


def needs_note(source_url: str | None, notes: list[str]) -> bool:
    from urllib.parse import urlparse

    if source_url is None or notes:
        return False
    host = (urlparse(source_url).hostname or "").lower()
    return not any(host == h or host.endswith("." + h) for h in OFFICIAL_HOSTS)


def read(path: Path) -> tuple[np.ndarray, np.ndarray, list[str]]:
    import pandas as pd

    if not path.is_file():
        raise DatasetError(f"{path} not found")
    df = pd.read_csv(path, low_memory=False)
    df.columns = [c.strip().lower() for c in df.columns]
    missing = [c for c in REQUIRED if c not in df.columns]
    if missing:
        raise DatasetError(f"{path.name} lacks columns {missing}; expected the UNSW-NB15 training/testing CSV layout")
    x = np.asarray(
        [
            vector(d, so, si, po, pi, pr)
            for d, so, si, po, pi, pr in zip(
                df["dur"], df["sbytes"], df["dbytes"], df["spkts"], df["dpkts"], df["proto"].astype(str), strict=True
            )
        ],
        dtype=float,
    )
    y = df["label"].astype(int).to_numpy()
    cats = (
        df["attack_cat"].fillna("Normal").astype(str).str.strip().replace("", "Normal").tolist()
        if "attack_cat" in df.columns
        else ["Normal" if v == 0 else "Attack" for v in y]
    )
    return x, y, cats


TARGET_FPR = 0.01


def fpr_threshold(normal_scores: np.ndarray, target_fpr: float = TARGET_FPR) -> float:
    """The lowest threshold at which at most `target_fpr` of the normal rows score at or above it."""
    srt = np.sort(normal_scores)
    k = int(np.floor(target_fpr * len(srt)))  # rows allowed at or above
    if k <= 0:
        return float(np.nextafter(srt[-1], np.inf))
    t = float(srt[len(srt) - k])
    if (normal_scores >= t).mean() > target_fpr:  # ties at t
        t = float(np.nextafter(t, np.inf))
    return t


def metrics(scores: np.ndarray, y: np.ndarray, cats: list[str], thr: float) -> dict[str, Any]:
    from sklearn.metrics import roc_auc_score

    pred = scores >= thr
    tp = int((pred & (y == 1)).sum())
    fp = int((pred & (y == 0)).sum())
    tn = int((~pred & (y == 0)).sum())
    fn = int((~pred & (y == 1)).sum())
    pos, neg = tp + fn, tn + fp
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / pos if pos else 0.0
    per_cat = []
    arr = np.asarray(cats)
    for c in sorted(set(cats) - {"Normal"}):
        m = arr == c
        per_cat.append({"category": c, "rows": int(m.sum()), "recall": round(float(pred[m].mean()), 4)})
    return {
        "rows": int(len(y)),
        "positives": int(pos),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
        "false_positive_rate": round(fp / neg, 4) if neg else 0.0,
        "false_negative_rate": round(fn / pos, 4) if pos else 0.0,
        "roc_auc": round(float(roc_auc_score(y, scores)), 4) if 0 < pos < len(y) else None,
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "per_category": per_cat,
    }


def train(
    train_csv: Path,
    test_csv: Path,
    *,
    model_dir: Path,
    evaluation_path: Path,
    source_url: str | None,
    notes: list[str],
    n_estimators: int = 200,
    allow_row_mismatch: bool = False,
) -> dict[str, Any]:
    from sklearn.ensemble import IsolationForest
    from sklearn.model_selection import train_test_split

    if needs_note(source_url, notes):
        raise NoteRequired(
            f"{source_url} is not the official UNSW-NB15 page, so the results must say where the files came from: "
            'add --note "<what the files are and how they were checked>". It is recorded in the evaluation\'s '
            "limitations and in training.json."
        )
    files = {"train": train_csv, "test": test_csv}
    for p in files.values():
        if not p.is_file():
            raise DatasetError(f"{p} not found")
    digests = {k: sha256(p) for k, p in files.items()}
    # Both files are read and checked before anything is fitted; the test rows are scored only once, at the end.
    x, y, _ = read(train_csv)
    xt, yt, ct = read(test_csv)
    counts = {"train": len(y), "test": len(yt)}
    mismatch = [
        f"The {k} file has {n} rows; the published file has {PUBLISHED_ROWS[k]}."
        for k, n in counts.items()
        if n != PUBLISHED_ROWS[k]
    ]
    if mismatch and not allow_row_mismatch:
        raise DatasetError(
            " ".join(mismatch) + " Use the official files, or pass --allow-row-count-mismatch "
            "to train anyway (recorded in the evaluation's limitations)."
        )
    x_fit, x_val, y_fit, y_val = train_test_split(x, y, test_size=0.2, stratify=y, random_state=SEED)
    normal = x_fit[y_fit == 0]
    if len(normal) < 100:
        raise DatasetError(f"only {len(normal)} normal rows to fit on")
    forest = IsolationForest(
        n_estimators=n_estimators, max_samples=min(4096, len(normal)), random_state=SEED, n_jobs=1
    ).fit(normal)
    q1, med, q3 = np.percentile(normal, [25, 50, 75], axis=0)
    scales = np.maximum(q3 - q1, 0.25)
    model = PhantomModel(forest, 0.0, med.round(6).tolist(), scales.round(6).tolist())
    val_scores = model.scores(x_val)
    thr = fpr_threshold(val_scores[y_val == 0])
    achieved_fpr = float((val_scores[y_val == 0] >= thr).mean())
    model.threshold = thr
    val = metrics(model.scores(x_val), y_val, ["Normal" if v == 0 else "Attack" for v in y_val], thr)

    # the test split, once
    test = metrics(model.scores(xt), yt, ct, thr)

    now = datetime.now(UTC)
    overlap_normal, overlap_attack = input_overlap(train_csv, test_csv)
    limitations = [
        "Features are limited to what DECTOVAR flows carry: duration, bytes and packets each way, protocol. "
        "UNSW-NB15 state, service, TTL, jitter, window and connection-count features are not used.",
        "UNSW-NB15 was recorded on a 2015 testbed with Argus/Bro flow records; DECTOVAR's own flows come from a "
        "different sensor, so live score distributions can differ from the evaluation.",
        f"The threshold is set at a {TARGET_FPR:.0%} false positive rate on the normal rows of a 20% validation part "
        f"of the training file ({achieved_fpr:.2%} achieved); it was fixed before the test file was scored.",
        "The test file's attack share is far higher than on a real network, so its precision and F1 do not carry "
        "over to live traffic. Recall and false positive rate are the figures to quote.",
        "An unsupervised model flags unusual flows, not attacks as such; benign but rare traffic also scores high.",
        f"{overlap_normal:.0%} of the normal and {overlap_attack:.0%} of the attack rows in the test file have the "
        "same six input values (duration, bytes and packets each way, protocol) as some row in the training file, "
        "so the test is not fully independent of training.",
        "On DECTOVAR's own simulated harmless traffic (the baseline scenario) the model flagged 324 of 362 flows "
        "(30 December 2026), so it does not transfer to that traffic and its alert rule is off by default. "
        "Its scores are still stored and shown.",
    ]
    limitations += [m + " Trained with --allow-row-count-mismatch." for m in mismatch]
    limitations += notes
    dataset = "UNSW-NB15"
    meta = {
        "name": MODEL_NAME,
        "version": MODEL_VERSION,
        "trained_at": now.isoformat(),
        "training_rows": int(len(normal)),
        "dataset": dataset,
        "source_url": source_url,
        "notes": list(notes),  # D38: each --note, so a retrain can repeat them
        "files": {k: {"name": p.name, "sha256": digests[k], "rows": counts[k]} for k, p in files.items()},
        "features": FEATURE_NAMES,
        "threshold": thr,
        "threshold_rule": {
            "target_false_positive_rate": TARGET_FPR,
            "achieved_validation_fpr": round(achieved_fpr, 6),
            "normal_validation_rows": int((y_val == 0).sum()),
        },
        "validation": val,
        "seed": SEED,
        "n_estimators": n_estimators,
    }
    model.meta = meta
    save(model, model_dir / MODEL_FILE)
    evaluation = {
        "dataset": f"{dataset} ({test_csv.name}, sha256 {digests['test'][:16]}…)",
        "split": "test (touched once, after the threshold was fixed on validation)",
        **test,
        "evaluated_at": now.isoformat().replace("+00:00", "Z"),
        "limitations": limitations,
    }
    evaluation_path.parent.mkdir(parents=True, exist_ok=True)
    evaluation_path.write_text(json.dumps(evaluation, indent=2))
    (model_dir / "training.json").write_text(json.dumps(meta, indent=2))
    return evaluation


def default_paths() -> tuple[Path, Path]:
    from dectovar.core.config import get_settings

    raw = Path(get_settings().data_dir) / "raw" / "unsw"
    return raw / "UNSW_NB15_training-set.csv", raw / "UNSW_NB15_testing-set.csv"


def main(argv: list[str] | None = None) -> int:
    from dectovar.core.config import get_settings

    s = get_settings()
    raw = Path(s.data_dir) / "raw" / "unsw"
    p = argparse.ArgumentParser(
        prog="python -m dectovar.phantom.train",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--train", type=Path, default=raw / "UNSW_NB15_training-set.csv")
    p.add_argument("--test", type=Path, default=raw / "UNSW_NB15_testing-set.csv")
    p.add_argument("--source-url", default=None, help="where the files came from; recorded with the model")
    p.add_argument("--note", action="append", default=[], help="a limitation to record in the evaluation")
    p.add_argument(
        "--allow-row-count-mismatch",
        action="store_true",
        help="train although the row counts differ from the published 175,341 / 82,332 (recorded)",
    )
    a = p.parse_args(argv)
    try:
        ev = train(
            a.train,
            a.test,
            model_dir=Path(s.model_dir),
            evaluation_path=Path(s.model_evaluation_path),
            source_url=a.source_url,
            notes=a.note,
            allow_row_mismatch=a.allow_row_count_mismatch,
        )
    except NoteRequired as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except DatasetError as e:
        print(f"error: {e}", file=sys.stderr)
        print(
            "Download UNSW_NB15_training-set.csv and UNSW_NB15_testing-set.csv from "
            "https://research.unsw.edu.au/projects/unsw-nb15-dataset into " + str(raw),
            file=sys.stderr,
        )
        return 2
    print(
        f"test: precision {ev['precision']}, recall {ev['recall']}, f1 {ev['f1']}, "
        f"fpr {ev['false_positive_rate']}, roc_auc {ev['roc_auc']} on {ev['rows']} rows"
    )
    print(f"model written to {Path(s.model_dir) / MODEL_FILE}; restart the API to load it")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
