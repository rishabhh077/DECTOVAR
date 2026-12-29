"""PHANTOM: training method, model file, live scoring, API. Synthetic CSVs in the UNSW-NB15 layout test the code
path only; they say nothing about how the model does on the real dataset."""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import Api
from tests.test_alerts import scan
from tests.test_ingest import flow

COLS = ["id", "dur", "proto", "service", "state", "spkts", "dpkts", "sbytes", "dbytes", "attack_cat", "label"]


def write_csv(path: Path, n_normal: int, n_attack: int, seed: int) -> None:
    rng = random.Random(seed)
    rows = []
    for i in range(n_normal):
        pk_o, pk_i = rng.randint(4, 20), rng.randint(4, 30)
        rows.append(
            [
                i,
                rng.uniform(0.05, 3),
                rng.choice(["tcp", "tcp", "udp"]),
                "-",
                "FIN",
                pk_o,
                pk_i,
                pk_o * rng.randint(60, 400),
                pk_i * rng.randint(200, 1400),
                "Normal",
                0,
            ]
        )
    for i in range(n_attack):
        if i % 2:  # bulk upload
            rows.append(
                [n_normal + i, rng.uniform(20, 60), "tcp", "-", "FIN", 4000, 60, 4000 * 1400, 3000, "Exploits", 1]
            )
        else:  # probes on an odd protocol
            rows.append([n_normal + i, 0.0, rng.choice(["sctp", "ospf"]), "-", "INT", 1, 0, 40, 0, "Reconnaissance", 1])
    rng.shuffle(rows)
    path.write_text("\n".join([",".join(COLS), *(",".join(str(x) for x in r) for r in rows)]) + "\n")


@pytest.fixture
def trained(tmp_path: Path) -> Any:
    from dectovar.phantom.model import MODEL_FILE, load
    from dectovar.phantom.train import train

    write_csv(tmp_path / "train.csv", 1500, 300, 1)
    write_csv(tmp_path / "test.csv", 800, 200, 2)
    ev = train(
        tmp_path / "train.csv",
        tmp_path / "test.csv",
        model_dir=tmp_path / "models",
        evaluation_path=tmp_path / "models" / "evaluation.json",
        source_url="file://synthetic",
        notes=["synthetic test data"],
        n_estimators=50,
        allow_row_mismatch=True,
    )
    return ev, load(tmp_path / "models" / MODEL_FILE), tmp_path


def test_training_method_and_evaluation(trained: Any) -> None:
    from dectovar.schemas import Evaluation

    ev, model, tmp = trained
    Evaluation.model_validate(json.loads((tmp / "models" / "evaluation.json").read_text()))
    assert ev["rows"] == 1000 and ev["positives"] == 200
    assert ev["recall"] > 0.8 and ev["false_positive_rate"] < 0.2 and ev["roc_auc"] > 0.9
    assert {c["category"] for c in ev["per_category"]} == {"Exploits", "Reconnaissance"}
    assert any("synthetic test data" in x for x in ev["limitations"])
    assert any("has 1800 rows" in x and "allow-row-count-mismatch" in x for x in ev["limitations"])
    meta = json.loads((tmp / "models" / "training.json").read_text())
    assert len(meta["files"]["train"]["sha256"]) == 64 and meta["files"]["test"]["rows"] == 1000
    assert meta["notes"] == ["synthetic test data"]  # D38: kept, so a retrain can repeat them
    assert meta["training_rows"] == 1200  # normal rows of the 80% fitting part only
    assert 0 < model.threshold <= 1 and model.threshold == meta["threshold"]
    rule = meta["threshold_rule"]
    assert rule["target_false_positive_rate"] == 0.01 and rule["achieved_validation_fpr"] <= 0.01
    assert any("Recall and false positive rate" in x for x in ev["limitations"])
    assert any("as some row in the training file" in x and "not fully independent" in x for x in ev["limitations"])
    assert any("324 of 362" in x and "off by default" in x for x in ev["limitations"])


def test_fpr_threshold() -> None:
    import numpy as np

    from dectovar.phantom.train import fpr_threshold

    s = np.linspace(0, 1, 1000)
    t = fpr_threshold(s)
    assert (s >= t).mean() <= 0.01 and (s >= t).sum() == 10
    tied = np.array([0.5] * 995 + [0.9] * 5)
    assert (tied >= fpr_threshold(tied)).mean() <= 0.01


def test_row_counts_and_columns_are_checked(tmp_path: Path) -> None:
    from dectovar.phantom.train import DatasetError, train

    write_csv(tmp_path / "a.csv", 300, 50, 1)
    write_csv(tmp_path / "b.csv", 300, 50, 2)
    kw: dict[str, Any] = {
        "model_dir": tmp_path / "m",
        "evaluation_path": tmp_path / "m" / "e.json",
        "source_url": None,
        "notes": [],
    }
    with pytest.raises(DatasetError, match="published file has 175341"):
        train(tmp_path / "a.csv", tmp_path / "b.csv", **kw)
    (tmp_path / "c.csv").write_text("id,dur,label\n1,0.1,0\n")
    with pytest.raises(DatasetError, match="lacks columns"):
        train(tmp_path / "c.csv", tmp_path / "b.csv", allow_row_mismatch=True, **kw)
    assert not (tmp_path / "m" / "e.json").exists()  # nothing written on failure


def test_missing_dataset_is_reported(tmp_path: Path, capsys: Any) -> None:
    from dectovar.phantom.train import main

    assert main(["--train", str(tmp_path / "nope.csv"), "--test", str(tmp_path / "nope2.csv")]) == 2
    assert "not found" in capsys.readouterr().err


def test_not_trained_api(api: Api) -> None:
    from dectovar.phantom.model import install

    install(None)
    api.make_user("v@x.test", "viewer")
    v = api.login("v@x.test")
    m = v.get("/api/v1/analysis/model").json()
    assert m["status"] == "not_trained" and m["evaluation"] is None and m["threshold"] is None
    assert len(m["features"]) == 12
    assert "No training dataset installed" in m["reason"] and "dectovar.phantom.train" in m["train_command"]
    assert v.get("/api/v1/analysis/anomalies").json()["total"] == 0
    d = v.get("/api/v1/analysis/score-distribution").json()
    assert d["threshold"] is None and len(d["bins"]) == 20 and d["bins"][0]["from"] == 0.0


def test_live_scoring_and_api(api: Api, trained: Any, monkeypatch: Any) -> None:
    """D37 / decision 20: with a model loaded and the default rules, every flow is scored and stored and shown under
    AI Analysis, but no phantom alert is raised; an admin who turns the rule on gets them."""
    from dectovar.core.config import get_settings
    from dectovar.phantom.model import install

    _, model, tmp = trained
    monkeypatch.setattr(get_settings(), "model_evaluation_path", tmp / "models" / "evaluation.json")
    install(model)
    try:
        admin, key = scan(api, n=5)  # 5 probes: no ARES alert, but scored
        t0 = datetime.now(UTC) - timedelta(seconds=5)
        normal = [
            flow(
                i,
                t0,
                src_ip="10.0.1.5",
                dst_ip="203.0.113.10",
                dst_port=443,
                conn_state="SF",
                duration_ms=900,
                bytes_out=2000,
                bytes_in=9000,
                packets_out=10,
                packets_in=12,
            )
            for i in range(20)
        ]
        upload = flow(
            99,
            t0,
            src_ip="10.0.1.6",
            dst_ip="203.0.113.77",
            dst_port=443,
            conn_state="SF",
            duration_ms=40_000,
            bytes_out=5_600_000,
            bytes_in=3000,
            packets_out=4000,
            packets_in=60,
        )
        rules = {r["id"]: r for r in admin.get("/api/v1/rules").json()["items"]}
        assert (
            rules["phantom.flow_anomaly"]["enabled"] is False
            and "Off by default" in (rules["phantom.flow_anomaly"]["description"])
        )
        assert all(r["enabled"] for k, r in rules.items() if k != "phantom.flow_anomaly")
        r = admin.post("/api/v1/ingest", json={"flows": [*normal, upload]}, headers={"X-Sensor-Key": key})
        assert r.status_code == 202
        m = admin.get("/api/v1/analysis/model").json()
        assert (
            m["status"] == "ready" and m["evaluation"]["rows"] == 1000 and m["threshold"] == round(model.threshold, 6)
        )
        an = admin.get("/api/v1/analysis/anomalies?window=15m").json()
        ips = {a["flow"]["src_ip"] for a in an["items"]}
        assert "10.0.1.6" in ips and "10.0.1.5" not in ips
        top = next(a for a in an["items"] if a["flow"]["src_ip"] == "10.0.1.6")
        assert top["score"] >= top["threshold"] and top["alert_id"] is None  # flagged, shown, but no alert
        assert abs(sum(f["contribution"] for f in top["features"]) - 1) < 0.01
        assert admin.get("/api/v1/alerts?rule_id=phantom.flow_anomaly").json()["total"] == 0
        flows = admin.get("/api/v1/flows?window=15m&limit=200").json()["items"]
        assert all(f["anomaly_score"] is not None for f in flows)
        d = admin.get("/api/v1/analysis/score-distribution?window=15m").json()
        assert sum(b["count"] for b in d["bins"]) == len(flows)
        # an admin turns the rule on: the same kind of flow now raises an alert
        r = admin.patch(
            "/api/v1/rules/phantom.flow_anomaly", json={"enabled": True}, headers={"X-Requested-With": "dectovar"}
        )
        assert r.status_code == 200 and r.json()["enabled"] is True
        r = admin.post(
            "/api/v1/ingest", json={"flows": [{**upload, "src_ip": "10.0.1.7"}]}, headers={"X-Sensor-Key": key}
        )
        alerts = admin.get("/api/v1/alerts?src_ip=10.0.1.7").json()["items"]
        assert [a["rule_id"] for a in alerts] == ["phantom.flow_anomaly"] and alerts[0]["module"] == "phantom"
        alert = admin.get(f"/api/v1/alerts/{alerts[0]['id']}").json()
        assert alert["evidence"]["features"] and alert["evidence"]["observations"][0]["comparison"] == "at_least"
        an = admin.get("/api/v1/analysis/anomalies?window=15m").json()["items"]
        assert next(a for a in an if a["flow"]["src_ip"] == "10.0.1.7")["alert_id"] == alerts[0]["id"]
    finally:
        install(None)


def test_phantom_rule_is_off_by_default_and_tests_use_their_own_data() -> None:
    """Decision 20 / D37: the phantom rule ships off, every other rule on. The suite never reads the developer's
    backend/data or qa/ results, so it passes the same with or without an installed model."""
    from dectovar.ares.rules import default_settings, merge_settings
    from dectovar.core.config import BACKEND_DIR, REPO_DIR, get_settings

    d = default_settings()
    assert d["phantom.flow_anomaly"].enabled is False
    assert all(s.enabled for rid, s in d.items() if rid != "phantom.flow_anomaly")
    assert merge_settings({"phantom.flow_anomaly": {"enabled": True}})["phantom.flow_anomaly"].enabled is True
    s = get_settings()
    for p in (
        s.data_dir,
        s.model_dir,
        s.model_evaluation_path,
        s.rule_evaluation_path,
        s.detection_limits_path,
        s.bench_results_path,
    ):
        assert not Path(p).resolve().is_relative_to(BACKEND_DIR / "data"), p
        assert not Path(p).resolve().is_relative_to(REPO_DIR / "qa"), p


def test_unofficial_source_needs_a_note(tmp_path: Path, capsys: Any) -> None:
    """D38 (ARMIN): the note saying the files are unofficial copies came only from --note, and a retrain without it
    dropped it from the results silently. A source other than the official page now requires a --note."""
    from dectovar.phantom.train import main, needs_note

    assert needs_note("https://github.com/x/y/releases/tag/v1", [])
    assert needs_note("https://huggingface.co/datasets/x", [])
    assert not needs_note("https://github.com/x/y", ["unofficial copy, checked against two others"])
    assert not needs_note("https://research.unsw.edu.au/projects/unsw-nb15-dataset", [])
    assert not needs_note(None, [])
    write_csv(tmp_path / "a.csv", 300, 50, 1)
    write_csv(tmp_path / "b.csv", 300, 50, 2)
    rc = main(
        [
            "--train",
            str(tmp_path / "a.csv"),
            "--test",
            str(tmp_path / "b.csv"),
            "--source-url",
            "https://github.com/x/y/releases/tag/v1",
            "--allow-row-count-mismatch",
        ]
    )
    err = capsys.readouterr().err
    assert rc == 2 and "not the official UNSW-NB15 page" in err and "--note" in err
