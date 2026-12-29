"""PHANTOM: an IsolationForest over flow features that both UNSW-NB15 and DECTOVAR flows have.

Only features our flows carry are used (duration, bytes and packets each way, protocol). UNSW-NB15 fields such
as `state`, `service`, TTLs, jitter and window sizes are left out: our sensors do not produce them, and a model
that used them could not score our traffic.

The anomaly score is IsolationForest's `-score_samples`, in (0, 1]; higher is more unusual. A flow is anomalous
at or above the threshold chosen on the validation split.
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

log = logging.getLogger("dectovar.phantom")

MODEL_NAME = "phantom-isolation-forest"
MODEL_VERSION = "1"
MODEL_FILE = "phantom.joblib"

FEATURES: list[tuple[str, str]] = [
    ("log_duration_s", "Flow duration in seconds, log(1 + x)"),
    ("log_bytes_out", "Bytes sent by the source, log(1 + x)"),
    ("log_bytes_in", "Bytes sent by the destination, log(1 + x)"),
    ("log_packets_out", "Packets sent by the source, log(1 + x)"),
    ("log_packets_in", "Packets sent by the destination, log(1 + x)"),
    ("log_bytes_per_packet_out", "Mean bytes per source packet, log(1 + x)"),
    ("log_bytes_per_packet_in", "Mean bytes per destination packet, log(1 + x)"),
    ("log_out_in_ratio", "log((1 + bytes out) / (1 + bytes in))"),
    ("proto_tcp", "1 for TCP"),
    ("proto_udp", "1 for UDP"),
    ("proto_icmp", "1 for ICMP"),
    ("proto_other", "1 for any other protocol"),
]
FEATURE_NAMES = [n for n, _ in FEATURES]


def vector(
    duration_s: float, bytes_out: float, bytes_in: float, pk_out: float, pk_in: float, proto: str
) -> list[float]:
    l1p = math.log1p
    b_o, b_i = max(0.0, float(bytes_out)), max(0.0, float(bytes_in))
    p_o, p_i = max(0.0, float(pk_out)), max(0.0, float(pk_in))
    proto = (proto or "").lower()
    return [
        l1p(max(0.0, float(duration_s))),
        l1p(b_o),
        l1p(b_i),
        l1p(p_o),
        l1p(p_i),
        l1p(b_o / p_o if p_o else 0.0),
        l1p(b_i / p_i if p_i else 0.0),
        math.log((1.0 + b_o) / (1.0 + b_i)),
        1.0 if proto == "tcp" else 0.0,
        1.0 if proto == "udp" else 0.0,
        1.0 if proto == "icmp" else 0.0,
        0.0 if proto in ("tcp", "udp", "icmp") else 1.0,
    ]


def flow_vector(f: dict[str, Any]) -> list[float]:
    """A DECTOVAR flow (FlowIn fields) as a feature vector."""
    return vector(
        float(f.get("duration_ms") or 0.0) / 1000.0,
        f.get("bytes_out", 0),
        f.get("bytes_in", 0),
        f.get("packets_out", 0),
        f.get("packets_in", 0),
        str(f.get("protocol", "")),
    )


@dataclass
class PhantomModel:
    forest: Any
    threshold: float
    medians: list[float]
    scales: list[float]  # IQR, floored, for attribution
    meta: dict[str, Any] = field(default_factory=dict)

    def scores(self, x: np.ndarray) -> np.ndarray:
        return -self.forest.score_samples(x)

    def attribution(self, row: list[float]) -> list[dict[str, Any]]:
        """How far each feature is from the normal training median, in IQRs; shares sum to 1."""
        dev = [abs(v - m) / s for v, m, s in zip(row, self.medians, self.scales, strict=True)]
        total = sum(dev) or 1.0
        out = [
            {
                "name": n,
                "value": round(v, 4),
                "baseline_median": round(m, 4),
                "contribution": round(d / total, 4),
                "threshold": self.threshold,
            }
            for n, v, m, d in zip(FEATURE_NAMES, row, self.medians, dev, strict=True)
        ]
        return sorted(out, key=lambda f: -f["contribution"])

    def scorer(self, flows: list[dict[str, Any]]) -> list[tuple[float, list[dict[str, Any]], bool] | None]:
        if not flows:
            return []
        rows = [flow_vector(f) for f in flows]
        s = self.scores(np.asarray(rows, dtype=float))
        out: list[tuple[float, list[dict[str, Any]], bool] | None] = []
        for row, score in zip(rows, s, strict=True):
            hit = bool(score >= self.threshold)
            # attribution costs a little; only anomalous flows carry it
            out.append((float(score), self.attribution(row) if hit else [], hit))
        return out


def save(model: PhantomModel, path: Path) -> None:
    import joblib

    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "forest": model.forest,
            "threshold": model.threshold,
            "medians": model.medians,
            "scales": model.scales,
            "meta": model.meta,
        },
        path,
    )


def load(path: Path) -> PhantomModel | None:
    if not path.is_file():
        return None
    try:
        import joblib

        d = joblib.load(path)  # noqa: S301 - our own artefact, written by `dectovar.phantom.train`
        return PhantomModel(d["forest"], float(d["threshold"]), list(d["medians"]), list(d["scales"]), d["meta"])
    except Exception:  # noqa: BLE001 - a bad file means "not trained", never a failed start
        log.exception("could not load %s; PHANTOM is off", path)
        return None


_current: PhantomModel | None = None


def current() -> PhantomModel | None:
    return _current


def install(model: PhantomModel | None) -> None:
    """Make `model` the live scorer (None turns scoring off)."""
    global _current
    from dectovar.orchestrator.pipeline import pipeline

    _current = model
    pipeline.scorer = model.scorer if model is not None else None


def load_installed() -> PhantomModel | None:
    from dectovar.core.config import get_settings

    m = load(Path(get_settings().model_dir) / MODEL_FILE)
    install(m)
    if m is not None:
        log.info("PHANTOM model loaded (threshold %.4f, trained %s)", m.threshold, m.meta.get("trained_at"))
    return m
