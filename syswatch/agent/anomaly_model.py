#!/usr/bin/env python3
"""Local, privacy-preserving anomaly model for SYSWATCH (Personal edition).

It trains only on this host's own metric history, which stays on the machine.
No cloud, no external dataset, no telemetry upload. It learns each feature's
normal range with robust statistics (median and median absolute deviation),
which resist outliers and baseline poisoning far better than mean and standard
deviation, and it flags deviations with a score, a level, and an explicit
uncertainty state.

Honest scope. This improves local anomaly detection on one host. It is not
malware detection, it does not identify specific threats, and it does not
replace an enterprise EDR. When it has too little history to judge, it returns
INSUFFICIENT_EVIDENCE rather than guessing, in keeping with SYSWATCH's
uncertainty-aware design. Pure standard library, so the runtime stays
dependency-free.
"""
from __future__ import annotations

import statistics
from typing import Iterable, Mapping

MIN_SAMPLES = 30          # below this the model abstains
MAD_TO_SIGMA = 1.4826     # scales MAD to a normal-equivalent standard deviation
ELEVATED_Z = 3.0
HIGH_Z = 6.0
EPS = 1e-9


def _is_number(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


class LocalAnomalyModel:
    """Online robust per-feature anomaly detector trained on host behavior."""

    def __init__(self, min_samples: int = MIN_SAMPLES):
        self.min_samples = int(min_samples)
        self.stats: dict[str, tuple[float, float]] = {}  # feature -> (median, mad)
        self.n = 0

    def fit(self, samples: Iterable[Mapping]) -> "LocalAnomalyModel":
        columns: dict[str, list[float]] = {}
        count = 0
        for sample in samples:
            count += 1
            for key, value in sample.items():
                if _is_number(value):
                    columns.setdefault(key, []).append(float(value))
        self.n = count
        self.stats = {}
        for key, values in columns.items():
            median = statistics.median(values)
            mad = statistics.median([abs(x - median) for x in values])
            self.stats[key] = (median, mad)
        return self

    @property
    def ready(self) -> bool:
        return self.n >= self.min_samples and bool(self.stats)

    def _robust_z(self, feature: str, value: float) -> float:
        median, mad = self.stats[feature]
        sigma = mad * MAD_TO_SIGMA
        if sigma < EPS:
            # The feature never varied in training. Any change is a hard signal.
            return 0.0 if abs(value - median) < EPS else HIGH_Z
        return abs(value - median) / sigma

    def score(self, sample: Mapping) -> dict:
        if not self.ready:
            return {
                "status": "INSUFFICIENT_EVIDENCE",
                "samples": self.n,
                "needed": self.min_samples,
                "score": 0.0,
                "level": "UNKNOWN",
                "confidence": 0.0,
                "features": {},
            }

        per_feature: dict[str, float] = {}
        for key, value in sample.items():
            if key in self.stats and _is_number(value):
                per_feature[key] = round(self._robust_z(key, float(value)), 3)

        if not per_feature:
            return {
                "status": "INSUFFICIENT_EVIDENCE",
                "samples": self.n,
                "needed": self.min_samples,
                "score": 0.0,
                "level": "UNKNOWN",
                "confidence": 0.0,
                "features": {},
            }

        score = max(per_feature.values())
        level = "HIGH" if score >= HIGH_Z else ("ELEVATED" if score >= ELEVATED_Z else "NORMAL")
        coverage = len(per_feature) / max(len(self.stats), 1)
        confidence = round(min(1.0, self.n / (self.min_samples * 4.0)) * coverage, 3)
        drivers = sorted(per_feature.items(), key=lambda kv: kv[1], reverse=True)
        return {
            "status": "OK",
            "score": round(score, 3),
            "level": level,
            "confidence": confidence,
            "samples": self.n,
            "features": per_feature,
            "top_driver": drivers[0][0] if drivers else None,
        }


def analyze(history: Iterable[Mapping], current: Mapping, min_samples: int = MIN_SAMPLES) -> dict:
    """Train on history and score the current sample in one call."""
    return LocalAnomalyModel(min_samples=min_samples).fit(history).score(current)
