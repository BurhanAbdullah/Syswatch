"""Tests for the local anomaly model (Personal edition).

The model learns this host's normal from its own history and flags deviations,
with abstention when evidence is thin and resistance to a poisoned baseline.
"""
import random
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "syswatch" / "agent"))
import anomaly_model as am  # type: ignore  # noqa: E402


def _normal(n, seed=1):
    rng = random.Random(seed)
    return [{"cpu": rng.gauss(20, 3), "mem": rng.gauss(40, 4),
             "connections": rng.gauss(10, 2)} for _ in range(n)]


def test_abstains_without_enough_history():
    m = am.LocalAnomalyModel().fit(_normal(5))
    out = m.score({"cpu": 20, "mem": 40, "connections": 10})
    assert out["status"] == "INSUFFICIENT_EVIDENCE"
    assert out["level"] == "UNKNOWN"


def test_normal_sample_scores_low_once_trained():
    m = am.LocalAnomalyModel().fit(_normal(200))
    out = m.score({"cpu": 21, "mem": 41, "connections": 11})
    assert out["status"] == "OK"
    assert out["level"] == "NORMAL"
    assert out["score"] < am.ELEVATED_Z


def test_clear_anomaly_scores_high():
    m = am.LocalAnomalyModel().fit(_normal(200))
    out = m.score({"cpu": 99, "mem": 40, "connections": 10})
    assert out["status"] == "OK"
    assert out["level"] in ("ELEVATED", "HIGH")
    assert out["top_driver"] == "cpu"


def test_robust_to_a_poisoned_baseline():
    # A handful of extreme samples must not blow up the learned normal, so a
    # genuinely normal reading still reads normal (median/MAD resist this).
    history = _normal(200) + [{"cpu": 100000, "mem": 100000, "connections": 100000}] * 10
    m = am.LocalAnomalyModel().fit(history)
    out = m.score({"cpu": 21, "mem": 41, "connections": 11})
    assert out["level"] == "NORMAL"


def test_confidence_rises_with_history():
    low = am.LocalAnomalyModel().fit(_normal(30)).score({"cpu": 20, "mem": 40, "connections": 10})
    high = am.LocalAnomalyModel().fit(_normal(400)).score({"cpu": 20, "mem": 40, "connections": 10})
    assert high["confidence"] >= low["confidence"]


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))
