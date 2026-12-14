#!/usr/bin/env python3
"""Controlled sanity benchmark for the local anomaly model.

IMPORTANT: this uses synthetic data. It is a controlled check that the model
behaves sensibly and beats a naive fixed threshold on a known signal. It is
NOT evidence of real-world malware detection or of any competitive claim. Real
efficacy needs real labeled host telemetry, which this benchmark does not have.

It builds a stream of "normal" host metrics with a few injected anomalies,
then compares the robust model against a fixed-threshold baseline on
precision, recall, F1, and false positives.

Run: python3 research/benchmarks/anomaly_benchmark.py
"""
from __future__ import annotations

import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "syswatch" / "agent"))
import anomaly_model as am  # type: ignore


def make_stream(n=600, anomaly_rate=0.05, seed=7):
    rng = random.Random(seed)
    rows, labels = [], []
    for _ in range(n):
        if rng.random() < anomaly_rate:
            rows.append({"cpu": rng.uniform(85, 100), "mem": rng.gauss(40, 4),
                         "connections": rng.uniform(40, 80)})
            labels.append(1)
        else:
            rows.append({"cpu": rng.gauss(20, 3), "mem": rng.gauss(40, 4),
                         "connections": rng.gauss(10, 2)})
            labels.append(0)
    return rows, labels


def prf(tp, fp, fn):
    p = tp / (tp + fp) if (tp + fp) else 0.0
    r = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * p * r / (p + r) if (p + r) else 0.0
    return p, r, f1


def evaluate():
    rows, labels = make_stream()
    warmup = 150  # the model trains on a rolling window of prior normal-ish data

    model_tp = model_fp = model_fn = 0
    base_tp = base_fp = base_fn = 0

    for i in range(warmup, len(rows)):
        history = rows[max(0, i - warmup):i]
        model = am.LocalAnomalyModel().fit(history)
        verdict = model.score(rows[i])
        model_alarm = verdict["status"] == "OK" and verdict["level"] in ("ELEVATED", "HIGH")

        # Naive baseline: a fixed CPU threshold, the kind of rule a tool ships
        # without learning the host.
        base_alarm = rows[i]["cpu"] >= 80

        truth = labels[i]
        for alarm, bucket in ((model_alarm, "model"), (base_alarm, "base")):
            if alarm and truth:
                if bucket == "model": model_tp += 1
                else: base_tp += 1
            elif alarm and not truth:
                if bucket == "model": model_fp += 1
                else: base_fp += 1
            elif not alarm and truth:
                if bucket == "model": model_fn += 1
                else: base_fn += 1

    mp, mr, mf = prf(model_tp, model_fp, model_fn)
    bp, br, bf = prf(base_tp, base_fp, base_fn)
    print("Scenario A: one host, clean universal CPU spike")
    print(f"  robust model   : precision={mp:.2f} recall={mr:.2f} f1={mf:.2f} fp={model_fp}")
    print(f"  fixed threshold: precision={bp:.2f} recall={br:.2f} f1={bf:.2f} fp={base_fp}")
    print("  note: a fixed threshold wins on a clean universal signal. That is honest.")
    return {"model_f1": mf, "baseline_f1": bf}


def evaluate_varied_hosts():
    """Where the model actually earns its place: machines whose normal differs.

    A fixed CPU threshold cannot fit every host. Set it at 80 and it misses a
    quiet machine whose anomaly is 60, or false-alarms on a busy machine that
    idles at 85. The per-host model learns each machine's own normal.
    """
    rng = random.Random(11)
    model_tp = model_fp = model_fn = 0
    base_tp = base_fp = base_fn = 0
    for normal_cpu in (8, 20, 55, 85):          # four very different machines
        warmup = [{"cpu": rng.gauss(normal_cpu, 2), "mem": rng.gauss(40, 4),
                   "connections": rng.gauss(10, 2)} for _ in range(150)]
        model = am.LocalAnomalyModel().fit(warmup)
        for _ in range(120):
            anomaly = rng.random() < 0.08
            cpu = (normal_cpu + rng.uniform(25, 40)) if anomaly else rng.gauss(normal_cpu, 2)
            sample = {"cpu": cpu, "mem": rng.gauss(40, 4), "connections": rng.gauss(10, 2)}
            v = model.score(sample)
            m_alarm = v["status"] == "OK" and v["level"] in ("ELEVATED", "HIGH")
            b_alarm = cpu >= 80
            for alarm, who in ((m_alarm, "m"), (b_alarm, "b")):
                if alarm and anomaly:
                    if who == "m": model_tp += 1
                    else: base_tp += 1
                elif alarm and not anomaly:
                    if who == "m": model_fp += 1
                    else: base_fp += 1
                elif not alarm and anomaly:
                    if who == "m": model_fn += 1
                    else: base_fn += 1
    mp, mr, mf = prf(model_tp, model_fp, model_fn)
    bp, br, bf = prf(base_tp, base_fp, base_fn)
    print("Scenario B: many machines with different normal CPU")
    print(f"  robust model   : precision={mp:.2f} recall={mr:.2f} f1={mf:.2f} fp={model_fp}")
    print(f"  fixed threshold: precision={bp:.2f} recall={br:.2f} f1={bf:.2f} fp={base_fp}")
    print("  note: the per-host model adapts; the fixed threshold cannot fit every host.")
    return {"model_f1": mf, "baseline_f1": bf}


if __name__ == "__main__":
    print("Controlled synthetic sanity benchmark (NOT real-world efficacy)\n")
    evaluate()
    print()
    evaluate_varied_hosts()
