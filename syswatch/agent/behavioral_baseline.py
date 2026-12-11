#!/usr/bin/env python3
"""Small, local-only behavioral baseline for host telemetry.

The baseline is descriptive, not an automated verdict: it reports deviation from
recent host behavior and never takes action on its own.
"""
import json
import math
import os
import time
from pathlib import Path

DEFAULT_STATE = Path(__file__).resolve().parents[2] / 'runtime' / 'behavior_baseline.json'
FEATURES = ('cpu', 'memory', 'disk', 'processes', 'load1')
MAX_SAMPLES = 600


def _stats(values):
    if not values:
        return {'mean': 0.0, 'stddev': 0.0, 'samples': 0}
    mean = sum(values) / len(values)
    variance = sum((x - mean) ** 2 for x in values) / len(values)
    return {'mean': round(mean, 3), 'stddev': round(math.sqrt(variance), 3), 'samples': len(values)}


class Baseline:
    def __init__(self, state=None):
        self.state = Path(state or DEFAULT_STATE)
        self.state.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.state, 0o600)
        except OSError:
            pass
        self.samples = []
        self.load()

    def load(self):
        try:
            data = json.loads(self.state.read_text())
            if isinstance(data, dict) and isinstance(data.get('samples'), list):
                self.samples = [x for x in data['samples'] if isinstance(x, dict)][-MAX_SAMPLES:]
            else:
                self.samples = []
        except (OSError, ValueError, TypeError):
            self.samples = []

    def _save(self):
        payload = json.dumps({'version': 1, 'samples': self.samples[-MAX_SAMPLES:]}, indent=2)
        # Unique, exclusively created temp file (audit SW-2026-008): a fixed
        # '.tmp' name raced between concurrent dashboard requests and would
        # follow a planted symlink.
        import tempfile
        fd, tmp = tempfile.mkstemp(prefix='.baseline-', dir=str(self.state.parent))
        try:
            with os.fdopen(fd, 'w') as handle:
                handle.write(payload)
            os.replace(tmp, self.state)
        except BaseException:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            raise

    def observe(self, metrics):
        sample = {
            'ts': int(time.time()),
            'cpu': float(metrics.get('cpu', 0)),
            'memory': float(metrics.get('memory', 0)),
            'disk': float(metrics.get('disk', 0)),
            'processes': float(metrics.get('processes', 0)),
            'load1': float(metrics.get('load', {}).get('1m', 0)),
        }
        history = self.samples[-MAX_SAMPLES:]
        stats = {k: _stats([float(x.get(k, 0)) for x in history]) for k in FEATURES}
        deviations = {}
        for k in FEATURES:
            s = stats[k]
            if s['samples'] < 10:
                deviations[k] = None
            elif s['stddev'] < 1e-9:
                # A constant learned baseline is still meaningful: a changed
                # observation is an unambiguous deviation, while an identical
                # observation remains normal rather than producing infinity.
                deviations[k] = 0.0 if abs(sample[k] - s['mean']) < 1e-9 else None
            else:
                deviations[k] = round(abs(sample[k] - s['mean']) / s['stddev'], 2)
        self.samples.append(sample)
        self._save()
        valid = [v for v in deviations.values() if v is not None]
        return {
            'ready': len(self.samples) >= 10,
            'samples': len(self.samples),
            'deviation_sigma': deviations,
            'max_deviation_sigma': round(max(valid), 2) if valid else None,
            'status': 'BASELINING' if len(self.samples) < 10 else ('ELEVATED' if max(valid, default=0) >= 3 else 'NORMAL'),
            'updated_at': sample['ts'],
        }


baseline = Baseline()


def observe(metrics):
    return baseline.observe(metrics)
