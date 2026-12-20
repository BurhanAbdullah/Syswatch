"""Watch-loop power policy: pure logic tests (no real probe is needed)."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

from syswatch.agent import power_policy as pp  # noqa: E402


def test_full_speed_ignores_power_source():
    assert pp.interval_for(pp.FULL_SPEED, True) == pp.INTERVAL_FULL_SPEED
    assert pp.interval_for(pp.FULL_SPEED, False) == pp.INTERVAL_FULL_SPEED
    assert pp.interval_for(pp.FULL_SPEED, None) == pp.INTERVAL_FULL_SPEED


def test_low_power_waits_longer_only_on_battery():
    assert pp.interval_for(pp.LOW_POWER, True) == pp.INTERVAL_LOW_POWER_BATTERY
    assert pp.interval_for(pp.LOW_POWER, False) == pp.INTERVAL_LOW_POWER_AC
    assert pp.INTERVAL_LOW_POWER_BATTERY > pp.INTERVAL_LOW_POWER_AC > pp.INTERVAL_FULL_SPEED


def test_unknown_power_source_is_never_slower_than_plugged_in():
    assert pp.interval_for(pp.LOW_POWER, None) == pp.INTERVAL_LOW_POWER_AC


def test_unknown_mode_is_rejected():
    with pytest.raises(ValueError):
        pp.interval_for("turbo", False)


def test_clamp_keeps_intervals_in_bounds():
    assert pp.clamp_interval(0.1) == pp.MIN_INTERVAL
    assert pp.clamp_interval(10_000) == pp.MAX_INTERVAL
    assert pp.clamp_interval(7) == 7.0


def test_macos_parses_battery_and_ac_and_unknown():
    assert pp._macos_on_battery(lambda a: "Now drawing from 'Battery Power'\n -InternalBattery") is True
    assert pp._macos_on_battery(lambda a: "Now drawing from 'AC Power'\n") is False
    assert pp._macos_on_battery(lambda a: "no idea") is None


def test_macos_probe_failure_is_unknown():
    def boom(args):
        raise OSError("pmset missing")
    assert pp._macos_on_battery(boom) is None
