"""Watch-loop timing: how often SYSWATCH samples, given power source and the user's mode.

Pure logic plus two small probes. Standard library only (repo rule). An unknown power
source is treated as plugged in, so protection never slows down because a probe failed.
"""
from __future__ import annotations

import ctypes
import re
import subprocess
import sys
from typing import Callable, Optional

FULL_SPEED = "full_speed"
LOW_POWER = "low_power"
MODES = (FULL_SPEED, LOW_POWER)

# Seconds between samples. Low power waits longer on battery only.
INTERVAL_FULL_SPEED = 2.0
INTERVAL_LOW_POWER_AC = 5.0
INTERVAL_LOW_POWER_BATTERY = 15.0
MIN_INTERVAL = 1.0
MAX_INTERVAL = 300.0


def interval_for(mode: str, on_battery: Optional[bool]) -> float:
    """Return the sampling interval in seconds for a mode and a power state."""
    if mode not in MODES:
        raise ValueError(f"unknown power mode: {mode!r}")
    if mode == FULL_SPEED:
        return INTERVAL_FULL_SPEED
    if on_battery:
        return INTERVAL_LOW_POWER_BATTERY
    return INTERVAL_LOW_POWER_AC


def clamp_interval(seconds: float) -> float:
    return min(max(float(seconds), MIN_INTERVAL), MAX_INTERVAL)


def _windows_on_battery() -> Optional[bool]:
    class SYSTEM_POWER_STATUS(ctypes.Structure):
        _fields_ = [("ACLineStatus", ctypes.c_byte), ("BatteryFlag", ctypes.c_byte),
                    ("BatteryLifePercent", ctypes.c_byte), ("SystemStatusFlag", ctypes.c_byte),
                    ("BatteryLifeTime", ctypes.c_ulong), ("BatteryFullLifeTime", ctypes.c_ulong)]
    status = SYSTEM_POWER_STATUS()
    if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(status)):
        return None
    if status.ACLineStatus == 0:
        return True
    if status.ACLineStatus == 1:
        return False
    return None  # 255 = unknown


_PMSET = re.compile(r"Now drawing from '([^']+)'")


def _macos_on_battery(runner: Callable[..., str] = None) -> Optional[bool]:
    run = runner or (lambda args: subprocess.run(args, capture_output=True, text=True, timeout=5,
                                                 check=True).stdout)
    try:
        out = run(["/usr/bin/pmset", "-g", "batt"])
    except (OSError, subprocess.SubprocessError):
        return None
    match = _PMSET.search(out)
    if not match:
        return None
    return match.group(1) == "Battery Power"


def on_battery() -> Optional[bool]:
    """True on battery, False plugged in, None when the source cannot be read."""
    if sys.platform == "win32":
        try:
            return _windows_on_battery()
        except (AttributeError, OSError):
            return None
    if sys.platform == "darwin":
        return _macos_on_battery()
    return None
