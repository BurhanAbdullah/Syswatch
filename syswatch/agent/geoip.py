#!/usr/bin/env python3
"""Offline, optional IP geolocation for SYSWATCH.

SYSWATCH never contacts an external geolocation service, because it is
local-first and private. This resolver answers "where" only from a GeoIP
database that the operator has placed on the machine. No database means no
location, reported honestly, never guessed.

Provide a CSV database at $SYSWATCH_GEOIP_DB, or /etc/syswatch/geoip.csv, or
<repo>/runtime/geoip.csv. Accepted row shapes (IPv4, integer ranges, the
common IP2Location LITE layouts):

    ip_from,ip_to,country_code,country_name,latitude,longitude
    ip_from,ip_to,country_code,country_name,region,city,latitude,longitude

Pure standard library, so the runtime stays dependency-free.
"""
from __future__ import annotations

import bisect
import csv
import ipaddress
import os
from pathlib import Path

_loaded = False
_path = None
_starts: list[int] = []
_rows: list[tuple[int, dict]] = []  # (end_ip, record)


def _candidates() -> tuple:
    # Read the environment at call time, not import time, so a database path
    # configured after import is honored.
    return (
        os.environ.get("SYSWATCH_GEOIP_DB", ""),
        "/etc/syswatch/geoip.csv",
        str(Path(__file__).resolve().parents[2] / "runtime" / "geoip.csv"),
    )


def _db_path() -> str | None:
    for candidate in _candidates():
        if candidate and Path(candidate).is_file():
            return candidate
    return None


def _to_int(value: str) -> int | None:
    value = value.strip().strip('"')
    if value.isdigit():
        return int(value)
    try:
        return int(ipaddress.ip_address(value))
    except ValueError:
        return None


def _load() -> None:
    global _loaded, _path, _starts, _rows
    _loaded = True
    _path = _db_path()
    _starts, _rows = [], []
    if not _path:
        return
    pairs = []
    try:
        with open(_path, newline="", encoding="utf-8", errors="replace") as fh:
            for row in csv.reader(fh):
                if len(row) < 6:
                    continue
                lo, hi = _to_int(row[0]), _to_int(row[1])
                if lo is None or hi is None:
                    continue  # skips a header row too
                country = row[2].strip().strip('"')
                if len(row) >= 8:
                    city = row[5].strip().strip('"')
                    lat, lon = row[6], row[7]
                else:
                    city = ""
                    lat, lon = row[4], row[5]
                try:
                    rec = {"country": country, "city": city,
                           "lat": float(lat), "lon": float(lon)}
                except ValueError:
                    continue
                pairs.append((lo, hi, rec))
    except OSError:
        _path = None
        return
    pairs.sort(key=lambda p: p[0])
    _starts = [p[0] for p in pairs]
    _rows = [(p[1], p[2]) for p in pairs]


def status() -> dict:
    if not _loaded:
        _load()
    return {"available": bool(_path), "path": _path, "entries": len(_rows)}


def resolve(ip: str | None) -> dict | None:
    """Return {country, city, lat, lon} for a public IPv4, or None."""
    if not _loaded:
        _load()
    if not _path or not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version != 4 or not addr.is_global:
        return None  # private, loopback and IPv6 are not located
    n = int(addr)
    i = bisect.bisect_right(_starts, n) - 1
    if 0 <= i < len(_rows):
        end_ip, rec = _rows[i]
        if n <= end_ip:
            return dict(rec)
    return None
