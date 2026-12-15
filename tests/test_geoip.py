"""Tests for the offline, optional GeoIP resolver."""
import sys
from pathlib import Path
REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "syswatch" / "agent"))
import geoip  # type: ignore


def _reset():
    geoip._loaded = False


def test_no_database_means_no_location(monkeypatch, tmp_path):
    monkeypatch.setenv("SYSWATCH_GEOIP_DB", str(tmp_path / "missing.csv"))
    _reset()
    assert geoip.status()["available"] is False
    assert geoip.resolve("8.8.8.8") is None


def test_resolves_public_ip_from_local_csv(monkeypatch, tmp_path):
    db = tmp_path / "geoip.csv"
    # ip_from,ip_to,country,country_name,lat,lon  (8.8.8.0/24 block)
    lo = 134744064  # int(8.8.8.0)
    hi = 134744319  # int(8.8.8.255)
    db.write_text(f'{lo},{hi},US,United States,37.751,-97.822\n', encoding="utf-8")
    monkeypatch.setenv("SYSWATCH_GEOIP_DB", str(db))
    _reset()
    assert geoip.status()["available"] is True
    got = geoip.resolve("8.8.8.8")
    assert got and got["country"] == "US"
    assert round(got["lat"], 1) == 37.8
    # private / loopback / out-of-range never locate
    assert geoip.resolve("192.168.1.5") is None
    assert geoip.resolve("1.1.1.1") is None
    _reset()


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-v"]))
