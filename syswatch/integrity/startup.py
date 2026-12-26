#!/usr/bin/env python3
"""Startup integrity and licence checks for SYSWATCH.

Development checkouts may run without a signed manifest. Release services set
SYSWATCH_REQUIRE_INTEGRITY=1 and must never start without a valid signed
manifest. The explicit tamper override is development-only and cannot bypass
the production release gate.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_HERE.parent / "licensing"))

import verify as _verify  # type: ignore
import license as _license  # type: ignore


def run_startup_checks(root: Path | None = None) -> dict:
    require_integrity = os.environ.get("SYSWATCH_REQUIRE_INTEGRITY") == "1"
    integrity = _verify.verify(root)
    lic = _license.current_license(refresh=True)

    print("[SYSWATCH] integrity: %s - %s" % (integrity.status, integrity.detail))
    if integrity.mismatches:
        for item in integrity.mismatches[:10]:
            print("[SYSWATCH]   %s: %s" % (item["problem"], item["file"]))

    print("[SYSWATCH] license: edition=%s valid=%s (%s)" % (
        lic.edition, lic.valid, lic.reason))

    if require_integrity and integrity.status != "ok":
        print("[SYSWATCH] REFUSING TO START: this release requires a valid signed integrity manifest.")
        raise SystemExit(3)

    if integrity.status in ("tampered", "error"):
        if not require_integrity and os.environ.get("SYSWATCH_ALLOW_TAMPER") == "1":
            print("[SYSWATCH] WARNING: integrity check failed but the development override is set.")
        else:
            print("[SYSWATCH] REFUSING TO START: shipped files failed their integrity check.")
            raise SystemExit(3)

    return {"integrity": integrity.to_dict(), "license": lic.summary()}


if __name__ == "__main__":
    import json
    print(json.dumps(run_startup_checks(), indent=2))
