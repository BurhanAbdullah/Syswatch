#!/usr/bin/env python3
"""Startup hardening checks for the SYSWATCH service.

Runs integrity verification and license loading once, prints a clear banner,
and decides whether the service may continue.

Policy, stated plainly:

* Integrity "ok" or "unconfigured" (a development build with no manifest):
  continue.
* Integrity "tampered": a protected file changed after it was signed. This is
  serious for a security tool, so the service refuses to start unless the
  operator sets SYSWATCH_ALLOW_TAMPER=1 to override deliberately.
* License: informational at startup. Paid features check the license when
  they run. A missing or expired license never blocks the service, it just
  keeps Pro features off.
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
    integrity = _verify.verify(root)
    lic = _license.current_license(refresh=True)

    print("[SYSWATCH] integrity: %s - %s" % (integrity.status, integrity.detail))
    if integrity.mismatches:
        for item in integrity.mismatches[:10]:
            print("[SYSWATCH]   %s: %s" % (item["problem"], item["file"]))

    print("[SYSWATCH] license: edition=%s valid=%s (%s)" % (
        lic.edition, lic.valid, lic.reason))

    if integrity.status in ("tampered", "error"):
        if os.environ.get("SYSWATCH_ALLOW_TAMPER") == "1":
            print("[SYSWATCH] WARNING: integrity check failed but "
                  "SYSWATCH_ALLOW_TAMPER=1 is set, continuing anyway.")
        else:
            print("[SYSWATCH] REFUSING TO START: shipped files failed their "
                  "integrity check. The scan engine cannot be trusted.")
            print("[SYSWATCH] If this change was intentional, rebuild the "
                  "signed manifest, or set SYSWATCH_ALLOW_TAMPER=1 to override.")
            raise SystemExit(3)

    return {"integrity": integrity.to_dict(), "license": lic.summary()}


if __name__ == "__main__":
    import json
    print(json.dumps(run_startup_checks(), indent=2))
