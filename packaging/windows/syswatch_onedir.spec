# PyInstaller one-folder build used by the Windows installer and portable ZIP.
# One-folder (not one-file) so the SCM-started service does not unpack itself
# into a temp directory on every start.
import os
from pathlib import Path

ROOT = Path(SPEC).resolve().parents[2]
VERSION_FILE = Path(os.environ["SYSWATCH_VERSION_FILE"])
a = Analysis(
    [str(ROOT / "syswatch" / "windows_app.py")],
    pathex=[str(ROOT), str(ROOT / "syswatch" / "agent"), str(ROOT / "syswatch" / "licensing"),
            str(ROOT / "syswatch" / "integrity")],
    binaries=[],
    datas=[(str(ROOT / "web"), "web"), (str(VERSION_FILE), "."), (str(ROOT / "LICENSE"), ".")],
    hiddenimports=[
        "syswatch.platform_windows", "syswatch.platform_runtime", "syswatch.windows_service",
        "syswatch.api.server", "syswatch.security", "syswatch.security.cli", "syswatch.security.keystore",
        "syswatch.security.aead", "syswatch.security.backup", "syswatch.security.pq",
        "syswatch.security.state_codec", "syswatch.security.benchmark",
        "causal_engine", "behavioral_baseline", "network_intelligence", "filesystem_behavior",
        "prediction_engine", "policy_engine", "_ed25519_pure", "license", "manifest", "verify", "startup",
    ],
    hookspath=[], hooksconfig={}, runtime_hooks=[], excludes=["tkinter"], noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="syswatch", debug=False, strip=False, upx=False,
          console=True, version=os.environ.get("SYSWATCH_WIN_VERSION_INFO") or None)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="syswatch")
