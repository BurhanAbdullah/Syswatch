"""The monitoring runtime is stdlib-only; only syswatch/security may import pyca/cryptography."""
import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _imports(path: Path):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            yield from (a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            yield node.module.split(".")[0]


def test_runtime_dependency_boundary():
    allowed = set(sys.stdlib_module_names) | {p.stem for p in (ROOT / "syswatch").rglob("*.py")} | {"syswatch"}
    bad = []
    for path in (ROOT / "syswatch").rglob("*.py"):
        rel = path.relative_to(ROOT)
        for name in _imports(path):
            if name == "cryptography" and rel.parts[:2] == ("syswatch", "security"):
                continue
            if name == "webview" and rel.parts[:2] == ("syswatch", "desktop"):
                continue
            if name not in allowed:
                bad.append(f"{rel}: {name}")
    assert not bad, bad


def test_core_modules_import_without_cryptography():
    """The service must start even when the optional provider is absent."""
    import subprocess
    code = ("import sys, builtins; real = builtins.__import__\n"
            "def guard(name, *a, **k):\n"
            "    if name.split('.')[0] == 'cryptography': raise ImportError('blocked for test')\n"
            "    return real(name, *a, **k)\n"
            "builtins.__import__ = guard\n"
            "sys.path.insert(0, sys.argv[1]); sys.path.insert(0, sys.argv[1] + '/syswatch/api')\n"
            "import server; s = server.crypto_status(); assert s['provider']['available'] is False, s\n"
            "assert server.agent_summary()['level'] in ('LOW','MEDIUM','HIGH','CRITICAL')\n")
    import os
    import tempfile
    with tempfile.TemporaryDirectory() as state:
        subprocess.run([sys.executable, "-c", code, str(ROOT)], check=True, timeout=60,
                       env=dict(os.environ, SYSWATCH_STATE_DIR=state))


def test_crypto_requirements_are_hash_pinned():
    text = (ROOT / "requirements-crypto.txt").read_text()
    assert "cryptography==51.0.1" in text and "--hash=sha256:" in text
    for line in text.splitlines():
        if "==" in line:
            assert line.rstrip().endswith("\\"), line
