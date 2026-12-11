import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

VECTORS = Path(__file__).resolve().parent / "vectors"

cryptography = pytest.importorskip("cryptography", reason="install requirements-crypto.txt to run crypto tests")


def load_vectors(name: str) -> dict:
    return json.loads((VECTORS / name).read_text())


@pytest.fixture
def ring(tmp_path, monkeypatch):
    from syswatch.security.keystore import FileBackend, KeyRing
    monkeypatch.setenv("SYSWATCH_KEY_DIR", str(tmp_path / "keys"))
    r = KeyRing(tmp_path / "keys", FileBackend(tmp_path / "keys"))
    r.create("aead")
    return r
