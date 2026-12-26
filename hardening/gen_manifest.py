#!/usr/bin/env python3
"""Generate and sign the SYSWATCH integrity manifest at build/release time.

Run this after the release tree is assembled and before packaging. It hashes
every protected file, signs the manifest with the build-integrity key, and
writes manifest.json and manifest.sig into syswatch/integrity/.

  python3 hardening/gen_manifest.py keygen            # once, provisions the key
  python3 hardening/gen_manifest.py build --build-id "v1.0.0"

In release CI, store the integrity seed as a secret and pass it with
--seed-hex instead of keeping it on disk. The license signing key is a
different key and is never needed here.
"""
from __future__ import annotations

import argparse
import os
import re
import secrets
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
INTEGRITY = REPO / "syswatch" / "integrity"
LICENSING = REPO / "syswatch" / "licensing"
sys.path.insert(0, str(INTEGRITY))
sys.path.insert(0, str(LICENSING))

import _ed25519_pure as ed  # noqa: E402
import manifest as m  # noqa: E402

KEY_DIR = REPO / "hardening" / "keys"
SEED_FILE = KEY_DIR / "integrity_signing.seed"
PUB_FILE = KEY_DIR / "integrity_signing.pub"
VERIFY_MODULE = INTEGRITY / "verify.py"
MANIFEST_JSON = INTEGRITY / "manifest.json"
MANIFEST_SIG = INTEGRITY / "manifest.sig"


def cmd_keygen(args: argparse.Namespace) -> int:
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    if SEED_FILE.exists() and not args.force:
        print(f"Refusing to overwrite {SEED_FILE}. Use --force if you are certain.")
        return 1
    seed = secrets.token_bytes(32)
    _, pub = ed.generate_keypair(seed)
    fd = os.open(str(SEED_FILE), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(seed.hex() + "\n")
    PUB_FILE.write_text(pub.hex() + "\n", encoding="utf-8")

    text = VERIFY_MODULE.read_text(encoding="utf-8")
    text = re.sub(
        r'INTEGRITY_PUBLIC_KEY_HEX = "[0-9a-fA-F]{64}"',
        f'INTEGRITY_PUBLIC_KEY_HEX = "{pub.hex()}"',
        text, count=1,
    )
    VERIFY_MODULE.write_text(text, encoding="utf-8")
    print("Generated integrity signing key.")
    print(f"  private seed : {SEED_FILE}  (keep secret)")
    print(f"  public key   : {pub.hex()}")
    print(f"  provisioned into {VERIFY_MODULE.relative_to(REPO)}")
    return 0


def _resolve_seed(args: argparse.Namespace) -> bytes:
    raw = args.seed_hex or os.environ.get("SYSWATCH_INTEGRITY_SEED_HEX", "")
    if raw:
        try:
            seed = bytes.fromhex(raw.strip())
        except ValueError as exc:
            raise SystemExit("SYSWATCH integrity seed must be 64 hexadecimal characters.") from exc
    elif SEED_FILE.exists():
        seed = bytes.fromhex(SEED_FILE.read_text(encoding="utf-8").strip())
    else:
        raise SystemExit("No integrity seed. Configure SYSWATCH_INTEGRITY_SEED_HEX or run 'keygen'.")
    if len(seed) != 32:
        raise SystemExit("SYSWATCH integrity seed must decode to exactly 32 bytes.")
    return seed


def cmd_build(args: argparse.Namespace) -> int:
    seed = _resolve_seed(args)
    manifest = m.build_manifest(REPO, build_id=args.build_id)
    body = m.canonical_manifest(manifest)
    signature = ed.sign(body, seed)

    import json
    MANIFEST_JSON.write_text(json.dumps(manifest, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    MANIFEST_SIG.write_text(signature.hex() + "\n", encoding="utf-8")
    print(f"Wrote {MANIFEST_JSON.relative_to(REPO)} ({manifest['count']} files)")
    print(f"Wrote {MANIFEST_SIG.relative_to(REPO)}")

    # Self-check against whatever public key is provisioned in verify.py.
    sys.path.insert(0, str(INTEGRITY))
    import verify as v  # type: ignore
    result = v.verify(REPO)
    print("Self-verification:", result.to_dict())
    return 0 if result.status == "ok" else 1


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="SYSWATCH integrity manifest generator")
    sub = parser.add_subparsers(dest="command", required=True)
    pk = sub.add_parser("keygen")
    pk.add_argument("--force", action="store_true")
    pk.set_defaults(func=cmd_keygen)
    pb = sub.add_parser("build")
    pb.add_argument("--build-id", default="")
    pb.add_argument("--seed-hex", default="", help="integrity seed hex (for CI secrets)")
    pb.set_defaults(func=cmd_build)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
