#!/usr/bin/env python3
"""SYSWATCH vendor license tool.

Run this on YOUR machine only. It generates the signing key, provisions the
public key into the shipped code, and issues signed license tokens to
customers. The private seed it creates must never enter the repository or a
release. It is the one secret that makes the whole scheme worth anything.

Usage:
  python3 hardening/license_tool.py keygen
  python3 hardening/license_tool.py issue --customer "Acme Ltd" --edition pro \
      --features containment,prediction --days 365 --out acme.license.key
  python3 hardening/license_tool.py inspect --in acme.license.key

No third-party dependency. Signing uses the same vendored Ed25519 that the
runtime uses to verify, so there is nothing extra to install.
"""
from __future__ import annotations

import argparse
import os
import re
import secrets
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
LICENSING = REPO / "syswatch" / "licensing"
sys.path.insert(0, str(LICENSING))

import _ed25519_pure as ed  # noqa: E402
import license as lic  # noqa: E402

KEY_DIR = REPO / "hardening" / "keys"
SEED_FILE = KEY_DIR / "license_signing.seed"
PUB_FILE = KEY_DIR / "license_signing.pub"
LICENSE_MODULE = REPO / "syswatch" / "licensing" / "license.py"


def _b64url(raw: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def cmd_keygen(args: argparse.Namespace) -> int:
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    if SEED_FILE.exists() and not args.force:
        print(f"Refusing to overwrite existing key at {SEED_FILE}. Use --force if you are certain.")
        return 1

    seed = secrets.token_bytes(32)
    _, pub = ed.generate_keypair(seed)

    # Private seed, owner-read-only.
    fd = os.open(str(SEED_FILE), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(seed.hex() + "\n")
    PUB_FILE.write_text(pub.hex() + "\n", encoding="utf-8")

    # Provision the public key into the shipped module.
    text = LICENSE_MODULE.read_text(encoding="utf-8")
    new_text = re.sub(
        r'PUBLIC_KEY_HEX = "[0-9a-fA-F]{64}"',
        f'PUBLIC_KEY_HEX = "{pub.hex()}"',
        text,
        count=1,
    )
    LICENSE_MODULE.write_text(new_text, encoding="utf-8")

    print("Generated SYSWATCH signing key.")
    print(f"  private seed : {SEED_FILE}  (keep secret, never commit)")
    print(f"  public key   : {pub.hex()}")
    print(f"  provisioned into {LICENSE_MODULE.relative_to(REPO)}")
    return 0


def _load_seed() -> bytes:
    if not SEED_FILE.exists():
        raise SystemExit("No signing key found. Run 'keygen' first.")
    return bytes.fromhex(SEED_FILE.read_text(encoding="utf-8").strip())


def cmd_issue(args: argparse.Namespace) -> int:
    seed = _load_seed()
    if args.trial:
        # A trial unlocks every paid feature for one month, then the install
        # verifies the expiry locally and falls back to the free edition.
        args.edition = lic.ENTERPRISE
        args.days = 30
        if not args.features:
            args.features = ",".join(sorted(lic.PAID_FEATURES))
    features = [f.strip() for f in (args.features or "").split(",") if f.strip()]
    unknown = sorted(set(features) - lic.PAID_FEATURES - lic.COMMUNITY_FEATURES)
    if unknown:
        print(f"Warning: features not recognized by this build: {', '.join(unknown)}")

    exp = None
    if args.days and args.days > 0:
        exp = int(time.time()) + args.days * 86400

    payload = {
        "v": lic.LICENSE_FORMAT,
        "cust": args.customer,
        "edition": args.edition,
        "feat": features,
        "iat": int(time.time()),
        "exp": exp,
        "lid": secrets.token_hex(8),
        "hosts": args.hosts,
    }
    body = lic.canonical_payload(payload)
    signature = ed.sign(body, seed)
    token = f"{_b64url(body)}.{_b64url(signature)}"

    out = Path(args.out) if args.out else None
    if out:
        out.write_text(token + "\n", encoding="utf-8")
        print(f"Wrote license to {out}")
    else:
        print(token)

    # Self-check: verify what we just issued against the shipped public key.
    check = lic.parse_token(token, lic.PUBLIC_KEY_HEX)
    if not check.valid:
        print(f"ERROR: issued license failed self-verification: {check.reason}", file=sys.stderr)
        return 1
    print("Self-verification passed:", check.summary())
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    token = Path(args.inp).read_text(encoding="utf-8")
    result = lic.parse_token(token, lic.PUBLIC_KEY_HEX)
    import json
    print(json.dumps(result.summary(), indent=2))
    return 0 if result.valid else 2


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="SYSWATCH vendor license tool")
    sub = parser.add_subparsers(dest="command", required=True)

    p_keygen = sub.add_parser("keygen", help="generate the vendor signing key")
    p_keygen.add_argument("--force", action="store_true")
    p_keygen.set_defaults(func=cmd_keygen)

    p_issue = sub.add_parser("issue", help="issue a signed license")
    p_issue.add_argument("--customer", required=True)
    p_issue.add_argument("--edition", default=lic.PRO, choices=[lic.PRO, lic.ENTERPRISE, lic.COMMUNITY])
    p_issue.add_argument("--features", default="")
    p_issue.add_argument("--days", type=int, default=365, help="0 means perpetual")
    p_issue.add_argument("--trial", action="store_true",
                         help="7-day Enterprise trial: all paid features, expires in a week")
    p_issue.add_argument("--hosts", type=int, default=1)
    p_issue.add_argument("--out", default="")
    p_issue.set_defaults(func=cmd_issue)

    p_inspect = sub.add_parser("inspect", help="decode and verify a license")
    p_inspect.add_argument("--in", dest="inp", required=True)
    p_inspect.set_defaults(func=cmd_inspect)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
