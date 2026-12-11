"""``syswatch crypto`` command line. Never prints or accepts secrets on argv."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from . import SECURITY_PACKAGE_VERSION, provider_status
from .errors import SecurityError

FILE_CONTEXT = b"syswatch/file/v1"


def _ring():
    from .keystore import KeyRing
    return KeyRing()


def _password(confirm: bool) -> str:
    path = os.environ.get("SYSWATCH_BACKUP_PASSWORD_FILE")
    if path:
        return Path(path).read_text(encoding="utf-8").rstrip("\r\n")
    first = getpass.getpass("Backup password: ")
    if confirm and getpass.getpass("Repeat password: ") != first:
        raise SecurityError("passwords do not match")
    return first


def _write_new(path: str, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def _read(path: str, limit: int = 256 * 1024 * 1024) -> bytes:
    data = Path(path).read_bytes()
    if len(data) > limit:
        raise SecurityError("input exceeds the 256 MiB limit")
    return data


def _signer(ring):
    from .pq import CompositeSigner
    return CompositeSigner(ring.active("ed25519")[1], ring.active("mldsa65")[1])


def _print(obj) -> None:
    print(json.dumps(obj, indent=2, sort_keys=True))


def cmd_status(args) -> int:
    status = {"package_version": SECURITY_PACKAGE_VERSION, "provider": provider_status()}
    if status["provider"]["available"]:
        try:
            ring = _ring()
            status["key_ring"] = {"directory": str(ring.directory), "backend": ring.backend.name,
                                  "initialized": ring.exists()}
            if ring.exists():
                keys = ring.list()
                status["key_ring"]["keys"] = len(keys)
                status["key_ring"]["active"] = {k: v for k, v in
                                                ((i.kind, i.kid) for i in keys if i.status == "active")}
                status["key_ring"]["rotation_due"] = ring.rotation_due()
        except SecurityError as exc:
            status["key_ring"] = {"error": str(exc)}
    _print(status)
    return 0 if status["provider"]["available"] else 1


def cmd_selftest(args) -> int:
    from . import pq
    ring = _ring()
    result = {"aead": ring.selftest()}
    sk, pk = pq.xwing_generate()
    ss, ct = pq.xwing_encapsulate(pk)
    tampered = bytearray(ct)
    tampered[0] ^= 1
    result["x_wing"] = {"roundtrip": pq.xwing_decapsulate(sk, ct) == ss,
                        "tamper_changes_secret": pq.xwing_decapsulate(sk, bytes(tampered)) != ss}
    signer = pq.CompositeSigner(os.urandom(32), os.urandom(32))
    sig = signer.sign(b"probe", context=b"selftest")
    try:
        pq.composite_verify(signer.public_key(), sig, b"probe!", context=b"selftest")
        rejects = False
    except SecurityError:
        rejects = True
    pq.composite_verify(signer.public_key(), sig, b"probe", context=b"selftest")
    result["composite_signature"] = {"verifies": True, "rejects_modified_message": rejects}
    ok = result["aead"]["ok"] and all(result["x_wing"].values()) and rejects
    result["ok"] = ok
    _print(result)
    return 0 if ok else 1


def cmd_keys(args) -> int:
    ring = _ring()
    if args.action == "list":
        _print([i.as_dict() for i in ring.list()] if ring.exists() else [])
    elif args.action == "create":
        if ring.exists() and any(i.kind == "aead" and i.status == "active" for i in ring.list()):
            print("An active encryption key already exists; use 'rotate'.", file=sys.stderr)
            return 2
        _print({"created": ring.create("aead")})
    elif args.action == "rotate":
        _print({"rotated_to": ring.rotate(args.kind)})
    elif args.action == "revoke":
        if not args.kid:
            print("usage: syswatch crypto keys revoke <kid> [--destroy]", file=sys.stderr)
            return 2
        ring.revoke(args.kid, destroy=args.destroy)
        _print({"revoked": args.kid, "material_destroyed": args.destroy})
    return 0


def cmd_backup(args) -> int:
    from .backup import export_backup, restore_backup
    ring = _ring()
    if args.action == "export":
        _write_new(args.file, export_backup(ring, _password(confirm=True)))
        _print({"backup": args.file, "keys": len(ring.list())})
    else:
        _print(restore_backup(ring, _read(args.file), _password(confirm=False)))
    return 0


def cmd_identity(args) -> int:
    from . import pq
    ring = _ring()
    if args.action == "create":
        created = {kind: ring.create(kind, activate=True) for kind in ("xwing", "ed25519", "mldsa65")}
        _print({"created": created})
    else:
        bundle = pq.public_bundle(pq.xwing_public_key(ring.active("xwing")[1]), _signer(ring).public_key())
        _write_new(args.file, json.dumps(bundle, indent=2).encode())
        _print({"public_bundle": args.file, "kem_sha256": bundle["kem"]["sha256"],
                "signature_sha256": bundle["signature"]["sha256"]})
    return 0


def cmd_encrypt(args) -> int:
    ring = _ring()
    _write_new(args.output, ring.encrypt(_read(args.input), context=FILE_CONTEXT))
    return 0


def cmd_decrypt(args) -> int:
    ring = _ring()
    _write_new(args.output, ring.decrypt(_read(args.input), context=FILE_CONTEXT))
    return 0


def cmd_seal(args) -> int:
    from . import pq
    kem_pk, _ = pq.load_public_bundle(Path(args.to).read_text(encoding="utf-8"))
    signer = _signer(_ring()) if args.sign else None
    _write_new(args.output, pq.seal(kem_pk, _read(args.input), signer=signer))
    return 0


def cmd_open(args) -> int:
    from . import pq
    ring = _ring()
    trusted = pq.load_public_bundle(Path(args.signer).read_text(encoding="utf-8"))[1] if args.signer else None
    _write_new(args.output, pq.open_sealed(ring.active("xwing")[1], _read(args.input), trusted_signer_pk=trusted))
    return 0


def cmd_sign(args) -> int:
    signer = _signer(_ring())
    _write_new(args.signature, signer.sign(_read(args.input), context=b"syswatch/file-signature/v1"))
    return 0


def cmd_verify(args) -> int:
    from . import pq
    _, spk = pq.load_public_bundle(Path(args.pub).read_text(encoding="utf-8"))
    pq.composite_verify(spk, _read(args.signature, 1 << 16), _read(args.input), context=b"syswatch/file-signature/v1")
    print("signature OK (Ed25519 AND ML-DSA-65)")
    return 0


def cmd_bench(args) -> int:
    from .benchmark import run
    _print(run(quick=args.quick))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="syswatch crypto", description="SYSWATCH encryption and post-quantum key tools")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("status").set_defaults(func=cmd_status)
    sub.add_parser("selftest").set_defaults(func=cmd_selftest)
    k = sub.add_parser("keys")
    k.add_argument("action", choices=["list", "create", "rotate", "revoke"])
    k.add_argument("kid", nargs="?")
    k.add_argument("--kind", default="aead", choices=["aead", "xwing", "ed25519", "mldsa65"])
    k.add_argument("--destroy", action="store_true", help="also destroy key material (irreversible)")
    k.set_defaults(func=cmd_keys)
    b = sub.add_parser("backup")
    b.add_argument("action", choices=["export", "import"])
    b.add_argument("file")
    b.set_defaults(func=cmd_backup)
    i = sub.add_parser("identity")
    i.add_argument("action", choices=["create", "export-public"])
    i.add_argument("file", nargs="?")
    i.set_defaults(func=cmd_identity)
    for name, func in (("encrypt", cmd_encrypt), ("decrypt", cmd_decrypt)):
        e = sub.add_parser(name)
        e.add_argument("input")
        e.add_argument("output")
        e.set_defaults(func=func)
    s = sub.add_parser("seal", help="encrypt to a recipient public key bundle (X-Wing + AES-256-GCM)")
    s.add_argument("--to", required=True)
    s.add_argument("--sign", action="store_true")
    s.add_argument("input")
    s.add_argument("output")
    s.set_defaults(func=cmd_seal)
    o = sub.add_parser("open")
    o.add_argument("--signer", help="require a valid signature from this public bundle")
    o.add_argument("input")
    o.add_argument("output")
    o.set_defaults(func=cmd_open)
    g = sub.add_parser("sign")
    g.add_argument("input")
    g.add_argument("signature")
    g.set_defaults(func=cmd_sign)
    v = sub.add_parser("verify")
    v.add_argument("--pub", required=True)
    v.add_argument("input")
    v.add_argument("signature")
    v.set_defaults(func=cmd_verify)
    bench = sub.add_parser("bench")
    bench.add_argument("--quick", action="store_true")
    bench.set_defaults(func=cmd_bench)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "identity" and args.action == "export-public" and not args.file:
        print("usage: syswatch crypto identity export-public <file>", file=sys.stderr)
        return 2
    try:
        return args.func(args)
    except FileExistsError as exc:
        print(f"SYSWATCH crypto: refusing to overwrite existing file: {exc.filename}", file=sys.stderr)
        return 1
    except (SecurityError, OSError) as exc:
        print(f"SYSWATCH crypto: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
