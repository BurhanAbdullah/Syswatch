#!/usr/bin/env python3
"""Repository secret scan (CI gate). Scans every git-tracked file.

Flags private keys, cloud/API tokens, hard-coded passwords and committed
key-ring material. Public cryptographic TEST VECTORS are allow-listed by
path; each allow-listed file must declare its public provenance.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PATTERNS = {
    "private key block": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY( BLOCK)?-----"),
    "AWS access key id": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b"),
    "Slack token": re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"),
    "Google API key": re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    "Stripe live key": re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b"),
    "hard-coded password": re.compile(r"""(?i)\b(?:password|passwd|secret|api_key|token)\s*[:=]\s*['"][^'"\s$%{}<>]{8,}['"]"""),
}
ALLOWLIST = {  # public test vectors with recorded provenance
    "tests/cryptography/vectors/acvp_mlkem768_keygen.json", "tests/cryptography/vectors/acvp_mlkem768_ekcheck.json",
    "tests/cryptography/vectors/acvp_mldsa65_keygen.json", "tests/cryptography/vectors/acvp_mldsa65_sigver.json",
    "tests/cryptography/vectors/xwing_draft_vectors.json",
}
FORBIDDEN_PATHS = re.compile(r"(^|/)(material/[0-9a-f]{32}\.(key|dpapi)|keyring\.json|.*\.pfx|.*\.p12|id_rsa|id_ed25519)$")


def tracked() -> list[str]:
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True, check=True).stdout
    return [p for p in out.decode().split("\0") if p]


def scan() -> list[str]:
    findings = []
    for rel in tracked():
        if FORBIDDEN_PATHS.search(rel):
            findings.append(f"{rel}: key material or credential file must not be committed")
            continue
        if rel in ALLOWLIST:
            doc = json.loads((ROOT / rel).read_text())
            if not (doc.get("source", "").startswith("https://") and doc.get("commit") and doc.get("license")):
                findings.append(f"{rel}: allow-listed vector file lacks provenance")
            continue
        path = ROOT / rel
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for name, pattern in PATTERNS.items():
            for match in pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                if "secret-scan: allow" in text.splitlines()[line - 1]:
                    continue
                findings.append(f"{rel}:{line}: {name}")
    return findings


if __name__ == "__main__":
    results = scan()
    for item in results:
        print(item)
    print(f"secret scan: {len(results)} finding(s) in {len(tracked())} tracked files")
    sys.exit(1 if results else 0)
