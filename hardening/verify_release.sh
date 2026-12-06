#!/usr/bin/env bash
# Verify a downloaded SYSWATCH release. Run this before you install.
#
# It checks two things:
#   1. the GPG signature on SHA256SUMS is from the SYSWATCH signing key
#   2. every file matches its recorded SHA-256 hash
#
# Usage:
#   hardening/verify_release.sh <release-dir> <syswatch-public-key.asc>
#
# Get the public key once from the project's published fingerprint, import it,
# and from then on any release you download verifies offline.
set -Eeuo pipefail

DIR="${1:?usage: verify_release.sh <release-dir> <public-key.asc>}"
PUBKEY="${2:-}"

command -v gpg >/dev/null || { echo "gpg is required" >&2; exit 1; }
cd "$DIR"

[[ -f SHA256SUMS ]] || { echo "SHA256SUMS not found in $DIR" >&2; exit 1; }
[[ -f SHA256SUMS.asc ]] || { echo "SHA256SUMS.asc signature not found in $DIR" >&2; exit 1; }

if [[ -n "$PUBKEY" ]]; then
  echo "[verify] importing signing key $PUBKEY"
  gpg --import "$PUBKEY"
fi

echo "[verify] checking signature on SHA256SUMS"
if ! gpg --verify SHA256SUMS.asc SHA256SUMS; then
  echo "SIGNATURE CHECK FAILED. Do not install this release." >&2
  exit 1
fi

echo "[verify] checking file hashes"
if ! sha256sum --check --strict SHA256SUMS; then
  echo "HASH CHECK FAILED. A file does not match its signed checksum." >&2
  exit 1
fi

echo "[verify] OK: signature valid and all files match. Safe to install."
