#!/usr/bin/env bash
# Sign SYSWATCH release artifacts: a SHA256SUMS file plus a detached GPG
# signature over it. One signature covers every artifact through the checksum
# file, which is the standard apt/Debian-style release signing pattern.
#
# This sits on top of what the release workflow already produces (reproducible
# build + SLSA provenance attestation). GPG signing adds an offline, operator
# verifiable signature that does not depend on GitHub.
#
# Usage:
#   hardening/sign_release.sh dist/                 # uses the default gpg key
#   GPG_KEY_ID=ABCD1234 hardening/sign_release.sh dist/
#
# In CI, import the signing key from a secret first:
#   echo "$GPG_PRIVATE_KEY" | gpg --batch --import
set -Eeuo pipefail

DIR="${1:?usage: sign_release.sh <artifact-dir>}"
cd "$DIR"

command -v gpg >/dev/null || { echo "gpg is required" >&2; exit 1; }

# Checksum every real artifact (skip signatures and the sums file itself).
mapfile -t FILES < <(find . -maxdepth 1 -type f \
  ! -name 'SHA256SUMS' ! -name '*.asc' ! -name '*.sig' -printf '%P\n' | sort)
[[ ${#FILES[@]} -gt 0 ]] || { echo "no artifacts to sign in $DIR" >&2; exit 1; }

echo "[sign] hashing ${#FILES[@]} artifact(s)"
sha256sum "${FILES[@]}" > SHA256SUMS
cat SHA256SUMS

KEY_ARGS=()
[[ -n "${GPG_KEY_ID:-}" ]] && KEY_ARGS=(--local-user "$GPG_KEY_ID")

echo "[sign] creating detached signatures"
gpg --batch --yes "${KEY_ARGS[@]}" --armor --detach-sign --output SHA256SUMS.asc SHA256SUMS
# A clearsigned copy is convenient for humans to read and verify in one file.
gpg --batch --yes "${KEY_ARGS[@]}" --clearsign --output SHA256SUMS.clearsigned SHA256SUMS

echo "[sign] done:"
ls -1 SHA256SUMS SHA256SUMS.asc SHA256SUMS.clearsigned
