#!/usr/bin/env bash
# Compile the SYSWATCH Python surface into a stripped native binary.
#
# Why: shipping .py files hands an attacker your source. Nuitka compiles the
# Python to C and then to a native executable, so the shipped artifact is
# machine code with no readable source and no .pyc to decompile. Symbols are
# stripped on top of that.
#
# What this covers: the HTTP service and the agent intelligence modules it
# imports (api/server.py and syswatch/agent/*). The Bash scan engine is NOT
# compiled, because Bash cannot be. Those scripts are protected instead by the
# signed integrity manifest (see hardening/gen_manifest.py).
#
# Honest limit: a native binary raises the reverse-engineering cost a lot, but
# it is not uncrackable. A skilled analyst with time and a disassembler can
# still study it. The goal is to stop casual copying and trivial source theft,
# which it does well.
#
# Usage:
#   hardening/build_native.sh            # build into dist/
#   hardening/build_native.sh --onefile # single self-contained executable
set -Eeuo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"

OUT="$REPO/dist"
MODE="--standalone"
for arg in "$@"; do
  [[ "$arg" == "--onefile" ]] && MODE="--onefile"
done

echo "[build] checking toolchain"
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 1; }
if ! python3 -c "import nuitka" 2>/dev/null; then
  echo "[build] installing Nuitka into a build virtualenv"
  python3 -m venv "$REPO/.build-venv"
  # shellcheck disable=SC1091
  source "$REPO/.build-venv/bin/activate"
  python -m pip install --disable-pip-version-check --quiet nuitka patchelf
else
  echo "[build] Nuitka already available"
fi
# Nuitka standalone mode needs a C compiler and patchelf.
command -v gcc >/dev/null || { echo "gcc is required (apt install build-essential)" >&2; exit 1; }
if ! command -v patchelf >/dev/null && ! python3 -c "import patchelf" 2>/dev/null; then
  python3 -m pip install --disable-pip-version-check --quiet patchelf || {
    echo "patchelf is required (apt install patchelf)" >&2; exit 1; }
fi

mkdir -p "$OUT"

# server.py imports the agent, licensing and integrity modules by bare name
# through a flat sys.path at runtime. Nuitka resolves includes at build time,
# so those directories must be on PYTHONPATH now for the names to be found and
# embedded into the binary.
export PYTHONPATH="$REPO/syswatch/agent:$REPO/syswatch/licensing:$REPO/syswatch/integrity:${PYTHONPATH:-}"

echo "[build] compiling syswatch/api/server.py ($MODE)"
python3 -m nuitka \
  $MODE \
  --assume-yes-for-downloads \
  --remove-output \
  --no-pyi-file \
  --include-data-dir="$REPO/web=web" \
  --include-module=causal_engine \
  --include-module=behavioral_baseline \
  --include-module=network_intelligence \
  --include-module=filesystem_behavior \
  --include-module=prediction_engine \
  --include-module=policy_engine \
  --include-module=protected_state \
  --include-module=protected_state_store \
  --include-module=_ed25519_pure \
  --include-module=license \
  --include-module=manifest \
  --include-module=verify \
  --include-module=startup \
  --output-dir="$OUT" \
  --output-filename=syswatch-server \
  "$REPO/syswatch/api/server.py"

# Strip symbols from whatever ELF we produced.
BIN="$(find "$OUT" -name 'syswatch-server' -type f | head -1 || true)"
if [[ -n "$BIN" ]] && command -v strip >/dev/null 2>&1; then
  echo "[build] stripping symbols from $BIN"
  strip --strip-unneeded "$BIN" || true
fi

echo "[build] done. Artifact(s) under $OUT"
[[ -n "$BIN" ]] && sha256sum "$BIN" || true
