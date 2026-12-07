#!/usr/bin/env bash
# Compile a circom main file for BLS12-381: r1cs, witness wasm and symbols. circom is used only as a compiler;
# setup, proving and verifier generation are arkworks (see build_circuit.sh).
#   scripts/compile_circuit.sh <main.circom> <out-dir>
set -euo pipefail
if [ $# -ne 2 ]; then
  echo "usage: $0 <main.circom> <out-dir>" >&2
  exit 2
fi
HERE="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$1"
OUT="$2"
mkdir -p "$OUT"
circom "$SRC" --r1cs --wasm --sym --O2 --prime bls12381 -l "$HERE/circom-circuits/lib" -o "$OUT"
