#!/usr/bin/env bash
# Build one circuit end to end with circom + arkworks only:
#   compile (BLS12-381) -> keys -> vk2sol -> copy the verifier into core.
#   scripts/build_circuit.sh <name>                                          (name from circom-circuits/circuits.json)
#   scripts/build_circuit.sh <name> --phase1 <phase1 file> --phase2 <phase2 file>
# Keys: without --phase1/--phase2, `ark-setup dev` (deterministic, INSECURE: anyone can forge proofs). With them, the
# keys are exported from a verified ceremony transcript (`ark-ceremony export`, see packages/groth16-ark/CEREMONY.md);
# the ceremony must have been run on exactly the r1cs this build compiles, or the export fails.
# Outputs in circom-circuits/build/<name>/: <name>.r1cs, <name>_js/<name>.wasm, <name>.sym, <name>.arkkey,
# <name>.arkvk, <name>.vk.json, <name>.sol.
set -euo pipefail
NAME="${1:?usage: $0 <circuit-name> [--phase1 <file> --phase2 <file>]}"
shift
PHASE1=""
PHASE2=""
while [ $# -gt 0 ]; do
  case "$1" in
    --phase1) PHASE1="$(realpath "${2:?}")"; shift 2 ;;
    --phase2) PHASE2="$(realpath "${2:?}")"; shift 2 ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
if { [ -n "$PHASE1" ] && [ -z "$PHASE2" ]; } || { [ -z "$PHASE1" ] && [ -n "$PHASE2" ]; }; then
  echo "give both --phase1 and --phase2, or neither" >&2; exit 2
fi
PKG="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="$(cd "$PKG/../.." && pwd)"
CC="$PKG/circom-circuits"
read -r MAIN CONTRACT VERIFIER_OUT < <(node -e '
  const c = require(process.argv[1])[process.argv[2]];
  if (!c) { console.error("unknown circuit " + process.argv[2]); process.exit(2); }
  console.log(c.main, c.contract, c.verifier_out);
' "$CC/circuits.json" "$NAME")
SUITE_ID="$(sed -n 's/^id *= *\([0-9]*\).*/\1/p' "$ROOT/params/suite.toml" | head -1)"
OUT="$CC/build/$NAME"
BIN="$ROOT/target/release"

for tool in ark-setup ark-ceremony vk2sol; do
  if [ ! -x "$BIN/$tool" ]; then
    (cd "$ROOT" && cargo build --release -p groth16-ark --features native,parallel --bins)
    break
  fi
done

rm -rf "$OUT"
"$PKG/scripts/compile_circuit.sh" "$CC/$MAIN" "$OUT"
# circom names artifacts after the main file; normalise to <name>
BASE="$(basename "$MAIN" .circom)"
if [ "$BASE" != "$NAME" ]; then
  mv "$OUT/$BASE.r1cs" "$OUT/$NAME.r1cs"
  mv "$OUT/$BASE.sym" "$OUT/$NAME.sym"
  mv "$OUT/${BASE}_js" "$OUT/${NAME}_js"
  mv "$OUT/${NAME}_js/$BASE.wasm" "$OUT/${NAME}_js/$NAME.wasm"
fi
if [ -n "$PHASE2" ]; then
  "$BIN/ark-ceremony" export --phase1 "$PHASE1" --r1cs "$OUT/$NAME.r1cs" --in "$PHASE2" \
    --out-dir "$OUT" --name "$NAME" --suite-id "$SUITE_ID"
else
  "$BIN/ark-setup" dev "$OUT/$NAME.r1cs" --out-dir "$OUT" --name "$NAME" --seed-label "$NAME" --suite-id "$SUITE_ID"
fi
"$BIN/vk2sol" "$OUT/$NAME.arkvk" --name "$CONTRACT" --out "$OUT/$NAME.sol"
mkdir -p "$(dirname "$PKG/$VERIFIER_OUT")"
cp "$OUT/$NAME.sol" "$PKG/$VERIFIER_OUT"
echo "build_circuit: $NAME -> $VERIFIER_OUT"
