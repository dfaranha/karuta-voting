#!/usr/bin/env bash
# Cross-validation against the independent MP-SPDZ implementation (baseline/):
# validate.sh [tau = 32, a multiple of W_S = 2 and of W_D = 32, as the
# MP-SPDZ baselines need]. On a fresh election in build/validate:
#   1. the trustees decrypt on the robust backend; the single-program
#      baseline's plaintexts must equal their tally and the votes, and its
#      proofs must hold (t = Com(M z - c nu; r));
#   2. the trustees decrypt again on the abort backend; the Fiat-Shamir
#      baseline's plaintexts must equal that tally and the votes, and its
#      proofs must pass tshort_verify.
# Fails on the first mismatch. Localhost ports 15300 (trustees), 15100 and
# 15200 (baselines), outside the WAN emulation's 14000-14015.
set -eo pipefail
# deviations and test-only modes must not leak into the comparison
unset KARUTA_CHEAT KARUTA_COLLUDE
root=$(cd "$(dirname "$0")/.." && pwd)
tau=${1:-32}
dir=$root/build/validate
mkdir -p "$dir"
cd "$root"
echo "== election, tau = $tau (robust trustees)"
KARUTA_PORT=15300 scripts/e2e.sh "$tau" "$dir" | grep -E "^wall clock|exactly the votes" | tail -2
echo "== MP-SPDZ baseline against the robust trustees"
scripts/baseline.sh "$dir" 15100 | grep "^baseline:"
echo "== abort backend"
KARUTA_MPC=abort scripts/run-trustees.sh 4 "$tau" 15300 decrypt "$dir" | grep -E "Pi_TShort:|exactly the votes" | tail -1
echo "== MP-SPDZ baseline (Fiat-Shamir) against the abort trustees"
scripts/baseline-fs.sh "$dir" 15200 | grep "^baseline:"
echo "validate: all checks passed"
