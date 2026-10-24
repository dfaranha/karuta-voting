#!/usr/bin/env bash
# Guaranteed output delivery under faults: for each deviation of the robust
# backend (KARUTA_CHEAT modes, see src/mpc/trustee.cpp), one party deviates and
# the run must still succeed: correct plaintexts, verifying proofs and exit
# code 0 at every honest party (the deviating one may crash, go silent at
# round 3, during the first coin, or round 300, mid-protocol, or be
# eliminated and stop communicating).
# Usage: test-god.sh [cheating party = 2].
set -e
root=$(cd "$(dirname "$0")/.." && pwd)
who=${1:-2}
fail=0
# a short deadline, so that the crashing and silent runs end quickly
export KARUTA_TIMEOUT=${KARUTA_TIMEOUT:-3} KARUTA_SETUP_TIMEOUT=${KARUTA_SETUP_TIMEOUT:-5}
honest=$(( who == 0 ? 1 : 0 ))
out=$root/build/mpcrun/out$honest.txt
for mode in open deal1 deal2 vss vss2 mul fastmul fastonly bcast prss crash@3 silent@3 crash@300 silent@300 long absent; do
    if KARUTA_CHEAT=$who:$mode "$root/scripts/run-trustees.sh" 4 1 "${KARUTA_PORT:-14000}" > /dev/null 2>&1 \
        && grep -q "all plaintexts correct" "$out" \
        && grep -q "all proofs verify, wrong plaintexts rejected" "$out"; then
        stats=$(grep "^robust: elim" "$out" | grep -o "eliminated {[0-9,]*}\|[0-9]* PRSS sets dropped" | tr "\\n" " ")
        echo "GOD with party $who deviating ($mode): PASS ($stats)"
    else
        echo "GOD with party $who deviating ($mode): FAIL"; fail=1
    fi
done
exit $fail
