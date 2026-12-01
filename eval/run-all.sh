#!/usr/bin/env bash
# Builds everything, runs the test suite, and reruns the election behind the
# paper's table of costs per ballot: tau = 1000 ballots, 8 candidates, 4 mix
# servers and 4 trustees on one machine (about 25 minutes and 1.7 GB of memory
# on our machine). QUICK=1 runs tau = 64 instead (a few minutes). Output in
# results-new/; the table rows are printed at the end (eval/summary.py).
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
. eval/env.sh
# deviations, test-only modes and diagnostics must not leak into the measurements
unset KARUTA_CHEAT KARUTA_COLLUDE KARUTA_PROGRESS KARUTA_DEBUG_HASH KARUTA_VERIFY_SAMPLE KARUTA_PREP_AHEAD
tau=1000
[ "${QUICK:-0}" = 1 ] && tau=64
out=$root/results-new
mkdir -p "$out"
turbo=/sys/devices/system/cpu/intel_pstate/no_turbo
[ -r $turbo ] && [ "$(cat $turbo)" = 0 ] && echo "note: Turbo Boost is on; the paper's numbers are with it off"

echo "== build ($(date +%T))"
make all > "$out/build.log" 2>&1
echo "== tests ($(date +%T))"
make test > "$out/test.log" 2>&1 && echo "   all pass" || { echo "   FAILED, see $out/test.log"; exit 1; }
echo "== election, tau = $tau ($(date +%T))"
/usr/bin/time -v scripts/e2e.sh "$tau" build/election 8 > "$out/election-$tau.log" 2>&1
echo "== done ($(date +%T))"
python3 eval/summary.py "$out/election-$tau.log"
