#!/usr/bin/env bash
# The measurements behind the paper's numbers, in one go (about 8-10 minutes;
# leave the machine otherwise idle). Logs go to build/paper-bench/:
#   local-64.log     tau = 64 on localhost, preprocessing 16 ballots (one W_D batch) ahead
#   wan-16.log       tau = 16 under the netem delay on ports 14000-14015
#                    (skipped if no netem qdisc is configured on lo)
#   baseline-16.log  tau = 16: robust trustees, abort backend, MP-SPDZ baseline
#                    (the single program and its Fiat-Shamir variant)
#   load.log         load average every 30 s, to spot interference
# Exits non-zero, after running everything, if any step failed.
set -u
# deviations and test-only modes must not leak into the measurements
unset KARUTA_CHEAT KARUTA_COLLUDE
root=$(cd "$(dirname "$0")/.." && pwd)
status=0
# step <log> <command...>: run it, note its exit status in the log, and
# remember a failure
step() {
    local log=$1 rc=0
    shift
    "$@" >> "$log" 2>&1 || rc=$?
    echo "exit $rc ($*)" >> "$log"
    [ $rc = 0 ] || { echo "   FAILED (exit $rc): $*"; status=1; }
}
out=$root/build/paper-bench
mkdir -p "$out"
cd "$root"
make -s all build/baseline-io > /dev/null
( while true; do echo "$(date +%T) $(cut -d' ' -f1-3 /proc/loadavg) | $(ps -eo pcpu,comm --sort=-pcpu | sed -n 2,4p | tr -s ' ' | tr '\n' ';')"; sleep 30; done ) > "$out/load.log" &
mon=$!
trap 'kill $mon 2> /dev/null' EXIT

echo "== tau = 64, localhost, preprocessing ahead ($(date +%T))"
: > "$out/local-64.log"
step "$out/local-64.log" env KARUTA_PORT=15000 KARUTA_PREP_AHEAD=16 scripts/e2e.sh 64
cp build/mpcrun/out0.txt "$out/local-64-trustee0.txt"

if tc qdisc show dev lo | grep -q netem; then
    echo "== tau = 16, WAN (netem: $(tc qdisc show dev lo | grep -o 'delay [^ ]*')) ($(date +%T))"
    : > "$out/wan-16.log"
    step "$out/wan-16.log" env KARUTA_PORT=14000 KARUTA_PREP_AHEAD=16 KARUTA_TIMEOUT=300 scripts/e2e.sh 16
    cp build/mpcrun/out0.txt "$out/wan-16-trustee0.txt"
else
    echo "== no netem qdisc on lo: WAN run skipped"
fi

echo "== tau = 16: robust, abort backend, MP-SPDZ baselines ($(date +%T))"
log=$out/baseline-16.log
: > "$log"
step "$log" env KARUTA_PORT=15000 scripts/e2e.sh 16
{ echo "-- robust trustee 0"; grep -E "^robust: elim|Pi_TShort:|conversion pairs" build/mpcrun/out0.txt; } >> "$log"
echo "-- abort backend" >> "$log"
step "$log" bash -c 'time KARUTA_MPC=abort scripts/run-trustees.sh 4 16 15000 decrypt "$1"' _ "$root/build/election"
echo "-- MP-SPDZ baseline" >> "$log"
step "$log" bash -c 'time scripts/baseline.sh build/election'
echo "-- MP-SPDZ baseline, Fiat-Shamir variant" >> "$log"
step "$log" bash -c 'time scripts/baseline-fs.sh build/election'
echo "== done ($(date +%T)); logs in $out"
[ $status = 0 ] || echo "== SOME STEPS FAILED: see the \"exit\" lines in the logs"
exit $status
