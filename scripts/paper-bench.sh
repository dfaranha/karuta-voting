#!/usr/bin/env bash
# The measurements behind the paper's numbers, in one go (about 30-45 minutes;
# leave the machine otherwise idle). Logs go to build/paper-bench/:
#   local-64.log     tau = 64 on localhost, preprocessing 4 ballots ahead
#   wan-16.log       tau = 16 under the netem delay on ports 14000-14015
#                    (skipped if no netem qdisc is configured on lo)
#   baseline-8.log   tau = 8: robust trustees, abort backend, MP-SPDZ baseline
#                    (the single program and its Fiat-Shamir variant)
#   load.log         load average every 30 s, to spot interference
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
out=$root/build/paper-bench
mkdir -p "$out"
cd "$root"
make -s all build/baseline-io > /dev/null
( while true; do echo "$(date +%T) $(cut -d' ' -f1-3 /proc/loadavg) | $(ps -eo pcpu,comm --sort=-pcpu | sed -n 2,4p | tr -s ' ' | tr '\n' ';')"; sleep 30; done ) > "$out/load.log" &
mon=$!
trap 'kill $mon 2> /dev/null' EXIT

echo "== tau = 64, localhost, preprocessing ahead ($(date +%T))"
KARUTA_PORT=15000 KARUTA_PREP_AHEAD=4 scripts/e2e.sh 64 > "$out/local-64.log" 2>&1
echo "exit $?" >> "$out/local-64.log"
cp build/mpcrun/out0.txt "$out/local-64-trustee0.txt"

if tc qdisc show dev lo | grep -q netem; then
    echo "== tau = 16, WAN (netem: $(tc qdisc show dev lo | grep -o 'delay [^ ]*')) ($(date +%T))"
    KARUTA_PORT=14000 KARUTA_PREP_AHEAD=4 KARUTA_TIMEOUT=300 scripts/e2e.sh 16 > "$out/wan-16.log" 2>&1
    echo "exit $?" >> "$out/wan-16.log"
    cp build/mpcrun/out0.txt "$out/wan-16-trustee0.txt"
else
    echo "== no netem qdisc on lo: WAN run skipped"
fi

echo "== tau = 8: robust, abort backend, MP-SPDZ baselines ($(date +%T))"
{
    KARUTA_PORT=15000 scripts/e2e.sh 8
    echo "-- robust trustee 0"; grep -E "^robust: elim|Pi_TShort:|conversion pairs" build/mpcrun/out0.txt
    echo "-- abort backend"
    ( time KARUTA_MPC=abort scripts/run-trustees.sh 4 8 15000 decrypt "$root/build/election" ) 2>&1
    echo "-- MP-SPDZ baseline"
    ( time scripts/baseline.sh build/election ) 2>&1
    echo "-- MP-SPDZ baseline, Fiat-Shamir variant"
    ( time scripts/baseline-fs.sh build/election ) 2>&1
} > "$out/baseline-8.log" 2>&1
echo "exit $?" >> "$out/baseline-8.log"
echo "== done ($(date +%T)); logs in $out"
