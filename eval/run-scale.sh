#!/usr/bin/env bash
# The large-scale runs of the paper: the trustees and one mix server at tau
# ballots, as two independent single-threaded jobs side by side, each pinned
# to its own physical cores (on our machine this changes neither job's
# timings). (1) The four trustees decrypt tau public test ballots in test mode
# (scripts/run-trustees.sh), on CPUs $TRUSTEE_CPUS. (2) One mix server
# (build/e2e mix) shuffles and proves tau fresh encryptions, then its proof is
# verified from its files, on CPU $MIX_CPU.
#   eval/run-scale.sh [tau = 16384]
# At tau = 2^20 the paper's run took 37 h to prove and 15 h to verify for the
# mix server (76 GB of memory, 50 GB of disk for its board) and 21 h for the
# trustees (0.6 GB each). Output in results-new/scale-<tau>/.
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
. eval/env.sh
unset KARUTA_CHEAT KARUTA_COLLUDE KARUTA_DEBUG_HASH KARUTA_VERIFY_SAMPLE KARUTA_PREP_AHEAD
TAU=${1:-16384}
TRUSTEE_CPUS=${TRUSTEE_CPUS:-2-5}
MIX_CPU=${MIX_CPU:-8}
out=$root/results-new/scale-$TAU
B=$root/build/scale-$TAU		# the mix server's board
mkdir -p "$out" "$B"
make all > "$out/build.log" 2>&1 || { echo "build failed"; exit 1; }
( while true; do echo "$(date +%T) $(cut -d' ' -f1-3 /proc/loadavg) | $(ps -eo pcpu,rss,comm --sort=-pcpu | sed -n 2,7p | tr -s ' ' | tr '\n' ';')"; sleep 300; done ) > "$out/load.log" &
mon=$!
trap 'kill $mon 2> /dev/null' EXIT
scripts/run-trustees.sh 4 0 15000 keygen "$B" > "$out/keygen.log" 2>&1 || { echo "key generation failed"; exit 1; }

echo "== (1) trustees, tau = $TAU, CPUs $TRUSTEE_CPUS ($(date "+%F %T"))"
( /usr/bin/time -v taskset -c "$TRUSTEE_CPUS" env KARUTA_TIMEOUT=600 KARUTA_PROGRESS=1 scripts/run-trustees.sh 4 "$TAU" 15000 > "$out/trustees.log" 2>&1
  echo "   (1) trustees exit $? ($(date "+%F %T"))"
  cp build/mpcrun/out0.txt "$out/trustees-trustee0.txt"
  grep -hE "conversion pairs|Pi\*_ModConv|decryption per|Maximum resident|Elapsed" "$out/trustees.log" "$out/trustees-trustee0.txt" | sed 's/^/   (1) /' ) &
T=$!

echo "== (2) one mix server, tau = $TAU, CPU $MIX_CPU ($(date "+%F %T"))"
/usr/bin/time -v taskset -c "$MIX_CPU" env KARUTA_PROGRESS=1 KARUTA_MIX_VERIFY=1 \
	build/e2e mix "$B" "$TAU" > "$out/mix.log" 2>&1
echo "   (2) mix exit $? ($(date "+%F %T"))"
grep -hE "^mix|Maximum resident|Elapsed" "$out/mix.log" | sed 's/^/   (2) /'
du -sh "$B"
wait $T
echo "== done ($(date "+%F %T"))"
