#!/usr/bin/env bash
# Run the trustees' MPC on localhost: run-trustees.sh [parties = 4] [ciphertexts = 4]
# [port = 14000] [mode] [dir], mode as in src/mpc/trustee.cpp (selftest,
# keygen or decrypt; dir an absolute path). With "selftest", only CheckBound is checked on
# known values. Runs in build/mpcrun, creating the parties' TLS certificates
# there on first use (MP-SPDZ's setup-ssl.sh), and prints party 0's report.
set -e
n=${1:-4}; nct=${2:-4}; port=${3:-${KARUTA_PORT:-14000}}; extra=${4:-}; edir=${5:-}
root=$(cd "$(dirname "$0")/.." && pwd)
run=$root/build/mpcrun
mkdir -p "$run/Player-Data"
cd "$run"
[ -e Player-Data/P$((n-1)).pem ] || bash "$root/third_party/MP-SPDZ/Scripts/setup-ssl.sh" "$n" Player-Data > ssl.log 2>&1
pids=()
absent=-1
[[ "${KARUTA_CHEAT:-}" =~ ^([0-9]+):absent$ ]] && absent=${BASH_REMATCH[1]}
for ((p = 0; p < n; p++)); do
    [ $p = $absent ] && { pids+=(0); : > out$p.txt; continue; }
    "$root/build/trustee" "$p" "$n" "$port" "$nct" ${extra:+"$extra"} ${edir:+"$edir"} > out$p.txt 2>&1 & pids+=($!)
done
# a party that crashes or goes silent (KARUTA_CHEAT=<party>:crash@.. or
# silent@..) is not waited for: the others must finish without it. Only the
# honest parties must succeed: a deviating party that is eliminated stops
# communicating, and its own outputs are meaningless.
stop=-1
[[ "${KARUTA_CHEAT:-}" =~ ^([0-9]+):(silent|crash)@ ]] && stop=${BASH_REMATCH[1]}
[ $absent -ge 0 ] && stop=$absent
cheater=-1
[[ "${KARUTA_CHEAT:-}" =~ ^([0-9]+): ]] && cheater=${BASH_REMATCH[1]}
rc=0
for ((p = 0; p < n; p++)); do
    [ $p = $stop ] && continue
    if [ $p = $cheater ]; then wait ${pids[$p]} || true; else wait ${pids[$p]} || rc=1; fi
done
if [ $stop -ge 0 ] && [ "${pids[$stop]}" != 0 ]; then
    kill -9 ${pids[$stop]} 2> /dev/null || true
    wait ${pids[$stop]} 2> /dev/null || true
fi
# party 0's report, or party 1's if party 0 is the one stopped
show=0; [ $stop = 0 ] && show=1
grep -v "^Significant amount\|^progress: " out$show.txt || true
[ $rc = 0 ] || { echo "a party failed:"; tail -n 3 out*.txt; exit 1; }
