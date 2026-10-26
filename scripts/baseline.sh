#!/usr/bin/env bash
# The MP-SPDZ baseline on an election made by scripts/e2e.sh:
# baseline.sh [dir = build/election] [port = 15100]. Compiles
# baseline/karuta_decrypt.mpc, prepares its inputs (build/baseline-io), runs
# it on MP-SPDZ's malicious-shamir-party.x (4 parties, threshold 1, TLS,
# security with abort), and checks its plaintexts against the votes and the
# trustees' tally, and its proofs.
set -e
root=$(cd "$(dirname "$0")/.." && pwd)
dir=$(cd "${1:-$root/build/election}" && pwd)
port=${2:-15100}
spdz=$root/third_party/MP-SPDZ
work=$root/build/baseline
mkdir -p "$work/Programs/Source" "$work/Programs/Public-Input" "$work/Player-Data"
cd "$work"
[ -e Player-Data/P3.pem ] || bash "$spdz/Scripts/setup-ssl.sh" 4 Player-Data > ssl.log 2>&1
cp "$root"/baseline/*.mpc "$root/baseline/karuta_common.py" Programs/Source/
nct=$(od -An -t u4 -j 12 -N 4 "$dir/mixed.bin" | tr -d ' ')
python3 "$spdz/compile.py" -P 2199023254693 karuta_decrypt "$nct" > compile.log 2>&1
"$root/build/baseline-io" prepare "$dir" "$work"
# the public input is named after the compiled program, argument included
mv Programs/Public-Input/karuta_decrypt "Programs/Public-Input/karuta_decrypt-$nct"
pids=()
for p in 0 1 2 3; do
    "$spdz/malicious-shamir-party.x" -N 4 -T 1 -p $p -pn $port -h localhost \
        -IF Player-Data/Input karuta_decrypt-$nct > out$p.txt 2>&1 & pids+=($!)
done
rc=0
for pid in "${pids[@]}"; do wait $pid || rc=1; done
[ $rc = 0 ] || { echo "a party failed:"; tail -n 3 out*.txt; exit 1; }
grep -E "^ATTEMPTS|^Time|^Data sent|^Global data" out0.txt
"$root/build/baseline-io" check "$dir" out0.txt
