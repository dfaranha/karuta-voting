#!/usr/bin/env bash
# The MP-SPDZ baseline with the Fiat-Shamir challenge, on an election made by
# scripts/e2e.sh: baseline-fs.sh [dir = build/election] [port = 15200].
# Unlike baseline.sh's single program (challenge from opened randomness), each
# proof is split at the hash: karuta_fs_decrypt (all plaintexts, keeping the
# key and the quotients in MP-SPDZ's persistence), then per batch of W_D = 32
# ciphertexts and attempt karuta_fs_commit (t opened), baseline-io fs-challenge
# (c = H(pk, ciphertexts, plaintexts, t)) and karuta_fs_respond (CheckBound; z and r opened on
# acceptance). The proofs are then verified in full with tshort_verify.
# Each phase is a separate run of malicious-shamir-party.x (4 parties,
# threshold 1, TLS, security with abort); the totals add them up.
set -e
root=$(cd "$(dirname "$0")/.." && pwd)
dir=$(cd "${1:-$root/build/election}" && pwd)
port=${2:-15200}
spdz=$root/third_party/MP-SPDZ
io=$root/build/baseline-io
work=$root/build/baseline-fs
mkdir -p "$work/Programs/Source" "$work/Programs/Public-Input" "$work/Player-Data"
cd "$work"
[ -e Player-Data/P3.pem ] || bash "$spdz/Scripts/setup-ssl.sh" 4 Player-Data > ssl.log 2>&1
cp "$root"/baseline/*.mpc "$root/baseline/karuta_common.py" Programs/Source/
for prog in karuta_fs_decrypt karuta_fs_commit karuta_fs_respond; do
    python3 "$spdz/compile.py" -P 2199023254517 $prog > compile-$prog.log 2>&1
done
rm -rf Persistence proofs.txt
: > runs.txt
# run <program> <output>: the 4 parties; party 0's output in <output>
run() {
    local pids=() rc=0
    for p in 0 1 2 3; do
        "$spdz/malicious-shamir-party.x" -N 4 -T 1 -p $p -pn $port -h localhost \
            -IF Player-Data/Input "$1" > "$2.P$p" 2>&1 & pids+=($!)
    done
    for pid in "${pids[@]}"; do wait $pid || rc=1; done
    [ $rc = 0 ] || { echo "a party failed in $1:"; tail -n 3 "$2".P*; exit 1; }
    mv "$2.P0" "$2"
    grep -E "^Time =|^Data sent" "$2" | tr '\n' ' ' >> runs.txt
    echo >> runs.txt
}
read nct wd < <("$io" fs-prep "$dir" "$work")
[ -n "$wd" ] || exit 1
run karuta_fs_decrypt decrypt.txt
attempts=0
for ((k = 0; k < nct / wd; k++)); do
    # an honest batch is accepted with probability about 0.35 per attempt:
    # 100 rejections in a row mean something is wrong (as in the trustees)
    for ((a = 1; ; a++)); do
        [ $a -le 100 ] || { echo "batch $k: no attempt accepted in 100"; exit 1; }
        attempts=$((attempts + 1))
        "$io" fs-commit "$dir" "$work" $k
        run karuta_fs_commit commit.txt
        "$io" fs-challenge "$dir" "$work" $k decrypt.txt commit.txt > challenge.txt
        run karuta_fs_respond respond.txt
        if grep -q "^ACCEPT 1" respond.txt; then
            cat challenge.txt >> proofs.txt
            grep "^T " commit.txt >> proofs.txt
            grep -E "^Z |^R " respond.txt >> proofs.txt
            break
        fi
    done
done
echo "ATTEMPTS $attempts"
awk '{ for (i = 1; i <= NF; i++) { if ($i == "Time") t += $(i + 2);
       if ($i == "sent" && $(i - 1) == "Data") { d += $(i + 2); r += substr($(i + 5), 2) } } }
     END { printf "total over %d runs: %.1f s, party 0 sent %.1f MB in ~%d rounds\n", NR, t, d, r }' runs.txt
"$io" fs-check "$dir" decrypt.txt proofs.txt
