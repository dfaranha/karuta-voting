#!/usr/bin/env bash
# The honest-majority backend (src/mpc/gsz.hpp, milestone 1 of PLAN-GSZ.md:
# security with abort): test-gsz.sh [ciphertexts = 4]
#   - honest trustees at n = 3, 4, 5, 7 (t = 1, 1, 2, 3): every party's
#     plaintexts correct, every decryption proof verifying;
#   - at n = 5 (t = 2), party 2 (or the king, party 0) deviating: a wrong
#     share in every product (mul), a wrong reconstruction by the king
#     (king), a wrong share in every opening (open), an inconsistent random
#     dealing (deal), different messages to different parties in a
#     broadcast (bcast). No honest party may output a wrong plaintext; each
#     must abort or, where the deviation is harmless, finish correctly.
# Exits non-zero if any case fails.
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
nct=${1:-4}
cd "$root/build/mpcrun" 2> /dev/null || { mkdir -p "$root/build/mpcrun"; cd "$root/build/mpcrun"; }
fail=0
export KARUTA_MPC=gsz KARUTA_BATCH=${KARUTA_BATCH:-20000}
for n in 3 4 5 7; do
    rm -f out*.txt
    unset KARUTA_CHEAT
    "$root/scripts/run-trustees.sh" "$n" "$nct" 15400 > /dev/null 2>&1
    ok=$(grep -l "all plaintexts correct" out*.txt 2> /dev/null | wc -l)
    verified=$(grep -l "all proofs verify, wrong plaintexts rejected" out*.txt 2> /dev/null | wc -l)
    if [ "$ok" = "$n" ] && [ "$verified" = "$n" ]; then echo "honest, n = $n: PASS"
    else echo "honest, n = $n: FAIL ($ok of $n correct, $verified verified)"; fail=1; fi
done
for c in 2:mul 0:king 2:open 2:deal 2:bcast; do
    rm -f out*.txt
    KARUTA_CHEAT=$c KARUTA_TIMEOUT=20 "$root/scripts/run-trustees.sh" 5 "$nct" 15400 > /dev/null 2>&1
    cheater=${c%%:*}
    wrong=0; aborted=0; correct=0
    for p in 0 1 2 3 4; do
        [ "$p" = "$cheater" ] && continue
        f=out$p.txt
        if grep -q "PLAINTEXT MISMATCH\|PROOF REJECTED\|A WRONG PLAINTEXT VERIFIED" "$f"; then wrong=$((wrong + 1))
        elif grep -q "ABORT" "$f"; then aborted=$((aborted + 1))
        elif grep -q "all plaintexts correct" "$f"; then correct=$((correct + 1)); fi
    done
    if [ $wrong = 0 ] && [ $((aborted + correct)) = 4 ]; then
        echo "party ${c/:/ deviating: }: PASS ($aborted honest parties aborted, $correct finished correctly)"
    else
        echo "party ${c/:/ deviating: }: FAIL ($wrong wrong, $aborted aborted, $correct correct)"; fail=1
    fi
done
exit $fail
