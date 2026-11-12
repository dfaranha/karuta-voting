#!/usr/bin/env bash
# The honest-majority backend (src/mpc/gsz.hpp, milestone 1 of PLAN-GSZ.md:
# security with abort): test-gsz.sh [ciphertexts = 4]
#   - honest trustees at n = 3, 4, 5, 7 (t = 1, 1, 2, 3): every party's
#     plaintexts correct, every decryption proof verifying;
#   - a party deviating in a way still handled by aborting (milestone 3b,
#     the verifiable system): a wrong share in every opening, also
#     broadcast as its share (openshare);
#   - inconsistent dealings (milestone 3a): an inconsistent random dealing
#     accounted for as dealt (deal) or hidden behind a consistent account
#     (dealhide), the king's inconsistent [e]_t, recorded (kingdeal) or
#     hidden (kingdealhide); No honest party may output a wrong plaintext;
#     each must abort or, where the deviation is harmless, finish correctly;
#   - a party deviating in products (milestone 2c: guaranteed output
#     delivery): a wrong share in every product, recorded as sent (mul) or
#     as if right (mulhide), a wrong reconstruction by the king (king), a
#     king corrupting Refresh once another party is in Corr (refresh), and
#     two deviating parties at once;
#   - a party deviating in openings (milestone 2d): a wrong share sent to
#     one party (open), a flag of an inconsistency that is not there
#     (openflag);
#   - a party failing by omission (milestone 2b: guaranteed output
#     delivery): different messages to different parties in a broadcast
#     (bcast), crashing or going silent at a given round, as the king
#     (party 0) or not, at n = 3, 5, 7. Every honest party must finish
#     correctly.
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
# n:party:mode:expected[:party2:mode2], expected "abort" (no honest party
# outputs anything wrong; each aborts or finishes correctly) or "god" (every
# honest party finishes correctly); party2 deviates too (KARUTA_CHEAT2)
for c in 5:2:openshare:abort \
         5:2:deal:god 5:2:dealhide:god 7:3:dealhide:god 5:0:kingdeal:god 5:0:kingdealhide:god \
         5:2:open:god 3:1:open:god 7:3:open:god 5:2:openflag:god 7:0:openflag:god \
         5:2:mul:god 5:2:mulhide:god 5:0:king:god 3:1:mulhide:god 7:3:mulhide:god \
         5:2:bcast:god 5:2:crash@60:god 5:2:crash@3000:god 5:2:silent@6000:god \
         5:0:crash@3000:god 5:0:silent@200:god 3:1:crash@2000:god 7:3:silent@4000:god \
         5:2:crash@60:god:0:refresh 7:3:crash@60:god:0:refresh 5:2:crash@60:god:4:mulhide; do
    IFS=: read -r n cheater mode expect cheater2 mode2 <<< "$c"
    rm -f out*.txt
    if [ -n "${cheater2:-}" ]; then export KARUTA_CHEAT2=$cheater2:$mode2; else unset KARUTA_CHEAT2; cheater2=-1; fi
    KARUTA_CHEAT=$cheater:$mode KARUTA_TIMEOUT=5 "$root/scripts/run-trustees.sh" "$n" "$nct" 15400 > /dev/null 2>&1
    wrong=0; aborted=0; correct=0; honest=0
    for ((p = 0; p < n; p++)); do
        { [ "$p" = "$cheater" ] || [ "$p" = "$cheater2" ]; } && continue
        honest=$((honest + 1))
        f=out$p.txt
        if grep -q "PLAINTEXT MISMATCH\|PROOF REJECTED\|A WRONG PLAINTEXT VERIFIED" "$f"; then wrong=$((wrong + 1))
        elif grep -q "ABORT" "$f"; then aborted=$((aborted + 1))
        elif grep -q "all plaintexts correct" "$f"; then correct=$((correct + 1)); fi
    done
    what="party $cheater: $mode"
    [ "$cheater2" != -1 ] && what="$what, party $cheater2: $mode2"
    if [ $wrong = 0 ] && { [ "$expect" = abort ] && [ $((aborted + correct)) = $honest ] || [ $correct = $honest ]; }; then
        echo "n = $n, $what: PASS ($expect: $aborted honest parties aborted, $correct finished correctly)"
    else
        echo "n = $n, $what: FAIL ($expect: $wrong wrong, $aborted aborted, $correct correct)"; fail=1
    fi
done
unset KARUTA_CHEAT2
exit $fail
