#!/usr/bin/env bash
# An election end to end on localhost (Phase 4):
#   e2e.sh [tau = 16] [dir] [candidates = 8]; the mix servers are XI1, set at
#   build time with make CONFIG="-DMIXERS=..." (src/params.h).
#   1. 4 trustees generate the key (MPC): each writes the key it saw opened,
#      pk-P<i>.bin, and its shares, share-P<i>.bin; voters and verifiers
#      use the key at least 3 of them agree on;
#   2. tau voters cast ballots with Pi_Ballot proofs, and XI1 = 4 mix servers
#      shuffle with Pi_Shuffle proofs, each verified (build/e2e cast); the
#      ciphertexts and proofs are published as files (the bulletin board);
#   3. the board is verified again from the files alone (build/e2e verify),
#      as every trustee must before decrypting;
#   4. the trustees decrypt the mixed batch with Pi*_ModConv and prove each
#      plaintext with Pi_TShort (MPC): tally-P<i>.bin and dproofs-P<i>.bin;
#   5. every trustee's decryption proofs must verify, and its plaintexts must
#      be exactly the votes cast.
# Everything is single-threaded per process; the trustees are 4 processes.
# KARUTA_MPC and KARUTA_CHEAT apply to the trustees as in run-trustees.sh.
set -e
root=$(cd "$(dirname "$0")/.." && pwd)
tau=${1:-16}
ncand=${3:-8}
dir=$(mkdir -p "${2:-$root/build/election}" && cd "${2:-$root/build/election}" && pwd)
rm -f "$dir"/*.bin "$dir"/election-id.txt
# the election's identifier, fixed before voting (a deployment would publish
# it with the election's parameters): ballot proofs are bound to it, and the
# board is verified against this value, not one read from the board; kept in
# election-id.txt for later checks (scripts/test-board.sh)
eid=karuta-$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
echo "$eid" > "$dir/election-id.txt"
now() { date +%s.%N; }
# run the trustees and filter their report, keeping the trustees' exit status
# (not grep's): set -e then stops the election if a trustee run failed
trustees() {
    local out rc=0
    out=$("$root/scripts/run-trustees.sh" "$@") || rc=$?
    printf '%s\n' "$out" | grep -v "^robust: eliminated {};" || true
    return $rc
}
t0=$(now)
echo "== key generation (trustees)"
trustees 4 0 "${KARUTA_PORT:-14000}" keygen "$dir"
t1=$(now)
echo "== voting and mixing (tau = $tau)"
"$root/build/e2e" cast "$dir" "$tau" "$eid" "$ncand"
t2=$(now)
echo "== verification of the board"
"$root/build/e2e" verify "$dir" "$tau" "$eid"
t2v=$(now)
echo "== decryption (trustees)"
trustees 4 "$tau" "${KARUTA_PORT:-14000}" decrypt "$dir"
t3=$(now)
echo "== check"
# only the honest trustees' plaintexts are checked: a deviating trustee may
# crash, go silent, never start, or be eliminated and stop
stop=-1
[[ "${KARUTA_CHEAT:-}" =~ ^([0-9]+): ]] && stop=${BASH_REMATCH[1]}
rc=0
for p in 0 1 2 3; do
    [ $p = $stop ] && continue
    printf "trustee %d: " $p
    "$root/build/e2e" check "$dir" tally-P$p.bin dproofs-P$p.bin "$ncand" || rc=1
done
awk -v a=$t0 -v b=$t1 -v c=$t2 -v v=$t2v -v d=$t3 -v n=$tau 'BEGIN {
    printf "wall clock: key generation %.1f s, voting and mixing %.1f s, verification of the board %.1f s, decryption %.1f s (%.1f s per ballot)\n", b - a, c - b, v - c, d - v, (d - v) / n }'
exit $rc
