#!/usr/bin/env bash
# The public checks reject a tampered bulletin board or decryption, on copies
# of the election left by scripts/e2e.sh: test-board.sh [tau = 8] [dir].
# Each case changes one file and expects build/e2e verify (the board) or
# build/e2e check (a trustee's plaintexts and proofs) to fail.
set -e
root=$(cd "$(dirname "$0")/.." && pwd)
tau=${1:-8}
src=${2:-$root/build/election}
work=$root/build/board-test
e2e=$root/build/e2e
fail=0
# the election id the board must be verified against, fixed beforehand
eid=$(cat "$src/election-id.txt")
# bytes per ciphertext, (k + 1) N words, from the file (header 16 bytes)
ctbytes=$(( ($(stat -c %s "$src/ballots.bin") - 16) / tau ))

# flip one bit of the file at a byte offset (negative: from the end)
flip() {
    python3 -I -c 'import sys
p, off = sys.argv[1], int(sys.argv[2])
b = bytearray(open(p, "rb").read())
b[off] ^= 1
open(p, "wb").write(b)' "$1" "$2"
}

# case <description> <command on $work, that tampers> <verify|check>
#   [election id to verify against, default the election's]
case_() {
    rm -rf "$work"
    cp -r "$src" "$work"
    eval "$2"
    if [ "$3" = verify ]; then
        "$e2e" verify "$work" "$tau" "${4:-$eid}" > /dev/null 2>&1 && r=0 || r=1
    else
        "$e2e" check "$work" tally-P0.bin dproofs-P0.bin > /dev/null 2>&1 && r=0 || r=1
    fi
    if [ $r = 1 ]; then echo "rejected: $1"; else echo "NOT REJECTED: $1"; fail=1; fi
}

# accepted <description> <command on $work, that tampers>: the board must
# still verify (the change is outvoted)
accepted() {
    rm -rf "$work"
    cp -r "$src" "$work"
    eval "$2"
    if "$e2e" verify "$work" "$tau" "$eid" > /dev/null 2>&1; then echo "still accepted: $1"
    else echo "WRONGLY REJECTED: $1"; fail=1; fi
}

"$e2e" verify "$src" "$tau" "$eid" > /dev/null && "$e2e" check "$src" tally-P0.bin dproofs-P0.bin > /dev/null \
    || { echo "the untampered election does not verify"; exit 1; }
case_ "the public key replaced in two trustees' files" 'flip "$work/pk-P0.bin" 100; flip "$work/pk-P1.bin" 100' verify
case_ "the public key missing from two trustees' files" 'rm "$work/pk-P2.bin" "$work/pk-P3.bin"' verify
accepted "the public key replaced in one trustee's file" 'flip "$work/pk-P3.bin" 100'
case_ "the trustees given the ballots in cast order" 'cp "$work/ballots.bin" "$work/mixed.bin"' verify
case_ "the trustees given a shuffle's input" 'cp "$work/mix-3.bin" "$work/mixed.bin"' verify
case_ "a mix server's output changed" 'flip "$work/mix-2.bin" 100' verify
case_ "a shuffle proof changed" 'flip "$work/shuffle-2.bin" -9' verify
case_ "a shuffle proof truncated" 'truncate -s -8 "$work/shuffle-1.bin"' verify
case_ "a shuffle proof missing" 'rm "$work/shuffle-4.bin"' verify
case_ "a ballot changed" 'flip "$work/ballots.bin" 64' verify
case_ "a ballot proof changed" 'flip "$work/ballot-proofs.bin" 200' verify
case_ "a ballot proof with its last byte changed" 'python3 -I -c "import sys
p = sys.argv[1]; b = bytearray(open(p, \"rb\").read()); b[-1] ^= 0x40; open(p, \"wb\").write(b)" "$work/ballot-proofs.bin"' verify
case_ "a ballot proof with a byte appended" 'printf x >> "$work/ballot-proofs.bin"' verify
case_ "two ballots attributed to each other's voters" 'python3 -I -c "import sys
p = sys.argv[1]; b = bytearray(open(p, \"rb\").read()); h = 24
b[h:h + 32], b[h + 32:h + 64] = b[h + 32:h + 64], b[h:h + 32]; open(p, \"wb\").write(b)" "$work/credentials.bin"' verify
case_ "the ballots verified under another election" ':' verify "$eid-other"
# (ballot proofs are records of a 4-byte length and the proof)
case_ "a ballot copied, with its proof and credential, into another voter's slot" 'python3 -I -c "import sys
for p, h, u in ((sys.argv[1], 16, int(sys.argv[4])), (sys.argv[3], 24, 32)):
    b = bytearray(open(p, \"rb\").read()); b[h + u:h + 2 * u] = b[h:h + u]; open(p, \"wb\").write(b)
p = sys.argv[2]; b = open(p, \"rb\").read(); h = 24
l0 = int.from_bytes(b[h:h + 4], \"little\"); r0 = b[h:h + 4 + l0]
l1 = int.from_bytes(b[h + 4 + l0:h + 8 + l0], \"little\")
open(p, \"wb\").write(b[:h] + r0 + r0 + b[h + 8 + l0 + l1:])" \
    "$work/ballots.bin" "$work/ballot-proofs.bin" "$work/credentials.bin" "$ctbytes"' verify
case_ "a credential not among the eligible voters'" 'flip "$work/credentials.bin" 30' verify
case_ "a plaintext changed" 'flip "$work/tally-P0.bin" 24' check
case_ "a decryption proof changed" 'flip "$work/dproofs-P0.bin" 40' check
case_ "a decryption proof missing" 'rm "$work/dproofs-P0.bin"' check
case_ "the decryption checked against other ciphertexts" 'cp "$work/mix-3.bin" "$work/mixed.bin"' check
rm -rf "$work"
exit $fail
