#!/usr/bin/env python3
"""The rows of the paper's table of costs per ballot, from the log of an
election (scripts/e2e.sh under /usr/bin/time -v, as eval/run-all.sh writes
it), and the online/preprocessing split from a netem run (eval/run-netem.sh).

    python3 eval/summary.py results-new/election-1000.log
    python3 eval/summary.py results/netem-256/local.log results/netem-256/netem.log
"""
import re
import sys


def find(pattern, text, cast=float):
    m = re.search(pattern, text, re.M)
    return tuple(cast(g) for g in m.groups()) if m else None


def election(text):
    rows = []
    v = find(r"^voters: (\d+) ballots.*encrypt and prove ([\d.]+) s, verify ([\d.]+) s", text)
    if v:
        rows += [("Voter", "encrypt and prove Pi_Ballot", v[1] * 1000),
                 ("Board", "verify Pi_Ballot", v[2] * 1000)]
    m = find(r"^mix-net: (\d+) servers, per ballot and server: prove ([\d.]+) s, verify ([\d.]+) s", text)
    if m:
        rows += [("Each mix server", "shuffle, re-encrypt and prove Pi_Shuffle", m[1] * 1000),
                 ("Anyone", "verify one mix server", m[2] * 1000)]
    d = find(r"^decryption per ciphertext .*: (\d+) ms, of which preprocessing (\d+) ms and online (\d+) ms; "
             r"plus conversion pairs (\d+) ms", text)
    if d:
        rows += [("Trustees, offline", "conversion pairs", d[3]),
                 ("Trustees, offline", "Pi_TShort material", d[1]),
                 ("Trustees, online", "Pi*_ModConv and Pi_TShort", d[2])]
    if not rows:
        return False
    tau = find(r"^== voting and mixing \(tau = (\d+)\)", text, int)
    print(f"costs per ballot{f', tau = {tau[0]}' if tau else ''}:")
    for party, op, ms in rows:
        print(f"  {party:<18} {op:<42} {ms:6.0f} ms")
    sizes = find(r"ciphertext (\d+) bytes, proof (\d+) bytes", text, int)
    shuffle = find(r"proof \d+ bytes \((\d+) per ballot\)", text, int)
    dec = find(r"proof (\d+) bytes per full batch \((\d+) per ciphertext\)", text, int)
    if sizes:
        print(f"sizes: ciphertext {sizes[0]} bytes, ballot proof {sizes[1]} bytes"
              + (f", shuffle proof {shuffle[0]} bytes per ballot and server" if shuffle else "")
              + (f", decryption proof {dec[0]} bytes per batch ({dec[1]} per ballot)" if dec else ""))
    ok = len(re.findall(r"^trustee \d: decryption proofs: all verify", text, re.M))
    print(f"check: {ok} of 4 trustees' decryption proofs verify and their plaintexts are the votes cast"
          if "the decrypted ballots are exactly the votes cast" in text or ok else "check: not found")
    wall = find(r"Elapsed \(wall clock\) time \(h:mm:ss or m:ss\): ([\d:.]+)", text, str)
    rss = find(r"Maximum resident set size \(kbytes\): (\d+)", text, int)
    if wall and rss:
        print(f"whole election: {wall[0]} wall clock, peak {rss[0] / 1e6:.1f} GB (largest process)")
    return True


def netem(path, text):
    on = find(r"online (\d+) ms per ciphertext", text, int)
    pre = find(r"for [\d.]+ attempts' worth \(\d+ used\): (\d+) ms per attempt, so (\d+) ms per ciphertext at 1.39", text, int)
    pairs = find(r"^conversion pairs: (\d+) in ([\d.]+) ms", text)
    tau = find(r"^== voting and mixing \(tau = (\d+)\)", text, int)
    if not (on and pre and pairs and tau):
        return False
    pair_ms = pairs[1] / tau[0]
    print(f"{path}: online {on[0]} ms per ballot; preprocessing {pre[1]} ms at the expected 1.39 attempts "
          f"per batch, plus conversion pairs {pair_ms:.1f} ms: {pre[1] + pair_ms:.0f} ms per ballot")
    return True


for path in sys.argv[1:]:
    text = open(path, errors="replace").read()
    if "decryption with material made" in text:
        netem(path, text) or print(f"{path}: no figures found")
    elif not election(text):
        print(f"{path}: no figures found")
