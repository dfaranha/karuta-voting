# karuta-voting: development log, draft of 2026-10-28

This is the README as it stood when the paper was submitted, for the implementation of its draft of 2026-10-28 (N = 256, k = 8, q = 2^41 − 1035, W_S = 2, W_D = 32). Its table numbers and some of its figures follow that draft, not the submitted paper (its parameter Table 2 is the paper's Table 3, and the LNP proofs have since moved from D = 11 to D = 12). Its measurements were made on a laptop before the final runs; the paper's numbers come from the artifact's runs (see the main `README.md`).

This is an implementation of the re-encryption mix-net without noise flooding of Kimura and Aranha, "More Efficient Lattice-Based Re-Encryption Mix-Nets Without Noise Flooding", following the paper's draft of 2026-10-28 (`Improving_Lattice_based_Mixnets_with_MPC_v2.pdf`). The plan and the map of reused code are in `BUILDING-BLOCKS.md`.

The implementation of the draft of 2026-10-26 (N = 1024, k = 2, q = 2^41 − 859, W_S = 8, W_D = 16) is on the branch `draft-2026-10-26`, and that of the draft of 2026-10-24 (q = 2^38 − 315, W_S = 4, W_D = 4) is tagged `draft-2026-10-24`; "Measured" compares the current design with the 2026-10-26 one; the detailed timings after it, in "End to end" and in "MP-SPDZ baseline", are still the 2026-10-24 design's. The implementation of the draft before it (q = 2^37 − 571, W_S = 2, one ciphertext per Π_TShort proof) is tagged `draft-2026-10-21`. Its development log is in `docs/DEVELOPMENT-2026-10-21.md`: how each MPC optimisation was found and what it was worth, the measured alternatives, the batch-size sweep and the WAN investigation. The techniques carry over to the current design; the figures there are for the previous one.

Code from the other repositories in `~/projects/mixnets` is copied here and adapted, and those repositories are never modified. LaZer, MP-SPDZ and the lattice-estimator are git submodules in `third_party/`. LaZer and MP-SPDZ point at branches of forks that carry the patches listed in `third_party/PATCHES-lazer.md` and `third_party/PATCHES-MP-SPDZ.md`. LaZer's HEXL and Falcon dependencies are built inside its submodule, by its own Makefile.

## Layout

| Path | What |
|---|---|
| `src/params.h` | parameters of Table 2: q = 2^41 − 1035, N = 256, k = 8, p = 3, ξ₁ = ξ₂ = 4 |
| `src/ring.{h,c}` | R_q for q ≡ 5 (mod 8): products, 2-factor CRT, units and inversion, σ₋₁, norms, uniform and CBD₁ samplers. Adapted from lattice-voting-ctrsa21 `commit.c` |
| `src/bgv.{h,c}` | rank-k BGV of §2.3 with the paper's placement of p, re-encryption, partial decryption, rounding mod p, noise bounds (4) |
| `src/shuffle.{h,c}` | Π_Shuffle of §5 (Figure 3) with W_S = 2 messages per LNP proof, on LaZer's LNP toolbox, with commitments staged before the challenges |
| `src/ballot.{h,c}` | Π_Ballot of §4: one LNP proof of c = Enc(pk, m⁺ − m⁻; e) with ‖e‖ ≤ B_e, m± binary, ⟨m⁺, m⁻⟩ = 0 |
| `src/tshort.{h,c}` | Π_TShort's public side for a batch of up to W_D = 32 ciphertexts: M of (8), the commitment key and Com of (11) with ρ = 3 binding rows, the challenge in C_D, the verifier |
| `src/mpc/trustee.cpp` | the trustees' MPC (§6) modulo q: distributed key generation, conversion pairs (Appendix E), Π*ModConv (Figure 5), CheckBound and the batched Π_TShort (Figure 6) |
| `src/mpc/mpc.hpp` | the interface the trustees use (open, multiply, random bits) and the security-with-abort backend: MP-SPDZ's malicious honest-majority Shamir, as a library (`KARUTA_MPC=abort`) |
| `src/mpc/robust.hpp` | the default backend, with guaranteed output delivery for 4 trustees and t = 1 (see "Guaranteed output delivery"). It uses MP-SPDZ's TLS networking and field type, not its protocols |
| `src/e2e.c`, `src/io.{h,c}` | the public side of an election (voters with Π_Ballot, 4 mix servers with Π_Shuffle, each proof verified), the verification of the board from its files, and the check of the trustees' plaintexts and decryption proofs; the files exchanged between stages, proofs included |
| `src/lnp_iso.h` | helpers shared by the LNP proofs: R_q → R_q′ components and KISO × KISO blocks (KISO = N/d = 2), transcript hashing |
| `src/test_core.c`, `src/test_shuffle.c`, `src/test_ballot.c` | tests and benchmarks |
| `src/{test,bench,cpucycles,randombytes,fastrandombytes,sha224-256}.c` | support code, copied unchanged from lattice-voting-ctrsa21 |
| `scripts/e2e.sh` | an election end to end on localhost: trustees' key generation, voting and mixing, verification of the board, trustees' decryption, check |
| `scripts/test-board.sh` | the public checks against a tampered board or decryption |
| `scripts/run-trustees.sh` | runs the trustees on localhost over TLS (certificates via MP-SPDZ's `setup-ssl.sh`) |
| `scripts/test-god.sh` | runs the trustees with one party deviating in each of sixteen ways (`KARUTA_CHEAT`) and checks every run still succeeds |
| `scripts/paper-bench.sh`, `scripts/netem.sh` | the measurements behind the paper's numbers, and the WAN emulation they use (netem on the trustees' ports, as root) |
| `baseline/`, `scripts/baseline.sh`, `scripts/baseline-fs.sh`, `scripts/validate.sh` | the MP-SPDZ baseline: the trustees' decryption written independently as MP-SPDZ programs (see "MP-SPDZ baseline") |
| `params/shuffle-n256-w2.sage`, `params/ballot-n256.sage` and their `.h` | the LNP parameters in use, from LaZer's generator at Table 2's values (see "Parameters and sizes"). The other files in `params/` were generated for earlier drafts' rings and moduli |
| `params/lnp-tbox-codegen.sage`, `params/codegen.sage` | LaZer's parameter scripts, patched: F1 and pinned dimensions, q, γ and D |
| `params/sweep/` | lattice-estimator scripts: Table 2's security (`calibrate41v2.py`; `calibrate41.py` and `calibrate38.py` for the drafts of 2026-10-26 and 2026-10-24) and the batch-size sweep of the draft of 2026-10-21 |
| `third_party/MP-SPDZ/` | submodule: MP-SPDZ v0.4.4 plus five patches, branch `karuta-voting` of dfaranha/MP-SPDZ (M1 repeated sacrifice checks, M2 rounds with a deadline, M3 connection setup with a deadline, M4 fixed socket buffers, M5 a cap on received messages); its `libSPDZ.so` is built there |
| `third_party/lazer/` | submodule: LaZer, branch `skip-zeros` of dfaranha/lazer, with correctness fixes, leak fixes and speed-ups (`third_party/PATCHES-lazer.md`), built into `build/liblazer.a` |
| `third_party/lattice-estimator/` | submodule: the lattice-estimator (malb/lattice-estimator), commit f31b86f |
| `third_party/estimator.py` | copied from LaZer, which the parameter scripts load |
| `docs/DEVELOPMENT-2026-10-21.md` | the development log of the previous design |

## Build and run

```
git submodule update --init       # LaZer, MP-SPDZ, lattice-estimator (not recursive)
git -C third_party/MP-SPDZ submodule update --init deps/SimpleOT deps/SimplestOT_C deps/simde deps/sse2neon deps/secure-join
make            # needs FLINT, GMP, MPFR, libsodium, OpenSSL, Boost, cmake and unzip (HEXL is built once, a few minutes)
make test       # the three test binaries, the CheckBound self-test, decryption on each MPC backend, a tau = 8 election, tampered boards
make test-god   # the robust backend with one trustee deviating in each of sixteen ways
make e2e TAU=16 # an election end to end (scripts/e2e.sh); tau must be a multiple of W_S = 2
make validate   # both MP-SPDZ baselines against the trustees, on a fresh tau = 32 election
make bench
```

To regenerate a parameter header: `cd params && sage lnp-tbox-codegen.sage shuffle-n256-w2.sage > shuffle-n256-w2.h`. For Table 2's security estimates: `cd params && python3 sweep/calibrate41v2.py ../third_party/lattice-estimator`.

## Status (2026-10-28)

Everything below passes on the current design: `make test` (31 checks, a collusion test of Π_TShort and 20 tampered boards), the 16 GOD fault tests (with and without PRSS), `make validate`, and elections at τ = 8 and 32 whose decrypted ballots are exactly the votes cast.

| Part | State |
|---|---|
| Ring and BGV | 15 tests: arithmetic, CRT, units, σ₋₁, norms, samplers, the noise bounds of (4), encryption, re-encryption |
| Π_Shuffle | W_S = 2 at Table 2's parameters (d = 128, no approximate infinity-norm proof): 8 tests, including tampered v_j, a tampered LNP response, a proof claiming fewer batches, a doubly re-encrypted output, a changed plaintext and re-randomised inputs |
| Π_Ballot | 8 tests, including overlapping m⁺ and m⁻, a non-ternary plaintext, and a ballot copied to another voter or election, all rejected |
| MPC decryption | key generation, conversion pairs, Π*ModConv, CheckBound and the batched Π_TShort, with 4 trustees and t = 1 over TLS. Every proof verifies, and the same proof is rejected for a wrong plaintext or for a different batch size; a proof by colluding trustees of a plaintext outside R_p is rejected |
| Guaranteed output delivery | the default backend. With one trustee deviating in any of sixteen ways, every other party finishes with the right plaintexts and verifying proofs |
| Bulletin board | the key as agreed by the trustees, ballots, mix outputs and every proof published as files and verified from them before decryption; 20 tamperings rejected |
| Baseline | two independent MP-SPDZ implementations of the decryption agree with the trustees, ciphertext by ciphertext, on both MPC backends |

## Parameters and sizes

Table 2 of the draft of 2026-10-28 is used as published. The ring moved from N = 1024, k = 2 to N = 256, k = 8: kN = 2048 keeps the BGV hardness, and N = 256 is the smallest degree at which Π_TShort's challenge set C_D reaches 2^143 (ω = 37 pairs, |C_D| = C(127, 37) 2^37 ≈ 2^143.9). LaZer's generator, run on `params/shuffle-n256-w2.sage` with Table 2's q = 2^41 − 1035, D = 11, γ = 886,556, κ_MLWE = 16 and κ_MSIS = 10, gives the shuffle's m₁ = 72 + 2 slack polynomials (Table 2's 74), m₂ = 36, l_c = 4, η = 59, σ₃ = 1.55 · 2^12 and knowledge error 2^−127, at 43,512 bytes per proof of 2 ballots.

**The ballot proof uses its own key with m₂ = 32.** Appendix E gives only m₁ = 39 and l_c = 0. At κ_MSIS = 10 and κ_MLWE = 16 (the shuffle's), LaZer derives m₂ = 32, binding is MSIS(10, 71, 2^33.06) at 2^134.0, and the proof is 28,104 bytes. The draft's 29.1 KB is about what the shuffle's m₂ = 36 would give (four more elements of z₂).

Security, core-SVP with the lattice-estimator at commit f31b86f (`params/sweep/calibrate41v2.out`):

| Instance | Estimate | Table 2 |
|---|---|---|
| BGV key, MLWE(8, 9) over R_q, CBD₁ secrets | 2^131.5 | 2^131.5 |
| ABDLOP hiding, MLWE(16, 14) | 2^133.5 | 2^133.5 |
| ABDLOP binding, MSIS(10, 110, 2^33.34) | 2^131.1 | 2^131.1 |
| Ballot binding, MSIS(10, 71, 2^33.06) | 2^134.0 | — |
| Com(Y) hiding, MLWE(8, 43) over R_q, CBD₁ | 2^131.5 | 2^131.5 |

LaZer's header reports hiding as MLWE(16, 20) (LNP simulatability) and binding as MSIS(10, 108, 2^33.34); both rate the same. The ballot's hiding, MLWE(16, 16), is 2^133.5.

**Com(Y) has ρ = 3 binding rows**, t ∈ R_q^(3 + n_Y) with Â₁ = [I₃ â], n_Y = k + W_D = 40 and m₀ = 51: Lemma 14 needs m₀ log₂ 5 < ρ log₂ q, 118.4 < 123, which ρ = 2 (m₀ = 50) does not meet.

**Π_TShort** batches W_D = 32 ciphertexts with B′_K = 2^21 and B′_C = 2^36: T_K = 74, T_C = 74 B_E ≈ 2^20.58 with B_E = 21,113, and M_rej = 1.156 · 1.205 = 1.39 expected attempts per batch. The extraction condition (9) needs q > 2^40.3.

Measured sizes (`e2e`):

| Item | Bytes | Paper |
|---|---|---|
| Ciphertext, (k + 1) N coefficients at 41 bits | 11,808 | 11.8 KB |
| Π_Ballot proof | 28,104 | 29.1 KB |
| Π_Shuffle proof per ballot and server | 22,904 (τ = 8); approaching 21,756 of LNP proof plus 1,312 of v_j, 23,068 | 23.1 KB |
| Π_TShort proof (c, z, r) | 52,453 per batch of 32, 1,639 per ballot | 1.7 KB |

Per ballot, with 4 mix servers each publishing its proof and output ciphertexts, the public transcript is 11.81 + 4 × (23.07 + 11.81) + 1.64 = 152.95 KB, Table 1's 153.0 KB. The paper's 1.7 KB for Π_TShort is reached only with the plaintext x_p counted (64 bytes at 2 bits per coefficient).

## Measured

### The 2026-10-28 design against the 2026-10-26 one

Both designs were measured back to back on 2026-10-28, on the same Intel i7-10510U laptop with the same LaZer and MP-SPDZ, every process single-threaded, the 4 trustees as 4 processes over TLS on localhost, robust (GOD) backend unless noted: `make bench` and `scripts/paper-bench.sh` on the branch `draft-2026-10-26` (N = 1024, k = 2, W_S = 8, W_D = 16), then on this one (N = 256, k = 8, W_S = 2, W_D = 32). The load monitor saw nothing else above 12% of one core. The logs are in `docs/bench-2026-10-28/`. The machine ran the LaZer proofs about 1.8× slower than on 2026-10-26 (the old shuffle at 0.49 s per ballot against 0.28 s then), so only the ratios between the two columns are meaningful, not the absolute times.

| Per ballot | 2026-10-26 design | 2026-10-28 design | Gain |
|---|---|---|---|
| Voter: encrypt and prove Π_Ballot (τ = 64) | 0.420 s | 0.284 s | 1.5× |
| Board: verify Π_Ballot | 0.177 s | 0.118 s | 1.5× |
| Π_Ballot alone, `make bench` (prove / verify) | 882 / 409 Mcycles | 673 / 275 Mcycles | 1.3× / 1.5× |
| Mix server: shuffle and prove (τ = 64) | 0.493 s | 0.234 s | 2.1× |
| Verify one mix server | 0.330 s | 0.107 s | 3.1× |
| Π_Shuffle alone, `make bench` (τ = 8, prove / verify) | 1,239 / 791 Mcycles | 474 / 256 Mcycles | 2.6× / 3.1× |
| Anyone: verify the whole board again (τ = 64, in all) | 98.9 s | 35.7 s | 2.8× |
| Peak memory of `e2e` (4 mixes, τ = 64, in all) | 1.58 GB | 104 MB | 15× |
| Trustees: online, Π*ModConv and Π_TShort | 78 ms | 38 ms | 2.1× |
| Trustees: Π_TShort preprocessing at the expected attempts | 106 ms | 33 ms | 3.2× |
| Trustees: conversion pairs | 138 ms | 37 ms | 3.7× |
| Trustees: in all | 322 ms | 108 ms | 3.0× |
| Trustees: decryption wall clock (τ = 64, preprocessing a batch ahead) | 0.37 s | 0.14 s | 2.7× |
| Trustees: sent per trustee (τ = 64) | 6.5 MB | 2.3 MB | 2.9× |
| Trustees: shared bits consumed (τ = 64) | 247,000 | 89,500 | 2.8× |
| Trustees: rounds (τ = 64) | 5.0 | 3.9 | 1.3× |
| Trustees, 50 ms round trips: online + preprocessing + pairs | 163 + 147 + 255 = 565 ms (τ = 16) | 125 + 47 + 74 = 246 ms (τ = 32) | 2.3× |
| Trustees, 50 ms round trips: sent per trustee | 7.9 MB | 2.8 MB | 2.8× |
| Trustees' peak memory (τ = 64, in all) | 558 MB | 212 MB | 2.6× |

Per Π_TShort attempt, the online phase costs 0.99 s for a batch of 16 and 0.61 s for a batch of 32: CheckBound has 992,000 products per call instead of 1,784,000, since an attempt now masks (16 + 32) N = 12,288 coefficients against (4 + 16) N = 20,480, for twice the ciphertexts. The conversion pairs fall by the ratio of the degrees, 4×, as one pair is needed per plaintext coefficient. The LNP proofs gain less than the ring's 4×: the witness per ballot is about as long (k N ternary coefficients either way), and the gain comes from the smaller batch W_S = 2, whose prover cost per ballot grows with W_S in LaZer with dense statement matrices.

Against the MP-SPDZ baselines, on one batch (τ = 16 for the old design, τ = 32 for the new), per ciphertext:

| Implementation | 2026-10-26 | 2026-10-28 |
|---|---|---|
| karuta-voting, robust backend, on demand | 0.42 s (2 attempts) | 0.18 s (4 attempts, 1.39 expected) |
| karuta-voting, abort backend | 1.26 s (1 attempt) | 0.38 s (1 attempt) |
| MP-SPDZ program | 4.1 s, 77 MB sent by party 0 | 1.9 s, 22 MB |
| MP-SPDZ programs, Fiat–Shamir challenge | 5.8 s | 1.6 s |

**For the paper's §7.2 placeholders**, from these runs (laptop, single-threaded, localhost): shuffling and proving costs 0.23 s per ballot and server, about 2.8 days per server for τ = 2^20; the trustees' decryption costs 38 ms per ballot online, with 70 ms of preprocessing (33 ms of Π_TShort material and 37 ms of conversion pairs), about 31 h for τ = 2^20 in all; with 50 ms round trips, 125 ms online and 121 ms of preprocessing. In the machine state of 2026-10-26, which ran LaZer 1.8× faster, the shuffle would be about 0.13 s per ballot; the figures for the paper should come from one run on the final machine.

### The 2026-10-24 design

These are the figures of the draft of 2026-10-24 (tag `draft-2026-10-24`: q = 2^38 − 315, W_S = 4, Π_TShort on batches of W_D = 4 at 2.89 expected attempts), as are those in "End to end", the extrapolations and the baseline comparison further down. They are kept for the record and were not re-measured for the later designs.
On an Intel i7-10510U laptop, every process single-threaded, the 4 trustees as 4 processes over TLS on localhost, robust (GOD) backend unless noted. `scripts/paper-bench.sh`, 2026-10-24, on a quiet machine (a load monitor saw no other process above 30% CPU); logs in `build/paper-bench/`.

| Operation | Cost |
|---|---|
| Voter: encrypt and prove Π_Ballot | 0.20 s |
| Board: verify Π_Ballot | 0.09 s |
| Mix server: shuffle and prove | 0.245 s per ballot (14.5–17.3 s for τ = 64) |
| Verify one mix server | 0.12 s per ballot |
| Anyone: verify the whole board again from its files (agreed key, credentials, every ballot and shuffle proof, the last output) | 41 s for τ = 64 (measured on 2026-10-24 evening, see below) |
| Trustees: key generation | 0.43 s, almost all of it the first batch of shared bits |
| Trustees: conversion pairs | 0.069 ms per pair (abort backend: 0.40 ms), 71 ms per ballot; the r′ < q test accepts 0.973 |
| Trustees: Π*ModConv | 1.3 ms per ballot, online |
| Trustees: Π_TShort, per attempt on a batch of 4 | 0.50 s: 0.22 s online and 0.28 s of preprocessing (generated ahead); on demand at τ = 8, 0.56 s (comparison masks 0.25 s, CheckBound 0.20 s, bits for y and r 0.10 s) |
| Trustees: Π_TShort, abort backend | 4.5 s per attempt on a batch of 4 (comparison masks 2.3 s, CheckBound 1.5 s, bits 0.7 s) |
| CheckBound | 12 rounds and 525,000 products per call (8N coefficients) |

**Repeated on the evening of 2026-10-24** with the final code (security fixes, coin barrier, message caps, constant-work decoding; two runs, the second on a quiet machine per its load log): the trustees' figures reproduce (localhost per attempt 0.245 s online and 0.28 s of preprocessing; 50 ms round trips 0.86 s and 0.45 s; conversion pairs 0.08 and 0.18 s per ballot), as do the baselines (abort backend 3.7 s, MP-SPDZ program 9.7 s per attempt). The LaZer proofs ran about 20% slower than above (ballot proof 0.26 s, shuffle and prove 0.30 s, verify 0.14 s per ballot), but so did the code of commit 5101c84 built and run alongside, so that is the machine's state, not the code; the figures above are kept. For the paper, all LaZer timings should come from one run in a known machine state.

## End to end

`scripts/e2e.sh τ` runs an election on localhost, every process single-threaded:
1. **Key generation:** the 4 trustees generate the key (MPC). Each publishes the key it saw opened, `pk-P<i>.bin`, and keeps its shares, `share-P<i>.bin` (mode 0600; a deployment would also encrypt them at rest). Voters, verifiers and the trustees themselves use only a key that at least n − t = 3 trustees' files agree on (`io_read_agreed_pk`): the honest trustees all hold the same key, and one corrupt trustee, or one file replaced, can neither substitute a key nor block the honest one. In a deployment these would be signed entries on the board.
2. **Voting:** each of τ voters picks one of 8 candidates, j, and casts Enc(pk, X^j) with a Π_Ballot proof bound to the election and the voter's credential; the bulletin board verifies it.
3. **Mixing:** 4 mix servers shuffle in turn, each Π_Shuffle proof verified before the next server runs (`build/e2e cast`). The election's identifier is fixed beforehand (`e2e.sh` draws one) and given to `cast` and `verify`, never read from the board. The board is published as files: `credentials.bin` (each voter's credential), `ballots.bin` and `ballot-proofs.bin`, then per server s its output `mix-<s>.bin` and proof `shuffle-<s>.bin`; `mixed.bin` is the last output.
4. **Verification of the board:** the key must be agreed by 3 trustees, the credentials must be the eligible voters', each once, every proof is checked again from the files alone, and `mixed.bin` must be the last server's output (`build/e2e verify`), as every trustee must before decrypting: the trustees' MPC assumes well-formed ciphertexts, with noise below B_Dec.
5. **Decryption:** the trustees decrypt `mixed.bin` with Π*ModConv, and prove the plaintexts with one Π_TShort proof per batch of 16, verified; each writes `tally-P<i>.bin` and its proofs `dproofs-P<i>.bin`, and writes no tally if a proof fails.
6. **Check:** `mixed.bin` must be the last mix output, every trustee's decryption proofs must verify against it, and only valid ballots (X^j for a candidate j) are counted; the others are reported as invalid, since Π_Ballot proves only that a plaintext is ternary. With the test oracle `votes.bin` present, the plaintexts must also be exactly the votes cast, as multisets (`build/e2e check`).

`scripts/test-board.sh` (part of `make test`) tampers with copies of the files, one at a time (the public key replaced or missing in two trustees' files, the ballots given to the trustees in cast order, ballots attributed to other voters or another election, a ballot copied with its proof and credential into another voter's slot, a credential outside the eligible ones, a mix output, a proof changed, truncated or missing, a plaintext), and checks that `e2e verify` or `e2e check` rejects each; a key replaced in one trustee's file only must still be accepted, outvoted by the others.

| τ = 64, localhost | |
|---|---|
| Key generation | 0.5 s |
| Voting and mixing | 112 s (4 mixes of 14.5–17.3 s, each verified in 7.8 s, and 64 ballots) |
| Trustees: decryption | 31.5 s, 0.49 s per ballot, at 49 attempts for 16 batches (3.06 per batch, against 2.89 expected) |
| Trustees: sent per trustee | 760 MB, 11.9 MB per ballot, in 1,075 rounds (17 per ballot) |
| Whole election | 144 s |

**Offline and online, measured apart.** With `KARUTA_PREP_AHEAD=k`, rounded up to whole batches, the trustees first generate everything the next k ballots' batches are expected to consume (the comparison masks and the shared bits, for the expected attempts plus 2.5 standard deviations; fast regions need no Beaver triples), then decrypt those ballots purely online. Anything still generated on demand is timed and reported apart. At τ = 64 with k = 4: per attempt 0.219 s online and 0.282 s of preprocessing (15.8 s for 56 attempts' worth, 49 used; one batch of 16 needed 32 ms more). Per ballot, at the expected 2.89 attempts per batch of 4:
- **online:** 0.16 s, Π*ModConv included;
- **preprocessing:** 0.20 s, plus 0.07 s of conversion pairs;
- **in all:** about 0.43 s; observed 0.49 s per ballot of decryption wall clock at 3.06 attempts per batch.

**Under WAN latency** (50 ms round trips by netem on the trustees' ports, `scripts/netem.sh`, τ = 16, preprocessing 4 ballots ahead): the trustees decrypt in 17.4 s, 1.1 s per ballot, against 2.7 s for the previous design. Per attempt on a batch of 4: 0.89 s online and 0.49 s of preprocessing; conversion pairs 0.18 s per ballot; 164 MB sent per trustee in 217 rounds. That run needed only 7 attempts for 4 batches (11.6 expected); at the expected rate it is about 1.18 s per ballot: 0.64 s online, 0.36 s of preprocessing and 0.18 s of pairs. Repeated with the barrier before each coin (security fix, commit 76f8f7d): 0.80 s online and 0.47 s of preprocessing per attempt, about 1.10 s per ballot at the expected rate, so the extra round per coin is within run-to-run noise (that run needed 18 attempts, 402 rounds, 300 MB per trustee).

**Material per trustee:** at τ = 64, 34.1 million shared bits were consumed, 533,000 per ballot, conversion pairs included, and no Beaver triples. At 8 bytes per share that is about 4.3 MB per ballot, so generating a whole τ = 2^12 election ahead would take about 17 GB per trustee; a deployment would pipeline it. Since 2026-11-10 the trustees do: conversion pairs are made in windows of `KARUTA_PAIRS` ciphertexts (default 256) just before they are used, and the mixed ciphertexts and the plaintexts are streamed, so a trustee peaks at 584 MB at τ = 2^14 (27 GB before), independently of τ.

**Extrapolation** to τ = 2^12 and to τ = 2^20. Every stage is linear in τ, and the per-ballot costs are flat from τ = 8 to 64. Single-threaded throughout; τ = 2^20 is 16,384× the largest election run.

| Stage | Per ballot | τ = 2^12 | τ = 2^20 |
|---|---|---|---|
| Voter: encrypt and prove | 0.20 s | each voter, in parallel | each voter, in parallel |
| Board: verify the ballot proofs | 0.09 s | 6 min | 26 h |
| Ballots stored (ciphertext and proof) | 47.9 KB | 196 MB | 50 GB |
| Each mix server: shuffle and prove | 0.245 s | 17 min (67 min for 4 in sequence) | 3.0 days (11.9 days for 4) |
| Each mix server: verify | 0.12 s | 8.3 min | 35 h |
| Each mix server: proof and output | 46.1 KB | 189 MB | 48 GB |
| Each mix server: peak memory (measured: 521, 534, 571 MB at τ = 16, 64, 256) | 0.19 MB, plus 522 MB | about 1.3 GB | about 194 GB |
| Trustees: online | 0.16 s | 11 min | 1.9 days |
| Trustees: preprocessing, conversion pairs included | 0.28 s | 19 min | 3.3 days |
| Trustees: in all (as measured, 0.49 s) | 0.43 s | 30–34 min | 5.2–5.9 days |
| Trustees, 50 ms round trips: in all (online 0.64 s) | 1.18 s | 80 min (44 min online) | 14.3 days (7.8 days online) |
| Trustees: sent per trustee | 11.9 MB | 49 GB | 12.5 TB |
| Trustees: rounds | 17 | 69,000 | 17.6 million |
| Trustees: material, if all made ahead | 4.3 MB | 17 GB | 4.5 TB |
| Π_TShort proofs | 7.4 KB | 30 MB | 7.8 GB |

Notes:
- **Memory:** the shuffle prover must hold every batch's commitments until the last challenge. It rebuilds each batch's witness when needed and keeps commitments and proofs as plain coefficients, so its peak grows by only 0.19 MB per ballot; the fixed 522 MB is LaZer's working space for one proof of 4 ballots.
- **Who dominates:** the four mix servers in sequence (67 min at τ = 2^12) now take about twice the trustees' time on localhost (30–34 min).
- **Attempts:** at 2.89 expected attempts per batch, the total over 2^10 batches varies by about ±2.5% (one standard deviation, √(2.89 · 1.89) per batch).
- **Parameters:** the paper sizes them for τ = 2^12. At τ = 2^20 the soundness terms that grow with τ need a second look; for the MPC, about 2^23 statistical checks at 2^−76 each still give about 2^−53 in all.

### The whole protocol

From the same measurements, linear in τ, every process single-threaded.

**Time**, for every phase:

| Phase | Who | Per ballot | τ = 2^12 | τ = 2^20 |
|---|---|---|---|---|
| Setup | trustees: key generation | — | 0.5 s | 0.5 s |
| | trustees: preprocessing, any time before decryption (LAN / 50 ms round trips) | 0.28 s / 0.53 s | 19 / 36 min | 3.4 / 6.4 days |
| Voting | each voter: encrypt and prove | 0.20 s | 0.2 s per voter, in parallel | the same |
| | board: verify the ballot proofs, during voting | 0.09 s | 6 min | 26 h |
| Mixing | each mix server: shuffle and prove | 0.245 s | 17 min, 67 min for all four | 3.0 days, 11.9 days for all four |
| | verify one mix server | 0.12 s | 8.4 min, 34 min for all four | 36 h, 6.0 days for all four |
| Decryption | trustees online, LAN | 0.16 s | 11 min | 1.9 days |
| | trustees online, 50 ms round trips | 0.64 s | 44 min | 7.8 days |
| Audit | anyone: verify the ballots, the 4 shuffles and the decryption proofs | about 0.58 s | about 40 min | about 7 days |

The decryption proofs' verification was not timed on its own; by operation count it is about 1 ms per ballot, negligible next to the shuffles.

**From the close of voting to the tally**, with the trustees' preprocessing done beforehand:

| | τ = 2^12, LAN | τ = 2^12, 50 ms | τ = 2^20, LAN | τ = 2^20, 50 ms |
|---|---|---|---|---|
| Mixing | 67 min | 67 min | 11.9 days | 11.9 days |
| The mixes verified, which the trustees must have done before decrypting: only the last one on the critical path if each is verified while the next server proves, all four if in sequence | + 8.4–34 min | + 8.4–34 min | + 1.5–6.0 days | + 1.5–6.0 days |
| Trustees online | 11 min | 44 min | 1.9 days | 7.8 days |
| In all | 86–112 min | 119–145 min | 15–20 days | 21–26 days |

**Data:**

| Item | Per ballot | τ = 2^12 |
|---|---|---|
| Ballot ciphertext | 14.6 KB | 60 MB |
| Ballot proof, discarded once checked | 33.3 KB | 136 MB |
| Each mix server: shuffle proof and output ciphertexts | 46.1 KB | 189 MB, 756 MB for four |
| Decryption proofs | 7.4 KB | 30 MB |
| Public transcript: input ciphertext, 4 mixes, decryption | 206.5 KB | 846 MB |
| Sent by each trustee while decrypting | 12 MB | 49 GB |
| Peak memory per mix server | 0.19 MB, plus 522 MB | 1.3 GB |

The 206.5 KB per ballot (14.6 + 4 × 46.1 + 7.4) is Table 2's total exactly. For τ = 2^12, the whole pipeline after voting takes about 1.5 to 2.5 hours, single-threaded, more than half of it the mix servers proving in sequence; the public transcript is under 1 GB. (On disk, `e2e` stores proofs at 8 bytes per coefficient, about 1.7 times these sizes.)

The linear extrapolation holds since commit 53784c9. Before it, every batch of a shuffle proof hashed all of v_1 .. v_(τ−1), quadratic in τ: about 21 GB of SHA-256 per proof and per verification at τ = 2^12 (some 15 s, negligible), but about 1.4 PB at τ = 2^20, on the order of ten days each. The τ = 2^20 figures above assume the fix.

## Findings

### The paper

- **Table 2 reproduces.** LaZer's generator gives Table 2's LNP parameters and the shuffle's size at the published values, and the lattice-estimator gives every security figure of the table exactly. The ballot proof, whose dimensions the draft does not list, is 28.1 KB at κ_MSIS = 10 with 2^134.0 binding, against the draft's 29.1 KB (see "Parameters and sizes").
- **B_Dec.** At k = 8, B_E = 21,113 and B_Dec = 63,340 ≈ 2^15.95, as in Appendix E. `test_core` checks both.
- **Π_TShort's verifier must check x_p ∈ R_p.** The relation fixes x_p only modulo p, so colluding trustees could publish x_p + p·δ, proven with E − δ, and turn a 1 into a 4 or a −2, dropping that vote. `tshort_verify` now checks ‖x_p‖∞ ≤ ⌊p/2⌋; a test in which all trustees collude this way (`KARUTA_COLLUDE=1`, in `make test`) verified before the fix and is rejected now.
- **Ballot proofs are bound to the election and the voter.** Π_Ballot's hash covered pk, the ciphertext and t_A1 only, so a valid ballot could be copied and cast again by another voter, which biases the tally towards the copied vote (the ballot-copying attack on Helios). The hash now also covers a context: the election's identifier and the voter's credential (`ballot_context`), which may be an identity or a pseudonymous credential. The verifier takes the identifier as an input, not from the board, and requires the credentials to be the eligible ones, each once: otherwise a board could copy a ballot, proof and credential into another voter's slot. It reveals nothing new: the board already links each ballot to its credential, and the mix-net takes only the ciphertexts. In `e2e` the credentials are stand-ins derived from the voter's index.
- **Transcript hashes kept 40 of q's 41 bits.** Since q moved past 2^40 (the draft of 2026-10-26), the Fiat–Shamir hashes of Π_Shuffle, Π_Ballot and Π_TShort serialised coefficients in 5 bytes, dropping bit 40: two transcripts differing only there hashed alike. They now take 6 bytes per coefficient.
- **The trustees must verify the board before decrypting.** Π*ModConv and Π_TShort hide the key only for ciphertexts whose noise is below B_Dec, which the decryption itself does not check.
- **Appendix F's bits per attempt.** The draft says 2^19.8 shared bits per attempt, which is what the code consumes on a batch of 32: y_K 90,112, y_C 303,104, r 26,112 and the comparison masks 503,808, 923,136 in all. Per election of 2^20 ballots, at 1.39 attempts per batch, that is 2^35.3, plus 2^33.9 for the conversion pairs.
- **Smaller points in the draft.** Appendix C says the challenge set forces N ≥ 171, Appendix E N ≥ 181; 181 is right (2 · 143 / log₂ 3 = 180.4). ε_Shuffle ≈ 2^−108 counts the τ/W_S = 2^19 proofs of one server; with ξ₁ = 4 servers it is 2^−106. q = 2^41 − 1035 is 2 mod 3, not 1 as 2^41 − 859 was; nothing in the trustees depends on it, and the baseline's pairs now test d < q mod 3.

### LaZer

The toolbox prover fails silently without the optional approximate infinity-norm proof, which is the paper's setting. That is four bugs, F1 to F4, all hidden on the tested path because there `loff3 == loff4`. F5 is a memory leak in the same function: one polynomial vector per proof is never freed. F6 is a modular reduction with an undefined result for moduli padded with zero limbs, which made LaZer's own quad tests depend on the compiler. P1–P6 are speed-ups. All are fixed on the submodule's branch; details in `third_party/PATCHES-lazer.md`. The fixes and speed-ups are proposed upstream as lazer-crypto/lazer#29 and #30.

**LaZer's high-level `lnp_prover_*` API** is not used, for Π_Ballot either. It is untested in LaZer itself, and its statement setter asserts `state->N > 0` on the first call, indexes the caller's arrays from `QUADEQ_INPUT_OFF`, and dereferences `R2[i]` without checking `R2`. Both proofs drive `lnp_tbox_prove`/`lnp_tbox_verify` directly.

### MP-SPDZ at q = 2^41 − 1035

MP-SPDZ's malicious Shamir checks its triples, squares and bits by sacrifice, which is 1/|F| sound per check. At the earlier drafts' 37- and 38-bit moduli that was below its 40-bit default: triples aborted with `field_too_small`, and squares and bits silently ran below 40 bits. The MP-SPDZ submodule repeats each sacrifice ⌈40 / log₂ q⌉ times with fresh material (`third_party/PATCHES-MP-SPDZ.md`, M1); at 41 bits that is once, for 2^−41, so the abort backend and the baseline now run as upstream would. The robust backend keeps two repetitions of its own checks (product checks, dealing checks and CheckBound's AND), for 2^−82 each, rather than the ⌈40/41⌉ = 1 the 40-bit target would allow.

## The trustees' MPC

All shared values are Shamir sharings of degree 1 among the 4 trustees, modulo q.

**Conversion pairs** (Appendix E). r′ = Σ_{j<26} 3^j d_j from 26 shared base-3 digits, each from two shared bits with b₁b₂ = 0 checked by opening the product. r′ is kept iff r′ < q, which accepts q/3^26 = 0.865. The comparison runs over the digits in a log-depth tree, with linear leaves ([d_j = q_j], [d_j < q_j]) from the one-hot encoding. Then r_q = r′ − ⌊q/2⌋ and r_q mod p = (d₀ − ⌊q/2⌋) mod p, so only [d₀] is kept besides [r_q].

**Π*ModConv** (Figure 5). y_q = x_q + r_q is opened, the pair is discarded if ‖y_q‖∞ > ⌊q/2⌋ − B_Dec, and otherwise r_p is opened and x_p = (y_q − r_p) mod p.

**Π_TShort**, batched (Figure 6). The ciphertexts are taken 32 at a time; the last batch may be smaller. Per attempt on a batch of n_b:
- masks: y_K uniform on [−2^21, 2^21) from bits, y_C on [−2^36, 2^36), and r ternary from two bits;
- t = Com(M y; r) is opened, with 3 binding rows, n_Y = 40 message rows (rows of absent ciphertexts are 0) and m₀ = 51;
- c = H(pk, ciphertexts, plaintexts, t) with ω = 37, and [z] = [y] + c [w] locally;
- CheckBound over the (16 + n_b) N coefficients; a rejection restarts the batch;
- on acceptance, z and r are opened together.

**CheckBound.** The test z ∈ [−B, B) becomes x = z + B′ + T ∈ [2T, 2B′), with x < 2B′ + 2T. A mask r uniform on [0, q) is generated with all 41 bits shared, and c = x + r is opened.
- If c ≥ 2B′ and c ≥ 2^(log B′ + 2), no wrap is possible and the test reduces modulo 2B′ (a power of two): x is rejected iff r mod 2B′ lies in a public cyclic interval. These are two comparisons on the low 22 bits in the key block, or 37 in the quotient block, whose upper tree nodes are shared.
- Otherwise, with probability about 2B′/q per coefficient, the full test is two 41-bit comparisons of r against the cyclic interval (c − 2B′, c − 2T] mod q.
- All comparisons run in a log-depth tree (`cmp_tree`): each bit gives a linear pair ([a_j = r_j], [a_j < r_j]), segments combine as (E_h·E_l, G_h + E_h·G_l), products with a known-zero G are skipped, and E is computed only where a parent needs it.
- The AND over all coefficients is Σ ρ_k (1 − ok_k) for shared random ρ_k, opened: 0 iff all pass, and otherwise uniform. That is one round of products instead of a tree; it is repeated twice, for 2^−82.

**The masks' r < q check.** q − 1 has its top 30 bits set and its low 11 bits equal to 1012. So r ≥ q iff L = Σ (1 − r_i) over the top bits is 0 and the low 11 bits of r exceed 1012. Y = L + 1 − [1012 < r_low] is 0 iff r ≥ q, and ρ·Y is opened: an 11-bit comparison per mask instead of a 41-bit one. A mask is redrawn with probability 1035/2^41 ≈ 2^−31.0.

**Shared bits** come from squares: a² is opened from the degree-2 points a_i², masked by a pseudo-random zero sharing derived from the PRSS keys, with no resharing, and the bit is (a/√(a²) + 1)/2. The square root uses an addition chain for x^((q−5)/8) = x^(2^38 − 130): 37 squarings and 7 products. Each bit costs 2 field elements per trustee.

### Guaranteed output delivery

MP-SPDZ has nothing robust to patch: its malicious Shamir aborts on any inconsistency, and a cheater can force that abort without being identified. `src/mpc/robust.hpp` is therefore a separate Shamir backend for n = 4 ≥ 3t + 1. It keeps one invariant: every sharing the honest parties hold is consistent.

- **Openings** collect all four shares and Reed–Solomon decode. Openings never fail. Most are *lean*: one share per trustee to its next trustee and a broadcast hash of the decoded values, with a full reopening on a mismatch.
- **Random sharings by PRSS** (Cramer–Damgård–Ishai), with no communication: one key per set of 3 trustees. At setup, a set whose members disagree on its key is dropped by every honest party; only the corrupt party can cause that, and the all-honest set is always kept.
- **Products by resharing.** All four parties reshare their degree-2 points a_i·b_i, which satisfy a parity check Σ μ_i d_i = 0; a random combination of it is opened per batch. If it fails, the batch's throwaway inputs are opened and the cheater identified. Dealings derive one share from a pairwise key, so a dealing sends two elements.
- **Fast regions** (CheckBound, mask and pair generation): products are reshared without a per-product check, and the region is checked once at its end, folded into its broadcast. A failed region is recomputed with Beaver triples, and fast regions then stay off until the cheater is eliminated, which bounds the worst case at the Beaver cost.
- **Dealings are checked** in batches against a joint coin, opened after a barrier round so that no honest party reveals its coin share before every honest party has received every dealing (otherwise the corrupt party could learn the coin from a party one round ahead and adapt a dealing it still owes another), with complaints over a 2-round broadcast built from point-to-point channels (OM(1)). Every complaint is a dispute between dealer and complainer; a disputed dealer is kept out of recombination, and a party in two disputes is eliminated.
- **Elimination.** An identified party is eliminated at every honest party alike, cut off, and ignored from then on; with t = 1 the checks are then skipped. Eliminations made during key generation carry over to decryption (`eliminated-P<i>.txt`).
- **Omissions.** Every round has a deadline (`KARUTA_TIMEOUT`, default 60 s, patch M2), and so does connection setup (`KARUTA_SETUP_TIMEOUT`, default 60 s, patch M3). A peer that misses one is silent from then on and is eliminated at the next dealing check, whose broadcast it misses. The protocol is GOD in the synchronous model (lock-step rounds, synchronised clocks, a known delivery bound); the per-party deadlines approximate it. The gap: the corrupt trustee can hold an honest one until its deadline, and if that party's next step then took longer than another honest party's by more than the remaining margin, the other would count it as silent. So no honest step costs more because of what the corrupt party sends: openings decode with the same work whatever the shares (two candidate lines, always), fallbacks are decided on broadcast values, and messages are capped. The corrupt trustee can still make every round last up to the deadline, which the model allows.
- **Message sizes are capped** before anything is allocated (patch M5): at the size the round expects, by default the largest message the party itself sends in it, since rounds are symmetric. A longer message makes its sender silent.
- **Messages** carry field elements at 41 bits, packed. Sockets use fixed 4 MB buffers (patch M4, `KARUTA_SOCKBUF`): with the kernel's autotuning, TLS with `TCP_NODELAY` moved only 64–250 KB per round trip under WAN latency.

`scripts/test-god.sh [party]` (or `make test-god`) runs one ballot with that party, 2 by default, deviating in each way. Each run must end with correct plaintexts, verifying proofs and every other process exiting 0. With a 3 s round deadline and a 5 s setup deadline, all sixteen pass, also with `KARUTA_NO_PRSS=1`.

| Deviation (`KARUTA_CHEAT=2:mode`) | Outcome |
|---|---|
| `open`: a different wrong share to each receiver, in every opening | decoded around; not eliminated, since equivocation is not provable without signatures |
| `deal1`: an inconsistent share to one receiver | complaint, shares published, second check passes |
| `deal2`: inconsistent shares to two receivers | disqualified and eliminated |
| `vss`: a false complaint against an honest dealer | the dealer publishes the complainer's shares; no one eliminated |
| `vss2`: false complaints against two honest dealers | in two disputes, so eliminated |
| `mul`: a wrong product share, dealt consistently | the product check fails, the batch is opened, the cheater is identified and eliminated |
| `fastmul`: wrong products in fast regions and in their fallback | the region is recomputed with Beaver triples, the cheater identified and eliminated, after which fast regions resume |
| `fastonly`: wrong products only in fast regions | one region recomputed, then Beaver triples, correct output |
| `bcast`: a different broadcast message to one party | the relays outvote it |
| `prss`: inconsistent PRSS keys or key hashes | the 3 sets containing it are dropped |
| `crash@3`, `crash@300`, `silent@3`, `silent@300` | silent from then on, and eliminated at the next dealing check, if any |
| `long`: from round 50, every message 1 MB longer than the round expects | rejected before allocation; silent from then on, and eliminated at the next dealing check |
| `absent`: never starts | silent from the setup deadline; eliminated at the first dealing check |

**Not covered.** A trustee that connects but then stalls its TLS handshake delays the others by up to the 300 s socket timeout before it counts as absent. The decoder and broadcast are written for t = 1 (n ≥ 4); a larger t would need Berlekamp–Welch and a longer broadcast.

## MP-SPDZ baseline

`baseline/karuta_decrypt.mpc` is the trustees' decryption written as an MP-SPDZ program, independently of `src/mpc/` (only the algorithm is shared), and run on MP-SPDZ's `malicious-shamir-party.x` (security with abort, built from the submodule since patch M1 is needed at this field size). It is plain MP-SPDZ style: no fast path, no node sharing, no zero skipping. Its conversion pairs are its own construction, r′ = 3u + d with u from 40 bits, kept iff u < ⌊q/3⌋ or u = ⌊q/3⌋ and d < q mod 3 (accepting about 2/3), so it shares no code path with the trustees' pairs. Its challenge comes from opened randomness.

The **Fiat–Shamir variant** (`scripts/baseline-fs.sh`, `baseline/karuta_fs_*.mpc`) splits each proof at the hash, with three programs that keep their secrets in MP-SPDZ's persistence: `karuta_fs_decrypt` computes every plaintext, then per batch and attempt `karuta_fs_commit` opens t, `baseline-io fs-challenge` computes c with `tshort_challenge`, and `karuta_fs_respond` runs CheckBound and opens z and r on acceptance. `baseline-io fs-check` then verifies every proof with `tshort_verify`.

Both baselines need the number of ciphertexts to be a multiple of W_D = 32. `make validate` runs them on a fresh τ = 32 election against the robust and the abort trustees: their plaintexts are exactly the votes cast and identical to the trustees' tally, ciphertext by ciphertext, and their proofs hold. A proof with one z coefficient changed is rejected.

**Comparison**, τ = 8 (two batches), the same election, localhost, 4 parties, everything single-threaded. Per attempt is the whole decryption divided by the Π_TShort attempts; an attempt covers a batch of 4 ballots.

| Implementation | Security | Attempts | Per attempt | Sent per attempt by party 0 | Rounds per attempt |
|---|---|---|---|---|---|
| karuta-voting, robust backend | GOD | 9 | 0.56 s | 15.7 MB | 22 |
| karuta-voting, abort backend (MP-SPDZ's protocol, our algorithms) | abort | 2 | 4.5 s | | |
| MP-SPDZ program | abort | 6 | 10.4 s | 410 MB | 2,700 |
| MP-SPDZ programs, Fiat–Shamir challenge | abort | 3 | 12.0 s | 484 MB | 3,200 |

Per attempt, the robust backend is about 18× faster than the MP-SPDZ program, sends about 26× less and needs about 120× fewer rounds, while also guaranteeing output delivery. The attempt counts are small (5.8 expected), so the per-attempt figures of the abort backend and of the Fiat–Shamir variant rest on few attempts.

## Next steps

1. **Lock-step deadlines, if the prototype should realise the synchronous model exactly** rather than approximate it: identical absolute round deadlines on synchronised clocks, re-anchored at every broadcast (from agreed timestamps) so that a crash stalls for a few rounds' worth of Δ, not until the schedule catches up. About half a day. Without it, framing an honest trustee needs it to be slower than another by more than the timing margin with no lever left to the corrupt one (see "Guaranteed output delivery").
2. **More Π_TShort speed.** What's left is inherent to the protocol: 41 shared bits and an exact r < q check per comparison mask, and two comparisons per coefficient. Single-threaded, as everything here.
3. **Notes for the paper** are drafted for the authors, outside this repository.
