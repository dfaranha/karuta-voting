# Development log: the previous design (draft of 2026-10-21)

This is the README as it stood for the implementation of the paper's previous draft, tagged `draft-2026-10-21`: q = 2^37 − 571, Π_Shuffle with W_S = 2, one ciphertext per Π_TShort proof, and conversion pairs r′ = 3u + d. Its measurements, step-by-step optimisation tables, alternatives and extrapolations were made on that design, between 2026-10-19 and 2026-10-24. The current design and its figures are in `docs/DEVELOPMENT-2026-10-28.md`; the MPC techniques described here carry over unchanged unless the README says otherwise.

To rebuild this design: `git checkout draft-2026-10-21`, then follow its README.

---

# karuta-voting: implementation (previous design)

This is an implementation of the re-encryption mix-net without noise flooding of Kimura and Aranha, "More Efficient Lattice-Based Re-Encryption Mix-Nets Without Noise Flooding". The plan and the map of reused code are in `BUILDING-BLOCKS.md`.

Code from the other repositories in `~/projects/mixnets` is copied here and adapted, and those repositories are never modified. LaZer, MP-SPDZ and the lattice-estimator are git submodules in `third_party/`; LaZer and MP-SPDZ point at branches of forks that carry the patches listed in `third_party/PATCHES-lazer.md` and `third_party/PATCHES-MP-SPDZ.md`. LaZer's HEXL and Falcon dependencies are built inside its submodule, by its own Makefile.

## Layout

| Path | What |
|---|---|
| `src/params.h` | parameters of Table 1 (q = 2^37 − 571, N = 1024, k = 2, p = 3, ξ₁ = ξ₂ = 4) |
| `src/ring.{h,c}` | R_q for q ≡ 5 (mod 8): products, 2-factor CRT, units and inversion, σ₋₁, norms, uniform and CBD₁ samplers. Adapted from lattice-voting-ctrsa21 `commit.c`. |
| `src/bgv.{h,c}` | rank-2 BGV of §2.3 with the paper's placement of p, re-encryption, partial decryption, rounding mod p, noise bounds (4) |
| `src/shuffle.{h,c}` | Π_Shuffle of §5 (Figure 3) with W = 2, on LaZer's LNP toolbox, with commitments staged before the challenges |
| `src/ballot.{h,c}` | Π_Ballot of §4: one LNP proof of c = Enc(pk, m⁺ − m⁻; e) with ‖e‖ ≤ B_e, m± binary, ⟨m⁺, m⁻⟩ = 0 |
| `src/mpc/trustee.cpp` | the trustees' MPC (§6) modulo q: distributed key generation, conversion pairs r′ = 3u + d, Π*ModConv (Figure 5), CheckBound (exact comparisons from bit-shared masks) and Π_TShort (Figure 6) |
| `src/mpc/mpc.hpp` | the interface the trustees use (open, multiply, random bits) and the security-with-abort backend: MP-SPDZ's malicious honest-majority Shamir, as a library (`KARUTA_MPC=abort`) |
| `src/mpc/robust.hpp` | the default backend, with guaranteed output delivery for 4 trustees and t = 1: Reed–Solomon-decoded openings, checked dealings with broadcast complaints, product checks that identify a cheater, elimination. It uses MP-SPDZ's TLS networking and field type, not its protocols |
| `src/tshort.{h,c}` | Π_TShort's public side: M of (8), the commitment key and Com, the challenge in C_D, the verifier |
| `src/e2e.c`, `src/io.{h,c}` | the public side of an election (voters with Π_Ballot, 4 mix servers with Π_Shuffle, each proof verified) and the tally check; the files exchanged between stages |
| `scripts/e2e.sh` | an election end to end on localhost: trustees' key generation, voting and mixing, trustees' decryption, check (Phase 4) |
| `baseline/karuta_decrypt.mpc`, `baseline/karuta_fs_*.mpc`, `baseline/karuta_common.py`, `baseline/baseline_io.c`, `scripts/baseline.sh`, `scripts/baseline-fs.sh`, `scripts/validate.sh` | the MP-SPDZ baseline: the trustees' decryption written independently as an MP-SPDZ program, run on its malicious Shamir protocol, and checked against the votes, the trustees' tally and the proof relation (`make baseline`); its Fiat–Shamir variant's proofs pass the full verifier (`make baseline-fs`). `make validate` runs both on a fresh τ = 2 election, against the robust and the abort trustees (about 4 minutes) |
| `scripts/run-trustees.sh` | runs the trustees on localhost over TLS (certificates via MP-SPDZ's `setup-ssl.sh`) |
| `scripts/test-god.sh` | runs the trustees with one party deviating in each of fifteen ways (`KARUTA_CHEAT`), including crashing, going silent and never starting, and checks every run still succeeds |
| `src/lnp_iso.h` | helpers shared by the LNP proofs: R_q → R_q′ components and 8 × 8 blocks, transcript hashing |
| `src/test_core.c`, `src/test_shuffle.c`, `src/test_ballot.c` | tests and benchmarks |
| `src/{test,bench,cpucycles,randombytes,fastrandombytes,sha224-256}.c` | support code, copied unchanged from lattice-voting-ctrsa21 |
| `params/*.sage` | LNP parameter inputs: `shuffle-w2` (Table 1), `shuffle-w2-arp` (the one used), `ballot`, and d = 64 variants for testing |
| `params/lnp-tbox-codegen.sage`, `params/codegen.sage` | LaZer's parameter scripts, patched (see below) |
| `third_party/estimator.py` | copied from LaZer, which the scripts load |
| `third_party/lattice-estimator/` | submodule: the lattice-estimator (malb/lattice-estimator), commit e4333d9, for security estimates (`params/sweep/`) |
| `third_party/MP-SPDZ/` | submodule: MP-SPDZ v0.4.4 plus four patches, branch `karuta-voting` of dfaranha/MP-SPDZ (`third_party/PATCHES-MP-SPDZ.md`: M1 repeated sacrifice checks, M2 rounds with a deadline, M3 connection setup with a deadline, M4 fixed socket buffers); its `libSPDZ.so` is built there |
| `third_party/lazer/` | submodule: LaZer, branch `tbox-fixes` of dfaranha/lazer, with 4 correctness fixes, a leak fix and speed-ups (`third_party/PATCHES-lazer.md`), built into `build/liblazer.a` |

## Build and run

```
git submodule update --init       # LaZer, MP-SPDZ, lattice-estimator (not recursive)
git -C third_party/MP-SPDZ submodule update --init deps/SimpleOT deps/SimplestOT_C deps/simde deps/sse2neon deps/secure-join
make            # needs FLINT, GMP, MPFR, libsodium, OpenSSL, Boost, cmake and unzip (HEXL is built once, a few minutes)
make test       # the three test binaries, the CheckBound self-test, one ballot on each MPC backend
make test-god   # the robust backend with one trustee deviating in each of fifteen ways
make e2e TAU=16 # an election end to end (scripts/e2e.sh)
make validate   # both MP-SPDZ baselines against the trustees, on a fresh tau = 2 election
make bench
```

To regenerate a parameter header: `cd params && sage lnp-tbox-codegen.sage shuffle-w2-arp.sage > shuffle-w2-arp.h`.

## Status (2026-10-23)

| Phase | State |
|---|---|
| 1. Ring and BGV | done: 15 tests pass |
| 0a / 2. Π_Shuffle on LaZer | done, at Table 1's parameters (d = 128, q = 2^37 − 571, no approximate proof): 6 tests pass, including four tamper cases |
| 2. Π_Ballot | done: 6 tests pass, including a proof attempted with overlapping m⁺ and m⁻, which is rejected |
| 3. MPC decryption | done: key generation, Π*ModConv, CheckBound and Π_TShort, with 4 trustees and t = 1, over TLS on localhost. Ballots re-encrypted 4 times decrypt correctly, every proof verifies, the same proof is rejected for a wrong plaintext, and CheckBound passes a self-test on boundary values |
| 3b. Guaranteed output delivery | done, as the default backend (`src/mpc/robust.hpp`). With one trustee deviating in any of fifteen ways, every other party still finishes with the right plaintexts and verifying proofs. The ways are wrong shares in openings, inconsistent dealings to one or two parties, false complaints, wrong products, equivocating broadcasts, inconsistent PRSS keys, crashing or going silent at the start or mid-protocol, and never starting. The deviating party is eliminated when it can be identified. Each round has a deadline (`KARUTA_TIMEOUT`, default 60 s), and so does connection setup (`KARUTA_SETUP_TIMEOUT`). The security-with-abort backend stays available for comparison |
| 4. End to end | done (`scripts/e2e.sh`): the trustees generate the key, τ voters cast ballots with Π_Ballot, 4 mix servers shuffle with Π_Shuffle, the trustees decrypt with Π*ModConv and Π_TShort, and every trustee's plaintexts are checked to be exactly the votes cast. Run at τ = 4, 16 and 64, and at τ = 4 with a trustee dealing wrong products or crashing mid-decryption. See "End to end" below |

### Measured

Cycles are `rdtsc` on an i7-10510U, whose time-stamp counter runs at about 2.3 GHz. It is not the nominal 1.8 GHz: one prove-and-verify run of about 40 Gcycles took 17.8 s by wall clock.

| Operation | Cost |
|---|---|
| ring multiplication | 0.32 Mcycles |
| inversion | 7.6 Mcycles |
| encryption | 1.85 Mcycles |
| decryption | 0.65 Mcycles |
| shuffle and prove | about 2.2 Gcycles for 4 ballots (median of 5; 1.8–3.0 depending on rejection sampling): about 0.55 Gcycles ≈ 0.24 s per ballot |
| verify | about 0.90 Gcycles for 4 ballots: about 0.22 Gcycles ≈ 0.10 s per ballot |
| trustees: key generation | about 0.45 s (GOD), 4 parties, localhost, TLS. Almost all of it is the first preprocessing batch of shared bits |
| trustees: conversion pairs (offline) | about 0.065–0.083 ms per pair (GOD) or 0.42 ms (abort), so about 0.07 s per ballot (N = 1,024 pairs); 2/3 of proposals accepted. It was 1.2–2.4 ms with base-3 digits |
| trustees: Π*ModConv (online) | about 3–4 ms per ballot |
| trustees: Π_TShort, GOD | about 0.29–0.31 s per attempt: CheckBound 0.11 s, comparison masks 0.13 s, bits for y and r 0.05 s (τ = 8, on demand). At the paper's 3.05 attempts on average, about 0.9 s per ballot; 0.95 s per ballot measured end to end at τ = 64 |
| trustees: Π_TShort, abort | about 1.8 s per attempt: CheckBound 0.88 s, comparison masks 0.64 s, bits 0.28 s, so about 5.5 s per ballot. It was 20.5 s before the speed-ups below |
| Π_TShort proof | 15,643 bytes (paper: 15.62 KB) |
| ballot proof, prove | about 0.61 Gcycles ≈ 0.27 s (mean of 10 per run, median of 5 runs) |
| ballot proof, verify | about 0.25 Gcycles ≈ 0.11 s |
| ballot proof size | 32.64 KB (31.87 KiB); the voter's ciphertext is 14.21 KB |
| shuffle proof size | 33.56 KB per ballot at τ = 4. At large τ: 30.01 KB of LNP proof plus 4.74 KB of v_j, so 34.74 KB, matching the paper |

Before the LaZer patches (dummy approximate proof, unpatched library), the shuffle took 21.1 Gcycles to prove and 19.3 to verify.

**Rejection-sampling slack.** The parameters keep Table 1's γ's. I tried γ₂ = 2 and rejected it to stay with the paper:

| | γ₂ = 1 (Table 1, kept) | γ₂ = 2 (tried) |
|---|---|---|
| expected attempts | 7.0 | 3.2 |
| proof per batch | 58.61 KiB | 59.18 KiB (+1%) |
| measured prover time | 3.56 Gcycles | 3.22 Gcycles (only about 10% faster) |

Raising γ₁ would cost 3.6% in size and about 0.8 bits more in the MSIS bound.

Where the time goes now: after the LaZer patches P1–P6 nothing dominates. The profile shares are of the whole benchmark run:
- the masking and rejection loop (`_lnp_tbox_compute_z34`): 16%
- the z₃ projection equations, mostly sampling R: 16%
- the final quadratic proof and its verification: 13%
- merging the accumulators: 8%
- conversions into CRT form: 12% flat across all of these

`-DSHUFFLE_TIMING` adds per-stage cycle counts to `shuffle.c`. LaZer's own stopwatches need `TIMERS_ENABLED` in a copy of the generated `lazer.h`; they report the mean per call.

### Batch size W and modulus q

Scripts and raw outputs are in `params/sweep/`. W is a build option, `-DSHUFFLE_W`, with inputs `params/shuffle-w{1,2,4}.sage`.

**Time does not amortise.** Measured at τ = 24 and the paper's q, medians of 3, per ballot:

| W | Prove | Verify | Shuffle proof |
|---|---|---|---|
| 1 | 0.60 Gcycles | 0.22 | 40.87 KB |
| 2 (paper) | 0.63 | 0.25 | 34.54 KB |
| 4 | 0.67 | 0.32 | 30.79 KB |

LaZer's machinery scales with the witness, which grows linearly in W. So batching more ballots per proof doesn't make them cheaper to prove.

**Size and security.** Dimensions are chosen with the lattice-estimator for 128-bit core-SVP. Sizes are per ballot per server: the shuffle proof (π/W plus v_j) and the output ciphertext.

| W | ⌈log₂ q⌉ | Wrap headroom | Shuffle proof | Ciphertext | Total | BGV key (core-SVP) |
|---|---|---|---|---|---|---|
| 1 | 37 | 3.0 bits | 42.1 KB | 14.2 KB | 56.3 KB | 149.3 |
| 2 | 37 | 1.0 | 35.3 KB (paper's hand choice: 34.7) | 14.2 | 49.5 (paper: 49.0) | 149.3 |
| 4 | 37 | 0.03 | 30.8 KB (measured) | 14.2 | ~45.0 | 149.3 |
| 4 | 38 | 1.0 | 31.7 KB | 14.6 | 46.3 | 144.5 |
| 8 | 40 | 0.03 | 31.1 KB | 15.4 | 46.4 | 135.3 |
| 16 | 41 | 1.0 | 30.2 KB | 15.7 | 46.0 | 131.5 |
| any | 42 | | | | | 127.6, below 128 |

**Reading it:**
- Beyond W = 4 a larger q is needed. Its bigger ciphertexts and v_j cancel most of the gain, so every option lands around 46 KB, against the paper's 49.0 KB.
- **W = 4 at the paper's q** passes all tests and saves about 11% of the shuffle proof. It relies on LaZer rounding σ₃ down to 1.55 · 2^13, an effective γ₃ of 4.37 rather than Table 1's 6.18. That leaves 0.03 bits of headroom in (5), where the paper's own accounting says W = 4 is 0.47 bits short. Whether that rounding is acceptable is for the authors to decide.
- **BGV key:** the current lattice-estimator rates it at 149.3 at 37 bits, against the paper's 151.9.

## Findings

### The paper

- **Π_Shuffle parameters reproduce.** Table 1's LNP parameters for Π_Shuffle reproduce exactly with LaZer's script once q, the MLWE and MSIS dimensions, D and γ are pinned to the paper's values: m₂ = 48, MLWE(15,33), MSIS bound 2^33.08, and 58.61 KiB = 60.01 KB per batch. Table 1 says MLWE₁₅,₂₇ while the text says MLWE₁₅,₃₃; the script agrees with the text.
- **Ballot proof size.** At the same settings the ballot proof is 31.87 KiB ≈ 32.6 KB, which fills the "re-run LaZer" TODO in §7.
- **B_Dec.** §7 gives B_Dec = 68,735, but p·B_E + ⌊p/2⌋ = 3·22,901 + 1 = 68,704 with the paper's own B_E = 22,901. `test_core` checks the latter.

### LaZer

The toolbox prover fails silently without the optional approximate infinity-norm proof, which is Table 1's setting. That is four bugs, F1 to F4, all hidden on the tested path because there `loff3 == loff4`. They are fixed on the submodule's branch. F5 is a memory leak in the same function, found by heap profiling: one polynomial vector per proof is never freed, about 1.5 MB per shuffle batch, which doubled the shuffle prover's memory growth with τ. Two optimisations, P1 (sparse selection matrices in the norm and binarity forms) and P2 (64-bit projection accumulation), give the speed-ups above. Details are in `third_party/PATCHES-lazer.md`.

**Who else is affected:** evmlr-shuffle's voter proof is not. It uses the lin frontend, which always has both projections.

**LaZer's high-level `lnp_prover_*` API** is not used, for Π_Ballot either. It is untested in LaZer itself, and its statement setter has problems:
- it asserts `state->N > 0` on the first call;
- it indexes the caller's arrays from `QUADEQ_INPUT_OFF`;
- it dereferences `R2[i]` without checking `R2`.

Both proofs drive `lnp_tbox_prove`/`lnp_tbox_verify` directly.

**Not a bug:** LaZer's own `tests/lnp-tbox-test.c` fails at d = 128. Its random statement's norm-bounded vectors (2·128 CBD₁ coefficients against B² = 128) exceed their own bound about half the time, so that is the test, not d = 128.

### MP-SPDZ at q = 2^37 − 571

MP-SPDZ's malicious Shamir checks its triples, squares and bits by sacrifice, which is 1/|F| ≈ 2^−37 sound per check. That is below its 40-bit default. Triples abort with `field_too_small`, and squares and bits silently run at 37 bits. The MP-SPDZ submodule repeats each sacrifice ⌈40/37⌉ = 2 times with fresh material (`third_party/PATCHES-MP-SPDZ.md`, M1), for 2^−74.

### Π_TShort speed-ups

1. **Batch size.** MP-SPDZ's preprocessing batches went from 1,000 to 100,000. Each batch pays for its sacrifice check and a shared random challenge. Bits for y and r dropped from 1.0 s to 0.35 s per attempt.
2. **CheckBound tests z + B′ + T ∈ [2T, 2B′).** That shifted value is always in [0, 2^(log B′ + 2)). When the opened c is at least that bound, a wrap is impossible, so the interval test is [c − b < r] − [c − a < r]: two comparisons, no wrap bit, no product. That's the common case, since c is uniform. Otherwise the exact general path runs (the wrap bit plus two comparisons).
   - The bound comes from MPC correctness: a wrong share is corrected (GOD) or aborts when c is opened.
   - If the bound were violated, the result could only cost a retry, or open a z that the verifier rejects. Soundness doesn't depend on it.
   - The self-test checks boundary values on the general path, and that the shortcut rejects out-of-range values.
3. **The two comparisons share their top bits.** They use the same mask, and c − b and c − a differ by about 2^19 in the key block, so the tree nodes above their highest differing bit are computed once.
4. **Comparisons in log depth.** Every comparison with a public value (CheckBound, the masks' r < q check, the conversion pairs' u < m) goes through one routine, `cmp_tree`:
   - each bit gives a linear pair (E_j, G_j) = ([a_j = r_j], [a_j < r_j]), and segments combine as (E_h·E_l, G_h + E_h·G_l), one tree level per round;
   - so 37 bits take 6 rounds instead of 37 to 74;
   - products with a known-zero G are skipped, E is computed only where a parent needs it, and nodes are shared between comparisons on the same mask with the same public bits.

   Multiplications changed little (masks +10%, the rest of Π_TShort −3%), and the rounds per attempt, preprocessing included, fell from about 400 to about 150.

The first attempt at item 2 shifted by −B instead of B′ + T. z can lie below −B, so x wrapped, and out-of-range z were accepted. The verifier rejected those proofs, which is how it was caught.

### Conversion pairs

The pairs were drawn as 24 base-3 digits, each from two bits checked by an opened product, and compared with q's digits; 49% were accepted. Since q ≡ 1 (mod 3), with m = (q − 1)/3, r′ = 3u + d instead takes u from 36 shared bits and one digit d, and

  [r′ < q] = [u < m] + [u = m]·[d = 0],

one comparison with a public constant whose prefix chain also gives [u = m]. 2/3 are accepted, and r′ mod 3 = d is still linear. Per accepted pair this is 57 bits and about 85 products instead of about 131 and 146. The pair cost fell by 2.6× (0.86 → 0.33 ms with the larger batches).

### Guaranteed output delivery

MP-SPDZ has nothing robust to patch. Its malicious Shamir aborts on any inconsistency, and a cheater can always force that abort through its unchecked resharings and hyper-invertible randomness, without being identified. `src/mpc/robust.hpp` is therefore a separate Shamir backend for n = 4 ≥ 3t + 1. It uses MP-SPDZ only for TLS networking and the field. It keeps one invariant: every sharing the honest parties hold is consistent.

- **Openings** collect all four shares and Reed–Solomon decode: the line through at least three of them. Given the invariant, every honest party gets the right value, whatever the fourth share is, including different shares to different receivers. Openings never fail.
- **Dealings** are the only way sharings enter: randoms by hyper-invertible extraction, and the resharing of products. Each preprocessing batch is checked per dealer by two blinded random linear combinations, against a joint coin from commit-and-reveal. The combinations go over a 2-round broadcast (OM(1), enough for t = 1 and n ≥ 4).
  - A dealer with more than t complaints is disqualified.
  - With at most t, it publishes the complainers' shares, which they adopt, and a second check with fresh blinds disqualifies it on any complaint.
- **Products.** All four parties reshare their degree-2 points a_i·b_i. These lie on a degree-2t polynomial, so with four points the parity check Σ μ_i d_i = 0 holds; a random combination of it is opened per batch.
  - This replaces MP-SPDZ's sacrifice, which costs an extra product per check.
  - It reveals one combination of the honest dealers' random slopes, independent of the products' (μ is not proportional to the Lagrange weights).
  - If it fails, the batch's a and b, which are throwaway, are opened. Each dealer's combination is then compared with what its decoded shares give, which identifies the cheater.
- **Elimination.** An identified party (bad coin opening, disqualified dealer, wrong product) is eliminated at every honest party alike. Its messages are ignored from then on, and with t = 1 the parties left are honest, so the checks are skipped.
- **Random sharings by PRSS** (Cramer–Damgård–Ishai), with no communication. There is one key per set of 3 trustees, and r = Σ_A PRF(k_A), each trustee's share weighted by f_A(x_i), where f_A(0) = 1 and f_A vanishes on the party outside A.
  - At setup, each set's leader sends the key, and every member broadcasts a hash of the key it holds.
  - A set whose hashes differ is dropped by every honest party. Only the corrupt party can cause that, so a dropped set contains it, and the all-honest set, which keeps r secret, is always kept. No blame is needed.
  - The dealing-based generator stays available behind `KARUTA_NO_PRSS=1`.
- **Online.** Multiplications use Beaver triples, so they only open; bits come from squares.
- **Messages** carry field elements at 37 bits rather than 64.
- **Omissions.** Every round has a deadline: `KARUTA_TIMEOUT` seconds, default 60, through patch M2 to MP-SPDZ's CryptoPlayer.
  - A peer that misses a deadline, or whose connection fails, is *silent* at that party from then on: nothing more is sent to it, and its messages count as empty.
  - That is just a deviation in content, which the checks above handle consistently, even if the peer is silent to some parties only.
  - A silent peer is eliminated at the next coin, whose opening it can't broadcast. Until then, its missing shares are decoded around.
  - This is the synchronous model: the deadline must exceed any honest party's delay, or an honest party is counted as faulty.
  - Communication threads may stay blocked on a silent peer, so a trustee that saw one ends with `_exit`.

Each check is repeated ⌈40/37⌉ = 2 times, for about 2^−74. Without faults the backend is about 6× faster per Π_TShort attempt than the abort one (0.31 s against 1.8 s, τ = 8). The resharing check is cheaper than sacrifice, and field conversions now bypass GMP, which also sped up the abort backend's conversions.

`scripts/test-god.sh [party]` (or `make test-god`) runs one ballot with that party, 2 by default, deviating in each way. Each run must end with correct plaintexts, verifying proofs and every other process exiting 0, the deviating one too unless it crashes or hangs. With a 3 s round deadline and a 5 s setup deadline, all fifteen pass for party 2 and for party 0. Party 0 is the first reference party of the decoder's fast path, a leader of three PRSS sets, and formerly MP-SPDZ's coordination server.

| Deviation (`KARUTA_CHEAT=2:mode`) | Outcome |
|---|---|
| `open`: a different wrong share to each receiver, in every opening | decoded around (2.2M local corrections); not eliminated, since equivocation is not provable without signatures |
| `deal1`: an inconsistent share to one receiver | complaint, shares published, second check passes |
| `deal2`: inconsistent shares to two receivers | disqualified and eliminated |
| `vss`: a false complaint against an honest dealer | the dealer publishes the complainer's shares; no one eliminated |
| `mul`: a wrong product share, dealt consistently | the product check fails, the batch is opened, the cheater is identified and eliminated |
| `bcast`: a different broadcast message to one party | the relays outvote it |
| `prss`: as a set's leader, a different PRSS key to one member; as a member, wrong key hashes | the 3 sets containing it are dropped; randomness comes from the all-honest set |
| `crash@3`, `crash@300`: exits at round 3 (the first coin) or 300 (mid-protocol) | connection failure, so silent; eliminated at the next coin |
| `absent`: never starts | missing at the setup deadline (`KARUTA_SETUP_TIMEOUT`), so silent from the start; eliminated at the first coin |
| `silent@3`, `silent@300`: stops communicating but stays connected | deadline missed, so silent; eliminated at the next coin |

**Rounds and traffic.** Each trustee counts its rounds and its sent bytes by purpose, and prints them in the report. Both are linear in the ballots: a fixed amount per Π_TShort attempt and per conversion pair, plus a small one-off part.

WAN measurements use `tc netem` on the loopback, applied only to the trustees' ports 14000–14015: 25 ms each way (50 ms round trip), no rate limit. Each was a τ = 16 election with preprocessing 4 ballots ahead; every tally was exact, and nothing else was using the machine. Per Π_TShort attempt:

| Version | Rounds | Traffic per trustee | WAN online | WAN preprocessing | Localhost in all |
|---|---|---|---|---|---|
| bit-by-bit comparisons, 64-bit elements, dealt randoms | about 400 | about 80 MB | 4.87 s | 5.00 s | 1.78 s |
| + 37-bit packing, PRSS randoms | about 400 | 37.0 MB | | | 1.34 s |
| + log-depth comparisons | about 150 | 37 MB | 1.18 s | 5.6 s | 1.66 s |
| + PRSS coins, one coin per batch, 1M batches, AND by random combination | about 25 | 37 MB | 0.87 s | 1.41 s | 1.7 s |
| + fast-path comparisons on xbits bits, products in fast regions | about 30 | 16.0 MB | 1.07 s | 0.94 s | 1.07 s |
| + derived dealing shares, lazy openings of squares | about 30 | 10.8 MB | 1.07 s | 1.05 s | 1.1 s |
| + cheaper r < q check for masks | about 28 | 9.8 MB | 1.07 s | 0.78 s | |
| + syndrome shares in the check broadcast | about 26 | 9.8 MB | 1.01 s | 0.86 s | |
| + fast path modulo hi (19-bit comparisons whose bounds differ by lo) | about 26 | 9.0 MB | 0.99 s | 0.86 s | |
| + lean openings of the squares (one share and a hash) | about 24 | 8.3 MB | | | 1.0 s |
| + mask pools of 4 attempts, one-pass digits, z and r in one opening | about 19 | 8.1 MB | | | 0.97 s |
| + bits from masked degree-2 squares (no resharing of squares) | about 19 | 6.6 MB | 0.97 s | 0.63 s | 1.0 s |

**What each step did:**
- **37-bit packing.** Field elements go on the wire at 37 bits instead of 64: −42% on every message.
- **PRSS.** Random sharings cost no communication (they were 18% of the traffic), and coins are a single opening of PRSS randoms instead of commit and reveal over two broadcasts.
- **Log-depth comparisons** (`cmp_tree`). Every comparison with a public value takes 6 rounds instead of 37–74.
- **Fewer rounds per preprocessing batch.** One coin serves both checks of a batch, and batches hold 1M items, so the fixed rounds per batch (dealing, coin, check broadcast, syndrome) are paid about once per attempt. The check broadcast also eliminates any party whose message is missing or malformed, which is how a silent party is caught now that coins no longer need its participation.
- **AND by random combination.** CheckBound's AND over 5,120 bits was a 13-round product tree. It is now Σ ρ_k (1 − ok_k) for two vectors of PRSS randoms: 1 round of products and an opening. All ok gives 0, and otherwise the values are uniform; a wrong acceptance has probability q⁻² = 2^−74.
- **Fast-path comparisons on xbits bits.** On CheckBound's fast path the mask r is known to lie in (c − 2^xbits, c]. So only its low xbits bits are compared (20 instead of 37 in the key block), modulo 2^xbits, with one public case for a wrapping interval: −33% of CheckBound's products.
- **Fast regions.** In CheckBound, mask generation and pair generation, products are direct resharings (3 field elements per trustee) instead of Beaver multiplications (6 to open, plus 3 to make the triple).
  - A region's dealings are checked once at its end: one coin, one dealing check, one syndrome opening. Nothing computed from them is opened before that.
  - If the check fails, the region is recomputed with Beaver triples. Its inputs were never opened, so this is safe, but the cheater isn't identified (localising would open secret inputs); it can force the slower path, never a wrong result. The `fastmul` fault mode tests this.

**Three more traffic cuts and one round cut:**
- **Derived dealing shares.** A degree-1 sharing has two degrees of freedom, so in every dealing the share of the dealer's first active successor is pseudo-random from a pairwise key and is not sent, and it fixes the slope.
  - One share alone reveals nothing, and the key is pairwise, not a PRSS key, so no third party can reconstruct.
  - A third less dealing traffic.
- **Lazy openings of the squares** (for the bits). Each trustee sends its shares to its next two trustees only.
  - Three consistent points of a line are right, given that honest shares are consistent.
  - A receiver that sees an inconsistency fetches the fourth share in a fixed request and answer round per batch, then decodes all four. After an elimination, one share from the previous trustee suffices.
  - A third less (or two thirds less) opening traffic for bits. The `open` fault mode exercises the recovery.
- **The masks' r < q check.** q − 1 = 2^37 − 572 has its top 27 bits all set, so r ≥ q iff L = Σ (1 − r_i) over the top bits is 0 and the low 10 bits of r exceed 452.
  - Y = L + 1 − [452 < r_low] is a small non-negative integer, 0 iff r ≥ q. One product ρ·Y is opened: 0 rejects, and otherwise the value is uniform.
  - About 13 products per mask instead of 46. The selftest checks it on values around q, and `LOWK` is derived from q.
- **The fast path modulo hi.** x lies in [0, hi + lo) with hi = 2B′ a power of two, and x ∈ [hi, hi + lo) reduces into [0, lo), which is rejected either way. So x is tested modulo hi: rejected iff r mod hi lies in (c − lo, c].
  - The comparisons are 19 bits in the key block, and their two bounds differ only by lo.
  - The precondition x < hi + lo is part of CheckBound's contract. The selftest checks this path with Π_TShort's own parameters, at both acceptance boundaries and the window's edges.
  - −8% of the products.
- **Syndromes in the check broadcast.** The syndrome shares depend only on the coin, like the dealing check's combinations, so they travel in the same broadcast and are decoded from the agreed copies. That's one opening round fewer per fast region and per batch; a complaint, which changes shares, falls back to a separate opening.

**The last four steps:**
- **Lean openings.** A batch is opened with one share per trustee, to its next trustee, and a broadcast SHA-256 of the decoded values.
  - At most one honest receiver has the cheater as its sender, so equal hashes mean right values.
  - A mismatch, agreed through the broadcast, reopens the batch in full. The `open` fault mode forces it.
- **Fewer rounds.** Comparison masks are generated for 4 attempts at a time, the conversion pairs' digits are drawn with 3/2 candidates so that almost all are done in one pass, and z and r are opened together.
- **Bits from masked squares.** A bit needs a² public, not shared, and each trustee's a_i² is a point of the degree-2 polynomial a(x)². So the squares are not reshared at all: the points are masked with a pseudo-random zero-sharing of degree 2 (CDI's PRZS, Σ_A z_A x (x − x_out(A)), free from the PRSS keys) and opened.
  - Each trustee sends to its next two trustees, which is three points of a degree-2 polynomial, and a hash broadcast follows. The trustee three places after a cheater has only honest points, so equal hashes mean right values; a mismatch falls back to resharing.
  - **Why the mask suffices:** for t = 1, the adversary's uncertainty about a(x)², given a² and its own point, is a multiple of x (x − x_z). That is exactly the term of the one PRSS set without it, whose coefficient is uniform.
  - Each bit costs 2 field elements instead of 4, and no dealing, check or syndrome rounds.

Traffic and rounds per attempt were measured over 5 runs of 4 ballots each (the number of pairs fixed) for the last step: 6.6 MB, 19.4 rounds and 1.01 s on localhost.

**Where it stands.** Per attempt and trustee:
- 6.6 MB and about 19 rounds; per ballot at 3.05 attempts, about 21 MB;
- under WAN latency (50 ms round trips, τ = 16), 0.61 s online and 0.24 s of preprocessing per attempt, so about 2.8 s per ballot including 0.20 s of pairs (2.7 s as run). Before the socket buffers below (M4): 0.65 s, 0.27 s and 0.73 s, 3.8 s per ballot as run;
- on localhost (τ = 64), 0.29 s per attempt, 0.95 s per ballot.

These were the figures before the computation speed-ups below: 0.97 s online and 0.63 s of preprocessing under WAN latency (5.7 s per ballot), and about 1.0 s per attempt on localhost.

Before the speed-ups, the model gave 2.02 s per attempt at 25 ms and 100 Mbit/s: 0.49 s of rounds and 0.53 s of traffic against 1.0 s of computation, so computation was the bottleneck. After them, the three are of the same order (see "Computation" below).

**CheckBound's rounds, traced.** A per-call round and product counter (printed as `CheckBound: … per call`) showed 13 rounds: opening c, a 6-level tree, the full path's product, ρ, the 3-round check, and opening the sums. Two of them were removable:
- **The full path as a cyclic interval modulo q.** x = (c − r) mod q with r ∈ [0, q), so x ∈ [a, b) iff r ∈ (c − b, c − a] mod q: two comparisons and a public wrap flag, with no wrap-bit comparison and no product. The selftest's single cases, whose bound is not a power of two, all take this path.
- **No round for an empty multiplication**, and the tree sized to the widest comparison present (5 levels for the fast path's 32 bits, 6 when a full-path coefficient occurs, which in the quotient block is nearly always).

CheckBound now takes 12 rounds per call (276,279 products), against 13 (277,281).

**The remaining costs, measured against their floors in this design** (one run of 4 ballots, robust backend):

| Unit | Measured | Floor |
|---|---|---|
| traffic per shared bit (square opening) | 9.251 bytes per trustee | 2 elements × 37 bits = 9.25 bytes: three points of a degree-2 polynomial need two received |
| traffic per product (fast region) | 9.254 bytes per trustee | 2 elements = 9.25 bytes: a degree-1 dealing to three receivers with one share derived |
| CheckBound rounds per call | 12 | 1 (open c) + 6 (⌈log₂ 37⌉ tree levels) + 1 (ρ) + 3 (coin and a 2-round broadcast) + 1 (open the sums) |
| CheckBound products per call | 276,279 | about 281,000 analytically: 4,096 × about 44 (two 19-bit trees sharing their upper 12 bits) + 1,024 × about 99 (two 32-bit trees sharing their upper 10 bits) |

The extra 0.001–0.004 bytes is the amortised hash and check broadcasts. Below these floors, the number of shared bits (315,000 per attempt) and products is set by the paper's Π_TShort: its masks and its exact bound check.

**What's left.** 315,000 shared bits (about 2.9 MB, 2 elements each) and about 330,000 fast-region products (about 3.1 MB, 2 elements each, the dealing with one derived share) per attempt.
- **Bits:** y and r (124,928) and the comparison masks (5,120 × 37). Each costs two sent elements for its square's dealing and two for its lazy opening. Making y from PRSS-style small summands would break the rejection-sampling argument (the cheater would know three of the four summands), so fewer bits needs a change to the protocol itself.
- **Online rounds:** about 13 per attempt. That is the opening of c, the comparison tree (5–6), the ρ products, the region's check (coin and a 2-round broadcast) and the opening of the sums. That's close to the depth of the computation plus the checks.
  - Beaver triples online would drop the check's 3 rounds, but would triple the products' traffic.
  - Folding ρ into the tree's leaves (with precomputed ρ·r_j) would save 1 round, at about +40% of the G products.

  Both trade one resource for the other, so the current setting is a balance point for 100 Mbit/s links.

**Measured alternatives.** Two alternatives are kept as switches, so that the trade-off can be measured rather than argued:
- `KARUTA_CMP=ripple`: CheckBound's comparisons by a borrow chain, one product per bit, one round per bit;
- `KARUTA_FAST=0`: Beaver triples throughout instead of fast regions.

Per Π_TShort attempt, fitted over runs of 2, 4 and 8 ballots (all plaintexts correct, all proofs verify), with the time modelled as rounds × one-way latency + MB × 8 / bandwidth + localhost time:

| Configuration | MB per trustee | Rounds | Localhost | 25 ms, 100 Mbit/s | 25 ms, 1 Gbit/s | 0.5 ms, 1 Gbit/s |
|---|---|---|---|---|---|---|
| log-depth tree, fast regions (default) | 10.1 | 26.1 | 0.99 s | **2.45 s** | **1.72 s** | 1.08 s |
| ripple comparisons | 10.2 | 65.6 | 0.73 s | 3.19 s | 2.45 s | **0.85 s** |
| Beaver online | 17.2 | 21.6 | 1.15 s | 3.07 s | 1.83 s | 1.30 s |

Measured later against the default at that point, over 5 runs of 4 ballots each:

| Configuration | MB per trustee | Rounds | Products | Localhost | 25 ms, 100 Mbit/s | 25 ms, 1 Gbit/s |
|---|---|---|---|---|---|---|
| default (log-depth tree, shared upper nodes) | 5.87 | 15.3 | 330,000 | 0.82 s | **1.68 s** | **1.25 s** |
| `KARUTA_SPLIT=1`: the fast pairs split at their highest differing bit, upper part once, lower parts separately, one combine | 5.68 | 19.5 | 326,000 | 0.93 s | 1.87 s | 1.46 s |

The tree already shares the two bounds' upper nodes, so splitting saves only 1.3% of the products and costs 4 rounds.

A third change was tried and reverted: opening CheckBound's two sums and the masks' ρ·Y values directly from PRZS-masked degree-2 points, instead of resharing those products and then opening them. It saves about 1.5% of the traffic (10,000 products per attempt), but costs about half a round per attempt (the masks' hash broadcast). The 5-run measurement (6.14 MB and 17.5 rounds per attempt, against 5.87 MB and 15.3) could not tell the two apart beyond the run-to-run noise from varying attempt counts.

The default is the cheapest under WAN conditions.
- Ripple comparisons save no traffic: the bytes are in the shared bits, not in CheckBound's products. They do save computation, which is why they win on a LAN.
- Beaver online saves 4.5 rounds for 7.1 MB more per attempt.

On a LAN the remaining cost is computation, not rounds or traffic: `cmp_tree`'s node memoisation is the visible part of it.

For τ = 2^12, the trustees would take about 3.2 h single-threaded under 50 ms round trips (2.8 s per ballot), plus up to about 1.8 h of traffic on 100 Mbit/s uplinks. Each trustee would send about 80–85 GB (20–21 MB per ballot). At the time of the table above it was 7.5 h, plus 2.7 h, and 130 GB.

Each trustee prints a progress line per ballot to its `build/mpcrun/out<i>.txt`.

**After a code review** (findings and fixes):
- **Eliminated parties are cut off.** Nothing is sent to an eliminated party and nobody waits for it, so it cannot slow every round to the deadline. An eliminated party, which can only be corrupt, stops.
- **Disputes.** Every complaint is a dispute {dealer, complainer}, and with one corrupt party each dispute contains it.
  - A disputed dealer is kept out of recombination, so repeated false complaints against it cost nothing.
  - A party disputing with two different parties is eliminated (`vss2` fault mode).
  - A fast region is recomputed only if a complaint or elimination concerns a dealer its products used.
  - Dealers are judged only on complaints from parties still active; an earlier version eliminated an honest dealer on a complaint from a party just eliminated in the same check.
- **More conversion pairs on demand** when retries use up the spare set, instead of aborting (`KARUTA_PAIRS` sets how many are made up front).
- **`fastmul` also corrupts the fallback's products,** so the whole chain is tested: a failed region, then Beaver triples, a failed product check, localisation and elimination.
- **Smaller fixes:** `e2e.sh` stops on a failed trustee run, the report no longer divides by zero attempts, the ahead mode no longer budgets Beaver triples (fast regions need none), nested fast regions are refused, the recombination and syndrome code is shared, and environment flags are read once.
- **The scripts now require only honest trustees to succeed.**

**Fast regions switch off after a failed product check.** A cheater that corrupts products only in fast regions cannot be identified, because localising would open secret inputs. It could therefore make every region run twice: fast, then with Beaver triples. After the first failed product check (an opened value, so the same at every party), fast regions are off, which bounds the worst case at the Beaver cost. They come back on once someone is eliminated and everyone left is honest. Failures caused by a complaint don't switch them off, since the dispute logic handles those.
- `fastonly` fault mode: one region recomputed, then Beaver triples, correct output.
- `fastmul` (which also corrupts the fallback's triples): identified and eliminated, after which fast regions resume.

**Computation.** Profiling one trustee (perf) showed three hot spots, each now replaced:
- MP-SPDZ's out-of-line field multiplication, at 24%. It is now inline 64-bit Montgomery arithmetic on the same representation, checked against `gfp_` at start-up.
- `cmp_tree`'s memo, a `std::map`, at 14%. A hash map was no better. Comparisons are now grouped by source and only checked against the few earlier ones on the same mask.
- The square root per bit: an addition chain for x^(2^34 − 72), 40 products instead of about 64. MP-SPDZ's generic random field elements gave way to 37 random bits with rejection.

Per Π_TShort attempt on localhost (5 runs of 4 ballots), computation fell from 0.82 s to **0.30 s**, with traffic and rounds unchanged (6.4 MB, 15.7 rounds). The model gives 1.20 s per attempt at 25 ms and 100 Mbit/s (was 1.67 s), and 0.36 s at 0.5 ms and 1 Gbit/s (was 0.87 s).

**Socket buffers under WAN latency (patch M4).** The WAN run had about 1.5 h per τ = 2^12 that was neither round latency nor computation. `KARUTA_XCHG_STATS=1` makes each trustee time its exchanges by the largest message in them. That showed it: under 50 ms round trips, the few rounds with 4.5 MB per peer (the preprocessing batches) took 0.9–1.8 s each, against 19 ms on localhost and about 0.2 s for plain TCP through the same netem.
- No losses or retransmissions (`nstat`); 12 concurrent plain TCP flows of 4.5 MB also finish in about 0.18 s.
- The same transfer over TLS with Python's `ssl` module took 0.7–3.6 s with `TCP_NODELAY` and the kernel's buffer autotuning, and 0.18 s with fixed 4 MB buffers or without `TCP_NODELAY`.
- So TLS's many small writes with `TCP_NODELAY` keep the autotuned window small. Fixed buffers, set before connecting (M4, `KARUTA_SOCKBUF`, 4 MB by default for the trustees), bring a 4.5 MB round to 74–104 ms.

At τ = 16 under 50 ms round trips, decryption went from 3.8 to 2.7 s per ballot, and conversion pairs from 0.73 to 0.20 s per ballot. Of the 42.8 s of decryption, 21.8 s are exchanges, against a floor of 18.7 s (746 rounds at 25 ms), and about 14.5 s are computation. The remaining WAN cost is the latency of the small rounds. On localhost, the fixed buffers make no difference.

**MP-SPDZ baseline.** `baseline/karuta_decrypt.mpc` is the trustees' decryption written as an MP-SPDZ program, independently of `src/mpc/` (only the algorithm is shared):
- [x_q], then Π*ModConv with conversion pairs r′ = 3u + d;
- Π_TShort with masks from bits, W = M y, t opened, z = y + c w, and CheckBound as the cyclic interval of the mask modulo q, with two 37-bit log-depth comparisons per coefficient and an AND by random combination.

It is plain MP-SPDZ style: no fast path, no node sharing, no zero skipping. It runs on MP-SPDZ's `malicious-shamir-party.x`, security with abort, built from the MP-SPDZ submodule, since patch M1 is needed at this field size. In this single program, the challenge comes from opened randomness rather than the Fiat–Shamir hash (SHA-256 over the opened t), which this program does not compute.

**Fiat–Shamir variant** (`scripts/baseline-fs.sh`, `baseline/karuta_fs_*.mpc`, `make baseline-fs`). This variant splits each proof at the hash, with three programs that keep their secrets in MP-SPDZ's persistence:
- `karuta_fs_decrypt` computes every plaintext, keeping the key and the quotients E_k;
- per attempt, `karuta_fs_commit` opens t;
- `baseline-io fs-challenge` then computes c = H(pk, ct, x_p, t) with `tshort_challenge`;
- `karuta_fs_respond` runs CheckBound and opens z and r on acceptance.

`baseline-io fs-check` then verifies every proof in full with `tshort_verify`. On a τ = 2 election, both proofs verify and the plaintexts match the votes and the trustees' tally. Changing one z coefficient, or one nonzero challenge coefficient, makes the check fail. Its cost is close to the single program's on the same election: 8 attempts in 17 runs, 42.6 s and 1,791 MB from party 0 (the single program: 9 attempts, 46.4 s, 1,966 MB). Each run pays MP-SPDZ's start-up again.

`build/baseline-io` prepares its inputs from an election directory: the public key, the commitment key, the mixed ciphertexts, and the secret key from two trustees' shares as party 0's input. Afterwards it checks:
- the plaintexts, against the votes cast and the trustees' tally, ciphertext by ciphertext;
- every proof: z and r in range, and t = Com(M z − c ν; r) for the printed t and c (`tshort_check_with_t`).

The Fiat–Shamir variant above closes the remaining gap: it checks the challenge too.

**Validation:** on τ = 2 and τ = 8 elections, the baseline's plaintexts are identical to the trustees' (robust and abort backends) and its proofs all hold. On τ = 2 and τ = 8, the Fiat–Shamir variant's proofs pass `tshort_verify`, the verifier the trustees' proofs face.

Writing it surfaced one MP-SPDZ pitfall: `regint(cint)` converts to the signed representative. Opened values above q/2 then broke the wrap flag, and every attempt was rejected until the conversions were made unsigned (`to_regint(0)`).

**Comparison**, τ = 8, the same election, localhost, 4 parties, everything single-threaded per party (`scripts/paper-bench.sh`, 2026-10-23, on a quiet machine). Per attempt is the decryption's time, traffic and rounds divided by the Π_TShort attempts, so it includes the conversion pairs and Π*ModConv:

| Implementation | Security | Attempts | Decryption time | Per attempt | Sent by party 0 | Rounds |
|---|---|---|---|---|---|---|
| karuta-voting, robust backend | GOD | 17 | 6.3 s | 0.31 s | 135 MB (7.95 MB per attempt) | 347 (20 per attempt) |
| karuta-voting, abort backend (MP-SPDZ's protocol, our algorithms) | abort | 24 | 48 s | 1.81 s | | |
| MP-SPDZ program (baseline) | abort | 27 | 153 s | 5.66 s | 6,001 MB (222 MB per attempt) | 39,729 (1,471 per attempt) |
| MP-SPDZ programs, Fiat–Shamir variant | abort | 26 | 152 s over 53 runs | 5.86 s | 5,892 MB (227 MB per attempt) | 38,674 (1,487 per attempt) |

Per attempt, the robust backend is about 18× faster than the MP-SPDZ program, sends about 28× less, and needs about 72× fewer rounds, while also giving guaranteed output delivery. Our algorithms alone, on MP-SPDZ's protocol (the abort backend), are about 3× faster than the program; the robust protocol layer gives the other 6×. Splitting the program at the hash costs about 4%. An earlier run (25, 40 and 15 attempts) gave 0.29 s, 1.9 s and 6.0 s per attempt.

**Setup and runs.**
- **Connection setup** has a deadline (`KARUTA_SETUP_TIMEOUT`, default 60 s; patch M3), and uses a static address list rather than MP-SPDZ's coordination server. A trustee that never shows up starts out silent, and no party is indispensable.
- **Eliminations carry over.** Those made during key generation are saved next to each trustee's key share (`eliminated-P<i>.txt`), and decryption starts from them.

**Not covered.**
- A trustee that connects but then stalls its TLS handshake delays the others by up to the 300 s socket timeout before it counts as absent.
- The decoder and broadcast are written for t = 1 (n ≥ 4); a larger t would need Berlekamp–Welch and a longer broadcast.

## End to end (Phase 4)

`scripts/e2e.sh τ` runs an election on localhost, every process single-threaded:
1. **Key generation:** the 4 trustees generate the key (MPC). `pk.bin` is published; each trustee keeps `share-P<i>.bin`, which a deployment would encrypt at rest.
2. **Voting:** each of τ voters picks one of 8 candidates, j, and casts Enc(pk, X^j) with a Π_Ballot proof; the bulletin board verifies it.
3. **Mixing:** 4 mix servers shuffle in turn, each Π_Shuffle proof verified before the next server runs (`build/e2e cast`).
4. **Decryption:** the trustees decrypt the mixed batch with Π*ModConv, and prove each plaintext with Π_TShort, verified.
5. **Check:** every trustee's plaintexts must be exactly the votes cast, as multisets (`build/e2e check`; `votes.bin` is a test oracle only).

All runs passed: τ = 4, 16 and 64, and τ = 4 with `KARUTA_CHEAT=2:mul` (the cheater is eliminated in both MPC runs) and `1:crash@600` (crashes mid-decryption; the other three finish).

Measured on the i7-10510U, robust (GOD) backend, on a quiet machine (`scripts/paper-bench.sh`, 2026-10-23; τ = 64 with the preprocessing generated 4 ballots ahead, τ = 8 on demand):

| Stage | τ = 8 | τ = 64 | Per ballot |
|---|---|---|---|
| Key generation (trustees) | 0.6 s | 0.5 s | — |
| Voter: encrypt and prove Π_Ballot | | | 0.24–0.26 s |
| Board: verify Π_Ballot | | | 0.10 s |
| Mix server: shuffle and prove | 1.5–2.3 s | 14.8–16.0 s | 0.24–0.25 s |
| Verify one mix server | 0.74–0.77 s | 6.0–6.1 s | 0.09–0.10 s |
| Trustees: decrypt and prove | 6.3 s | 60.6 s | 0.8–0.95 s (2.89 Π_TShort attempts per ballot at τ = 64, against the paper's 3.05) |

The whole τ = 64 election, key generation to check, took 170 s. Before the computation speed-ups, the trustees took 422 s for τ = 64 (5.1–6.6 s per ballot), and the election 9 minutes.

**Under WAN latency** (50 ms round trips by netem on the trustees' ports, `scripts/netem.sh`, τ = 16, with patch M4's socket buffers): the trustees decrypt in 42.8 s, 2.7 s per ballot. That is 0.61 s online and 0.24 s of preprocessing per Π_TShort attempt, plus 0.20 s of conversion pairs per ballot; 746 rounds and 314 MB sent per trustee. Without M4 it was 60.7 s, 3.8 s per ballot.

| Size per ballot | Bytes |
|---|---|
| Ciphertext (37 bits per coefficient) | 14,208 |
| Π_Ballot proof | 32,636 |
| Π_Shuffle proof, per server | 33,558 (τ = 4), 34,446 (16), 34,668 (64); the τ-dependent v_j part levels off at about 34.7 KB |
| Π_TShort proof | 15,643 |

**Extrapolation** to τ = 2^12 and to τ = 2^20 (about a million). Every stage is linear in τ, and the per-ballot costs above are flat from τ = 8 to 64 (256 for the mix servers). Single-threaded throughout, as everything here; τ = 2^20 is 16,384× the largest election run.

| Stage | Per ballot | τ = 2^12 | τ = 2^20 |
|---|---|---|---|
| Voter: encrypt and prove | 0.255 s | each voter, in parallel | each voter, in parallel |
| Board: verify the ballot proofs | 0.102 s | 7 min | 30 h |
| Ballots stored (ciphertext and proof) | 46.8 KB | 192 MB | 49 GB |
| Each mix server: shuffle and prove | 0.24 s | 16.5 min (66 min for 4 in sequence) | 2.9 days (11.7 days for 4) |
| Each mix server: verify | 0.095 s | 6.5 min | 28 h |
| Each mix server: proof and output | 49 KB | 200 MB | 51 GB |
| Each mix server: peak memory (measured: 172, 182, 225 MB at τ = 16, 64, 256) | 0.22 MB, plus 168 MB | about 1.1 GB | about 235 GB |
| Trustees, localhost: conversion pairs | 0.067 s | 4.6 min | 19.5 h |
| Trustees, localhost: Π_TShort preprocessing | 0.50 s | 34 min | 6.1 days |
| Trustees, localhost: online | 0.38 s | 26 min | 4.6 days |
| Trustees, localhost: in all | 0.95 s | 65 min | 11.5 days |
| Trustees, 50 ms round trips: in all (online 1.86 s per ballot) | 2.8 s | 3.2 h (2.1 h online) | 34 days (22.5 days online) |
| Trustees: sent per trustee | 20–21 MB | 80–85 GB | 21 TB |
| Trustees: rounds | 47 | 190,000 | 49 million |
| Trustees: preprocessed material, if all made ahead | 8 MB | 33 GB | 8.4 TB |
| Π_TShort proofs | 15.6 KB | 64 MB | 16.4 GB |

Notes:
- **Traffic** at 100 Mbit/s per trustee adds up to 1.8 h at τ = 2^12, and about 20 days at τ = 2^20; at 1 Gbit/s, a tenth of that.
- **Attempts:** at 3.05 expected attempts per ballot, the total over 2^12 ballots varies by about ±1.3% (one standard deviation), and by ±0.08% over 2^20.
- **Who dominates:** on localhost, the four mix servers in sequence (66 min) and the trustees (65 min) take about the same at τ = 2^12. Under WAN latency, the trustees' rounds dominate.
- **Memory.** The shuffle proof's Fiat–Shamir challenges need every batch's t_A, then every t_B, before any batch's LNP proof. The prover used to keep every batch's witness (s1, s2, m) and proof as LaZer polynomials all along, and its peak grew by 2.1 MB per ballot. Heap profiles (massif, τ = 16 and 32, diffed by allocation site) traced half of that to a leak in LaZer (F5: about 1.5 MB per batch proof). Now each batch's witness is rebuilt when needed (s2 from a stored seed, s1 from the permutation and the randomness, m from the D_i), and the commitments and proofs are kept as plain coefficient vectors, turned into LaZer polynomials one batch at a time. The peak grows by 0.22 MB per ballot: about 1.1 GB at τ = 2^12 and 235 GB at τ = 2^20. Prover and verifier times are unchanged (three alternating runs at τ = 64). What remains per ballot is mostly the ciphertexts, the re-encryption randomness, the chain values and the packed proof.
- **Parameters:** the paper sizes them for τ = 2^12. At τ = 2^20, the soundness terms that grow with τ need a second look; for the MPC, about 2^25 statistical checks at 2^−74 each still give about 2^−49 in all.

**Offline and online, measured apart.** With `KARUTA_PREP_AHEAD=k`, the trustees first generate everything the next k ballots are expected to consume, for the mean number of Π_TShort attempts plus one standard deviation: the comparison masks and the shared bits. Fast regions need no Beaver triples. Then they decrypt those k ballots purely online. Anything still generated on demand is a *spill*, timed and reported apart.

τ = 64, k = 4, on a quiet machine (a load monitor saw no process above 30% CPU other than the election's own). The tally was exact.

| Per Π_TShort attempt | Generated ahead (k = 4) |
|---|---|
| Online | 0.124 s |
| Preprocessing | 0.164 s (32.3 s for 197 attempts' worth, 185 used; spills of 0.1 s in 4 of 64 ballots) |
| Total | 0.288 s |

Per ballot, at the paper's 3.05 attempts:
- **online:** 0.38 s for Π_TShort, plus 3 ms for Π*ModConv;
- **preprocessing:** 0.50 s, plus 0.07 s of conversion pairs;
- **in all:** about 0.95 s. Observed: 0.95 s per ballot of decryption wall clock, at 2.89 attempts per ballot.

Before the computation speed-ups, the same measurement gave 0.28 s online and 1.50 s of preprocessing per attempt, and an on-demand run's stage timers agreed with it. The speed-ups went mostly to the preprocessing (the shared bits' square roots and the comparison masks' r < q check), so the online share grew from 16% to 43%.

**Material per trustee:** at τ = 64, 64.3 million shared bits were consumed, about 1 million per ballot: about 330,000 per Π_TShort attempt (y and r, and 37 per comparison mask), plus those of the conversion pairs. No Beaver triples. At 8 bytes per share, that is about 8 MB per ballot, so generating a whole τ = 2^12 election ahead would take about 33 GB per trustee. A deployment would pipeline it, preprocessing upcoming ballots while earlier ones are online.

## Next steps

1. **More Π_TShort speed.** What's left is inherent to the protocol: 37 shared bits and an exact r < q check per comparison mask, and two 37-bit comparisons per coefficient. Single-threaded, as everything here.
2. **Notes for the paper:** drafted for the authors, outside this repository. Their figures and this file's end-to-end section come from the same `scripts/paper-bench.sh` run (2026-10-23).
3. **Upstream the LaZer fixes** (F1–F4, P1–P6) to a branch of the fork, if wanted.
