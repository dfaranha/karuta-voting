# Building blocks for the no-flooding re-encryption mix-net

This maps the construction in the paper (Kimura and Aranha, "More Efficient Lattice-Based Re-Encryption Mix-Nets Without Noise Flooding") onto the code checked out in `~/projects/mixnets`. The code was surveyed read-only on 2026-10-20. The plan was revised on 2026-10-21 after checking it against LaZer's prover API, MP-SPDZ v0.4.4, and a compiled cost probe of the comparisons.

> **This is the original plan, kept as written.** It targets the paper's draft of 2026-10-21: q = 2^37 − 571, Π_Shuffle with W = 2, one ciphertext per Π_TShort proof (ω = 21, m₀ = 7, 3 message rows), and conversion pairs from base-3 digits. The implementation now follows the draft of 2026-10-28: N = 256 and k = 8 instead of N = 1024 and k = 2, q = 2^41 − 1035 (still 5 mod 8, now 2 mod 3), W_S = 2, batches of W_D = 32 ciphertexts per Π_TShort proof (ω = 37, B′_K = 2^21, B′_C = 2^36, m₀ = 51, 3 binding and 40 message rows), and conversion pairs from 26 base-3 digits. The building blocks and the reasoning below carry over; the parameter values in them are the previous draft's. The current design is described in `docs/DEVELOPMENT-2026-10-28.md`, and how the plan played out in `docs/DEVELOPMENT-2026-10-21.md`.

The paper's setting is:
- ring R_q with N = 1024 and q = 2^37 − 571;
- LNP proofs in a subring of degree d = 128;
- rank-2 BGV with p = 3 and CBD₁ noise;
- 4 mix servers and 4 trustees (honest majority, t = 1).

## Summary

| # | Block | Best source | Reuse |
|---|---|---|---|
| B1 | R_q arithmetic for q ≡ 5 (mod 8), σ₋₁, invertibility | lattice-voting-ctrsa21 `commit.c`/`encrypt.c` (2-factor CRT, FLINT `nmod_poly`), and on branch `lnp` `lnp.c` `lnp_auto_crt`; evmlr-shuffle `evmlr_crt.c` | adapt |
| B1′ | Proof subring R_q′ (d = 128), the isomorphism, NTT-CRT for any q | lazer `src/poly.c`, `polyvec.c`, `hexl.cpp`, `poly_toisoring` | direct |
| B2 | Rank-2 BGV, re-encryption | lattice-voting-ctrsa21 `encrypt.c` (module LN/BGV-style, CBD₁); evmlr-shuffle `evmlr_mlpke.c` (rank 2, Kyber-style) | adapt |
| B3 | ABDLOP and LNP22 (linear, quadratic, inner products, exact ℓ2, binarity, approximate range proof, compression) | lazer `src/lnp.c`, `lnp-tbox.c`, `abdlop.c`, `dcompress.c`, `scripts/lnp-tbox-codegen.sage` | direct in C, codegen needs a patch |
| B4 | Π_Ballot | evmlr-shuffle branch `lazer`, `evmlr_user_proof.c` (LaZer bridge, `lazer/user_params.py`) | adapt |
| B5 | Π_Shuffle: Neff chain, two challenges, binary g(i), collapsed ciphertexts | evmlr-shuffle branch `lnp`, `evmlr_shuffle.c` (BLM25 Protocol 1) | adapt the algebra; the proof wiring is new |
| B6 | MPC decryption: Shamir, DKG, Π*ModConv, F_cmp, preprocessing | none in mixnets; `~/projects/MP-SPDZ` v0.4.4 (malicious Shamir mod prime, abort only) | absent; integrate an external framework, with a hand-vectorised comparison |
| B7 | Π_TShort, the threshold proof with uniform masks | no implementation; pieces in lazer and evmlr-shuffle | absent; write new |
| B8 | Samplers, hashing, Rice coding, benchmarks, estimator | spread across all repos | direct |

## Details by block

### B1: ring arithmetic

**The ring.** q = 2^37 − 571 is prime, q ≡ 5 (mod 8) and q ≡ 1 (mod 3). X^N + 1 therefore splits into 2 factors, X^{N/2} ± r with r² = −1, and there is no NTT modulo q. Every existing repo has an ingredient:

- **lattice-voting-ctrsa21** is the closest fit. All of its moduli are ≡ 5 (mod 8), with the same 2-factor split.
  - `commit.c`: `fold_mod`, `pcrt_poly_mulmod`, `pcrt_poly_rec`, `commit_norm2_leq`, `commit_norm_inf`.
  - `encrypt.c`: the `qcrt_*` functions.
  - `shuffle.c`, branches `fix-pkc` and `lnp`: `is_invertible`.
  - `lnp.c`, branch `lnp`: `lnp_auto_crt`, which implements σ₋₁ and handles the fact that it swaps the two CRT components.
  - Changes needed: new constants for q and √−1, and a single modulus where it uses two.
- **evmlr-shuffle `evmlr_crt.c`**: `evmlr_crt_mulmod` uses the same split on FLINT `nmod_poly`.
  - `crt_setup` finds √−1 by a linear scan up to q, which is infeasible at 2^37. It should use g^((q−1)/4) instead.
  - `MOD_Q` and `DEGREE_N` are compile-time macros.
- **evmlr-shuffle `evmlr_zk.c`** (branch `lnp`): an AVX2 NTT over four 31-bit primes that multiplies exactly over Z and then reduces mod q. Its degree is hard-wired to 512.
- **lazer** supplies the proof subring R_q′:
  - multi-limb q over CRT with ~50-bit NTT primes, which works for any q, including this one;
  - native multiplication for d ∈ {64, 128} only;
  - `poly_toisoring`/`poly_fromisoring` map statements at N = 1024 into R_q′;
  - `poly_auto` gives σ₋₁.
  - There is no polynomial inversion; only `int_invmod` exists.
- **NFLlib-based repos** (lattice-verifiable-mixnet, ntru_voting_impl) cannot hold q. Their `util::` helpers (`centred`, norms, CRT, RNS) remain useful.

### B2: BGV encryption

- **lattice-voting-ctrsa21 `encrypt.c`** has the right structure (module rank, CBD₁, 2-factor CRT) but puts the plaintext modulus p in a different place.
  - `encrypt_keygen`, `encrypt_make`, `encrypt_undo`, `encrypt_sample_short` (CBD₁).
  - Public key t = A s₁ + s₂, with no factor p (`encrypt_keygen`, checked).
  - Ciphertext v = p(Aᵀr + e), w = p(⟨t,r⟩ + e′) + m: p multiplies the whole ciphertext.
  - The paper has b = As + pε, c₁ = Aᵀu + pe₁, c₂ = ⟨b,u⟩ + pe₂ + m. The decryption identity c₂ − ⟨s,c₁⟩ = pE + m and the matrix M of (8) in Π_TShort are written for that placement, so p has to move to the key noise and the ciphertext noise.
  - It computes over `fmpz_mod_poly`; at a 37-bit q, `nmod_poly` (as in `commit.c` and evmlr's `evmlr_crt.c`) is the faster choice.
  - DIM is 2 on `master` and 3 on `lnp`.
  - Changes needed: the placement of p, then p = 3, q = 2^37 − 571, DIM = 2.
  - Missing: re-encryption c + Enc(pk, 0; e′), a one-liner, and a noise-budget helper for (4).
- **evmlr-shuffle `evmlr_mlpke.c`** is rank 2 but Kyber-style, with the message in the high bits. It would need BGV encoding.
- **lattice-verifiable-mixnet `bgv.cpp`** and **ntru_voting_impl `ntru.cpp`** are rank 1 or NTRU, with dealer-made n-of-n shares and noise flooding. That is exactly what the paper removes, so they are useful only as references.

### B3: ABDLOP and LNP22 (LaZer fork `~/projects/mixnets/lazer`)

**Use the toolbox, not the lin frontend.**

The toolbox (`src/lnp.c`, `lnp-tbox.c`, `lnp-quad-*.c`) takes every statement at run time:
- quadratic equations: `lnp_prover_set_statement_quadeqs`, batched by Schwartz–Zippel;
- inner products over Z_q: `..._evaleqs`;
- exact ℓ2 bounds with automatic binary slack: `..._l2`;
- binarity of any affine map, including the BDLOP part: `..._bin`;
- the approximate range proof: `..._arp`.

ABDLOP is in `abdlop.c` and compression in `dcompress.c`. Fiat–Shamir uses SHAKE128.

Caveats:
- No Python binding exists for the toolbox.
- Nothing in the repo calls the high-level `lnp_prover_*` API; `tests/lnp-tbox-test.c` exercises the low level.
- `lnp.c` warns that nex = 0 and nprime = 0 may not work.
- **The high-level prover cannot run Π_Shuffle as specified.**
  - `lnp_prover_prove` (`src/lnp.c:1405`) samples the commitment randomness s₂ itself, hashes the statement, and only then commits to (s₁, m).
  - Π_Shuffle needs t_A,i = Com_A(g̃_i ∥ e_i) fixed before (ρ₁, ρ₂, h) are drawn, and t_B,i = Com_B(D_i) fixed before β. Only after that are the statements (1ᵢ)–(3ᵢ) known.
  - The low-level `lnp_tbox_prove` takes s₂, t_A2 and t_B from the caller, so a custom wrapper can do this:
    1. compute t_A = A₁s₁ + A₂s₂ early;
    2. compute t_B = B s₂ + D_i once D_i exists, which means splitting `abdlop_commit`;
    3. run `lnp_tbox_prove` with a hash that binds the whole shuffle transcript.
  - Π_Ballot has no such staging and can use the high-level API.
- (1ᵢ) is linear in the witness: v_{i−1} and v_i are public and Enc(pk, 0; e) is linear in e. It is a quadratic equation with R₂ = 0 over R_q, which `quad_toisoring` turns into 8 equations over R_q′.

**Parameters** come from `scripts/lnp-tbox-codegen.sage`.
- It allows d ∈ {64, 128}, requires q ≡ 5 (mod 8), and at d = 128 gives |C| = 2^147 and η = 59, matching the paper.
- **It cannot pin q.** It searches upward from 2^log2q, so log2q = 37 returns a prime above 2^37. A small patch is needed to pass q = 2^37 − 571; γ = 421172 divides q − 1, matching Table 1.
- Its security estimates use the root-Hermite δ, not the lattice estimator.

**The lin frontend** (`lin-codegen.sage`, `lin-proofs.c`, used by evmlr's voter proof) is unsuitable here:
- it hardcodes d = 64;
- it has no quadratic equations;
- it does not allow binary parts in the BDLOP part;
- it proves "mod p" through a range proof, which forces a proof modulus far larger than q (about 60+ bits for this p and N).

**The paper's parameters check out** (verified 2026-10-21 by running the patched script in `params/`).
- LaZer always runs its own projection over the exact-norm and binary parts (z₃, outside m₂). Here those parts are the whole Ajtai part, so the projection that the wrap condition (5) needs is that one. The optional user range proof (z₄, which adds 256/d to m₂) is not needed.
- With the paper's lattice-estimator dimensions (MLWE 15, MSIS 11), the script gives m₂ = 15 + 11 + 16 + 2 + 2 + 1 + 1 = 48 and MLWE(15,33), as in the text.
- With D = 11 and γ = 421172 it gives MSIS(11, 144, 2^33.08), against Table 1's MSIS₁₁,₁₄₆,₂^33.08. The 146 counts the Z = 2 slack polynomials in m₁.
- The predicted Π_Shuffle proof is 58.61 KiB = 60.01 KB per batch (paper: 60.02 KB).
- The ballot proof, at the same dimensions and compression, is 31.87 KiB ≈ 32.6 KB. That fills the "re-run LaZer" TODO; the old figure was 34.34 KB with m₁ = 50.
- The one discrepancy left is "MLWE₁₅,₂₇" in Table 1, against "MLWE₁₅,₃₃" in the text and the script.
- LaZer's own rule (root-Hermite δ = 1.0044) would pick smaller dimensions (MLWE 12, MSIS 9, m₂ = 43).

### B4: Π_Ballot

The closest existing code is **evmlr-shuffle branch `lazer`**: `evmlr_user_proof.c` (`stmt_build`, `witness`, `export`, and the pthread with a 1 GB stack for LaZer's recursion), plus the parameter pipeline `lazer/user_params.py` → `lin-codegen.sage` → `user<k>.h`. At 2 servers it proves a 68.5 KiB statement.

For the paper:
- **Rows:** c₁ = Aᵀu + p e₁ and c₂ = ⟨b,u⟩ + p e₂ + m⁺ − m⁻ over q.
- **Witness:** (u, e₁, e₂) under an exact ℓ2 bound B_e, and m± binary.
- **Disjoint support:** ⟨m⁺, m⁻⟩ = 0 as an eval equation in the toolbox, or binarity of m⁺ + m⁻.

Port the bridge pattern from the lin frontend to the toolbox. lattice-voting-ctrsa21's `vericrypt.c` (LN17, Gaussian, relaxed bounds) is reference only.

### B5: Π_Shuffle

**evmlr-shuffle branch `lnp`, `evmlr_shuffle.c`**, implements BLM25 Protocol 1. Its algebra matches the paper almost one to one:
- **Collapse:** ẑ_i = ⟨ĉ_i, Λ⟩ (`calc_z_hat`, `calc_z`). The paper uses a random h ∈ R_q³.
- **Two challenges with binary g(i):** h_i = z_i + bin(i)·β − α (`calc_h`, `get_challenges_1`, `evmlr_utils_int_to_bin`).
- **Chain:** D_i in `evmlr_shuffle_phase_2`, v_i in `evmlr_shuffle_phase_3`.

**What changes:**
- One ABDLOP commitment and one LNP proof per pair of messages (W = 2), instead of one batched ZK⋆ statement.
- Re-encryption Enc(pk, 0; e_i) with ‖e_i‖ ≤ B_e inside the relation, instead of layer decryption.
- Challenges uniform in R_q, instead of n/2 coefficients reduced with a slight bias.
- An explicit invertibility check and resampling of M_i.

**Other sources:**
- lattice-voting-ctrsa21 (`fix-pkc`, `lnp`) and lattice-verifiable-mixnet / ntru_voting_impl (`fix-pkc`) have the same chain with other index maps: monomial g(i) = X^i, or g(i) = i.
- Their CRT-mixing attack tests (`crt_swap`/`crt_mix`, `neff_product`) are worth porting as regression tests.
- evmlr's ZK⋆ (`evmlr_zk_proof.c`) is a full alternative LNP-style engine in FLINT, with linear, binary and range claims and a σ₋₁-stable challenge set, but no exact ℓ2 and no compression. LaZer is the better fit, since the paper specifies it.

### B6: MPC threshold decryption

**Nothing in `mixnets/` implements it.** There is no Shamir sharing, DKG, modulus conversion, comparison or preprocessing; the only key sharing is the dealer n-of-n of `bgv_keyshare`/`ntru_keyshare`.

**Outside the folder:** `~/projects/MP-SPDZ` is checked out at v0.4.4 (2026-10-16). Its built binaries date from May 2025 and must be rebuilt (`make malicious-shamir-party.x`) before anything runs. It provides:
- **Malicious honest-majority Shamir modulo a prime:** `malicious-shamir-party.x`, `mal-shamir-offline.x`.
  - Compile with `-P 137438952901` (= q). The default threshold for 4 parties is 1.
  - With n = 4 and t = 1, n ≥ 3t + 1, so consistency checks on openings detect cheating.
  - Shares carry no MAC.
- **Exact comparison modulo a known prime** (`Compiler/non_linear.py:101`, `KnownPrime`): operands up to 35 bits, which covers CheckBound's 33-bit operands. A statistical comparison would need q > 2^(33+40).
- **Shared random bits and k-bit uniforms:** `get_random_bit`, `get_random_int`. These give CBD₁ as b₁ − b₂ and the power-of-two masks of Π_TShort.
- **Shares in files** (`sint.write_to_file`, `doc/io.rst:106`): in Montgomery form, 8 bytes each, with no MAC for Shamir.
  - Montgomery form is linear, so products with public polynomials can be applied to the stored shares outside the VM.
  - A public constant c has to be added as c·R.
  - v0.4.3 added the same for public integers, which is how to feed in ciphertexts and Fiat–Shamir challenges.

**What it does not provide:**
- **Guaranteed output delivery.** Nothing in v0.4.2 to v0.4.4 adds it, and no source file mentions it. Malicious Shamir throws `mac_fail` on inconsistent shares (`Protocols/MaliciousShamirMC.hpp:60`), and Rep4 throws on a hash mismatch (`Protocols/Rep4.hpp:441`).
  - Rep4 is the natural 4-party, 1-corruption protocol, but it ships only modulo 2^k (`rep4-ring-party.x`).
- **A usable comparison at this q, out of the box.** This is easy to miss:
  - The fast path for primes near a power of two (Rabbit, `floatingpoint.py:696`) needs |q − 2^37|/q < 2^−40, but here it is 2^−27.8. No 37-bit prime can satisfy it.
  - The library therefore falls back to `BitDecFull`'s per-element rejection loop (`floatingpoint.py:744`), which is scalar and serialises rounds.
  - Compiling one attempt's 5,120 comparisons this way reports up to 19.7M triples and 1.43M rounds, a 40-iteration worst case. Even at one iteration that is about 36,000 rounds per attempt.
  - A hand-vectorised version of the same steps (shared mask bits, r < q check, open c = x + r, wrap bit, a final 37-bit carry chain) compiles to **1.02M triples, 364k bits, 10k openings and 16 rounds per attempt**, about 200 triples per comparison.
  - Over one election (4,096 ballots × 3.05 attempts) that is about 1.3·10^10 triples, 4.5·10^9 ≈ 2^32.1 shared bits and 200k rounds. The bit count matches the paper's "about 2^32" in Appendix E.
- A DKG for BGV, the conversion pairs ([r_q], [d₀]) of Appendix E, Π*ModConv, and Π_TShort's commit-then-open flow.

These would be MP-SPDZ programs. The polynomial arithmetic on shares runs outside the VM in C, through the share files.

### B7: Π_TShort

**There is no threshold Fiat–Shamir-with-aborts code anywhere.** Reusable pieces:
- **Uniform masks with interval rejection:** evmlr-shuffle `main` `evmlr_lin_proof.c` (`evmlr_utils_linear_sample_mat_ring`, `evmlr_lin_rejection_check_linear`), but over an unsound q = 3109.
- **σ₋₁-stable ternary challenges:**
  - evmlr-shuffle `lnp` `evmlr_zk_challenge` uses ν′ = 23 pairs; the paper needs ω = 21.
  - lazer `poly_urandom_autostable`.
- **Commitment to W** (BDLOP, 1 binding row, 3 message rows, m₀ = 7 ternary): lattice-voting-ctrsa21 `lnp` `lnp_commit`/`lnpkey_t` (3 rows, width 5), or lazer `abdlop.c`.

The share-side logic (masks from preprocessing, CheckBound through F_cmp, open t, then z and r) is new, and sits on top of B6.

### B8: support

- **CBD₁:** lattice-voting-ctrsa21 `encrypt_sample_short`, evmlr-shuffle `evmlr_utils_binom_sample_ring(·,1)`, lazer `*_brandom(1)`.
- **Uniform sampling:** lattice-voting-ctrsa21 `commit_sample_rand`, lazer `*_urandom_bnd`.
- **Discrete Gaussians:** `gaussian_ct.cpp`, `sample_z_*.c`, lazer `grandom.c`.
- **Hashing:**
  - SHA-256 in lattice-voting-ctrsa21 and evmlr-shuffle;
  - BLAKE3 in the CCS and NTRU repos;
  - SHAKE128 in lazer.
- **Rice coding and proof-size accounting:**
  - lattice-voting-ctrsa21 `serial.c` (canonical decoding, fuzzed by `fuzz_serial.c`);
  - lattice-verifiable-mixnet and ntru_voting_impl `include/serial.h`;
  - evmlr-shuffle `evmlr_zk_proof_encode`;
  - lazer `coder.c`.
- **Benchmark harness:** `bench.h` and `cpucycles.c`, present everywhere.
- **Security estimation:**
  - lattice-voting-ctrsa21 `estimates.sage` (lattice estimator, MSIS, MLWE with ternary or CBD₁ secrets);
  - lazer codegen (δ-based).

## Plan

This revision (2026-10-21) checks the first plan against the code and changes four things:
- **Encryption.** lattice-voting-ctrsa21's encryption puts p in a different place from the paper (B2).
- **Shuffle proof.** It cannot use LaZer's high-level prover, because Π_Shuffle's commitments come before its challenges (B3).
- **Comparisons.** MP-SPDZ's built-in comparison is impractical at this q and must be hand-vectorised (B6).
- **Order.** The two riskiest pieces now come first, as short spikes with a go/no-go criterion.

**Status, 2026-10-21:** see `README.md`.
- Phase 1 is done.
- Spike 0a is done: Π_Shuffle runs on LaZer at d = 128 with q = 2^37 − 571, using a one-element range proof as a workaround for a LaZer bug in the path without one (README, "Findings").
- Spike 0b and phase 3 are not started.

### Phase 0: two spikes, independent of each other

**0a. Π_Shuffle on LaZer.** Prove one batch of W = 2 re-encrypted ciphertexts at d = 128 with q = 2^37 − 571.
- Patch `lnp-tbox-codegen.sage` to accept a fixed q, and generate parameters from the paper's m₁, l, α and B_e.
- Split `abdlop_commit` into its t_A and t_B halves.
- Write a wrapper around `lnp_tbox_prove`/`lnp_tbox_verify` that takes s₂, t_A and t_B from the caller and hashes the shuffle transcript (t_A → ρ₁, ρ₂, h → t_B → β → v).
- Statement: the linear equations (1ᵢ), ‖eᵢ‖ ≤ B_e and bin(g̃ᵢ).
- **Go if** the proof verifies, rejects a tampered vⱼ or ĉᵢ, and its size is close to the paper's 60.02 KB per batch.
- This also settles the m₂ = 48 versus 50 question (B3), and gives the numbers for the "re-run LaZer" TODOs in §7.

**0b. CheckBound on MP-SPDZ.**
- Rebuild `malicious-shamir-party.x`.
- Write the vectorised comparison for 5N = 5,120 coefficients with real r < q rejection and pooling (Appendix E, (13)).
- Run 4 parties on localhost, then on the LAN.
- **Go if** one attempt takes well under a second. The compiled probe predicts 1.02M triples and 16 rounds; an election needs about 12,500 attempts.
- If it is too slow, change the parameters before anything else: fewer coefficients under test, or a cheaper interval test.

### Phase 1: ring and encryption (lattice-voting-ctrsa21)

1. Move the CRT ring to `nmod_poly` with a single modulus, q = 2^37 − 571 and N = 1024.
   - Compute √−1 as g^((q−1)/4).
   - Bring in σ₋₁ (`lnp_auto_crt`) and `is_invertible`, plus inversion through the two CRT components.
2. Rank-2 BGV with the paper's placement of p (b = As + pε, c₁ = Aᵀu + pe₁, c₂ = ⟨b,u⟩ + pe₂ + m), p = 3, CBD₁; add re-encryption.
3. Tests:
   - decryption at the noise bound (4) after ξ₁ = 4 re-encryptions;
   - the CRT-mixing attack tests ported from the repaired shuffles (`crt_swap`, `neff_product`).

### Phase 2: proofs (LaZer)

1. **Π_Ballot** on the high-level toolbox API: no staging is needed.
   - Rows c₁, c₂.
   - ℓ2 bound on (u, e₁, e₂).
   - m± binary, with ⟨m⁺, m⁻⟩ = 0 as an eval equation.
   - Reuse the bridge pattern of evmlr's `evmlr_user_proof.c`: the 1 GB-stack thread and the int64 export.
2. **Π_Shuffle**, built on the wrapper from 0a.
   - Chain algebra from evmlr's `evmlr_shuffle.c` (branch `lnp`): collapse, binary g(i), D_i, v_j.
   - Uniform challenges, resampled until every M_i is invertible.
3. **Verifiers and proof sizes** for both, against Table 2 (34.7 KB per ballot and server for the shuffle; the ballot proof's TODO).

### Phase 3: MPC decryption (MP-SPDZ)

1. **Key generation:** [s] and [ε] as CBD₁ from shared bits; open b = A[s] + p[ε].
2. **Preprocessing:**
   - conversion pairs ([r_q], [d₀]) from base-3 digits (Appendix E, (14));
   - masks [y] on power-of-two intervals;
   - [r] as CBD₁;
   - mask bits for CheckBound.
3. **Π*ModConv online:** open y_q, check ‖y_q‖∞ in public, open d₀, compute x_p.
4. **Π_TShort:**
   - W = M[y] and t = Com_Â([W]; [r]) are computed on the share files in C.
   - c = H(M, ν, t) is computed outside and fed back as public input.
   - z = y + c[w], CheckBound from 0b, then open b, z and r.
   - The verifier is plain C.
5. **Failure model:** this is a decision for the authors, not an engineering default.
   - **Either** implement and claim security with abort, and say so in §2.6, where the "@Anu, check" TODO is.
   - **Or** budget for a restart layer: identify the cheater or a disputed pair, exclude it, and rerun the failed segment with fresh preprocessing.
   - Neither MP-SPDZ nor any code here provides guaranteed output delivery.
   - **Done (2026-10-21):** both are implemented. `src/mpc/robust.hpp` gives guaranteed output delivery for 4 trustees and t = 1 without restarts: decoded openings, checked dealings, and product checks that identify and eliminate a cheater. MP-SPDZ's malicious Shamir remains as the security-with-abort backend. See the README, "Guaranteed output delivery".

### Phase 4: end to end

Run voters → 4 mix servers → 4 trustees on τ = 2^12 ballots. Measure the sizes and timings that §1.1 and §8 leave as TODOs.

**Done (2026-10-21):** `scripts/e2e.sh`, run at τ = 4, 16 and 64 and extrapolated to 2^12. See the README, "End to end".

### What carries over unchanged from the first plan

- **Sources:** LaZer for the proofs, evmlr for the shuffle algebra and the LaZer bridge, lattice-voting-ctrsa21 for the ring and encryption, MP-SPDZ for the MPC.
- **Scope:** the NFLlib-based CCS and NTRU code is reference only. Their Neff chains, `serial.h` and the attack tests are still worth borrowing.
