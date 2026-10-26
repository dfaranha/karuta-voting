# Changes to LaZer

The submodule `third_party/lazer` is branch `skip-zeros` of dfaranha/lazer: branch `tbox-fixes` (commits on `drop-dead-allocs` (26b5692) with P3 in `src/lazer-in2.h`, the F and P changes in `src/lnp-tbox.c`, the HEXL configuration for CMake 4 (from the fork's `hexl-build` branch) and F6 in `src/int.c`), then P7 and F7. Every change in the C sources is marked with an `F<n>` or `P<n>` comment. `lazer.h` is generated from the source headers (LaZer's `make lazer.h`, which this repository's Makefile runs). The parameter-script fix F1 lives in `../params/lnp-tbox-codegen.sage`.

## Fixes

These are for the toolbox prover (`src/lnp-tbox.c`) without the optional approximate infinity-norm proof (`nprime = 0`), which is the setting of Table 1 of the paper.

LaZer's tests only cover the toolbox with `nprime > 0`. On that path the two projections, z₃ and z₄, both occupy 256/d rows, so `loff3 == loff4` and `2·(256/d) == loff`. That equality hides every bug below. The release build compiles assertions out, so a proof made on the `nprime = 0` path simply fails to verify, with no error.

| | Where | What |
|---|---|---|
| F1 | `scripts/lnp-tbox-codegen.sage` (fixed in `params/`) | The output templates emit `lext`, and the `l` of the `quad_eval` and `quad_many` sub-protocols, with 2·(256/d) projection rows always. The C code expects `loff = (nprime > 0 ? 256/d : 0) + (nex > 0 ? 256/d : 0)`. |
| F2 | `_lnp_tbox_compute_z34` | The β row of m is read at `l + 2·(256/d)`, while t_β, B_β and the equations use `l + loff`. |
| F3 | `__schwartz_zippel_accumulate_z3` | The loop that adds the y₃ mask terms to the projection equations runs to `loff4` instead of `loff3`, so without z₄ the y₃ terms are dropped. |
| F4 | `_lnp_tbox_compute_z34` | The statement always includes β₃² = 1 and β₄² = 1 (slots λ/2 and λ/2 + 1, in prover and verifier), but β₄ (coefficient d/2 of β) was only set when `nprime > 0`. It is now 1 when absent, and likewise β₃ when `nex = 0`. |
| F5 | `_lnp_tbox_compute_z34` | `tmp_polyvec` (max(nex, nprime) polynomials) is allocated but never freed, so every proof leaks it: about 1.5 MB per shuffle batch and 0.23 MB per ballot proof here. That was most of the shuffle prover's memory growth with τ. Upstream has the same leak, and so does the copy in `src/lin-proofs.c` (allocated at line 1286, not freed at 1729–1735), which is left as is since nothing here uses it. |
| F6 | `int_mod` (`src/int.c`) | `mpn_sec_div_r` needs the divisor's top limb to be non-zero, but moduli are stored with q's limb count: with a multi-limb q and a single-limb m (the `dcompress` m), the remainder was undefined and depended on the stack. LaZer's own `lnp-quad` tests failed on their two-limb parameter set at `-O0`, or after unrelated changes to inlined code (this is what made P3 look broken). Leading zero limbs are now dropped, as `int_div` already does. Not marked in the code; our parameters have a single-limb q, so they never reached this. |
| F7 | `_lnp_tbox_compute_z34` | z₄ is only computed with the approximate infinity-norm proof (`nprime > 0`), and z₃ only with exact norms (`nex > 0`), but both were always copied into the proof. Without them, their coefficients are the uninitialised stack array `z4coeffs` (`z3coeffs`), so every proof here (shuffle and ballot, both `nprime = 0`) published 2 KB of the prover's stack, from a function that has just handled the witness. The verifier ignores z₄ then, so the proofs verified; they also differed from run to run under fixed randomness, which is how this showed. They are now zero. Upstream has the same code. |

`src/lin-proofs.c` contains the same code (F2 at line 1292, F3 at 3628) but is left as is. The lin frontend always has `nprime > 0` and `nex > 0` (`lin-codegen.sage:56,93`), so it never reaches these bugs. For the same reason evmlr-shuffle's voter proof is unaffected.

## Performance

Measured on Π_Shuffle with W = 2 at the previous draft's Table 1 parameters (q = 2^37 − 571), τ = 4, prove and verify per batch of two ballots. On LaZer's own `tests/lnp-tbox-test`, whose matrices are dense, the speed-ups bring the test from 11.3 s to 3.8 s (lazer-crypto/lazer#30).

| | Where | What | Effect |
|---|---|---|---|
| P1 | `__schwartz_zippel_accumulate_bin`, `__schwartz_zippel_accumulate_l2` | The quadratic forms o(P)ᵀP and o(E)ᵀE were built from all m₁ × m₁ column pairs with dense dot products, almost all of them between zero columns of selection matrices. Each column's nonzero rows are now recorded once, the dot product runs only over shared rows, and pairs with none add no element. | prover ℓ2 1.82 s → 0.13 s, binarity 0.70 s → 0.04 s; verifier likewise; the later merge 0.39 s → 0.03 s |
| P2 | `__schwartz_zippel_accumulate_z3` | V·R (λ × 256 times 256 × nex·d, ternary R) is accumulated in `int64_t` instead of multi-limb integers when 256·q < 2^63. | z₃ 0.28 s → 0.11 s, prover and verifier |
| P3 | `lazer.h`: `int_mod_XXX`, `int_mod_XXX_hexl` | Reduction of an integer into a CRT prime always formed a 128-bit numerator and divided with `%`, a call to `__modti3`. With a zero high word, which is every call at a single-limb q, it is now a 64-bit `%`. `lazer.h` is the generated header the build uses; `src/lazer-in2.h`, which it is generated from, is not updated. | `__modti3` from 17% of samples to 7% (together with P5) |
| P5 | `__schwartz_zippel_accumulate` | Each call allocated three n × n sparse matrices (n = 2(m₁ + l)) and copied the accumulated quadratic form through them, even for equations without a quadratic part. β₃ makes d − 1 = 127 such calls per accumulator. The quadratic block and its allocations are now skipped when no incoming equation has one. | β₃ from about 13% of samples to 2% |
| P6 | `__schwartz_zippel_accumulate_z3` | vR·o(Ps) and vR·o(Es) were dense `polyvec_mul2` products with the selection matrices: about 37k polynomial products per batch, each converting a zero entry into CRT form. They now run over each column's nonzero rows only, with the lists from P1. | prover 3.1 → 2.2 Gcycles, verifier 1.40 → 0.90 (4 ballots) |
| P7 | `lnp_tbox_prove`, `lnp_tbox_verify`, `_lnp_tbox_compute_z34` | Ps and the Es[i] are dense, almost all zero, and grow with the square of the batch: at W = 8 about 150,000 polynomials. z₃'s masking multiplied them in full (`polyvec_addmul`, converting every zero entry to CRT form), the automorphisms mapped every entry, and P1/P6 rescanned them in each equation. Their nonzero patterns are now scanned once per prove or verify call and cached for it; z₃/z₄ and the automorphisms run over the nonzero entries only. The proofs are bit for bit the same. | W = 8 at q = 2^41 − 859, 16 ballots: z₃/z₄ 1.08 s → 0.26 s; prover 14.3 → 10.2 Gcycles, verifier 8.0 → 7.8 (W = 4: prover 10.9 → 9.0) |

P1's zero test also reads CRT residues in place instead of converting the caller's matrix.

Overall, against the unpatched library with the dummy approximate proof, for 4 ballots:

| | Before | After all patches | Speed-up |
|---|---|---|---|
| prover | 21.1 Gcycles | about 2.2 Gcycles (median of 5; 1.8–3.0) | about 9.6× |
| verifier | 19.3 Gcycles | about 0.90 Gcycles | about 21× |

What remains is spread out: the masking and rejection loop (`_lnp_tbox_compute_z34`), the z₃ projection sampling (`_expand_R_i`), the final quadratic proof, and CRT conversions, which are 12% flat. One more small candidate, not done (it would be P4), is Shoup reduction for the `(k_i · c) mod p` in `poly_fromcrt`.
