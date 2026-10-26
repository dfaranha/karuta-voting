# Batch size and modulus sweep for Π_Shuffle

These scripts explore how many ballots W share one LNP proof, and how large q must be for that. Run them from `params/`, because they call `lnp-tbox-codegen.sage` there, and write their generated `.sage` inputs into this folder.

| Script | What it does | Run |
|---|---|---|
| `headroom_sweep.py` | Computes the wrap condition (5) of the paper, q ≥ 41 · n_ex · d · B_arp, for W ∈ {1,2,4,8,16} and ⌈log₂ q⌉ ∈ [37, 42]. Uses ϑ = 1.64 and LaZer's rounding of σ₃ to 1.55 · 2^k. Where the headroom is non-negative, it runs LaZer's script with its own root-Hermite rule for the dimensions. | `python3 sweep/headroom_sweep.py` |
| `estimator_dims.py` | For selected (W, q), raises the MLWE (hiding) and MSIS (binding) dimensions until the lattice-estimator rates both at 128 bits or more (core-SVP, as the paper did). The compression D and γ are left to the script, so the result is valid but not size-optimal: about 1.7% above the paper's hand choice at W = 2. | `python3 sweep/estimator_dims.py ../third_party/lattice-estimator` |
| `bgv_security.py` | Core-SVP security of the BGV key, MLWE(2,3) with CBD₁ over R_q of degree 1024, per modulus size. | `python3 sweep/bgv_security.py ../third_party/lattice-estimator` |
| `calibrate41.py` | The security of Table 1 in the draft of 2026-10-26 (q = 2^41 − 859): shuffle hiding 133.5, binding 130.2 and Com(Y) hiding 222.5, exactly the paper's figures; the ballot's binding at the draft's κ_MSIS = 9 only 106.9 at LaZer's norm bound, 140.7 at κ_MSIS = 11; the BGV key at 131.5 with CBD₁ secrets against the paper's 133.5 (uniform ternary). | `python3 sweep/calibrate41.py ../third_party/lattice-estimator` |
| `calibrate38.py` | The security of Table 1 in the draft of 2026-10-24 (q = 2^38 − 315): hiding 134.9, binding 129.9 and Com(Y) hiding 243.1, exactly the paper's figures, and the BGV key at 144.5 against the paper's 147.2. | `python3 sweep/calibrate38.py ../third_party/lattice-estimator` |
| `calibrate.py` | Checks the estimator against the previous draft's Table 1 (q = 2^37 − 571). It gives hiding 139.6 and binding 132.6, exactly the paper's figures, and the BGV key at 149.3 against the paper's 151.9. | `python3 sweep/calibrate.py ../third_party/lattice-estimator` |

The `.out` files hold the outputs of the runs: `calibrate41.out` from 2026-10-26, `calibrate38.out` from 2026-10-24, the others from 2026-10-21, for the previous draft (summarised in `docs/DEVELOPMENT-2026-10-21.md`). The sweep motivated W_S = 4 at a 38-bit modulus in the draft of 2026-10-24; the current draft's W_S = 8 at 41 bits comes from the paper's own sizing. The lattice-estimator is commit e4333d9 (2026-10-17), in `../../third_party/lattice-estimator`.
