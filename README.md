# Karuta

This repository contains the implementation and the evaluation scripts for the
paper "Karuta: Lattice-Based Re-Encryption Mix-Nets Without Noise Flooding":
a complete election, from the voters' ballots through four mix servers to the
trustees' threshold decryption.

The version submitted with the paper, with the raw output of the runs it
reports, is the paper's artifact; it vendors LaZer and MP-SPDZ instead of using
submodules. The development logs of the paper's drafts
are in `docs/` (`DEVELOPMENT-2026-10-28.md` for the submitted design), and the
original plan and map of reused code in `BUILDING-BLOCKS.md`.

## Layout

- `src/`: the implementation:
  - `ballot.c`, `shuffle.c`, `tshort.c`: Π_Ballot, Π_Shuffle and the public side of Π_TShort;
  - `bgv.c`, `ring.c`: BGV encryption and arithmetic over R_q;
  - `mpc/trustee.cpp`: the trustees' MPC (Section 6);
  - `mpc/robust.hpp`: the MPC backend with guaranteed output delivery;
  - `e2e.c`, `io.c`: the public side of an election and the bulletin board's files;
  - `params.h`: the parameters of Table 3.
- `params/`: the LNP proof parameters, generated with LaZer (`shuffle-n256-w2`
  and `ballot-n256` are in use; the others are from earlier drafts and
  experiments), and in `params/sweep/` the lattice-estimator scripts of the
  drafts.
- `scripts/`: running an election, the trustees and the tests.
- `baseline/`: the decryption as MP-SPDZ programs, a cross-check (`make validate`).
- `third_party/`: submodules: LaZer (branch `skip-zeros` of dfaranha/lazer),
  MP-SPDZ (branch `karuta-voting` of dfaranha/MP-SPDZ) and the
  lattice-estimator; our changes to LaZer and MP-SPDZ are listed in
  `PATCHES-*.md`.
- `eval/`: the evaluation scripts.

## Requirements

Linux on x86-64 with AVX2; GCC, Clang, make, CMake, unzip, patch and git;
FLINT 3, GMP, MPFR, libsodium, OpenSSL and Boost (filesystem, iostreams) with
headers; Python 3 and GNU time. `eval/run-scale.sh` also needs `taskset`, and
`eval/run-netem.sh` needs `tc` and root. SageMath is needed only to
regenerate parameters.

After cloning, fetch the submodules and the MP-SPDZ dependencies in use:

```
git submodule update --init
git -C third_party/MP-SPDZ submodule update --init deps/SimpleOT deps/SimplestOT_C deps/simde deps/sse2neon deps/secure-join
```

The first build takes a few minutes (HEXL inside LaZer, and MP-SPDZ), and
needs network access once: HEXL's CMake clones Google's `cpu_features`.

## Running

```
bash eval/run-all.sh         # build, tests, the tau = 1000 election (about 30 minutes)
QUICK=1 bash eval/run-all.sh # the same at tau = 64 (a few minutes)
bash eval/run-scale.sh 16384 # one mix server and the trustees at tau = 2^14 (about 3 hours)
bash eval/run-netem.sh       # online decryption at tau = 256, with and without 50 ms round trips
```

Output goes to `results-new/`; `run-all.sh` ends with the rows of Table 2.

The paper's τ = 2^20 run is `bash eval/run-scale.sh 1048576`: about 2.5 days, with
76 GB of memory and 50 GB of disk for the mix server. `run-scale.sh` pins the
trustees to CPUs 2–5 and the mix server to CPU 8 (`TRUSTEE_CPUS`, `MIX_CPU`).

Further checks, after `. eval/env.sh`:

```
make test                   # unit tests, both MPC backends, a small election, 20 tampered boards
make test-god               # one trustee deviating in each of 16 ways
make validate               # the MP-SPDZ programs against the trustees
make e2e TAU=16             # an election end to end (scripts/e2e.sh); tau must be a multiple of W_S = 2
```

Every election checks itself: all proofs verify, and the decrypted ballots are
exactly the votes cast.

To regenerate a parameter header:
`cd params && sage lnp-tbox-codegen.sage shuffle-n256-w2.sage > shuffle-n256-w2.h`.

## Mapping to the paper

All numbers in Section 7.2 come from the `results/` directory of the paper's
artifact; `eval/summary.py <log>` extracts them, from those logs or from new
ones in `results-new/`.

| Paper | File in `results/` |
|---|---|
| Table 2, sizes, CheckBound costs | `tau-1000/election.log` |
| τ = 2^14 | `tau-16384/election.log` |
| Trustee memory | `tau-16384/trustees-memory.log`, `tau-1048576/trustees.log` |
| τ = 2^20 | `tau-1048576/mix.log`, `tau-1048576/trustees.log` |
| Latency | `netem-256/local.log`, `netem-256/netem.log` |
| Tables 1 and 3 | the parameter scripts of the paper's artifact |

Some runs used earlier versions of the code. All of them used D = 11 instead of
D = 12 in the LNP proofs, which adds 80 bytes per ballot to each proof and does
not change running times (`tau-1000/election-d11.log` is the same election at
D = 11). Besides that, `tau-1048576/` and `netem-256/` predate only changes
outside the code they measure; `tau-16384/` predates the merged openings of
Π*_ModConv, and its `election.log` also the trustees' streaming, hence its
27 GB peak.

## Notes

- We measured on one core of an Intel Xeon Silver 4314 at 2.4 GHz, Turbo Boost
  off, single-threaded processes, SIMD limited to AVX2 (`eval/env.sh`). Absolute
  times differ elsewhere; costs per ballot stay constant in τ and the trustees'
  memory does not grow.
- Π_TShort retries on rejection (1.39 attempts per batch on average), so the
  trustees' costs vary between runs.
- This is a research prototype, not audited and not meant for production.
