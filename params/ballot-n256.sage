# Pi_Ballot (Section 4) at the 2026-10-28 draft's ring and modulus (N = 256,
# k = 8, q = 2^41 - 1035): s1 = (m+ || m- || e), only the Ajtai part, under a
# key of its own (lc = 0; Appendix E).
name = "ballot_n256_params"

N = 256
d = 128
k = 8
log2q = 41
q_fixed = 2^41 - 1035

Be = sqrt(N * (k * 1^2 + (k + 1) * 1^2))

nbin = 2 * N / d            # m+, m- binary (disjointness by an eval equation)
n = [(2 * k + 1) * N / d]   # e in R_q^(2k+1) with an exact l2 bound
B = [Be]
m1 = nbin + sum(n)          # 38; LaZer adds the slack polynomial: 39
alpha = sqrt(Be^2 + N)      # ||m+||^2 + ||m-||^2 <= N
l = 0

# The shuffle's choices (Table 2); binding is checked in sweep/calibrate41v2.py.
kmlwe_fixed = 16
kmsis_fixed = 10
gamma_fixed = 886556
D_fixed = 11

# The ballot proof runs under the shuffle proof's ABDLOP key (one key for the
# election, as Section 4 describes): it uses the key's first m1 columns of
# A1, all of A2 and the shuffle's lext extension rows of B, so its s2 has the
# shuffle's length m2 = 36 (params/shuffle-n256-w2.h) instead of the 32 it
# would need on its own.
m2_fixed = 36
