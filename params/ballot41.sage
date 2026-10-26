# Pi_Ballot (Section 4) at the 2026-10-26 draft's modulus: s1 = (m+ || m- || e),
# only the Ajtai part, under a key of its own (n = 9, lc = 0; Section 7 Step 6).
name = "ballot41_params"

N = 1024
d = 128
log2q = 41
q_fixed = 2^41 - 859

Be = sqrt(N * (2 * 1^2 + 3 * 1^2))

nbin = 2 * N / d            # m+, m- binary (disjointness by an eval equation)
n = [5 * N / d]             # e in R_q^5 with an exact l2 bound
B = [Be]
m1 = nbin + sum(n)          # 56; LaZer adds the slack polynomial
alpha = sqrt(Be^2 + N)      # ||m+||^2 + ||m-||^2 <= N
l = 0

# Table 1 gives n = 9, but binding then rests on MSIS(9,88) at the bound LaZer
# derives, 2^33.95, which the estimator puts at 2^106.9 (n = 10: 2^123.5); the
# draft's 2^131.7 is for a bound of 2^31.56. n = 11, the shuffle's, gives
# 2^140.7 at m2 = 33 and 33.92 KB (sweep/calibrate41.py).
kmlwe_fixed = 16
kmsis_fixed = 11
gamma_fixed = 1781454
D_fixed = 12
