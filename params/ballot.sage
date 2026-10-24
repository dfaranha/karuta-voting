# Pi_Ballot (Section 4): s1 = (m+ || m- || e), only the Ajtai part.
name = "ballot_params"

N = 1024
d = 128
log2q = 38
q_fixed = 2^38 - 315

Be = sqrt(N * (2 * 1^2 + 3 * 1^2))

nbin = 2 * N / d            # m+, m- binary (disjointness by an eval equation)
n = [5 * N / d]             # e in R_q^5 with an exact l2 bound
B = [Be]
m1 = nbin + sum(n)          # 56; LaZer adds the slack polynomial
alpha = sqrt(Be^2 + N)      # ||m+||^2 + ||m-||^2 <= N
l = 0

# Same dimensions and compression as the shuffle (Table 1).
kmlwe_fixed = 15
kmsis_fixed = 11
gamma_fixed = 1020436
D_fixed = 9
