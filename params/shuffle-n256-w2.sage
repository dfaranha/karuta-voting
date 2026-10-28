# Pi_Shuffle, one LNP proof per batch of W_S = 2 messages (Section 5, Table 2
# of the 2026-10-28 draft: N = 256, k = 8). Ajtai part s1 = (g~_i || e_i) for
# i in the batch; BDLOP part (D_i).
name = "shuffle_n256_w2_params"

W = 2
N = 256                     # degree of R_q; statements map into R_q' by isomorphism
d = 128                     # proof ring degree
k = 8                       # BGV module rank
log2q = 41
q_fixed = 2^41 - 1035       # pinned: fixed by the decryption proof, Appendix E

Be = sqrt(N * (k * 1^2 + (k + 1) * 1^2))   # randomness bound, sqrt((2k + 1) N)

nbin = W * N / d            # g~_i binary: W elements of R_q
n = [(2 * k + 1) * N / d] * W   # e_i in R_q^(2k+1), one exact l2 bound each
B = [Be] * W
m1 = nbin + sum(n)          # 72; LaZer adds the W slack polynomials (Z = W): 74
alpha = sqrt(W * (Be^2 + N))   # ||s1||, the paper's (W (B_e^2 + N + d))^(1/2) less the slack
l = W * N / d               # D_i in the BDLOP part: lc = 4

# The paper fixes these with the lattice estimator (Table 2).
kmlwe_fixed = 16
kmsis_fixed = 10
gamma_fixed = 886556
D_fixed = 11
