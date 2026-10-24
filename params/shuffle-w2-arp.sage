# Pi_Shuffle, one LNP proof per batch of W = 2 messages (Section 5, Table 1).
# Ajtai part s1 = (g~_i || e_i) for i in the batch; BDLOP part (D_i).
name = "shuffle_w2_arp_params"

W = 2
N = 1024                    # degree of R_q; statements map into R_q' by isomorphism
d = 128                     # proof ring degree
log2q = 37
q_fixed = 2^37 - 571        # pinned: fixed by the decryption proof, Section 7

Be = sqrt(N * (2 * 1^2 + 3 * 1^2))   # randomness bound, sqrt(5N)

nbin = W * N / d            # g~_i binary: W elements of R_q
n = [5 * N / d] * W         # e_i in R_q^5, one exact l2 bound each
B = [Be] * W
m1 = nbin + sum(n)          # 96; LaZer adds the W slack polynomials (Z = W)
alpha = sqrt(W * (Be^2 + N))   # ||s1||, the paper's (W (B_e^2 + N + d))^(1/2) less the slack
l = W * N / d               # D_i in the BDLOP part: lc = 16

# The paper fixes these with the lattice estimator (Table 1).
kmlwe_fixed = 15
kmsis_fixed = 11
gamma_fixed = 421172
D_fixed = 11
nprime = 1
Bprime = 1
