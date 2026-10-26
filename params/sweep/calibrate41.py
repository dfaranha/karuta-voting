import sys
sys.path.insert(0, sys.argv[1])
from math import log2
from estimator import LWE, SIS, ND, RC
# Table 1 of the 2026-10-26 draft: q = 2^41 - 859, W_S = 8, W_D = 16. BGV
# with CBD1 secrets as the code samples them; uniform ternary gives 133.5.
q = 2**41 - 859
d, N = 128, 1024
def mlwe(k, s, q, d, Xs):
    p = LWE.Parameters(n=k * d, q=q, Xs=Xs, Xe=Xs, m=s * d)
    c = LWE.estimate.rough(p, quiet=True)
    return min(float(log2(v["rop"])) for v in c.values())
def msis(k, w, B, q, d):
    p = SIS.Parameters(n=k * d, q=q, length_bound=B, m=w * d, norm=2)
    return float(log2(SIS.lattice(p, red_cost_model=RC.ADPS16)["rop"]))
T = ND.Uniform(-1, 1)
C1 = ND.CenteredBinomial(1)
print("BGV MLWE(2,3) CBD1 over R_q:", round(mlwe(2, 3, q, N, C1), 1), " paper 133.5")
print("ABDLOP hiding MLWE(16,75):", round(mlwe(16, 75, q, d, T), 1), " paper 133.5")
print("ABDLOP hiding MLWE(16,81) (LaZer's header, LNP simulatability):", round(mlwe(16, 81, q, d, T), 1), " paper 133.5")
print("ABDLOP binding MSIS(11,489,2^35.05):", round(msis(11, 489, 2**35.05, q, d), 1), " paper 130.2")
print("ABDLOP binding MSIS(11,481,2^35.0475) (LaZer's header):", round(msis(11, 481, 2**35.047464, q, d), 1))
print("Ballot binding MSIS(9,88,2^31.56):", round(msis(9, 88, 2**31.56, q, d), 1), " paper 131.7")
print("Ballot binding MSIS(9,87,2^33.95) (LaZer's header):", round(msis(9, 87, 2**33.9499, q, d), 1))
print("Ballot binding MSIS(9,88,2^33.95) (with the slack):", round(msis(9, 88, 2**33.9499, q, d), 1))
print("Ballot binding MSIS(11,89,2^34.0899) (n = 11, LaZer's header plus the slack):", round(msis(11, 89, 2**34.089881, q, d), 1))
print("Com(Y) hiding MLWE(3,20) CBD1 over R_q:", round(mlwe(3, 20, q, N, C1), 1), " paper 222.5")
