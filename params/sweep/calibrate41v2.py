import sys
sys.path.insert(0, sys.argv[1])
from math import log2
from estimator import LWE, SIS, ND, RC
# Table 2 of the 2026-10-28 draft: N = 256, k = 8, q = 2^41 - 1035, W_S = 2,
# W_D = 32. BGV and Com(Y) with CBD1 secrets, as the code samples them.
q = 2**41 - 1035
d, N = 128, 256
def mlwe(k, s, q, d, Xs):
    p = LWE.Parameters(n=k * d, q=q, Xs=Xs, Xe=Xs, m=s * d)
    c = LWE.estimate.rough(p, quiet=True)
    return min(float(log2(v["rop"])) for v in c.values())
def msis(k, w, B, q, d):
    p = SIS.Parameters(n=k * d, q=q, length_bound=B, m=w * d, norm=2)
    return float(log2(SIS.lattice(p, red_cost_model=RC.ADPS16)["rop"]))
T = ND.Uniform(-1, 1)
C1 = ND.CenteredBinomial(1)
print("BGV MLWE(8,9) CBD1 over R_q:", round(mlwe(8, 9, q, N, C1), 1), " paper 131.5")
print("ABDLOP hiding MLWE(16,14):", round(mlwe(16, 14, q, d, T), 1), " paper 133.5")
print("ABDLOP hiding MLWE(16,20) (LaZer's header, LNP simulatability):", round(mlwe(16, 20, q, d, T), 1))
print("ABDLOP binding MSIS(10,110,2^33.45):", round(msis(10, 110, 2**33.45, q, d), 1), " paper 129.6")
print("ABDLOP binding MSIS(10,108,2^33.446658) (LaZer's header, D = 12):", round(msis(10, 108, 2**33.446658, q, d), 1))
print("Ballot binding MSIS(10,74,2^33.213805) (LaZer's header, shared key, D = 12):", round(msis(10, 74, 2**33.213805, q, d), 1))
print("Ballot binding MSIS(10,75,2^33.21) (with the slack):", round(msis(10, 75, 2**33.21, q, d), 1), " paper 132.6")
print("Ballot hiding MLWE(20,16) (LaZer's header, shared key):", round(mlwe(20, 16, q, d, T), 1), " paper 179.0")
print("Com(Y) hiding MLWE(8,43) CBD1 over R_q:", round(mlwe(8, 43, q, N, C1), 1), " paper 131.5")
