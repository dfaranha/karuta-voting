import sys
sys.path.insert(0, sys.argv[1])
from math import log2
from estimator import LWE, SIS, ND, RC
# Table 1 of the 2026-10-24 draft: q = 2^38 - 315, W_S = 4, W_D = 4.
q = 2**38 - 315
d, N = 128, 1024
def mlwe(k, s, q, d, Xs):
    p = LWE.Parameters(n=k * d, q=q, Xs=Xs, Xe=Xs, m=s * d)
    c = LWE.estimate.rough(p, quiet=True)
    return min(float(log2(v["rop"])) for v in c.values())
def msis(k, w, B, q, d):
    p = SIS.Parameters(n=k * d, q=q, length_bound=B, m=w * d, norm=2)
    return float(log2(SIS.lattice(p, red_cost_model=RC.ADPS16)["rop"]))
T = ND.Uniform(-1, 1)
print("BGV MLWE(2,3) CBD1 over R_q:", round(mlwe(2, 3, q, N, ND.CenteredBinomial(1)), 1), " paper 147.2")
print("ABDLOP hiding MLWE(15,43):", round(mlwe(15, 43, q, d, T), 1), " paper 134.9")
print("ABDLOP hiding MLWE(15,49) (LaZer's header):", round(mlwe(15, 49, q, d, T), 1))
print("ABDLOP binding MSIS(11,260,2^33.75):", round(msis(11, 260, 2**33.75, q, d), 1), " paper 129.9")
print("ABDLOP binding MSIS(11,256,2^33.7517) (LaZer's header):", round(msis(11, 256, 2**33.751705, q, d), 1))
print("Com(Y) hiding MLWE(3,7) CBD1 over R_q:", round(mlwe(3, 7, q, N, ND.CenteredBinomial(1)), 1), " paper 243.1")
