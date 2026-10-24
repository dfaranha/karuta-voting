import sys
sys.path.insert(0, sys.argv[1])
from math import log2
from estimator import LWE, SIS, ND, RC
q = 2**37 - 571
d, N = 128, 1024
def mlwe(k, s, q, d, Xs):
    p = LWE.Parameters(n=k * d, q=q, Xs=Xs, Xe=Xs, m=s * d)
    c = LWE.estimate.rough(p, quiet=True)
    return min(float(log2(v["rop"])) for v in c.values())
def msis(k, w, B, q, d):
    p = SIS.Parameters(n=k * d, q=q, length_bound=B, m=w * d, norm=2)
    return float(log2(SIS.lattice(p, red_cost_model=RC.ADPS16)["rop"]))
T = ND.Uniform(-1, 1)
print("hiding MLWE(15,33):", round(mlwe(15, 33, q, d, T), 1), " paper 139.6")
print("binding MSIS(11,146,2^33.08):", round(msis(11, 146, 2**33.08, q, d), 1), " paper 132.6")
print("BGV MLWE(2,3) CBD1:", round(mlwe(2, 3, q, N, ND.CenteredBinomial(1)), 1), " paper 151.9")
