import sys, math
sys.path.insert(0, sys.argv[1])
from estimator import LWE, ND
for qb in [37, 38, 40, 41, 42]:
    q = 2**37 - 571 if qb == 37 else 2**qb
    c = LWE.estimate.rough(LWE.Parameters(n=2048, q=q, Xs=ND.CenteredBinomial(1), Xe=ND.CenteredBinomial(1), m=3072), quiet=True)
    print(qb, round(min(float(math.log2(v["rop"])) for v in c.values()), 1), flush=True)
