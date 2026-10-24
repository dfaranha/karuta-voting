import sys, re, subprocess, math, os
EST = sys.argv[1]
sys.path.insert(0, EST)
from estimator import LWE, SIS, ND, RC
P = os.path.dirname(os.path.abspath(sys.argv[0]))
N, d = 1024, 128
T = ND.Uniform(-1, 1)
cache = {}
def mlwe(k, s, q):
    key = ('L', k, s, q)
    if key not in cache:
        c = LWE.estimate.rough(LWE.Parameters(n=k * d, q=q, Xs=T, Xe=T, m=s * d), quiet=True)
        cache[key] = min(float(math.log2(v["rop"])) for v in c.values())
    return cache[key]
def msis(k, w, B, q):
    key = ('S', k, w, round(B, 3), q)
    if key not in cache:
        cache[key] = float(math.log2(SIS.lattice(SIS.Parameters(n=k * d, q=q, length_bound=B, m=w * d, norm=2), red_cost_model=RC.ADPS16)["rop"]))
    return cache[key]
def codegen(W, qb, kl, ks):
    src = f'''name = "sw"
W = {W}
N = {N}
d = {d}
log2q = {qb}
{"q_fixed = 2^37 - 571" if qb == 37 else ""}
Be = sqrt(N * 5)
nbin = W * N / d
n = [5 * N / d] * W
B = [Be] * W
m1 = nbin + sum(n)
alpha = sqrt(W * (Be^2 + N))
l = W * N / d
kmlwe_fixed = {kl}
kmsis_fixed = {ks}
'''
    f = f"{P}/E_W{W}_q{qb}.sage"; open(f, "w").write(src)
    out = subprocess.run(["sage", "lnp-tbox-codegen.sage", f], capture_output=True, text=True, timeout=3000).stdout
    m = re.search(r"MLWE\((\d+),(\d+),", out); s = re.search(r"MSIS\((\d+),(\d+),2\^\(([0-9.]+)\)\)", out)
    g = lambda pat: (re.search(pat, out) or [None, None])[1]
    return dict(kl=int(m[1]), samples=int(m[2]), ks=int(s[1]), width=int(s[2]), logB=float(s[3]),
                q=int(g(r"modulus q = (\d+)")), kib=float(g(r"// ~ ([0-9.]+) KiB")), m2=int(g(r"s2: m2 = (\d+)")),
                rate=float(g(r"// total = ([0-9.]+)")), D=int(g(r"// D = (\d+)")))
for W, qb, kl, ks in [(1,37,12,9),(2,37,12,9),(2,38,12,9),(2,40,13,9),(4,38,12,10),(4,40,13,9),(8,40,13,10),(8,42,14,9),(16,41,13,10),(16,42,14,10)]:
    for it in range(8):
        r = codegen(W, qb, kl, ks)
        h = mlwe(r['kl'], r['samples'], r['q']); b = msis(r['ks'], r['width'], 2 ** r['logB'], r['q'])
        if h >= 128 and b >= 128:
            break
        if h < 128: kl = r['kl'] + 1
        if b < 128: ks = r['ks'] + 1
    r.update(W=W, qb=qb, hiding=round(h, 1), binding=round(b, 1))
    print(r, flush=True)
