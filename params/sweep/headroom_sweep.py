import math, subprocess, re, sys, os
N, d = 1024, 128
Be2 = 5 * N
P = os.path.dirname(os.path.abspath(sys.argv[0]))
def round_stdev(x):
    l = math.log2(x / 1.55); lo = 1.55 * 2 ** math.floor(l); hi = 1.55 * 2 ** math.ceil(l)
    return lo if x - lo <= hi - x else hi
def headroom(W, qbits_exact):
    alpha = math.sqrt(W * (Be2 + N + d))
    s3 = round_stdev(5 * math.sqrt(337) * alpha)
    barp = 2 * math.sqrt(256 / 26) * 1.64 * s3
    nex = W * (6 * N // d + 1)
    return qbits_exact - math.log2(41 * nex * d * barp)
rows = []
for W in [1, 2, 4, 8, 16]:
    for qb in [37, 38, 39, 40, 41, 42]:
        # LaZer picks a prime just above 2^qb; the paper's 37-bit q is just below 2^37
        hr = headroom(W, qb if qb != 37 else math.log2(2**37 - 571))
        rec = dict(W=W, qb=qb, hr=hr)
        if hr >= 0:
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
'''
            f = f"{P}/W{W}_q{qb}.sage"; open(f, "w").write(src)
            out = subprocess.run(["sage", "lnp-tbox-codegen.sage", f], capture_output=True, text=True, timeout=3000).stdout
            g = lambda pat: (re.search(pat, out) or [None, None])[1]
            rec.update(kib=g(r"// ~ ([0-9.]+) KiB"), m2=g(r"s2: m2 = (\d+)"), rate=g(r"// total = ([0-9.]+)"),
                       q=g(r"modulus q = (\d+)"), mlwe=g(r"MLWE dimension: (\d+)"), msis=g(r"MSIS dimension: (\d+)"))
        rows.append(rec); print(rec, flush=True)
