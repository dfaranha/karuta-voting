# Shared by the MP-SPDZ baseline programs (baseline/*.mpc), which execute
# this file at compile time: the parameters and the building blocks of the
# trustees' decryption, written independently of src/mpc/.

from Compiler.types import sint, cint, regint, Array, MemValue
from Compiler.library import for_range, do_while, if_, if_e, else_, print_ln, public_input, runtime_error_if

N = 256
K = 8
P = 3
Q = 2199023254517           # 2^41 - 1035 (the 2026-10-28 draft)
QB = 41
UB = 40                     # bits of u in the pairs r' = 3 u + d
HALF = Q // 2
M3 = Q // 3                 # q = 3 m + Q % 3
LGK, LGC = 21, 36           # B'_K = 2^21, B'_C = 2^36
OMEGA = 37
M0 = 51
WD = 32                     # ciphertexts per Pi_TShort proof (W_D)
ROWS = K + WD               # message rows n_Y of the commitment to Y
BIND = 3                    # binding rows: A1 = [I_rho a], A2 = [0 I_(n_Y) A2']
T = BIND + ROWS             # elements of t
KA = M0 - BIND              # columns of a
KY = M0 - BIND - ROWS       # columns of A2' (kappa_Y)
INV3 = pow(3, Q - 2, Q)
NW = (2 * K + WD) * N         # coefficients of z = (s, eps, E^(0..WD-1))
NK = 2 * K * N                # the key block
PB = 64                       # proof line index stride per batch, above T, 2K + WD and M0: T, Z, R b * PB + i (PB in baseline_io.c too)

def read_poly():
    a = cint.Array(N)
    @for_range(N)
    def _(i):
        a[i] = public_input()
    return a

def rmul(c, s):
    """ public c times secret s in R_q = Z_q[X]/(X^N + 1) """
    ext = cint.Array(2 * N)
    ext.assign(-c.get_vector(), 0)
    ext.assign(c.get_vector(), N)
    acc = sint.Array(N)
    acc.assign_all(0)
    @for_range(N)
    def _(j):
        acc.assign(acc.get_vector() + ext.get_vector(N - j, N) * s[j].expand_to_vector(N))
    return acc

def tree_compare(abit, rbits, nb, size):
    """ [a < r] for public a (abit(j): cint vector, or 0/1) and shared bits
    rbits[j] (sint vectors of `size`), log depth """
    E = []
    G = []
    for j in range(nb - 1, -1, -1):       # MSB first
        aj = abit(j)
        r = rbits[j]
        E.append(r * (2 * aj - 1) + (1 - aj))
        G.append(r * (1 - aj))
    while len(E) > 1:
        nE, nG = [], []
        for i in range(0, len(E) - 1, 2):
            nE.append(E[i] * E[i + 1])
            nG.append(G[i] + E[i] * G[i + 1])
        if len(E) % 2:
            nE.append(E[-1])
            nG.append(G[-1])
        E, G = nE, nG
    return G[0], E[0]

def gen_pairs(rq, d0):
    """ N conversion pairs: r' = 3u + d < q, rq = r' - floor(q/2) """
    cnt = MemValue(regint(0))
    @do_while
    def _():
        C = N * 3 // 2 + 64
        # digits: two bits with b1 b2 = 0, by opening the product
        b1 = sint.get_random_bit(size=C)
        b2 = sint.get_random_bit(size=C)
        bad = (b1 * b2).reveal()
        u = [sint.get_random_bit(size=C) for j in range(UB)]
        i0 = 1 - b1 - b2
        g, e = tree_compare(lambda j: (M3 >> j) & 1, u, UB, C)
        # r' < q iff [u < m] + [u = m][d < q mod 3]
        #          = 1 - [m < u] - [m = u] + [u = m][d < q mod 3]
        dlow = i0 if Q % 3 == 1 else 1 - b2     # [d = 0] or [d < 2]
        acc = (1 - g - e + e * dlow).reveal()
        uval = sum(u[j] * (1 << j) for j in range(UB))
        rv = sint.Array(C)
        rv.assign(3 * uval + b1 + 2 * b2 - HALF)
        dv = sint.Array(C)
        dv.assign(b1 + 2 * b2)
        okv = cint.Array(C)
        okv.assign(acc * (1 - bad))
        @for_range(C)
        def _(k):
            @if_((regint(okv[k]) == 1) & (cnt < N))
            def _():
                rq[cnt] = rv[k]
                d0[cnt] = dv[k]
                cnt.iadd(1)
        return cnt < N

def modconv(xq, xp, bdec):
    """ x_p = x_q mod p, centred, by Pi*_ModConv """
    lim = regint(HALF) - bdec
    @do_while
    def _():
        rq = sint.Array(N)
        d0 = sint.Array(N)
        gen_pairs(rq, d0)
        y = cint.Array(N)
        y.assign((xq.get_vector() + rq.get_vector()).reveal())
        fine = MemValue(regint(1))
        @for_range(N)
        def _(i):
            v = y[i].to_regint(0)       # unsigned: [0, q)
            @if_(v > HALF)
            def _():
                v.update(v - Q)
            @if_((v > lim) | (v < -lim))
            def _():
                fine.write(0)
        @if_(fine.read())
        def _():
            dd = cint.Array(N)
            dd.assign(d0.get_vector().reveal())
            @for_range(N)
            def _(i):
                v = y[i].to_regint(0)       # unsigned: [0, q)
                @if_(v > HALF)
                def _():
                    v.update(v - Q)
                rp = dd[i].to_regint(0) - HALF
                t = (v - rp + 3 * (1 << 40)) % 3
                @if_e(t == 2)
                def _():
                    xp[i] = cint(Q - 1)
                @else_
                def _():
                    xp[i] = cint(t)
        return 1 - fine.read()

def uniform_pow2(lg, size):
    """ uniform on [-2^lg, 2^lg) from lg + 1 bits """
    acc = sint(0, size=size)
    for j in range(lg + 1):
        acc = acc + sint.get_random_bit(size=size) * (1 << j)
    return acc - (1 << lg)

def gen_masks(size, mbits, mval):
    """ masks uniform on [0, q) with their bits, by rejection """
    cnt = MemValue(regint(0))
    @do_while
    def _():
        C = size + 64
        bits = [sint.get_random_bit(size=C) for j in range(QB)]
        g, e = tree_compare(lambda j: ((Q - 1) >> j) & 1, bits, QB, C)
        ge = cint.Array(C)
        ge.assign(g.reveal())       # [q - 1 < r]: reject
        ba = [sint.Array(C) for j in range(QB)]
        for j in range(QB):
            ba[j].assign(bits[j])
        @for_range(C)
        def _(k):
            @if_((regint(ge[k]) == 0) & (cnt < size))
            def _():
                v = sint(0)
                for j in range(QB):
                    mbits[j][cnt] = ba[j][k]
                    v = v + ba[j][k] * (1 << j)
                mval[cnt] = v
                cnt.iadd(1)
        return cnt < size

def check_bound(z, S, lo, hi):
    """ AND_k [z_k + S_k in [lo_k, hi_k)], opened, with S, lo, hi public
    cint vectors; all 41 bits of the masks """
    size = z.length
    mbits = [sint.Array(size) for j in range(QB)]
    mval = sint.Array(size)
    gen_masks(size, mbits, mval)
    c = (z.get_vector() + S + mval.get_vector()).reveal()
    A = c - hi                      # mod q: the interval (A, B]
    B = c - lo
    rb = [mbits[j].get_vector() for j in range(QB)]
    # the public bits, from the unsigned values (MP-SPDZ's default
    # cint-to-regint conversion is signed, which broke this at first)
    Ar = A.to_regint(0)
    Br = B.to_regint(0)
    bitA = lambda j: cint((Ar >> j) - (Ar >> (j + 1)) * 2)
    bitB = lambda j: cint((Br >> j) - (Br >> (j + 1)) * 2)
    gA, _ = tree_compare(bitA, rb, QB, size)
    gB, _ = tree_compare(bitB, rb, QB, size)
    wrap = cint.Array(size)
    Aa = cint.Array(size)
    Ba = cint.Array(size)
    Aa.assign(A)
    Ba.assign(B)
    @for_range(size)
    def _(k):
        wrap[k] = cint(Aa[k].to_regint(0) > Ba[k].to_regint(0))
    ok = gA - gB + wrap.get_vector()
    s1 = (sint.get_random(size=size) * (1 - ok)).sum().reveal()
    s2 = (sint.get_random(size=size) * (1 - ok)).sum().reveal()
    return (s1 == 0) * (s2 == 0)

def tshort_bounds(bk, bc):
    """ x = z + B' + T in [2T, 2B'): the shift S and the bounds, per
    coefficient of z = (key block, quotient blocks of the batch) """
    S = cint.Array(NW)
    LO = cint.Array(NW)
    HI = cint.Array(NW)
    TK = regint(1 << LGK) - bk
    TC = regint(1 << LGC) - bc
    @for_range(NW)
    def _(i):
        @if_e(i < NK)
        def _():
            S[i] = cint(regint(1 << LGK) + TK)
            LO[i] = cint(2 * TK)
            HI[i] = cint(1 << (LGK + 1))
        @else_
        def _():
            S[i] = cint(regint(1 << LGC) + TC)
            LO[i] = cint(2 * TC)
            HI[i] = cint(1 << (LGC + 1))
    return S, LO, HI

def poly_at(flat, base):
    """ the N coefficients of flat[base : base + N] as a cint Array """
    a = cint.Array(N)
    a.assign(flat.get_vector(base, N))
    return a

def commit_y(y, r, pkA, c1s, ka, kA):
    """ Y = M y for a batch (c1s: the WD ciphertexts' c1, each a list of K
    polynomials), then t = Com(Y; r), opened: a list of T cint Arrays """
    Y = []
    for i in range(K):
        v = y[K + i].get_vector() * P
        for j in range(K):
            v = v + rmul(pkA[i][j], y[j]).get_vector()
        Y.append(v)
    for b in range(WD):
        v = y[2 * K + b].get_vector() * P
        for j in range(K):
            v = v + rmul(c1s[b][j], y[j]).get_vector()
        Y.append(v)
    t = [cint.Array(N) for i in range(T)]
    for j in range(BIND):
        v = r[j].get_vector()
        for kk in range(KA):
            v = v + rmul(ka[j][kk], r[BIND + kk]).get_vector()
        t[j].assign(v.reveal())
    for i in range(ROWS):
        v = r[BIND + i].get_vector() + Y[i]
        for kk in range(KY):
            v = v + rmul(kA[i][kk], r[BIND + ROWS + kk]).get_vector()
        t[BIND + i].assign(v.reveal())
    return t

def sample_yr():
    """ the masks: y (key blocks from LGK + 1 bits, quotient blocks from
    LGC + 1 bits) and ternary r """
    y = [sint.Array(N) for i in range(2 * K + WD)]
    for i in range(2 * K):
        y[i].assign(uniform_pow2(LGK, N))
    for b in range(WD):
        y[2 * K + b].assign(uniform_pow2(LGC, N))
    r = [sint.Array(N) for i in range(M0)]
    for i in range(M0):
        r[i].assign(sint.get_random_bit(size=N) - sint.get_random_bit(size=N))
    return y, r
