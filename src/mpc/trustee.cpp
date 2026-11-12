/**
 * @file
 *
 * The trustees' MPC (Section 6), modulo q: XI2 parties, threshold t = 1, on
 * one of two backends (mpc.hpp): by default a robust Shamir protocol with
 * guaranteed output delivery (robust.hpp), or with KARUTA_MPC=abort MP-SPDZ's
 * malicious honest-majority Shamir protocol (security with abort). Both use
 * MP-SPDZ as a library, for networking over TLS and the field arithmetic.
 *
 * Shamir shares are field elements, so every step that is linear in the shared
 * values is computed locally on each party's shares with the ring code of
 * src/ring.c: a share vector of N coefficients is read as an element of R_q,
 * and public polynomials multiply it there.
 *
 * Stage a: distributed key generation. [s] and [eps] are CBD_1, each
 * coefficient b1 - b2 for shared random bits; b = A[s] + p[eps] is computed
 * locally and opened.
 *
 * Stage b: conversion pairs r' = 3 u + d (cf. Appendix E) and Pi*_ModConv
 * (Figure 5), decrypting the mixed ciphertexts (or, without a directory,
 * test ballots re-encrypted XI1 times), and Pi_TShort for every batch of W_D
 * plaintexts. Decrypting assumes well-formed ciphertexts, with noise below
 * B_Dec: the ballot and shuffle proofs must be verified first (e2e verify).
 *
 * Usage: trustee <party> [nparties = XI2] [port base = 14000] [ciphertexts = 4]
 * [mode [dir]], mode one of test (the default), selftest, keygen (write
 * <dir>/pk-P<party>.bin, the key as this trustee saw it opened, and
 * <dir>/share-P<party>.bin) and decrypt (decrypt
 * <dir>/mixed.bin with proofs, write <dir>/tally-P<party>.bin and the proofs
 * <dir>/dproofs-P<party>.bin, or no tally if a proof fails). Environment:
 * KARUTA_MPC=abort, KARUTA_BATCH (preprocessing batch
 * size), KARUTA_SETUP_TIMEOUT (robust backend: seconds to wait for all peers
 * at connection setup, default 60), KARUTA_PREP_AHEAD=k (robust backend: generate the preprocessing for
 * k ciphertexts at a time, rounded up to whole batches of W_D, before
 * decrypting them, so that decryption is purely online), KARUTA_PAIRS=k
 * (conversion pairs made k ciphertexts at a time, default 256, rounded up to
 * whole batches, just before those ciphertexts: with the ciphertexts read
 * and the plaintexts written one at a time, a trustee's memory does not
 * grow with their number), KARUTA_TIMEOUT (robust backend: seconds per round before a peer counts
 * as silent, default 60), KARUTA_CHEAT=<party>:<mode> (robust backend, for
 * tests: that party deviates; modes open, deal1, deal2, vss, vss2, mul,
 * fastmul, fastonly, bcast, prss, long (oversized messages), silent@<round>
 * or crash@<round>, which stop it at that round, and absent, for which
 * scripts/run-trustees.sh does not start it at all), KARUTA_COLLUDE=1 (all
 * trustees try to prove a plaintext outside R_p, which must be rejected).
 */

/* Our headers, and FLINT through them, first: a macro in MP-SPDZ's headers
 * breaks FLINT's nmod_poly.h otherwise. */
#include <cerrno>
#include "../params.h"
#include "../ring.h"
#include "../bgv.h"
#include "../fastrandombytes.h"
#include "../tshort.h"
#include "../io.h"
#include <flint/nmod.h>

#include "mpc.hpp"
#include "robust.hpp"
#include "gsz.hpp"

#include <sodium.h>
#include <csignal>
#include <unistd.h>
#include <chrono>
#include <iostream>
#include <vector>
#include <map>
#include <unordered_map>
#include <tuple>

using Clock = std::chrono::steady_clock;
static double ms_since(Clock::time_point t0) {
	return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
}

/* Party i's share values of v[off .. off + N - 1], as an element of R_q. */
static void shares_to_poly(nmod_poly_t p, const std::vector<SShare>& v,
		size_t off) {
	nmod_poly_zero(p);
	for (slong i = 0; i < RING_N; i++) {
		nmod_poly_set_coeff_ui(p, i, field_to_u64(v[off + i]));
	}
}

static void poly_to_shares(std::vector<SShare>& v, size_t off,
		const nmod_poly_t p) {
	for (slong i = 0; i < RING_N; i++) {
		v[off + i] = SShare(u64_to_field(nmod_poly_get_coeff_ui(p, i)));
	}
}

static int64_t centre_u64(uint64_t x) {
	return ring_centre(x);
}

/*----------------------------------------------------------------------------*/
/* Conversion pairs (Appendix E)                                              */
/*----------------------------------------------------------------------------*/

/* One shared digit as its one-hot indicators [d = 0], [d = 1], [d = 2]. */
struct Digit {
	SShare i0, i1, i2;
};

/* n uniform shared digits: two shared bits with b1 b2 = 0, checked by
 * opening the product and redrawing the pairs where it is 1 (probability
 * 1/4); d = b1 + 2 b2 is then uniform on {0, 1, 2}. */
static void gen_digits(MPC& mpc, size_t n,
		std::vector<Digit>& out) {
	std::vector<SShare> prod;
	std::vector<size_t> todo(n);
	std::vector<uint64_t> opened;

	out.resize(n);
	for (size_t i = 0; i < n; i++) todo[i] = i;
	while (!todo.empty()) {
		/* 3/2 candidates per missing digit, so that almost all are done in
		 * one pass: each pass costs fixed rounds */
		const size_t nc = todo.size() + todo.size() / 2 + 8;
		std::vector<SShare> x(nc), y(nc);
		for (size_t k = 0; k < nc; k++) {
			x[k] = mpc.bit();
			y[k] = mpc.bit();
		}
		/* in a fast region; if its check fails, once more with Beaver triples
		 * (robust), or as a region until it passes (gsz) */
		for (int pass = 0;; pass++) {
			const bool fast = pass == 0 || mpc.rerun_regions();
			if (fast) mpc.fast_begin();
			mpc.mul(x, y, prod);
			if (!fast || mpc.fast_end()) break;
		}
		mpc.open(prod, 0, prod.size(), opened);
		size_t next = 0;
		for (size_t k = 0; k < nc && next < todo.size(); k++) {
			if (opened[k] != 0) continue;
			Digit& d = out[todo[next++]];
			d.i1 = x[k];
			d.i2 = y[k];
			d.i0 = cst(1) - x[k] - y[k];
		}
		todo.erase(todo.begin(), todo.begin() + next);
	}
}

/*----------------------------------------------------------------------------*/
/* Comparisons with a public value, in log depth                              */
/*----------------------------------------------------------------------------*/

/* For comparisons k = 0 .. a.size() - 1 of a public a[k] < 2^nbits with
 * shared bits bit(src[k], j), j < nbits: gt[k] = [a[k] < r] and, if eq is
 * given, (*eq)[k] = [a[k] = r].
 *
 * Bit j gives the pair (E_j, G_j) = ([a_j = r_j], [a_j < r_j]): (1 - r_j, r_j)
 * for a_j = 0 and (r_j, 0) for a_j = 1, both linear. Adjacent segments, high
 * h and low l, combine as (E, G) = (E_h E_l, G_h + E_h G_l), so a balanced
 * tree over the bits takes ceil(log2 nbits) rounds (6 for 41 bits), all
 * comparisons together. Products with a G known to be 0 are skipped, E is
 * computed only where a parent needs it, and a node is computed once for
 * all comparisons on the same source with the same public bits in its
 * segment (as for the two bounds of CheckBound on one mask).
 *
 * With width, comparison k uses only the low width[k] bits of a[k] and of r:
 * the bits above are public leaves (E, G) = (1, 0), and combining with
 * them takes no product. */
template<class Bit>
static void cmp_tree(MPC& mpc, const std::vector<uint64_t>& a,
		const std::vector<size_t>& src, int nbits, Bit bit,
		std::vector<SShare>& gt, std::vector<SShare> *eq,
		const std::vector<int> *width = nullptr,
		const std::vector<char> *want_eq = nullptr) {
	const size_t n = a.size();
	/* the tree shape: segments [lo, hi] of bits, MSB first, per level */
	std::vector<std::vector<std::pair<int, int>>> seg(1);
	for (int j = nbits - 1; j >= 0; j--) seg[0].push_back({ j, j });
	while (seg.back().size() > 1) {
		const auto& c = seg.back();
		std::vector<std::pair<int, int>> up;
		for (size_t i = 0; i + 1 < c.size(); i += 2) up.push_back({ c[i + 1].first, c[i].second });
		if (c.size() & 1) up.push_back(c.back());
		seg.push_back(up);
	}
	const int L = seg.size();
	/* need_e[root E wanted][l][i]: E of segment i at level l is used */
	std::vector<std::vector<char>> need_e_by[2];
	for (int root = 0; root < 2; root++) {
		auto& need_e = need_e_by[root];
		need_e.resize(L);
		need_e[L - 1].assign(1, root);
		for (int l = L - 1; l > 0; l--) {
			need_e[l - 1].assign(seg[l - 1].size(), 0);
			for (size_t i = 0; i < seg[l].size(); i++) {
				const size_t h = 2 * i, lo = 2 * i + 1;
				if (lo < seg[l - 1].size()) {
					need_e[l - 1][h] = 1;	/* E_h G_l, and E_h E_l if needed */
					need_e[l - 1][lo] = need_e[l][i];
				} else {
					need_e[l - 1][h] = need_e[l][i];	/* carried up */
				}
			}
		}
	}
	auto wants = [&](size_t k) -> int {
		return eq != nullptr && (!want_eq || (*want_eq)[k]);
	};
	struct Node {
		SShare E, G;
		bool gzero, eone;	/* G = 0, E = 1, publicly */
	};
	std::vector<Node> pool;
	pool.reserve(n * seg[0].size() * 2);
	auto segbits = [](uint64_t v, std::pair<int, int> s) {
		return (v >> s.first) & ((((uint64_t) 1) << (s.second - s.first + 1)) - 1);
	};
	/* Sharing is only between comparisons on the same source: prev[k] lists
	 * the earlier ones (a handful), checked directly; maps (std::map, then
	 * a hash map) dominated the profile. */
	std::vector<std::vector<size_t>> prev(n);
	{
		std::vector<size_t> ord(n);
		for (size_t k = 0; k < n; k++) ord[k] = k;
		std::sort(ord.begin(), ord.end(), [&](size_t x, size_t y) {
			return src[x] != src[y] ? src[x] < src[y] : x < y;
		});
		for (size_t u = 1; u < n; u++) {
			for (size_t v = u; v-- > 0 && src[ord[v]] == src[ord[u]];) {
				prev[ord[u]].push_back(ord[v]);
			}
		}
	}
	auto wid = [&](size_t k) { return width ? (*width)[k] : nbits; };
	/* id: per comparison and segment, its node (flat, n x segments) */
	size_t S = seg[0].size();
	std::vector<int> id(n * S);
	/* leaves: free */
	for (size_t k = 0; k < n; k++) {
		for (size_t i = 0; i < S; i++) {
			const int j = seg[0][i].first;
			const bool pad = j >= wid(k);
			const int aj = pad ? 2 : (a[k] >> j) & 1;
			int found = -1;
			for (size_t p : prev[k]) {
				const int ap = j >= wid(p) ? 2 : (a[p] >> j) & 1;
				if (ap == aj) { found = id[p * S + i]; break; }
			}
			if (found >= 0) {
				id[k * S + i] = found;
				continue;
			}
			Node nd;
			if (pad) {
				nd.E = cst(1);
				nd.G = cst(0);
				nd.gzero = nd.eone = true;
			} else {
				const SShare r = bit(src[k], j);
				nd.E = aj ? r : SShare(fsub(u64_to_field(1), r));
				nd.G = aj ? cst(0) : r;
				nd.gzero = aj;
				nd.eone = false;
			}
			pool.push_back(nd);
			id[k * S + i] = pool.size() - 1;
		}
	}
	/* one round per level */
	for (int l = 1; l < L; l++) {
		struct Job { int h, lo, out; bool want_e, want_g; };
		std::vector<Job> jobs;
		std::vector<SShare> x, y, z;
		const size_t S2 = seg[l].size();
		std::vector<int> nid(n * S2);
		for (size_t k = 0; k < n; k++) {
			for (size_t i = 0; i < S2; i++) {
				const size_t h = 2 * i, lo = 2 * i + 1;
				if (lo >= S) {
					nid[k * S2 + i] = id[k * S + h];
					continue;
				}
				const auto& need_e = need_e_by[wants(k)];
				const uint64_t bits_k = segbits(a[k], seg[l][i]);
				int found = -1;
				for (size_t p : prev[k]) {
					if (wid(p) == wid(k) && wants(p) == wants(k)
							&& segbits(a[p], seg[l][i]) == bits_k) {
						found = nid[p * S2 + i];
						break;
					}
				}
				if (found >= 0) {
					nid[k * S2 + i] = found;
					continue;
				}
				const int hi_id = id[k * S + h], lo_id = id[k * S + lo];
				const Node& H = pool[hi_id];
				const Node& Lo = pool[lo_id];
				/* products only where neither factor is public */
				Job jb { hi_id, lo_id, (int) pool.size(),
						need_e[l][i] && !H.eone && !Lo.eone, !Lo.gzero && !H.eone };
				Node nd;
				nd.gzero = H.gzero && Lo.gzero;
				nd.eone = H.eone && Lo.eone;
				if (need_e[l][i] && !jb.want_e) nd.E = H.eone ? Lo.E : H.E;
				pool.push_back(nd);
				nid[k * S2 + i] = jb.out;
				if (jb.want_e) { x.push_back(pool[jb.h].E); y.push_back(pool[jb.lo].E); }
				if (jb.want_g) { x.push_back(pool[jb.h].E); y.push_back(pool[jb.lo].G); }
				jobs.push_back(jb);
			}
		}
		mpc.mul(x, y, z);
		size_t zi = 0;
		for (const Job& jb : jobs) {
			Node& nd = pool[jb.out];
			if (jb.want_e) nd.E = z[zi++];
			nd.G = pool[jb.h].G;
			if (jb.want_g) nd.G = SShare(fadd(nd.G, z[zi++]));
			/* E_h = 1 publicly: G = G_h + G_l, no product */
			else if (pool[jb.h].eone && !pool[jb.lo].gzero) nd.G = SShare(fadd(nd.G, pool[jb.lo].G));
		}
		id.swap(nid);
		S = S2;
	}
	gt.resize(n);
	if (eq) eq->resize(n);
	for (size_t k = 0; k < n; k++) {
		gt[k] = pool[id[k * S]].G;
		if (eq) (*eq)[k] = pool[id[k * S]].E;
	}
}

/* The same comparison, gt[k] = [a[k] < r] on the low width[k] bits, by a
 * borrow chain from the low bit up: b_0 = 0, and
 * b_(j+1) = r_j + b_j - r_j b_j if a_j = 0, r_j b_j if a_j = 1,
 * so gt = b_width. One product per bit (half the tree's), but one round per
 * bit. For measuring the trade-off (KARUTA_CMP=ripple in CheckBound). */
template<class Bit>
static void cmp_ripple(MPC& mpc, const std::vector<uint64_t>& a,
		const std::vector<size_t>& src, Bit bit, std::vector<SShare>& gt,
		const std::vector<int>& width) {
	const size_t n = a.size();
	int wmax = 0;
	for (int w : width) wmax = std::max(wmax, w);
	std::vector<SShare> b(n, cst(0));
	std::vector<char> bzero(n, 1);	/* b is publicly 0 */
	for (int j = 0; j < wmax; j++) {
		std::vector<SShare> x, y, z;
		std::vector<size_t> who;
		for (size_t k = 0; k < n; k++) {
			if (j >= width[k] || bzero[k]) continue;
			x.push_back(bit(src[k], j));
			y.push_back(b[k]);
			who.push_back(k);
		}
		mpc.mul(x, y, z);
		std::vector<SShare> prod(n, cst(0));
		for (size_t i = 0; i < who.size(); i++) prod[who[i]] = z[i];
		for (size_t k = 0; k < n; k++) {
			if (j >= width[k]) continue;
			const SShare r = bit(src[k], j);
			if ((a[k] >> j) & 1) {
				b[k] = bzero[k] ? cst(0) : prod[k];
			} else {
				b[k] = bzero[k] ? r : SShare(r + b[k] - prod[k]);
				bzero[k] = 0;
			}
		}
	}
	gt = b;
}

/* [r < q] for n shared base-3 numbers r = sum_j 3^j d_j given by their
 * one-hot digits dg[j * n + k], against the public q (Appendix E, (13)).
 * Digit j gives the linear pair (E_j, L_j) = ([d_j = q_j], [d_j < q_j]);
 * adjacent segments, high h and low l, combine as
 * (E, L) = (E_h E_l, L_h + E_h L_l), in a balanced tree over the digits
 * (ceil(log2 np) rounds, all comparisons together). As in cmp_tree, E_h L_l
 * is skipped where L_l is publicly 0 (a zero digit of q: nothing is below
 * it), and E_h E_l is computed only where a parent uses that E. */
static void lt_q_base3(MPC& mpc, const std::vector<Digit>& dg, size_t n,
		const std::vector<int>& qd, std::vector<SShare>& lt) {
	const int np = qd.size();
	/* the tree shape: segment ids per level, most significant digit first;
	 * a pair (h, l) combines, an odd last segment is carried up */
	std::vector<std::vector<int>> lev(1);
	for (int j = 0; j < np; j++) lev[0].push_back(j);
	while (lev.back().size() > 1) {
		std::vector<int> up;
		for (size_t i = 0; i < lev.back().size(); i += 2) up.push_back((int) up.size());
		lev.push_back(up);
	}
	const int Lv = lev.size();
	/* need[l][i]: the E of segment i at level l is used by its parent */
	std::vector<std::vector<char>> need(Lv);
	need[Lv - 1].assign(1, 0);	/* the root's E is never needed */
	/* lzero[l][i]: the L of segment i at level l is publicly 0 */
	std::vector<std::vector<char>> lzero(Lv);
	for (int j = np - 1; j >= 0; j--) lzero[0].push_back(qd[j] == 0);
	for (int l = 1; l < Lv; l++) {
		const auto& c = lzero[l - 1];
		for (size_t i = 0; i < c.size(); i += 2) {
			lzero[l].push_back(i + 1 < c.size() ? (char) (c[i] && c[i + 1]) : c[i]);
		}
	}
	for (int l = Lv - 1; l > 0; l--) {
		need[l - 1].assign(lzero[l - 1].size(), 0);
		for (size_t i = 0; i < need[l].size(); i++) {
			const size_t h = 2 * i, lo = 2 * i + 1;
			if (lo < need[l - 1].size()) {
				/* E_h for E_h L_l, unless L_l is 0, and for E_h E_l */
				need[l - 1][h] = !lzero[l - 1][lo] || need[l][i];
				need[l - 1][lo] = need[l][i];
			} else {
				need[l - 1][h] = need[l][i];	/* carried up */
			}
		}
	}
	/* the leaves */
	std::vector<std::vector<SShare>> E, L;
	for (int j = np - 1; j >= 0; j--) {
		std::vector<SShare> e(n), lv(n);
		for (size_t k = 0; k < n; k++) {
			const Digit& d = dg[(size_t) j * n + k];
			switch (qd[j]) {
			case 0: e[k] = d.i0; lv[k] = cst(0); break;
			case 1: e[k] = d.i1; lv[k] = d.i0; break;
			default: e[k] = d.i2; lv[k] = d.i0 + d.i1; break;
			}
		}
		E.push_back(e);
		L.push_back(lv);
	}
	for (int l = 1; l < Lv; l++) {
		const size_t pairs = E.size() / 2;
		std::vector<SShare> x, y, z;
		/* products in one round: E_h L_l where L_l may be non-zero, then
		 * E_h E_l where the parent needs E */
		for (size_t i = 0; i < pairs; i++) {
			if (!lzero[l - 1][2 * i + 1]) {
				x.insert(x.end(), E[2 * i].begin(), E[2 * i].end());
				y.insert(y.end(), L[2 * i + 1].begin(), L[2 * i + 1].end());
			}
			if (need[l][i]) {
				x.insert(x.end(), E[2 * i].begin(), E[2 * i].end());
				y.insert(y.end(), E[2 * i + 1].begin(), E[2 * i + 1].end());
			}
		}
		if (!x.empty()) mpc.mul(x, y, z);
		std::vector<std::vector<SShare>> E2, L2;
		size_t off = 0;
		for (size_t i = 0; i < pairs; i++) {
			std::vector<SShare> lv(L[2 * i]), e;
			if (!lzero[l - 1][2 * i + 1]) {
				for (size_t k = 0; k < n; k++) lv[k] = lv[k] + z[off + k];
				off += n;
			}
			if (need[l][i]) {
				e.assign(z.begin() + off, z.begin() + off + n);
				off += n;
			}
			E2.push_back(e);
			L2.push_back(lv);
		}
		if (E.size() & 1) {
			E2.push_back(E.back());
			L2.push_back(L.back());
		}
		E.swap(E2);
		L.swap(L2);
	}
	lt = L[0];
}

/* `count` conversion pairs ([r_q], [d_0]) as in Appendix E: r' =
 * sum_(j < np) 3^j d_j from np = ceil(log_3 q) shared base-3 digits (26 for
 * q = 2^41 - 1035), kept iff r' < q (acceptance q / 3^np = 0.865), decided by
 * the comparison above. Then r_q = r' - floor(q/2) is uniform on the centred
 * representatives, and r_q mod p is (d_0 - floor(q/2)) mod p, so only [d_0]
 * is kept besides [r_q]. */
static void gen_pairs(MPC& mpc, size_t count,
		std::vector<SShare>& rq, std::vector<SShare>& d0, size_t& proposed) {
	std::vector<int> qd;	/* q's base-3 digits, least significant first */
	for (uint64_t t = RING_Q; t; t /= 3) qd.push_back((int) (t % 3));
	const int np = qd.size();
	uint64_t p3 = 1;
	for (int j = 0; j < np; j++) p3 *= 3;
	rq.clear();
	d0.clear();
	proposed = 0;
	while (rq.size() < count) {
		/* expected acceptance q / 3^np, with some slack */
		const size_t missing = count - rq.size();
		const size_t B = (size_t) ((double) missing * (double) p3 / (double) RING_Q * 1.02) + 16;
		proposed += B;
		std::vector<Digit> dg;
		gen_digits(mpc, (size_t) np * B, dg);
		std::vector<SShare> lt;
		/* the comparison in a fast region, recomputed with Beaver triples if
		 * its check fails */
		for (int pass = 0;; pass++) {
			const bool fast = pass == 0 || mpc.rerun_regions();
			if (fast) mpc.fast_begin();
			lt_q_base3(mpc, dg, B, qd, lt);
			if (!fast || mpc.fast_end()) break;
		}
		std::vector<uint64_t> ok;
		mpc.open(lt, 0, B, ok);
		for (size_t k = 0; k < B && rq.size() < count; k++) {
			if (ok[k] != 1) continue;
			SShare r = cst(0);
			uint64_t w = 1;
			for (int j = 0; j < np; j++, w *= 3) {
				const Digit& d = dg[(size_t) j * B + k];
				r = r + (d.i1 + d.i2 + d.i2) * u64_to_field(w);
			}
			const Digit& dlow = dg[k];
			rq.push_back(r - cst(RING_Q / 2));
			d0.push_back(dlow.i1 + dlow.i2 + dlow.i2);
		}
	}
}

/*----------------------------------------------------------------------------*/
/* Pi*_ModConv (Figure 5)                                                     */
/*----------------------------------------------------------------------------*/

/* Reveal x_p = x_q mod p for the shared x_q of nct ciphertexts (N
 * coefficients each, the j-th at xq[j N ..], ||x_q||oo <= B_Dec), consuming
 * conversion pairs from (rq, d0) at *pos and writing xp[j]. Each step's
 * openings are merged across the ciphertexts: two rounds for a batch
 * instead of two per ciphertext, which is what counts under latency. Each
 * ciphertext still consumes its own pairs, in order, and retries alone with
 * fresh ones. Returns the number of attempts. */
static int modconv_batch(MPC& mpc, const std::vector<SShare>& xq, int nct,
		std::vector<SShare>& rq, std::vector<SShare>& d0, size_t& pos,
		uint64_t bdec, nmod_poly_struct *xp) {
	const int64_t lim = (int64_t) (RING_Q / 2) - (int64_t) bdec;
	const int64_t half = (int64_t) (RING_Q / 2);
	std::vector<int> todo(nct);
	for (int j = 0; j < nct; j++) todo[j] = j;
	int attempts = 0;
	while (!todo.empty()) {
		const size_t nt = todo.size();
		attempts += (int) nt;
		if (pos + nt * RING_N > rq.size()) {
			/* the spare set was used up by retries: make more (dropping the
			 * consumed ones), rather than fail */
			std::vector<SShare> more_rq, more_d0;
			size_t proposed;
			gen_pairs(mpc, std::max<size_t>(4, nt) * RING_N, more_rq, more_d0, proposed);
			rq.erase(rq.begin(), rq.begin() + pos);
			d0.erase(d0.begin(), d0.begin() + pos);
			pos = 0;
			rq.insert(rq.end(), more_rq.begin(), more_rq.end());
			d0.insert(d0.end(), more_d0.begin(), more_d0.end());
		}
		std::vector<SShare> y(nt * RING_N);
		for (size_t i = 0; i < nt; i++) {
			for (slong c = 0; c < RING_N; c++) {
				y[i * RING_N + c] = xq[(size_t) todo[i] * RING_N + c] + rq[pos + i * RING_N + c];
			}
		}
		std::vector<uint64_t> yo;
		mpc.open(y, 0, nt * RING_N, yo);
		/* the ciphertexts whose y is in range open their d_0 */
		std::vector<size_t> fine;
		for (size_t i = 0; i < nt; i++) {
			int f = 1;
			for (slong c = 0; c < RING_N && f; c++) {
				int64_t v = centre_u64(yo[i * RING_N + c]);
				f = (v <= lim && v >= -lim);
			}
			if (f) fine.push_back(i);
		}
		std::vector<SShare> dsel(fine.size() * RING_N);
		for (size_t f = 0; f < fine.size(); f++) {
			for (slong c = 0; c < RING_N; c++) {
				dsel[f * RING_N + c] = d0[pos + fine[f] * RING_N + c];
			}
		}
		std::vector<uint64_t> d0o;
		mpc.open(dsel, 0, dsel.size(), d0o);
		std::vector<int> retry;
		size_t f = 0;
		for (size_t i = 0; i < nt; i++) {
			if (f < fine.size() && fine[f] == i) {
				int64_t v[RING_N];
				for (slong c = 0; c < RING_N; c++) {
					int64_t rp = ((int64_t) d0o[f * RING_N + c] - half) % BGV_P;
					int64_t x = (centre_u64(yo[i * RING_N + c]) - rp) % BGV_P;
					if (x > BGV_P / 2) x -= BGV_P;
					if (x < -(BGV_P / 2)) x += BGV_P;
					v[c] = x;
				}
				ring_set_signed(&xp[todo[i]], v);
				f++;
			} else {
				retry.push_back(todo[i]);	/* its pairs are discarded */
			}
		}
		pos += nt * RING_N;
		todo.swap(retry);
	}
	return attempts;
}

/*----------------------------------------------------------------------------*/
/* Exact comparisons (CheckBound, Section 6.2)                                */
/*----------------------------------------------------------------------------*/

#define QBITS 	Q_BITS

/* Masks r uniform on [0, q) with shared bits, bit-major: bits[i][k] is bit i
 * of mask k. */
struct Masks {
	std::vector<std::vector<SShare>> bits;
	std::vector<SShare> value;
	size_t size() const { return value.size(); }
};

/* opened[k] = 0 iff candidate mask k has r >= q (or, with probability 1/q,
 * by chance), from its shared bits. */
static void mask_reject(MPC& mpc, const Masks& cand, size_t B,
		std::vector<uint64_t>& opened) {
	/* r >= q iff the bits of q - 1 above LOWK (all ones) are all set in r
	 * and r's low LOWK bits exceed those of q - 1. With L = sum of
	 * (1 - r_i) over the high bits (linear, 0 iff all set) and
	 * G = [(q - 1)_low < r_low] (a LOWK-bit comparison),
	 * Y = L + 1 - G is a small non-negative integer, 0 iff r >= q. Open
	 * rho Y for a shared random rho: 0 rejects; otherwise it is uniform,
	 * so an accepted mask reveals nothing more. A false rejection
	 * (rho = 0, probability 1/q) does not depend on r. About 13 products
	 * per mask instead of 46 for a full comparison. */
	static int LOWK = -1;
	if (LOWK < 0) {
		for (LOWK = 0; LOWK < QBITS; LOWK++) {
			if (((RING_Q - 1) >> LOWK) == ((uint64_t) 1 << (QBITS - LOWK)) - 1) break;
		}
	}
	const uint64_t qlow = (RING_Q - 1) & (((uint64_t) 1 << LOWK) - 1);
	std::vector<uint64_t> a(B, qlow);
	std::vector<size_t> idx(B);
	for (size_t k = 0; k < B; k++) idx[k] = k;
	std::vector<SShare> G, rho(B), Y(B), s;
	for (size_t k = 0; k < B; k++) rho[k] = mpc.shared_random();
	auto bitf = [&](size_t k, int j) -> SShare { return cand.bits[j][k]; };
	for (int pass = 0;; pass++) {
		const bool fast = pass == 0 || mpc.rerun_regions();
		if (fast) mpc.fast_begin();
		if (LOWK > 0) cmp_tree(mpc, a, idx, LOWK, bitf, G, nullptr);
		else G.assign(B, cst(0));
		for (size_t k = 0; k < B; k++) {
			SShare L = cst(0);
			for (int i = LOWK; i < QBITS; i++) L = L + (cst(1) - cand.bits[i][k]);
			Y[k] = L + cst(1) - G[k];
		}
		mpc.mul(rho, Y, s);
		if (!fast || mpc.fast_end()) break;
	}
	mpc.open(s, 0, B, opened);
}

/* `count` masks, each kept only if r < q (rejected with probability
 * 1035 / 2^41). */
static void gen_masks(MPC& mpc, size_t count,
		Masks& m) {
	m.bits.assign(QBITS, {});
	m.value.clear();
	while (m.size() < count) {
		size_t B = count - m.size() + 8;
		Masks cand;
		cand.bits.assign(QBITS, std::vector<SShare>(B));
		cand.value.assign(B, cst(0));
		for (int i = 0; i < QBITS; i++) {
			for (size_t k = 0; k < B; k++) {
				cand.bits[i][k] = mpc.bit();
				cand.value[k] = cand.value[k]
						+ cand.bits[i][k] * u64_to_field((uint64_t) 1 << i);
			}
		}
		std::vector<uint64_t> opened;
		mask_reject(mpc, cand, B, opened);
		for (size_t k = 0; k < B && m.size() < count; k++) {
			if (opened[k] == 0) continue;	/* r >= q (or rho = 0) */
			for (int i = 0; i < QBITS; i++) {
				m.bits[i].push_back(cand.bits[i][k]);
			}
			m.value.push_back(cand.value[k]);
		}
	}
}

/* At least `need` unused masks in m from *pos on: drop the used ones and
 * generate the shortfall. */
static void masks_topup(MPC& mpc, Masks& m, size_t& pos, size_t need) {
	if (m.bits.empty()) m.bits.assign(QBITS, {});
	if (m.size() - pos >= need) return;
	for (auto& b : m.bits) b.erase(b.begin(), b.begin() + pos);
	m.value.erase(m.value.begin(), m.value.begin() + pos);
	pos = 0;
	Masks extra;
	gen_masks(mpc, need - m.size(), extra);
	for (int i = 0; i < QBITS; i++) {
		m.bits[i].insert(m.bits[i].end(), extra.bits[i].begin(), extra.bits[i].end());
	}
	m.value.insert(m.value.end(), extra.value.begin(), extra.value.end());
}

/* b = AND_k [v_k + S_k in [a_k, b_k)], opened, for shared v and public
 * S, 0 <= a < b <= q/2, consuming masks from *pos. With x = v + S mod q,
 * masking it with r and opening c = x + r mod q gives x = c - r + q w with
 * w = [c < r], so for L in {a, b}
 *   c >= L:  [x < L] = (1 - w) [c - L < r]
 *   c <  L:  [x < L] = 1 - w (1 - [c + q - L < r])
 * and [x in [a, b)] = [x < b] - [x < a], exact for any x in [0, q).
 *
 * xbits[k] > 0 asserts x_k < 2^xbits[k] and, if b is a power of two,
 * x_k < b + a, which the callers know from how v was computed (MPC
 * correctness). When also c >= 2^xbits[k], a wrap is impossible (it would
 * make c < x), so w = 0 and the test reduces to low bits of r (see below):
 * no wrap bit and no product, the common case since c is uniform on [0, q).
 * If the assertion were false the result could be wrong, which costs a
 * retry or opens a z that the verifier rejects: soundness does not depend
 * on it. */
static bool check_bound_core(MPC& mpc, bool deferred, int& result,
		const std::vector<SShare>& v, const std::vector<int64_t>& S,
		const std::vector<uint64_t>& lo, const std::vector<uint64_t>& hi,
		const std::vector<int>& xbits, const Masks& m, size_t pos) {
	const size_t n = v.size();
	if (pos + n > m.size()) throw std::runtime_error("out of masks");
	if (deferred) mpc.fast_begin();
	std::vector<SShare> xr(n);
	std::vector<uint64_t> c;
	for (size_t k = 0; k < n; k++) {
		xr[k] = v[k] + cst(ring_from_signed(S[k])) + m.value[pos + k];
	}
	mpc.open(xr, 0, n, c);
	auto Apub = [&](size_t k, uint64_t L) -> uint64_t {
		return c[k] >= L ? c[k] - L : c[k] + RING_Q - L;
	};
	std::vector<uint64_t> a;
	std::vector<size_t> idx, fast, full;
	for (size_t k = 0; k < n; k++) {
		const bool pow2 = hi[k] && !(hi[k] & (hi[k] - 1));
		if (pow2 && xbits[k] > 0 && c[k] >= ((uint64_t) 1 << xbits[k]) && c[k] >= hi[k]) {
			fast.push_back(k);
		} else {
			full.push_back(k);
		}
	}
	/* fast: no wrap, so x = c - r over the integers, and x < b + a (the
	 * callers' x lies in [0, 2B' + 2T) with b = 2B' a power of two and
	 * a = 2T). So x is tested modulo M = b: x in [b, b + a) reduces into
	 * [0, a), which is rejected either way, and x mod M = (c - r') mod M for
	 * r' = r mod M. Then x is rejected iff r' lies in the cyclic interval
	 * (A, B] = (c - a, c] mod M: [A < r'] - [B < r'], plus 1 if it wraps.
	 * These are log2(b)-bit comparisons (22 bits in the key block, 37 in the
	 * quotient block) whose two
	 * bounds differ only by a, so their upper tree nodes coincide.
	 * full: (c, A(b), A(a)) on all bits. */
	std::vector<uint64_t> fb, fa;
	std::vector<size_t> fidx;
	std::vector<int> fw;
	for (size_t k : fast) {
		const uint64_t M = hi[k];
		const int w = 63 - __builtin_clzll(M);
		fb.push_back((c[k] - lo[k]) & (M - 1));
		fa.push_back(c[k] & (M - 1));
		fidx.push_back(pos + k);
		fw.push_back(w);
	}
	/* full: x = (c - r) mod q with r in [0, q), so x in [a, b) iff r lies in
	 * the cyclic interval (c - b, c - a] mod q: two comparisons on all bits
	 * and a public wrap flag, as on the fast path (no wrap bit, no product) */
	for (size_t k : full) { a.push_back(Apub(k, hi[k])); idx.push_back(pos + k); }
	for (size_t k : full) { a.push_back(Apub(k, lo[k])); idx.push_back(pos + k); }
	/* every comparison in one tree, 6 rounds: the fast pairs (whose top bits
	 * coincide, so their upper nodes are shared), then the full ones */
	const size_t F = fast.size();
	std::vector<uint64_t> ca(fb);
	ca.insert(ca.end(), fa.begin(), fa.end());
	ca.insert(ca.end(), a.begin(), a.end());
	std::vector<size_t> cs(fidx);
	cs.insert(cs.end(), fidx.begin(), fidx.end());
	cs.insert(cs.end(), idx.begin(), idx.end());
	std::vector<int> cw(fw);
	cw.insert(cw.end(), fw.begin(), fw.end());
	cw.insert(cw.end(), a.size(), QBITS);
	std::vector<SShare> all, lt, ltb, lta, prod, ok(n);
	auto mbit = [&](size_t k, int j) -> SShare { return m.bits[j][k]; };
	static const bool ripple = getenv("KARUTA_CMP") && !strcmp(getenv("KARUTA_CMP"), "ripple");
	static const bool split = getenv("KARUTA_SPLIT") && !strcmp(getenv("KARUTA_SPLIT"), "1");
	if (ripple) {
		cmp_ripple(mpc, ca, cs, mbit, all, cw);
	} else if (split && F > 0) {
		/* the fast pairs split at s = (highest bit where A and B differ) + 1:
		 * the upper bits [s, w) compared once, with E and G, the lower bits
		 * [0, s) for A and B, then G = G_hi + E_hi G_lo (one more round).
		 * Source index 2 * k + 1 marks a high part, shifted by sh[k]. */
		std::vector<uint64_t> sa;
		std::vector<size_t> ss;
		std::vector<int> sw;
		std::vector<char> se;
		std::vector<int> sh(F);
		for (size_t i = 0; i < F; i++) {
			const uint64_t d = fb[i] ^ fa[i];
			sh[i] = d ? 64 - __builtin_clzll(d) : 0;
		}
		for (size_t i = 0; i < F; i++) {	/* high parts */
			sa.push_back(fb[i] >> sh[i]); ss.push_back(2 * i + 1);
			sw.push_back(fw[i] - sh[i]); se.push_back(1);
		}
		for (size_t i = 0; i < F; i++) {	/* low parts of A and of B */
			sa.push_back(fb[i] & (((uint64_t) 1 << sh[i]) - 1)); ss.push_back(2 * i);
			sw.push_back(sh[i]); se.push_back(0);
		}
		for (size_t i = 0; i < F; i++) {
			sa.push_back(fa[i] & (((uint64_t) 1 << sh[i]) - 1)); ss.push_back(2 * i);
			sw.push_back(sh[i]); se.push_back(0);
		}
		const size_t base = sa.size();
		for (size_t i = 2 * F; i < ca.size(); i++) {	/* full path, unchanged */
			sa.push_back(ca[i]); ss.push_back(2 * F + (i - 2 * F)); sw.push_back(QBITS); se.push_back(0);
		}
		auto sbit = [&](size_t src, int j) -> SShare {
			if (src >= 2 * F) return m.bits[j][cs[2 * F + (src - 2 * F)]];
			const size_t i = src / 2;
			return m.bits[j + ((src & 1) ? sh[i] : 0)][fidx[i]];
		};
		std::vector<SShare> g, e;
		cmp_tree(mpc, sa, ss, QBITS, sbit, g, &e, &sw, &se);
		/* combine: one round */
		std::vector<SShare> x, y, z;
		for (size_t i = 0; i < F; i++) {
			x.push_back(e[i]); y.push_back(g[F + i]);
			x.push_back(e[i]); y.push_back(g[2 * F + i]);
		}
		mpc.mul(x, y, z);
		all.assign(ca.size(), cst(0));
		for (size_t i = 0; i < F; i++) {
			all[i] = g[i] + z[2 * i];
			all[F + i] = g[i] + z[2 * i + 1];
		}
		for (size_t i = 2 * F; i < ca.size(); i++) all[i] = g[base + (i - 2 * F)];
	} else {
		/* the tree over the widest comparison present: 5 levels for the
		 * fast path's at most 32 bits, 6 only if the full path occurs */
		int nb = 1;
		for (int w : cw) nb = std::max(nb, w);
		cmp_tree(mpc, ca, cs, nb, mbit, all, nullptr, &cw);
	}
	ltb.assign(all.begin(), all.begin() + F);
	lta.assign(all.begin() + F, all.begin() + 2 * F);
	lt.assign(all.begin() + 2 * F, all.end());
	const size_t nf = 0, nu = full.size();	/* full results start at lt[0] */
	for (size_t i = 0; i < fast.size(); i++) {
		/* in (A, B]: rejected */
		SShare in = ltb[i] - lta[i];
		if (fb[i] > fa[i]) in = in + cst(1);
		ok[fast[i]] = cst(1) - in;
	}
	/* full: in (A, B] mod q, A = (c - b) mod q, B = (c - a) mod q */
	for (size_t i = 0; i < nu; i++) {
		const size_t k = full[i];
		const uint64_t A = Apub(k, hi[k]), B = Apub(k, lo[k]);
		SShare in = lt[nf + i] - lt[nf + nu + i];
		if (A > B) in = in + cst(1);
		ok[k] = in;
	}
	/* AND of the ok bits by random combination: s_r = sum_k rho_rk (1 - ok_k)
	 * for two vectors of shared uniform rho, one round of products and one
	 * opening (an AND tree would take log2 n = 15 rounds). All in range gives
	 * s = 0; otherwise each s_r is uniform, so a rejection reveals nothing,
	 * and a wrong acceptance has probability q^-2 = 2^-82. */
	const int R = 2;
	std::vector<SShare> rx(R * n), ry(R * n), rz;
	for (int r = 0; r < R; r++) {
		for (size_t k = 0; k < n; k++) {
			rx[r * n + k] = mpc.shared_random();
			ry[r * n + k] = cst(1) - ok[k];
		}
	}
	mpc.mul(rx, ry, rz);
	std::vector<SShare> sums(R, cst(0));
	for (size_t i = 0; i < rz.size(); i++) sums[i / n] = sums[i / n] + rz[i];
	/* nothing computed from the products is opened before they are checked */
	if (deferred && !mpc.fast_end()) return false;
	std::vector<uint64_t> bb;
	mpc.open(sums, 0, R, bb);
	result = bb[0] == 0 && bb[1] == 0;
	return true;
}

/* CheckBound with its products in a fast region, recomputed with Beaver
 * triples if the region's check fails; the masks are consumed either way. */
static size_t cb_calls, cb_rounds, cb_products;	/* CheckBound calls, rounds, products */

static int check_bound(MPC& mpc,
		const std::vector<SShare>& v, const std::vector<int64_t>& S,
		const std::vector<uint64_t>& lo, const std::vector<uint64_t>& hi,
		const std::vector<int>& xbits, const Masks& m, size_t& pos) {
	struct RoundCount {
		MPC& mpc;
		size_t r0, p0;
		~RoundCount() { cb_calls++; cb_rounds += mpc.rounds() - r0; cb_products += mpc.products() - p0; }
	} rc { mpc, mpc.rounds(), mpc.products() };
	int result = 0;
	if (!check_bound_core(mpc, true, result, v, S, lo, hi, xbits, m, pos)) {
		if (mpc.rerun_regions()) {
			while (!check_bound_core(mpc, true, result, v, S, lo, hi, xbits, m, pos)) {}
		} else {
			check_bound_core(mpc, false, result, v, S, lo, hi, xbits, m, pos);
		}
	}
	pos += v.size();
	return result;
}

/*----------------------------------------------------------------------------*/
/* Pi_TShort (Figure 6)                                                       */
/*----------------------------------------------------------------------------*/

/* Stage timings of Pi_TShort, in ms, summed over attempts. */
static double ts_bits, ts_commit, ts_check, ts_open;
/* backend preprocessing time spent inside gen_masks, already in t_masks */
static double prep_in_masks;
/* material consumed by gen_masks */
static size_t tri_in_masks, bits_in_masks;

/* shared uniform on [-2^lg, 2^lg) from lg + 1 bits */
static SShare uniform_pow2(MPC& mpc, int lg) {
	SShare v = cst(0);
	for (int i = 0; i <= lg; i++) {
		v = v + mpc.bit() * u64_to_field((uint64_t) 1 << i);
	}
	return v - cst((uint64_t) 1 << lg);
}

/* Prove that xps[i] decrypts cts[i] for a batch of nb <= W_D ciphertexts,
 * from the shares of w = (s, eps, E^(0), ..., E^(nb-1)). Fills the public
 * proof; returns the number of attempts (a rejection restarts the whole
 * batch). */
static const int TS_MAX_ATTEMPTS = 100;

static int tshort_prove(MPC& mpc,
		const std::vector<SShare>& w, const bgv_pk_t *pk, const bgv_ct_t *cts,
		const nmod_poly_struct *xps, int nb, tshort_proof_t *pf, Masks& masks,
		size_t& mpos, double& t_masks) {
	const int LW = TS_LK + nb;	/* witness polynomials in this batch */
	const size_t NW = (size_t) LW * RING_N;
	nmod_poly_t yp[TS_LW], rp[TS_M0], W[TS_ROWS], t[TS_T], wp, tmp;
	for (int i = 0; i < TS_LW; i++) ring_init(yp[i]);
	for (int i = 0; i < TS_M0; i++) ring_init(rp[i]);
	for (int i = 0; i < TS_ROWS; i++) ring_init(W[i]);
	for (int i = 0; i < TS_T; i++) ring_init(t[i]);
	ring_init(wp);
	ring_init(tmp);
	/* z in [-B, B), B = B' - T, tested as x = z + B' + T in [2T, 2B'): an
	 * honest z = y + c w lies in [-B' - T, B' + T), so x is in [0, 2^(log B' + 2)) */
	std::vector<int64_t> S(NW);
	std::vector<uint64_t> lo(NW), hi(NW);
	std::vector<int> xbits(NW);
	for (size_t k = 0; k < NW; k++) {
		int key = k < (size_t) TS_LK * RING_N;
		uint64_t Bp = (uint64_t) 1 << (key ? TS_LOG_BK : TS_LOG_BC);
		uint64_t T = Bp - (key ? tshort_bk() : tshort_bc());
		S[k] = (int64_t) (Bp + T);
		lo[k] = 2 * T;
		hi[k] = 2 * Bp;
		xbits[k] = (key ? TS_LOG_BK : TS_LOG_BC) + 2;
	}
	int attempt;
	for (attempt = 1;; attempt++) {
		/* an honest batch is accepted with probability 1 / M_rej >= 0.77 per
		 * attempt, so 100 rejections in a row (probability < 2^-210) mean a
		 * witness out of bounds, i.e. a ciphertext with too much noise: stop
		 * rather than loop forever. (Such ciphertexts must not get here at
		 * all, since the fast path of CheckBound assumes the bound: the
		 * ballot and shuffle proofs are checked before decrypting.) */
		if (attempt > TS_MAX_ATTEMPTS) {
			throw std::runtime_error("Pi_TShort: no attempt accepted, the "
					"ciphertexts' noise exceeds B_Dec");
		}
		/* masks y (uniform on powers of two) and r (CBD_1), from bits */
		auto tb = Clock::now();
		std::vector<SShare> y(NW), r((size_t) TS_M0 * RING_N);
		for (size_t k = 0; k < NW; k++) {
			y[k] = uniform_pow2(mpc, k < (size_t) TS_LK * RING_N ? TS_LOG_BK : TS_LOG_BC);
		}
		for (size_t k = 0; k < r.size(); k++) {
			r[k] = mpc.bit() - mpc.bit();
		}
		ts_bits += ms_since(tb);
		tb = Clock::now();
		/* [W] = M [y], t = open Com([W]; [r]) */
		for (int i = 0; i < LW; i++) shares_to_poly(yp[i], y, i * RING_N);
		for (int i = 0; i < TS_M0; i++) shares_to_poly(rp[i], r, i * RING_N);
		tshort_apply_M(W, pk, cts, nb, yp);
		tshort_commit(t, W, rp);
		std::vector<SShare> tsh((size_t) TS_T * RING_N);
		for (int i = 0; i < TS_T; i++) poly_to_shares(tsh, i * RING_N, t[i]);
		std::vector<uint64_t> to;
		mpc.open(tsh, 0, tsh.size(), to);
		for (int i = 0; i < TS_T; i++) {
			nmod_poly_zero(t[i]);
			for (slong c = 0; c < RING_N; c++)
				nmod_poly_set_coeff_ui(t[i], c, to[i * RING_N + c]);
		}
		/* c = H(...), [z] = [y] + c [w] */
		tshort_challenge(pf->c, pk, cts, xps, nb, t);
		std::vector<SShare> z(NW);
		for (int i = 0; i < LW; i++) {
			shares_to_poly(wp, w, i * RING_N);
			ring_mul(tmp, pf->c, wp);
			nmod_poly_add(tmp, tmp, yp[i]);
			poly_to_shares(z, i * RING_N, tmp);
		}
		/* CheckBound, then open z and r on acceptance */
		ts_commit += ms_since(tb);
		if (mpos + NW > masks.size()) {
			auto t0 = Clock::now();
			double p0 = mpc.prep_ms();
			size_t u0 = mpc.used_triples(), b0 = mpc.used_bits();
			/* masks for 4 attempts at a time: their generation costs fixed
			 * rounds (the comparison tree and the region's check) */
			gen_masks(mpc, 4 * NW, masks);
			mpos = 0;
			t_masks += ms_since(t0);
			prep_in_masks += mpc.prep_ms() - p0;
			tri_in_masks += mpc.used_triples() - u0;
			bits_in_masks += mpc.used_bits() - b0;
		}
		tb = Clock::now();
		int in = check_bound(mpc, z, S, lo, hi, xbits, masks, mpos);
		ts_check += ms_since(tb);
		if (!in) {
			continue;
		}
		tb = Clock::now();
		/* z and r in one opening */
		std::vector<SShare> zr(z);
		zr.insert(zr.end(), r.begin(), r.end());
		std::vector<uint64_t> zro;
		mpc.open(zr, 0, zr.size(), zro);
		std::vector<uint64_t> zo(zro.begin(), zro.begin() + NW), ro(zro.begin() + NW, zro.end());
		pf->nb = nb;
		for (int i = 0; i < LW; i++) {
			nmod_poly_zero(pf->z[i]);
			for (slong c = 0; c < RING_N; c++)
				nmod_poly_set_coeff_ui(pf->z[i], c, zo[i * RING_N + c]);
		}
		for (int i = 0; i < TS_M0; i++) {
			nmod_poly_zero(pf->r[i]);
			for (slong c = 0; c < RING_N; c++)
				nmod_poly_set_coeff_ui(pf->r[i], c, ro[i * RING_N + c]);
		}
		ts_open += ms_since(tb);
		break;
	}
	for (int i = 0; i < TS_LW; i++) ring_clear(yp[i]);
	for (int i = 0; i < TS_M0; i++) ring_clear(rp[i]);
	for (int i = 0; i < TS_ROWS; i++) ring_clear(W[i]);
	for (int i = 0; i < TS_T; i++) ring_clear(t[i]);
	ring_clear(wp);
	ring_clear(tmp);
	return attempt;
}

/* A public, fixed seed for setup values every party must agree on (in a
 * deployment, from a joint coin toss or the election parameters). */
static void public_seed(unsigned char seed[32], const char *label) {
	crypto_hash_sha256(seed, (const unsigned char *) label, strlen(label));
}


/* A whole number in [lo, hi] from s (an argument or environment variable
 * called name), or exit with an error: atoi would silently take garbage as 0
 * and wrap out-of-range values. */
static long parse_num(const char *name, const char *s, long lo, long hi) {
	char *end;
	errno = 0;
	const long v = strtol(s, &end, 10);
	if (errno || end == s || *end != '\0' || v < lo || v > hi) {
		fprintf(stderr, "trustee: %s must be a whole number in [%ld, %ld], not "
				"\"%s\"\n", name, lo, hi, s);
		exit(1);
	}
	return v;
}

static long env_num(const char *name, long dflt, long lo, long hi) {
	const char *s = getenv(name);
	return s ? parse_num(name, s, lo, hi) : dflt;
}

/* seconds, in (0, 1 day] */
static double env_seconds(const char *name, double dflt) {
	const char *s = getenv(name);
	if (!s) return dflt;
	char *end;
	errno = 0;
	const double v = strtod(s, &end);
	if (errno || end == s || *end != '\0' || !(v > 0 && v <= 86400)) {
		fprintf(stderr, "trustee: %s must be a number of seconds in (0, 86400], "
				"not \"%s\"\n", name, s);
		exit(1);
	}
	return v;
}

int main(int argc, char *argv[]) {
	if (argc < 2) {
		std::cerr << "usage: " << argv[0] << " <party> [nparties] [port base]\n";
		return 1;
	}
	int nparties = argc > 2 ? (int) parse_num("the number of parties", argv[2], 2, 64) : XI2;
	int me = (int) parse_num("the party", argv[1], 0, nparties - 1);
	int port = argc > 3 ? (int) parse_num("the port", argv[3], 1, 65535 - nparties) : 14000;
	const size_t KN = (size_t) BGV_K * RING_N;

	ring_setup();
	tshort_setup();
	/* Preprocessing batches: Pi_TShort needs ~3 10^5 bits and ~7 10^5 products
	 * an attempt, and every batch pays fixed rounds for its checks (robust: a
	 * coin, a broadcast and a syndrome opening). 1,000,000 for the robust
	 * backend, so those rounds are paid about once per attempt; 100,000 for
	 * MP-SPDZ's (whose default is 1,000). KARUTA_BATCH overrides. */
	/* KARUTA_MPC=abort selects MP-SPDZ's malicious Shamir (security with
	 * abort); the default is the robust backend (guaranteed output delivery) */
	/* KARUTA_MPC=gsz selects the honest-majority backend of gsz.hpp (any n,
	 * t = (n - 1) / 2; with abort, milestone 1 of PLAN-GSZ.md) */
	const char *backend = getenv("KARUTA_MPC");
	const bool gsz = backend && strcmp(backend, "gsz") == 0;
	const bool robust = !(backend && strcmp(backend, "abort") == 0);
	OnlineOptions::singleton.batch_size = env_num("KARUTA_BATCH",
			robust ? 1000000 : 100000, 1, 1L << 26);
	const double round_timeout = env_seconds("KARUTA_TIMEOUT", 60);
	ShamirOptions::s().nparties = nparties;
	ShamirOptions::s().threshold = (nparties - 1) / 2;
	/* a crashed peer must not kill us on write */
	signal(SIGPIPE, SIG_IGN);
	/* robust: every trustee knows all addresses (no coordination server, so
	 * no party is needed for setup), and setup waits at most
	 * KARUTA_SETUP_TIMEOUT seconds (default 60) for all peers together; a peer
	 * that is not there by then starts out silent (patch M3) */
	/* Fixed 4 MB socket buffers (patch M4; KARUTA_SOCKBUF=0 keeps the kernel's
	 * autotuning). Under 50 ms round trips, autotuning left TLS with
	 * TCP_NODELAY at about 64-250 KB per round trip: a 4.5 MB round took
	 * 0.9-1.8 s instead of 0.1 s. */
	setenv("KARUTA_SOCKBUF", "4194304", 0);
	std::unique_ptr<Names> names;
	if (robust) {
		PlainPlayer::setup_timeout = env_seconds("KARUTA_SETUP_TIMEOUT", 60);
		names.reset(new Names(me, port, std::vector<std::string>(nparties, "localhost")));
	} else {
		names.reset(new Names(me, nparties, "localhost", port));
	}
	CryptoPlayer P(*names);
	std::unique_ptr<MPC> mpcp;
	if (!robust) {
		mpcp.reset(new AbortMPC(P));
		conv_init();
	} else if (gsz) {
		mpcp.reset(new GszMPC(P, OnlineOptions::singleton.batch_size, round_timeout));
	} else {
		mpcp.reset(new RobustMPC(P, OnlineOptions::singleton.batch_size, round_timeout));
	}
	MPC& mpc = *mpcp;

	/* Self-test of CheckBound on known values: trustee ... selftest */
	if (argc > 5 && strcmp(argv[5], "selftest") == 0) {
		const int64_t B = (int64_t) tshort_bk(), Bc = (int64_t) tshort_bc();
		const int64_t hq = (int64_t) (RING_Q / 2);
		struct { int64_t v, B; int expect; } cases[] = {
			{ 0, B, 1 }, { B - 1, B, 1 }, { B, B, 0 }, { -B, B, 1 },
			{ -B - 1, B, 0 }, { hq, B, 0 }, { -hq, B, 0 }, { 12345, B, 1 },
			{ -54321, B, 1 }, { Bc - 1, Bc, 1 }, { Bc, Bc, 0 }, { -Bc, Bc, 1 },
			{ -Bc - 1, Bc, 0 }, { 1, 1, 0 }, { -1, 1, 1 }, { 3 * B, B, 0 },
		};
		const int nc = sizeof(cases) / sizeof(cases[0]);
		Masks mk;
		size_t mp = 0;
		gen_masks(mpc, nc + 3 * 64 + 2 * 15, mk);
		int bad = 0;
		for (int i = 0; i < nc; i++) {
			std::vector<SShare> v(1, cst(ring_from_signed(cases[i].v)));
			std::vector<int64_t> Sv(1, cases[i].B);
			std::vector<uint64_t> lo(1, 0), hi(1, 2 * cases[i].B);
			std::vector<int> xb(1, 0);
			int got = check_bound(mpc, v, Sv, lo, hi, xb, mk, mp);
			if (got != cases[i].expect) {
				bad++;
				if (me == 0) printf("selftest: v = %lld, B = %lld: got %d, expected %d\n",
						(long long) cases[i].v, (long long) cases[i].B, got, cases[i].expect);
			}
		}
		/* the fast path with Pi_TShort's own parameters, key and quotient
		 * blocks: x = z + B' + T in [0, 2B' + 2T), accepted iff z in [-B, B) */
		for (int blk = 0; blk < 2; blk++) {
			const int lg = blk ? TS_LOG_BC : TS_LOG_BK;
			const int64_t Bp = (int64_t) 1 << lg;
			const int64_t Bb = (int64_t) (blk ? tshort_bc() : tshort_bk());
			const int64_t T = Bp - Bb;
			const int64_t zs[] = { 0, 1, -1, Bb - 1, Bb, -Bb, -Bb - 1, Bp + T - 1,
					-Bp - T, Bp, -Bp, Bp + T / 2, -Bp - T / 2, Bb / 2, -Bb / 3 };
			for (int64_t z : zs) {
				std::vector<SShare> v(1, cst(ring_from_signed(z)));
				std::vector<int64_t> Sv(1, Bp + T);
				std::vector<uint64_t> lo(1, 2 * T), hi(1, 2 * Bp);
				std::vector<int> xb(1, lg + 2);
				int got = check_bound(mpc, v, Sv, lo, hi, xb, mk, mp);
				int want = z >= -Bb && z < Bb;
				if (got != want) {
					bad++;
					if (me == 0) printf("selftest: block %d, z = %lld: got %d, expected %d\n",
							blk, (long long) z, got, want);
				}
			}
		}
		/* the masks' r < q test on chosen values around q */
		{
			const uint64_t vals[] = { 0, 1, RING_Q - 2, RING_Q - 1, RING_Q, RING_Q + 1,
					((uint64_t) 1 << QBITS) - 1, ((uint64_t) 1 << QBITS) - 1024,
					RING_Q - 453, (RING_Q - 1) & ~(uint64_t) 1023 };
			const size_t nv = sizeof(vals) / sizeof(vals[0]);
			Masks cand;
			cand.bits.assign(QBITS, std::vector<SShare>(nv));
			cand.value.assign(nv, cst(0));
			for (size_t k = 0; k < nv; k++)
				for (int i = 0; i < QBITS; i++)
					cand.bits[i][k] = cst((vals[k] >> i) & 1);
			std::vector<uint64_t> op;
			mask_reject(mpc, cand, nv, op);
			for (size_t k = 0; k < nv; k++) {
				const int keep = op[k] != 0, want = vals[k] < RING_Q;
				if (keep != want) {
					bad++;
					if (me == 0) printf("selftest: mask %llu: kept %d, expected %d\n",
							(unsigned long long) vals[k], keep, want);
				}
			}
		}
		/* a batch of in-range values, and the same with one out of range */
		std::vector<SShare> v(64);
		std::vector<int64_t> Sv(64, B);
		std::vector<uint64_t> lo(64, 0), hi(64, 2 * B);
		for (int k = 0; k < 64; k++) v[k] = cst(ring_from_signed((k * 9973) % (2 * B) - B));
		std::vector<int> xb(64, TS_LOG_BK + 2);
		int all_in = check_bound(mpc, v, Sv, lo, hi, xb, mk, mp);
		/* the shortcut must still reject an out-of-range value */
		v[5] = cst(ring_from_signed(-B - 3));
		int one_out = check_bound(mpc, v, Sv, lo, hi, xb, mk, mp);
		v[5] = cst(ring_from_signed(B + 7));
		one_out |= check_bound(mpc, v, Sv, lo, hi, xb, mk, mp);
		all_in = all_in && !one_out;
		if (me == 0) printf("selftest: %d/%d single cases wrong; batch of 64 in range "
				"accepted and with one value out of range rejected: %s\n",
				bad, nc, all_in ? "yes" : "NO");
		if (mpc.dirty_exit()) {
			fflush(stdout);
			_exit(bad || !all_in);
		}
		return bad || !all_in;
	}

	/*------------------------------------------------------------------------*/
	/* Key generation                                                         */
	/*------------------------------------------------------------------------*/
	/* modes: test (the default: key generation, then self-made test ballots),
	 * and for an election in <dir> (scripts/e2e.sh) keygen and decrypt */
	const char *mode = argc > 5 ? argv[5] : "test";
	const std::string dir = argc > 6 ? argv[6] : ".";
	const bool keygen_only = strcmp(mode, "keygen") == 0;
	const bool decrypt = strcmp(mode, "decrypt") == 0;
	const std::string share_file = dir + "/share-P" + std::to_string(me) + ".bin";
	/* the parties eliminated in key generation, as this trustee saw them */
	const std::string elim_file = dir + "/eliminated-P" + std::to_string(me) + ".txt";
	auto t0 = Clock::now();
	std::vector<SShare> sk(2 * KN);	/* [s] then [eps], K elements each */
	bgv_pk_t pk;
	bgv_pk_init(&pk);
	double t_bits = 0, t_keygen = 0;
	if (decrypt) {
		/* the public key and this trustee's shares, from key generation */
		nmod_poly_struct *sh;
		int nsh;
		if (!io_read_agreed_pk(dir.c_str(), nparties, &pk)
				|| !io_read_polys(share_file.c_str(), &sh, &nsh) || nsh != 2 * BGV_K) {
			fprintf(stderr, "trustee %d: cannot read the key from %s (a public key "
					"agreed by enough trustees, and this trustee's shares)\n", me,
					dir.c_str());
			return 1;
		}
		for (int i = 0; i < 2 * BGV_K; i++) poly_to_shares(sk, i * RING_N, &sh[i]);
		io_free_secret_polys(sh, nsh);
		if (FILE *f = fopen(elim_file.c_str(), "r")) {
			std::vector<char> el(nparties, 0);
			int i;
			while (fscanf(f, "%d", &i) == 1) {
				if (i >= 0 && i < nparties) el[i] = 1;
			}
			fclose(f);
			mpc.set_eliminated(el);
		}
	} else {
		for (size_t i = 0; i < 2 * KN; i++) {
			sk[i] = mpc.bit() - mpc.bit();
		}
		t_bits = ms_since(t0);

		/* b_i = sum_j A[i][j] [s_j] + p [eps_i], locally on shares */
		unsigned char seedA[32];
		public_seed(seedA, "karuta/keygen/A");
		{
			prg_t prg;
			prg_setseed(&prg, seedA);
			for (int i = 0; i < BGV_K; i++)
				for (int j = 0; j < BGV_K; j++)
					ring_sample_uniform(pk.A[i][j], &prg);
		}
		std::vector<SShare> bsh(KN);
		{
			nmod_poly_t s[BGV_K], eps, acc;
			for (int j = 0; j < BGV_K; j++) {
				ring_init(s[j]);
				shares_to_poly(s[j], sk, j * RING_N);
			}
			ring_init(eps);
			ring_init(acc);
			for (int i = 0; i < BGV_K; i++) {
				shares_to_poly(eps, sk, KN + i * RING_N);
				nmod_poly_scalar_mul_nmod(acc, eps, BGV_P);
				for (int j = 0; j < BGV_K; j++) {
					ring_addmul(acc, pk.A[i][j], s[j]);
				}
				poly_to_shares(bsh, i * RING_N, acc);
			}
			for (int j = 0; j < BGV_K; j++) ring_clear(s[j]);
			ring_clear(eps);
			ring_clear(acc);
		}
		std::vector<uint64_t> bopen;
		mpc.open(bsh, 0, KN, bopen);
		for (int i = 0; i < BGV_K; i++) {
			nmod_poly_zero(pk.b[i]);
			for (slong c = 0; c < RING_N; c++) {
				nmod_poly_set_coeff_ui(pk.b[i], c, bopen[i * RING_N + c]);
			}
		}
		mpc.check();
		t_keygen = ms_since(t0);
	}
	if (keygen_only) {
		/* publish the key as this trustee saw it opened, and keep its shares
		 * (mode 0600; in a deployment also encrypted at rest) */
		std::vector<nmod_poly_struct> sh(2 * BGV_K);
		for (int i = 0; i < 2 * BGV_K; i++) {
			ring_init(&sh[i]);
			shares_to_poly(&sh[i], sk, i * RING_N);
		}
		int wok = io_write_secret_polys(share_file.c_str(), sh.data(), 2 * BGV_K);
		if (FILE *f = fopen(elim_file.c_str(), "w")) {
			const std::vector<char> el = mpc.eliminated();
			for (size_t i = 0; i < el.size(); i++) {
				if (el[i]) fprintf(f, "%zu\n", i);
			}
			wok = (fclose(f) == 0) && wok;
		} else {
			wok = 0;
		}
		/* every trustee attests the key it saw opened */
		wok = wok && io_write_pk((dir + "/pk-P" + std::to_string(me) + ".bin").c_str(), &pk);
		for (auto& x : sh) {
			if (x.alloc) sodium_memzero(x.coeffs, sizeof(*x.coeffs) * x.alloc);
			ring_clear(&x);
		}
		sodium_memzero(sk.data(), sizeof(SShare) * sk.size());
		printf("trustee %d: MPC %s; key generation %.1f ms (shared bits %.1f ms); %s\n",
				me, mpc.name(), t_keygen, t_bits, wok ? "key written" : "WRITE FAILED");
		if (!mpc.stats().empty()) printf("%s\n", mpc.stats().c_str());
		bgv_pk_clear(&pk);
		if (mpc.dirty_exit()) {
			fflush(stdout);
			_exit(!wok);
		}
		return !wok;
	}

	/*------------------------------------------------------------------------*/
	/* Conversion pairs (offline) and decryption by Pi*_ModConv (online)      */
	/*------------------------------------------------------------------------*/
	/* decrypt: the mixed ballots, read one at a time, so that memory does not
	 * grow with their number */
	FILE *fct = NULL;
	int ncts = 0;
	if (decrypt && (fct = io_open_cts((dir + "/mixed.bin").c_str(), &ncts)) == NULL) {
		fprintf(stderr, "trustee %d: cannot read %s/mixed.bin\n", me, dir.c_str());
		return 1;
	}
	/* ciphertexts to decrypt */
	const int NCT = decrypt ? ncts : argc > 4 ? (int) parse_num("the number of ciphertexts",
			argv[4], 1, 1L << 24) : 4;
	bgv_bounds_t bnd;
	bgv_bounds(&bnd, XI1);

	auto t1 = Clock::now();
	std::vector<SShare> rq, d0;
	size_t proposed = 0, npairs = 0;
	/* Conversion pairs are input-independent, made in windows of
	 * KARUTA_PAIRS ciphertexts (default 256, rounded up to whole batches)
	 * just before the ciphertexts that use them, so that memory does not
	 * grow with the election: each window's pairs, plus one spare
	 * ciphertext's worth that covers the rare retries (modconv makes more
	 * if they run out). KARUTA_PAIRS >= the number of ciphertexts makes
	 * them all up front. */
	const int pairs_env = (int) env_num("KARUTA_PAIRS", 256, 1, 1L << 24);
	const int pairs_win = (pairs_env + TS_WD - 1) / TS_WD * TS_WD;
	double t_pairs = 0;

	bgv_ct_t ct;
	bgv_rand_t e;
	nmod_poly_t m, x, t, xp;
	bgv_ct_init(&ct);
	bgv_rand_init(&e);
	ring_init(m);
	ring_init(x);
	ring_init(t);
	ring_init(xp);
	unsigned char seedm[32];
	prg_t prg;
	public_seed(seedm, "karuta/test/messages");
	prg_setseed(&prg, seedm);

	int ok = 1, attempts = 0, ts_attempts = 0, vok = 1, vbad = 0;
	/* KARUTA_COLLUDE=1: on the first batch, also check that colluding trustees
	 * cannot prove a plaintext outside R_p (an extra Pi_TShort, so off in
	 * benchmarks) */
	const bool collude = getenv("KARUTA_COLLUDE") && !strcmp(getenv("KARUTA_COLLUDE"), "1");
	size_t pos = 0, mpos = 0;
	double t_online = 0, t_tshort = 0, t_masks = 0;
	/* the strict split per ciphertext: input-independent work (comparison
	 * masks, and triples, bits and randoms produced on demand) is
	 * preprocessing; the rest is online */
	double t_dec = 0, t_prep = 0;
	/* KARUTA_PREP_AHEAD=k: before every k ciphertexts, generate everything
	 * they are expected to consume (Pi_TShort's comparison masks, triples and
	 * bits for the mean number of attempts plus one standard deviation), so
	 * that decryption is purely online; on-demand generation that is still
	 * needed is a spill, timed and reported apart */
	/* rounded up to whole batches, so that every window starts a batch and
	 * covers whole batches */
	const int ahead_env = (int) env_num("KARUTA_PREP_AHEAD", 0, 0, 1L << 24);
	const int ahead = ahead_env > 0 ? (ahead_env + TS_WD - 1) / TS_WD * TS_WD : 0;
	const size_t NW = (size_t) TS_LW * RING_N;	/* per attempt, full batch */
	const size_t bits_per_attempt = (size_t) TS_LK * RING_N * (TS_LOG_BK + 1)
			+ (size_t) TS_WD * RING_N * (TS_LOG_BC + 1) + (size_t) TS_M0 * RING_N * 2;
	const double mrej = tshort_mrej(TS_WD);	/* expected attempts per full batch */
	double t_ahead = 0;
	int spills = 0, nbatches = 0;
	/* the decryption proofs, published next to the plaintexts */
	FILE *fdp = NULL, *ftl = NULL;
	int dpok = 1, tlok = 1;
	/* the plaintexts, written as they come to a temporary file that becomes
	 * the tally only if every decryption proof verified */
	const std::string tf = dir + "/tally-P" + std::to_string(me) + ".bin";
	const std::string tf_tmp = tf + ".part";
	if (decrypt) {
		/* no tally from an earlier run may outlive a failed one */
		unlink(tf.c_str());
		ftl = io_create_polys(tf_tmp.c_str(), NCT);
		tlok = ftl != NULL;
		uint64_t words = 0;
		for (int k = 0; k < NCT; k += TS_WD) words += tshort_proof_words(std::min(TS_WD, NCT - k));
		const std::string df = dir + "/dproofs-P" + std::to_string(me) + ".bin";
		fdp = io_create_words(df.c_str(), words);
		dpok = fdp != NULL;
	}
	size_t tshort_tri = 0, tshort_bits = 0;
	Masks masks;
	/* the current batch of up to W_D ciphertexts: ciphertexts, plaintexts and
	 * the witness w = (s, eps, E^(0), ...) */
	bgv_ct_t bct[TS_WD];
	nmod_poly_struct bxp[TS_WD], bm[TS_WD];
	std::vector<SShare> bxq((size_t) TS_WD * RING_N);	/* the batch's [x_q] */
	for (int b = 0; b < TS_WD; b++) {
		bgv_ct_init(&bct[b]);
		ring_init(&bxp[b]);
		ring_init(&bm[b]);
	}
	std::vector<SShare> w((size_t) TS_LW * RING_N);
	for (size_t i = 0; i < 2 * KN; i++) w[i] = sk[i];
	int nb = 0;
	double p0 = 0, m0 = 0, pm0 = 0;	/* preprocessing counters at a batch's start */
	for (int k = 0; k < NCT; k++) {
		if (k % pairs_win == 0) {
			/* before the window's material for Pi_TShort, which pairs must
			 * not consume */
			const size_t want = (size_t) (std::min(pairs_win, NCT - k) + 1) * RING_N;
			auto tp = Clock::now();
			rq.erase(rq.begin(), rq.begin() + pos);
			d0.erase(d0.begin(), d0.begin() + pos);
			pos = 0;
			if (rq.size() < want) {
				std::vector<SShare> mrq, md0;
				size_t prop;
				gen_pairs(mpc, want - rq.size(), mrq, md0, prop);
				proposed += prop;
				npairs += mrq.size();
				rq.insert(rq.end(), mrq.begin(), mrq.end());
				d0.insert(d0.end(), md0.begin(), md0.end());
				mpc.check();
			}
			rq.shrink_to_fit();
			d0.shrink_to_fit();
			t_pairs += ms_since(tp);
		}
		if (ahead > 0 && k % ahead == 0) {
			const int kw = std::min(ahead, NCT - k);
			/* attempts for the batches among the next kw ciphertexts: the mean
			 * plus 2.5 standard deviations (geometric, mean mrej) */
			const double nbat = ceil((double) kw / TS_WD);
			const int att = (int) ceil(mrej * nbat + 2.5 * sqrt(nbat * mrej * (mrej - 1)));
			/* Beaver triples per attempt outside the masks, as observed so far
			 * with 10% to spare: none while every fast region succeeds */
			const size_t tri_per_attempt = ts_attempts > 0
					? (size_t) (1.1 * (tshort_tri - tri_in_masks) / ts_attempts) : 0;
			auto ta = Clock::now();
			masks_topup(mpc, masks, mpos, (size_t) att * NW);
			mpc.prefill((size_t) att * tri_per_attempt, (size_t) att * bits_per_attempt);
			t_ahead += ms_since(ta);
		}
		if (decrypt) {
			if (!io_get_ct(fct, &ct)) {
				fprintf(stderr, "trustee %d: cannot read ciphertext %d of %s/mixed.bin\n",
						me, k, dir.c_str());
				return 1;
			}
		} else {
			/* a public test ballot, re-encrypted XI1 times as by the mix-net */
			ring_sample_cbd1(m, &prg);
			bgv_rand_sample(&e, &prg);
			bgv_encrypt(&ct, &pk, m, &e);
			for (int r = 0; r < XI1; r++) {
				bgv_rand_sample(&e, &prg);
				bgv_reencrypt(&ct, &ct, &pk, &e);
			}
		}
		auto t2 = Clock::now();
		if (nb == 0) {
			p0 = mpc.prep_ms();
			m0 = t_masks;
			pm0 = prep_in_masks;
		}
		/* [x_q] = c2 - <[s], c1>, locally */
		nmod_poly_t sj;
		ring_init(sj);
		nmod_poly_set(x, ct.c2);
		for (int j = 0; j < BGV_K; j++) {
			shares_to_poly(sj, sk, j * RING_N);
			ring_mul(t, sj, ct.c1[j]);
			nmod_poly_sub(x, x, t);
		}
		ring_clear(sj);
		/* the ciphertext joins the batch */
		poly_to_shares(bxq, (size_t) nb * RING_N, x);
		for (int j = 0; j < BGV_K; j++) nmod_poly_set(bct[nb].c1[j], ct.c1[j]);
		nmod_poly_set(bct[nb].c2, ct.c2);
		if (!decrypt) nmod_poly_set(&bm[nb], m);
		nb++;
		t_dec += ms_since(t2);
		if (nb < TS_WD && k + 1 < NCT) continue;

		/* Pi*_ModConv for the batch, then [E] = ([x_q] - x_p) / p */
		t2 = Clock::now();
		attempts += modconv_batch(mpc, bxq, nb, rq, d0, pos, bnd.bdec, bxp);
		t_online += ms_since(t2);
		{
			nmod_poly_t Ep;
			ring_init(Ep);
			for (int b = 0; b < nb; b++) {
				if (!decrypt) ok &= nmod_poly_equal(&bxp[b], &bm[b]);
				if (ftl) tlok = tlok && io_put_poly(ftl, &bxp[b]);
				shares_to_poly(Ep, bxq, (size_t) b * RING_N);
				nmod_poly_sub(Ep, Ep, &bxp[b]);
				nmod_poly_scalar_mul_nmod(Ep, Ep, nmod_inv(BGV_P, ring_mod()));
				poly_to_shares(w, (size_t) (TS_LK + b) * RING_N, Ep);
			}
			ring_clear(Ep);
		}
		t_dec += ms_since(t2);

		/* Pi_TShort for the batch */
		auto t3 = Clock::now();
		const size_t tu0 = mpc.used_triples(), bu0 = mpc.used_bits();
		tshort_proof_t pf;
		tshort_proof_init(&pf);
		ts_attempts += tshort_prove(mpc, w, &pk, bct, bxp, nb, &pf, masks, mpos,
				t_masks);
		const double dt = ms_since(t3);
		t_tshort += dt;
		t_dec += dt;
		tshort_tri += mpc.used_triples() - tu0;
		tshort_bits += mpc.used_bits() - bu0;
		const double dprep = (t_masks - m0) + (mpc.prep_ms() - p0) - (prep_in_masks - pm0);
		t_prep += dprep;
		spills += dprep > 0;
		vok &= tshort_verify(&pf, &pk, bct, bxp, nb);
		if (fdp) dpok = dpok && tshort_proof_write(fdp, &pf);
		if (collude && nbatches == 0) {
			/* all trustees collude: publish x_p + p e_0 for the first
			 * ciphertext and prove it honestly with witness E - e_0, which
			 * satisfies the relation; only the range of x_p rejects it */
			std::vector<SShare> wc(w);
			nmod_poly_struct cx[TS_WD];
			nmod_poly_t Ep;
			ring_init(Ep);
			shares_to_poly(Ep, wc, (size_t) TS_LK * RING_N);
			nmod_poly_set_coeff_ui(Ep, 0, nmod_sub(nmod_poly_get_coeff_ui(Ep, 0), 1,
					ring_mod()));
			poly_to_shares(wc, (size_t) TS_LK * RING_N, Ep);
			ring_clear(Ep);
			for (int b = 0; b < nb; b++) {
				ring_init(&cx[b]);
				nmod_poly_set(&cx[b], &bxp[b]);
			}
			nmod_poly_set_coeff_ui(&cx[0], 0, nmod_add(nmod_poly_get_coeff_ui(&cx[0], 0),
					BGV_P, ring_mod()));
			tshort_proof_t pc;
			tshort_proof_init(&pc);
			tshort_prove(mpc, wc, &pk, bct, cx, nb, &pc, masks, mpos, t_masks);
			vbad |= tshort_verify(&pc, &pk, bct, cx, nb);
			tshort_proof_clear(&pc);
			sodium_memzero(wc.data(), sizeof(SShare) * wc.size());
			for (int b = 0; b < nb; b++) ring_clear(&cx[b]);
		}
		/* a wrong plaintext must not verify with the same proof */
		nmod_poly_set_coeff_ui(&bxp[nb - 1], 0, ring_from_signed(
				ring_centre(nmod_poly_get_coeff_ui(&bxp[nb - 1], 0)) == 1 ? 0 : 1));
		vbad |= tshort_verify(&pf, &pk, bct, bxp, nb);
		/* nor may it be checked against a batch of another size */
		vbad |= tshort_verify(&pf, &pk, bct, bxp, nb > 1 ? nb - 1 : 2);
		tshort_proof_clear(&pf);
		nbatches++;
		nb = 0;
		/* progress, for following long runs: tail build/mpcrun/out<i>.txt */
		fprintf(stderr, "progress: ciphertext %d/%d done, %d Pi_TShort attempts for "
				"%d batches so far, %.0f s\n", k + 1, NCT, ts_attempts, nbatches,
				ms_since(t1) / 1000);
	}
	for (int b = 0; b < TS_WD; b++) {
		bgv_ct_clear(&bct[b]);
		ring_clear(&bxp[b]);
		ring_clear(&bm[b]);
	}
	sodium_memzero(bxq.data(), sizeof(SShare) * bxq.size());
	mpc.check();
	if (decrypt) {
		dpok = io_close_words(fdp, dpok);
		tlok = io_close_words(ftl, tlok);
		io_close_words(fct, 1);
	}
	if (decrypt && !(vok && !vbad && dpok)) {
		fprintf(stderr, "a decryption proof failed or was not written: no "
				"tally written\n");
		unlink(tf_tmp.c_str());
		ok = 0;
	} else if (decrypt) {
		/* every trustee publishes the plaintexts, in the mixed order */
		ok = tlok && rename(tf_tmp.c_str(), tf.c_str()) == 0;
		if (!ok) unlink(tf_tmp.c_str());
	}

	{	/* every party reports, so a run can be read at any honest party */
		printf("trustees: %d, threshold 1, q = %llu, MPC: %s\n", nparties,
				(unsigned long long) RING_Q, mpc.name());
		if (!mpc.stats().empty()) printf("%s\n", mpc.stats().c_str());
		if (!decrypt) printf("keygen: %.1f ms (shared bits %.1f ms), b opened\n",
				t_keygen, t_bits);
		printf("conversion pairs: %zu in %.1f ms (%zu proposed, %.3f ms per pair, made "
				"in windows of %d ciphertexts)\n", npairs, t_pairs, proposed,
				t_pairs / npairs, pairs_win);
		printf("Pi*_ModConv: %d ciphertexts, %d attempts, %.2f ms online per "
				"ciphertext, %s\n", NCT, attempts, t_online / NCT,
				decrypt ? (ok ? "plaintexts written" : "WRITE FAILED")
				: ok ? "all plaintexts correct" : "PLAINTEXT MISMATCH");
		printf("Pi_TShort: %d attempts for %d ciphertexts in %d batches of up to %d "
				"(expected %.2f per full batch), %.1f ms per ciphertext (of which "
				"comparison masks %.1f ms), proof %zu bytes per full batch (%zu per "
				"ciphertext), %s%s\n",
				ts_attempts, NCT, nbatches, TS_WD, mrej, t_tshort / NCT, t_masks / NCT,
				tshort_proof_bytes(TS_WD), tshort_proof_bytes(TS_WD) / TS_WD,
				vok ? "all proofs verify" : "PROOF REJECTED",
				vbad ? ", BUT A WRONG PLAINTEXT VERIFIED" : ", wrong plaintexts rejected");
		if (ahead > 0) {
			/* material made = attempts used + what is left over, counted by
			 * the unused comparison masks (the rest is budgeted alike) */
			const double made = ts_attempts + (double) (masks.size() - mpos) / NW;
			printf("decryption with material made %d ciphertexts ahead: online %.0f ms "
					"per ciphertext (%.0f ms per Pi_TShort attempt); preprocessing "
					"%.0f ms in all, %.0f ms per ciphertext as run, for %.1f attempts' "
					"worth (%d used): %.0f ms per attempt, so %.0f ms per ciphertext "
					"at %.2f attempts per batch of %d, plus conversion pairs %.0f ms; "
					"%d of %d batches still generated on demand (%.0f ms, excluded "
					"from online)\n", ahead, (t_dec - t_prep) / NCT,
					(t_dec - t_prep) / ts_attempts, t_ahead, t_ahead / NCT, made,
					ts_attempts, t_ahead / made, mrej / TS_WD * t_ahead / made,
					mrej, TS_WD, t_pairs / NCT, spills, nbatches, t_prep);
		} else if (mpc.prep_ms() >= 0) {
			printf("decryption per ciphertext (Pi*_ModConv and Pi_TShort): %.0f ms, "
					"of which preprocessing %.0f ms and online %.0f ms; plus "
					"conversion pairs %.0f ms per ciphertext, made in advance\n",
					t_dec / NCT, t_prep / NCT, (t_dec - t_prep) / NCT,
					t_pairs / NCT);
		}
		if (mpc.used_triples() && ts_attempts > 0) {
			printf("Pi_TShort material per attempt: comparison masks %zu triples and "
					"%zu bits; the rest %zu triples and %zu bits\n",
					tri_in_masks / ts_attempts, bits_in_masks / ts_attempts,
					(tshort_tri - tri_in_masks) / ts_attempts,
					(tshort_bits - bits_in_masks) / ts_attempts);
		}
		if (cb_calls) printf("CheckBound: %.1f rounds and %.0f products per call (%zu calls)\n",
				(double) cb_rounds / cb_calls, (double) cb_products / cb_calls, cb_calls);
		printf("Pi_TShort per attempt: bits for y, r %.0f ms, commit/open t %.0f ms, "
				"CheckBound %.0f ms, comparison masks %.0f ms; final openings %.0f ms "
				"per ciphertext (batch size %d)\n", ts_bits / ts_attempts,
				ts_commit / ts_attempts, ts_check / ts_attempts,
				t_masks / ts_attempts, ts_open / NCT, OnlineOptions::singleton.batch_size);
	}

	bgv_ct_clear(&ct);
	bgv_rand_clear(&e);
	ring_clear(m);
	ring_clear(x);
	ring_clear(t);
	ring_clear(xp);
	bgv_pk_clear(&pk);
	tshort_finish();
	ring_finish();
	/* the key shares, and the witness built from them */
	sodium_memzero(sk.data(), sizeof(SShare) * sk.size());
	sodium_memzero(w.data(), sizeof(SShare) * w.size());
	int rc = (ok && vok && !vbad) ? 0 : 1;
	if (mpc.dirty_exit()) {
		fflush(stdout);
		fflush(stderr);
		_exit(rc);
	}
	return rc;
}
