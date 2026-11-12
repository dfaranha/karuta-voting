/**
 * @file
 *
 * An honest-majority Shamir backend for any n >= 3 and t = floor((n - 1) / 2)
 * corruptions: the protocol of [GS20] (Goyal-Song, "Malicious security comes
 * free in honest-majority MPC"), which [57] (Goyal-Song-Zhu, "Guaranteed
 * output delivery comes free in honest majority MPC", CRYPTO 2020) compiles
 * into one with guaranteed output delivery. This is milestone 1 of
 * PLAN-GSZ.md: SECURITY WITH ABORT. Every check that fails makes this party
 * abort (exit with a message); identifying the cheater and continuing
 * (dispute control, the verifiable system of [57] section 5) is milestones 2
 * and 3. Single-threaded, on MP-SPDZ's networking (Player, over TLS) and
 * field (gfp).
 *
 * Sharings are degree t over the evaluation points x_i = i + 1.
 *
 * Randomness (DN07; [57] Protocols 2 and 3): every party deals random degree-t
 * sharings (Rand), or pairs of degree-t and degree-2t sharings of one secret
 * (DoubleRand), and every batch of n dealings gives t + 1 outputs through a
 * (t + 1) x n Vandermonde matrix M (M[k][i] = x_i^k): any t + 1 columns are
 * invertible, so the outputs are uniform and unknown to the t corrupt
 * dealers.
 *
 * Products (DN07, [57] PartialMult, with Corr empty): with a double sharing
 * ([r]_t, [r]_2t), every party sends its share of [e]_2t = [x]_t [y]_t +
 * [r]_2t (or of an inner product) to the king, who reconstructs e from 2t + 1
 * shares and deals [e]_t; then [z]_t = [e]_t - [r]_t. Two rounds per batch.
 * A corrupt party can add any error to e: products are unverified until the
 * check below.
 *
 * The check ([GS20], [57] section 4.4, without the virtual transcripts, which
 * are for finding the cheater): before anything that depends on unchecked
 * products is opened, the batch of m products (x_i, y_i, z_i) is checked:
 *   - De-Linearization: with public random rho_i, the inner-product tuple
 *     ((rho_i x_i)_i, (y_i)_i, sum rho_i z_i), wrong with probability 1 - 1/q
 *     if any product is (independent rho_i instead of the paper's powers of
 *     one lambda, so that the error does not grow with m);
 *   - Dimension-Reduction, repeated: split the tuple into k parts, compute k - 1
 *     of the k partial inner products and the products at k - 1 more points of
 *     the interpolating polynomials (one round with the king), and evaluate
 *     the polynomials at a public random lambda: a tuple k times shorter, wrong
 *     unless lambda is one of 2k - 2 roots;
 *   - Randomization: at the last step, a random tuple ([a], [b], [ab]) joins
 *     the parts, so that opening the final tuple reveals nothing else;
 *   - the final multiplication tuple is opened and checked.
 * The paper takes its challenges in an extension field K with |K| >= 2^kappa;
 * here they are in F_q (41 bits) and the check is repeated (reps, chosen per
 * batch for 2^-80).
 *
 * Challenges: every party commits (SHA-256) to a batch of 32-byte seeds in
 * advance; a challenge is the hash of every party's next revealed seed, so
 * that no party can choose it.
 *
 * Openings: every party sends its shares to all and checks that the n shares
 * lie on a polynomial of degree t (the honest parties' t + 1 shares fix it).
 *
 * Broadcast, for the commitments and reveals: echo broadcast with abort
 * (send, then compare digests of what everyone received). Security with
 * abort needs no more; guaranteed output delivery with t >= n/3 needs a
 * signed broadcast (Dolev-Strong), which comes with milestone 2.
 */

#ifndef KARUTA_GSZ_HPP
#define KARUTA_GSZ_HPP

#include "mpc.hpp"

#include <sodium.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <map>
#include <stdexcept>

class GszMPC : public MPC {
	CryptoPlayer& P;
	const int n, me, t;
	size_t batch;
	double timeout;
	PRNG G;
	int king = 0;		/* the first party not in Corr */
	const int K = 8;	/* compression factor of the check */

	/* Dispute control ([57] section 3.2): public sets, the same at every
	 * honest party, changed only from broadcast values (sync, coins). A
	 * party in dispute with more than t others is in Corr, and in dispute
	 * with everyone. Parties in dispute do not talk to each other: a dealer
	 * gives zero shares to the parties it is in dispute with, and the king
	 * gets the shares of those it is in dispute with through a relay. */
	std::vector<char> corr;
	std::vector<std::vector<char>> disp;
	size_t epoch = 0;	/* bumped whenever corr or disp changes */
	/* local: peers that missed a deadline or sent a malformed message since
	 * the last sync, to be accused there; and peers still waited for */
	std::vector<char> accuse, live;
	size_t region_epoch = 0;
	size_t st_syncs = 0, st_disputes = 0, st_reruns = 0;

	std::vector<Field> X;			/* x_i = i + 1 */
	std::vector<std::vector<Field>> M;	/* (t + 1) x n Vandermonde, M[k][i] = x_i^k */
	std::vector<Field> lag_t;		/* Lagrange at 0 from parties 0..t */
	std::vector<Field> lag_2t;		/* Lagrange at 0 from parties 0..2t */
	std::vector<std::vector<Field>> ext_t;	/* ext_t[j][i]: party j's share from parties 0..t */

	/* pools */
	std::vector<Field> rnd;			/* degree t */
	size_t rpos = 0;
	std::vector<Field> dbl1, dbl2;		/* ([r]_t, [r]_2t) */
	size_t dpos = 0;
	std::vector<Field> bits;
	size_t bpos = 0;

	/* products made since the last check: shares of x, y, z */
	std::vector<Field> px, py, pz;

	/* coins: my seeds and everyone's commitments, in batches */
	std::vector<std::array<unsigned char, 32>> my_seeds;
	std::vector<std::vector<std::array<unsigned char, 32>>> commits;	/* [party][k] */
	size_t cpos = 0, coin_ctr = 0;

	std::string cheat;	/* KARUTA_CHEAT=party:mode, for tests */

	/* statistics */
	size_t st_rounds = 0, st_sent = 0, st_products = 0, st_bits = 0;
	size_t st_checks = 0, st_checked = 0, st_check_rounds = 0, st_opened = 0;
	double prep_total = 0, check_ms = 0;
	int prep_depth = 0;
	struct PrepTimer {
		GszMPC& m;
		std::chrono::steady_clock::time_point t0;
		PrepTimer(GszMPC& m) : m(m), t0(std::chrono::steady_clock::now()) { m.prep_depth++; }
		~PrepTimer() {
			if (--m.prep_depth == 0) {
				m.prep_total += std::chrono::duration<double, std::milli>(
						std::chrono::steady_clock::now() - t0).count();
			}
		}
	};

	[[noreturn]] void abort_with(const char *why) {
		fprintf(stderr, "gsz: party %d: ABORT: %s\n", me, why);
		fflush(stdout);
		fflush(stderr);
		_exit(4);
	}

	/* whether this party exchanges messages with j */
	bool talks(int j) const {
		return j != me && !corr[j] && !disp[me][j] && live[j];
	}

	int ndisp(int p) const {
		int c = 0;
		for (int q = 0; q < n; q++) c += q != p && disp[p][q];
		return c;
	}

	void make_corr(int p) {
		if (corr[p]) return;
		corr[p] = 1;
		for (int q = 0; q < n; q++) {
			if (q != p) disp[p][q] = disp[q][p] = 1;
		}
		epoch++;
		if (me == p) {
			/* only a deviating party is ever put in Corr */
			fprintf(stderr, "gsz: party %d: identified as corrupt, stopping\n", me);
			fflush(stdout);
			fflush(stderr);
			_exit(2);
		}
		if (me == 0 || (corr[0] && me == king)) fprintf(stderr, "gsz: party %d identified as corrupt\n", p);
		/* random sharings must be zero at every party in Corr (Refresh,
		 * PartialMult): the pools made before are dropped */
		rnd.clear();
		rpos = 0;
		dbl1.clear();
		dbl2.clear();
		dpos = 0;
		while (corr[king]) king++;
	}

	void dispute(int i, int j) {
		if (i == j || disp[i][j]) return;
		disp[i][j] = disp[j][i] = 1;
		epoch++;
		st_disputes++;
		for (int p : { i, j }) {
			if (!corr[p] && ndisp(p) > t) make_corr(p);
		}
	}

	/* Accusations, by broadcast: every party broadcasts the peers it
	 * accuses; each accusation by a party not in Corr is a dispute, and a
	 * party whose broadcast fails is in Corr. Returns whether corr or disp
	 * changed. */
	bool sync() {
		const size_t e0 = epoch;
		octetStream o;
		std::vector<uint8_t> mask(n, 0);
		for (int j = 0; j < n; j++) mask[j] = accuse[j];
		o.append(mask.data(), n);
		std::vector<octetStream> got;
		std::vector<char> none;
		bcast(o, got, &none, n);
		accuse.assign(n, 0);
		st_syncs++;
		for (int i = 0; i < n; i++) {
			if (corr[i]) continue;
			if (none[i] || got[i].get_length() != (size_t) n) {
				make_corr(i);
				continue;
			}
			for (int j = 0; j < n; j++) {
				if (got[i].get_data()[j] && !corr[j]) dispute(i, j);
			}
		}
		return epoch != e0;
	}

	/*------------------------------------------------------------------------*/
	/* Messages                                                               */
	/*------------------------------------------------------------------------*/

	static size_t packed_bytes(size_t k) {
		return (k * Q_BITS + 7) / 8;
	}

	static void pack(octetStream& o, const std::vector<Field>& v) {
		const size_t nb = packed_bytes(v.size());
		std::vector<uint8_t> buf(nb + 8, 0);
		for (size_t i = 0; i < v.size(); i++) {
			const size_t pos = i * Q_BITS;
			uint64_t w;
			memcpy(&w, &buf[pos >> 3], 8);
			w |= field_raw(v[i]) << (pos & 7);
			memcpy(&buf[pos >> 3], &w, 8);
		}
		o.append(buf.data(), nb);
	}

	/* k elements from a peer, zeros if this party does not talk to it (a
	 * dispute, Corr, or silent: then it gave zero shares or was accused). A
	 * malformed message is read as zeros, and its sender accused. */
	void unpack(octetStream& o, size_t k, std::vector<Field>& out, int from) {
		out.assign(k, Field());
		if (from != me && !talks(from)) return;
		const size_t nb = packed_bytes(k);
		if (o.get_length() != nb) {
			accuse[from] = 1;
			return;
		}
		std::vector<uint8_t> buf(nb + 8, 0);
		memcpy(buf.data(), o.get_data(), nb);
		const uint64_t mask = ((uint64_t) 1 << Q_BITS) - 1;
		for (size_t i = 0; i < k; i++) {
			const size_t pos = i * Q_BITS;
			uint64_t w;
			memcpy(&w, &buf[pos >> 3], 8);
			const uint64_t x = (w >> (pos & 7)) & mask;
			if (x >= RING_Q) {
				accuse[from] = 1;
				out.assign(k, Field());
				return;
			}
			out[i] = field_from_raw(x);
		}
	}

	/* out[j] to each j this party talks to, in[j] from each, one round with a
	 * deadline; a peer that misses it is accused at the next sync and not
	 * waited for any more */
	void xchg(std::vector<octetStream>& out, std::vector<octetStream>& in) {
		out.resize(n);
		size_t cap = 0;
		for (int j = 0; j < n; j++) cap = std::max(cap, out[j].get_length());
		in.assign(n, octetStream());
		st_rounds++;
		if (cheat.rfind("crash@", 0) == 0 && st_rounds >= strtoul(cheat.c_str() + 6, nullptr, 10)) {
			fflush(stdout);
			_exit(3);
		}
		if (cheat.rfind("silent@", 0) == 0 && st_rounds >= strtoul(cheat.c_str() + 7, nullptr, 10)) {
			for (;;) pause();
		}
		std::vector<octetStream *> os(n, nullptr), is(n, nullptr);
		std::vector<char> ok(n, 0);
		for (int j = 0; j < n; j++) {
			if (!talks(j)) continue;
			ok[j] = 1;
			os[j] = new octetStream(out[j]);
			is[j] = new octetStream();
			/* every round is symmetric up to the king's: the longest message
			 * this party sends, or what it expects back */
			is[j]->max_receive = rx_cap ? rx_cap : cap + 64;
			st_sent += out[j].get_length();
		}
		P.send_receive_live(os, is, ok, timeout);
		for (int j = 0; j < n; j++) {
			if (!os[j]) continue;
			if (!ok[j]) {
				/* its buffers stay with the pending request: leaked on purpose */
				fprintf(stderr, "gsz: party %d: no message from party %d within %.0f s, "
						"or its connection failed\n", me, j, timeout);
				live[j] = 0;
				accuse[j] = 1;
				continue;
			}
			in[j] = *is[j];
			delete os[j];
			delete is[j];
		}
		rx_cap = 0;
	}
	size_t rx_cap = 0;	/* for the next xchg: the most bytes accepted, if not symmetric */

	/* Echo broadcast with abort: got[s] is what s sent, and every honest
	 * party that does not abort got the same. Only for setting up the PKI. */
	void echo_bcast(const octetStream& mine, std::vector<octetStream>& got) {
		std::vector<octetStream> out(n, mine), r1, r2;
		xchg(out, r1);
		r1[me] = mine;
		octetStream dig;
		for (int s = 0; s < n; s++) {
			unsigned char h[crypto_hash_sha256_BYTES];
			crypto_hash_sha256(h, r1[s].get_data(), r1[s].get_length());
			dig.append(h, sizeof(h));
		}
		std::vector<octetStream> out2(n, dig);
		xchg(out2, r2);
		for (int j = 0; j < n; j++) {
			if (j == me || corr[j]) continue;
			if (accuse[j]) abort_with("a party is silent at setup");
			if (r2[j].get_length() != dig.get_length()
					|| memcmp(r2[j].get_data(), dig.get_data(), dig.get_length()) != 0) {
				abort_with("a broadcast was not received the same by all");
			}
		}
		got = r1;
	}

	/* Signing keys for the broadcast: Ed25519 per party. The public keys are
	 * exchanged at setup and checked to be the same at every party (a
	 * deployment would fix this PKI in advance). */
	unsigned char sign_sk[crypto_sign_SECRETKEYBYTES];
	std::vector<std::array<unsigned char, crypto_sign_PUBLICKEYBYTES>> sign_pk;
	uint64_t bc_session = 0;
	size_t st_bcasts = 0;

	void pki_setup() {
		std::array<unsigned char, crypto_sign_PUBLICKEYBYTES> pk;
		crypto_sign_keypair(pk.data(), sign_sk);
		octetStream o;
		o.append(pk.data(), pk.size());
		std::vector<octetStream> got;
		echo_bcast(o, got);
		sign_pk.assign(n, pk);
		for (int i = 0; i < n; i++) {
			if (corr[i]) continue;
			if (got[i].get_length() != pk.size()) abort_with("a malformed signing key");
			memcpy(sign_pk[i].data(), got[i].get_data(), pk.size());
		}
	}

	typedef std::array<unsigned char, crypto_sign_BYTES> Sig;

	void ds_digest(unsigned char h[32], uint64_t sess, uint32_t s, const std::string& m) const {
		crypto_hash_sha256_state st;
		crypto_hash_sha256_init(&st);
		crypto_hash_sha256_update(&st, (const unsigned char *) "karuta/gsz/ds", 13);
		crypto_hash_sha256_update(&st, (const unsigned char *) &sess, 8);
		crypto_hash_sha256_update(&st, (const unsigned char *) &s, 4);
		crypto_hash_sha256_update(&st, (const unsigned char *) m.data(), m.size());
		crypto_hash_sha256_final(&st, h);
	}

	struct DsEntry {
		uint32_t s;
		std::string m;
		std::vector<std::pair<uint32_t, Sig>> chain;
	};

	static void put32(octetStream& o, uint32_t v) {
		o.append((const octet *) &v, 4);
	}

	/* Broadcast (Dolev-Strong, with signatures; t + 1 rounds, any t < n):
	 * every party broadcasts its message, at most maxlen bytes. Afterwards
	 * every honest party has the same got[s] for every sender s, s's message
	 * if s is honest; none[s] is set, and got[s] empty, at every honest party
	 * alike when s sent no valid message or two different ones. In round r a
	 * party accepts a message of s that carries r valid signatures of
	 * distinct parties, s's first, and, if r <= t, relays it with its own
	 * signature added; a message accepted by an honest party in round t + 1
	 * carries an honest signature, so every honest party accepted it by then.
	 * At most two messages per sender are kept and relayed: two prove that it
	 * equivocated. */
	void bcast(const octetStream& mine, std::vector<octetStream>& got,
			std::vector<char> *none = nullptr, size_t maxlen = 0) {
		const uint64_t sess = bc_session++;
		st_bcasts++;
		if (maxlen == 0) maxlen = mine.get_length();
		std::vector<std::vector<std::string>> acc(n);
		std::vector<DsEntry> pend;
		{
			DsEntry e;
			e.s = me;
			e.m.assign((const char *) mine.get_data(), mine.get_length());
			unsigned char h[32];
			ds_digest(h, sess, me, e.m);
			Sig sg;
			crypto_sign_detached(sg.data(), nullptr, h, 32, sign_sk);
			e.chain.push_back({ (uint32_t) me, sg });
			acc[me].push_back(e.m);
			pend.push_back(e);
		}
		/* the most bytes a party may send in a round: two messages per sender */
		const size_t ent = 12 + maxlen + (size_t) (t + 1) * (4 + crypto_sign_BYTES);
		for (int r = 1; r <= t + 1; r++) {
			std::vector<octetStream> out(n), in;
			octetStream bundle;
			put32(bundle, pend.size());
			for (auto& e : pend) {
				put32(bundle, e.s);
				put32(bundle, e.m.size());
				bundle.append((const octet *) e.m.data(), e.m.size());
				put32(bundle, e.chain.size());
				for (auto& c : e.chain) {
					put32(bundle, c.first);
					bundle.append(c.second.data(), c.second.size());
				}
			}
			for (int j = 0; j < n; j++) out[j] = bundle;
			if (cheat == "bcast" && r == 1) {
				/* equivocate: another message of the same length to the
				 * next party */
				DsEntry e = pend[0];
				if (e.m.empty()) e.m.push_back('!');
				else e.m[0] ^= 1;
				unsigned char h[32];
				ds_digest(h, sess, me, e.m);
				crypto_sign_detached(e.chain[0].second.data(), nullptr, h, 32, sign_sk);
				octetStream b2;
				put32(b2, 1);
				put32(b2, e.s);
				put32(b2, e.m.size());
				b2.append((const octet *) e.m.data(), e.m.size());
				put32(b2, 1);
				put32(b2, e.chain[0].first);
				b2.append(e.chain[0].second.data(), crypto_sign_BYTES);
				out[(me + 1) % n] = b2;
			}
			rx_cap = 4 + 2 * (size_t) n * ent + 64;
			xchg(out, in);
			pend.clear();
			for (int j = 0; j < n; j++) {
				if (j == me) continue;
				const octet *p = in[j].get_data();
				const size_t len = in[j].get_length();
				size_t pos = 0;
				auto get32 = [&](uint32_t& v) {
					if (pos + 4 > len) return false;
					memcpy(&v, p + pos, 4);
					pos += 4;
					return true;
				};
				uint32_t cnt;
				if (!get32(cnt)) continue;
				for (uint32_t k = 0; k < cnt && k < 2 * (uint32_t) n; k++) {
					DsEntry e;
					uint32_t ml, cl;
					if (!get32(e.s) || !get32(ml) || ml > maxlen || pos + ml > len) break;
					e.m.assign((const char *) p + pos, ml);
					pos += ml;
					if (!get32(cl) || cl > (uint32_t) n) break;
					bool ok = cl == (uint32_t) r && e.s < (uint32_t) n;
					std::vector<char> seen(n, 0);
					for (uint32_t c = 0; c < cl; c++) {
						uint32_t who;
						Sig sg;
						if (!get32(who) || pos + crypto_sign_BYTES > len) { ok = false; cl = 0; break; }
						memcpy(sg.data(), p + pos, crypto_sign_BYTES);
						pos += crypto_sign_BYTES;
						if (who >= (uint32_t) n || seen[who] || (c == 0 && who != e.s)) ok = false;
						else seen[who] = 1;
						e.chain.push_back({ who, sg });
					}
					if (!ok || seen[me]) continue;
					auto& a = acc[e.s];
					if (a.size() >= 2 || std::find(a.begin(), a.end(), e.m) != a.end()) continue;
					unsigned char h[32];
					ds_digest(h, sess, e.s, e.m);
					for (auto& c : e.chain) {
						if (crypto_sign_verify_detached(c.second.data(), h, 32, sign_pk[c.first].data()) != 0) {
							ok = false;
							break;
						}
					}
					if (!ok) continue;
					a.push_back(e.m);
					if (r <= t) {
						Sig sg;
						crypto_sign_detached(sg.data(), nullptr, h, 32, sign_sk);
						e.chain.push_back({ (uint32_t) me, sg });
						pend.push_back(e);
					}
				}
			}
		}
		got.assign(n, octetStream());
		if (none) none->assign(n, 0);
		for (int s = 0; s < n; s++) {
			if (acc[s].size() == 1) {
				got[s].append((const octet *) acc[s][0].data(), acc[s][0].size());
			} else if (none) {
				(*none)[s] = 1;
			}
		}
	}

	/*------------------------------------------------------------------------*/
	/* Shamir                                                                 */
	/*------------------------------------------------------------------------*/

	/* Dealing with fixed points. A Dealer for degree d and a set of fixed
	 * points (party indices, -1 for x = 0) gives every party's share as a
	 * combination of the values at d + 1 points: the fixed ones, then free
	 * ones (the first parties not fixed), which take random values. */
	struct Dealer {
		std::vector<int> pts;			/* d + 1 points: fixed, then free */
		size_t nfixed;
		std::vector<std::vector<Field>> basis;	/* basis[j][k] = L_k(x_j) */
	};
	std::map<std::string, Dealer> dealers;

	Field xof(int p) const {
		return p < 0 ? Field() : X[p];
	}

	const Dealer& dealer(int d, const std::vector<int>& fixed) {
		std::string key = std::to_string(d) + ":";
		for (int f : fixed) key += std::to_string(f) + ",";
		auto it = dealers.find(key);
		if (it != dealers.end()) return it->second;
		Dealer D;
		D.pts = fixed;
		D.nfixed = fixed.size();
		for (int p = 0; p < n && (int) D.pts.size() < d + 1; p++) {
			if (std::find(fixed.begin(), fixed.end(), p) == fixed.end()) D.pts.push_back(p);
		}
		if ((int) D.pts.size() != d + 1 || (int) fixed.size() > d + 1) {
			abort_with("too many fixed points for a dealing");
		}
		D.basis.assign(n, std::vector<Field>(d + 1));
		for (int j = 0; j < n; j++) {
			for (int k = 0; k <= d; k++) {
				Field num = u64_to_field(1), den = u64_to_field(1);
				for (int l = 0; l <= d; l++) {
					if (l == k) continue;
					num = fmul(num, fsub(X[j], xof(D.pts[l])));
					den = fmul(den, fsub(xof(D.pts[k]), xof(D.pts[l])));
				}
				D.basis[j][k] = fmul(num, den.invert());
			}
		}
		return dealers.emplace(key, D).first->second;
	}

	/* shares of a random degree-d polynomial f with f(0) = s and f = 0 at
	 * the parties marked in zero (at most d of them) */
	void deal(const Field& s, int d, std::vector<Field>& sh, const std::vector<char> *zero = nullptr) {
		std::vector<int> fixed = { -1 };
		if (zero) {
			for (int p = 0; p < n; p++) {
				if ((*zero)[p]) fixed.push_back(p);
			}
		}
		if (fixed.size() == 1) {
			std::vector<Field> c(d + 1);
			c[0] = s;
			for (int k = 1; k <= d; k++) c[k] = frand(G);
			sh.assign(n, Field());
			for (int i = 0; i < n; i++) {
				Field acc = c[d];
				for (int k = d - 1; k >= 0; k--) acc = fadd(fmul(acc, X[i]), c[k]);
				sh[i] = acc;
			}
			return;
		}
		std::vector<Field> vals(d + 1);
		vals[0] = s;
		for (size_t k = fixed.size(); k <= (size_t) d; k++) vals[k] = frand(G);
		deal_vals(dealer(d, fixed), vals, sh);
	}

	void deal_vals(const Dealer& D, const std::vector<Field>& vals, std::vector<Field>& sh) {
		sh.assign(n, Field());
		for (int j = 0; j < n; j++) {
			Field acc;
			for (size_t k = 0; k < vals.size(); k++) acc = fadd(acc, fmul(D.basis[j][k], vals[k]));
			sh[j] = acc;
		}
	}

	/* Lagrange coefficients at x for the points of the given parties */
	std::vector<Field> lagrange_set(const std::vector<int>& ps, const Field& x) const {
		std::vector<Field> l(ps.size());
		for (size_t i = 0; i < ps.size(); i++) {
			Field num = u64_to_field(1), den = u64_to_field(1);
			for (size_t j = 0; j < ps.size(); j++) {
				if (j == i) continue;
				num = fmul(num, fsub(x, X[ps[j]]));
				den = fmul(den, fsub(X[ps[i]], X[ps[j]]));
			}
			l[i] = fmul(num, den.invert());
		}
		return l;
	}

	/* Lagrange coefficients at x = 0 for the points of parties 0..d */
	std::vector<Field> lagrange0(int d) {
		std::vector<Field> l(d + 1);
		for (int i = 0; i <= d; i++) {
			Field num = u64_to_field(1), den = u64_to_field(1);
			for (int j = 0; j <= d; j++) {
				if (j == i) continue;
				num = fmul(num, X[j]);
				den = fmul(den, fsub(X[j], X[i]));
			}
			l[i] = fmul(num, den.invert());
		}
		return l;
	}

	/*------------------------------------------------------------------------*/
	/* Rand and DoubleRand (DN07)                                             */
	/*------------------------------------------------------------------------*/

	/* Rand and DoubleRand: B dealings per party not in Corr, each of `width`
	 * values (1 for Rand; 2 for DoubleRand: degree t and 2t, one secret),
	 * zero at the parties the dealer is in dispute with; Corr's dealings are
	 * all zero. Repeated until no new dispute arises in the round (a silent
	 * or malformed dealer), so that every honest party uses the same
	 * dealings. from[i][b * width + w]. */
	void deal_round(size_t B, bool dbl, std::vector<std::vector<Field>>& from) {
		const size_t w = dbl ? 2 : 1;
		for (;;) {
			std::vector<octetStream> out(n), in;
			std::vector<std::vector<Field>> to(n, std::vector<Field>(w * B));
			std::vector<Field> s1, s2;
			for (size_t b = 0; b < B; b++) {
				const Field sec = frand(G);
				deal(sec, t, s1, &disp[me]);
				if (cheat == "deal" && b == 0) s1[(me + 1) % n] = fadd(s1[(me + 1) % n], u64_to_field(1));
				if (dbl) deal(sec, 2 * t, s2, &disp[me]);
				for (int j = 0; j < n; j++) {
					to[j][w * b] = s1[j];
					if (dbl) to[j][w * b + 1] = s2[j];
				}
			}
			for (int j = 0; j < n; j++) {
				if (talks(j)) pack(out[j], to[j]);
			}
			xchg(out, in);
			from.assign(n, std::vector<Field>());
			for (int i = 0; i < n; i++) {
				if (i == me) from[i] = to[me];
				else if (corr[i]) from[i].assign(w * B, Field());
				else unpack(in[i], w * B, from[i], i);
			}
			if (!sync()) return;
		}
	}

	/* at least need random degree-t sharings in the pool */
	void refill_rand(size_t need) {
		PrepTimer pt(*this);
		const size_t B = (need + t) / (t + 1);	/* dealings per party */
		std::vector<std::vector<Field>> from;
		deal_round(B, false, from);
		rnd.erase(rnd.begin(), rnd.begin() + rpos);
		rpos = 0;
		for (size_t b = 0; b < B; b++) {
			for (int k = 0; k <= t; k++) {
				Field acc;
				for (int i = 0; i < n; i++) acc = fadd(acc, fmul(M[k][i], from[i][b]));
				rnd.push_back(acc);
			}
		}
	}

	Field next_rand() {
		if (rpos == rnd.size()) refill_rand(batch);
		return rnd[rpos++];
	}

	void refill_double(size_t need) {
		PrepTimer pt(*this);
		const size_t B = (need + t) / (t + 1);
		std::vector<std::vector<Field>> from;
		deal_round(B, true, from);
		dbl1.erase(dbl1.begin(), dbl1.begin() + dpos);
		dbl2.erase(dbl2.begin(), dbl2.begin() + dpos);
		dpos = 0;
		for (size_t b = 0; b < B; b++) {
			for (int k = 0; k <= t; k++) {
				Field a1, a2;
				for (int i = 0; i < n; i++) {
					a1 = fadd(a1, fmul(M[k][i], from[i][2 * b]));
					a2 = fadd(a2, fmul(M[k][i], from[i][2 * b + 1]));
				}
				dbl1.push_back(a1);
				dbl2.push_back(a2);
			}
		}
	}

	/*------------------------------------------------------------------------*/
	/* Products through the king (DN07, inner products as in [GS20])          */
	/*------------------------------------------------------------------------*/

	/* the relay between j and the king: the first party not in Corr and in
	 * dispute with neither ([57] section 3.3: one exists) */
	int relay(int j) const {
		for (int p = 0; p < n; p++) {
			if (p != j && p != king && !corr[p] && !disp[p][j] && !disp[p][king]) return p;
		}
		return -1;
	}

	/* Refresh ([57] Protocol 4): xs (any number of shares) becomes a sharing
	 * of the same values that is zero at every party in Corr, through the
	 * king: e = x + r (r random, zero at Corr) from the parties of T (not in
	 * Corr, not in dispute with the king) to the king, who reconstructs e
	 * from t + 1 of them, evaluates it at Corr, and deals o with o(0) = 0,
	 * o = e at Corr and o = 0 at the parties in dispute with it; then x - o.
	 * Two rounds. */
	void refresh(std::vector<Field>& xs) {
		const size_t m = xs.size();
		if (m == 0) return;
		std::vector<int> T;
		for (int p = 0; p < n; p++) {
			if (!corr[p] && !disp[king][p]) T.push_back(p);
		}
		const bool inT = std::find(T.begin(), T.end(), me) != T.end();
		std::vector<Field> e(m);
		for (size_t k = 0; k < m; k++) e[k] = fadd(xs[k], next_rand());
		std::vector<octetStream> out(n), in;
		if (inT && me != king) pack(out[king], e);
		if (me == king) rx_cap = packed_bytes(m) + 64;
		xchg(out, in);
		std::vector<octetStream> out2(n), in2;
		std::vector<Field> o(m);
		if (me == king) {
			std::vector<std::vector<Field>> sh(n);
			std::vector<int> S;
			for (int p : T) {
				if (p == me) sh[p] = e;
				else unpack(in[p], m, sh[p], p);
				if (S.size() < (size_t) t + 1 && (p == me || talks(p))) S.push_back(p);
			}
			/* the fixed points of o: 0 (value 0), Corr (e there), the
			 * parties in dispute with the king but not in Corr (0) */
			std::vector<int> fixed = { -1 }, at_corr;
			for (int p = 0; p < n; p++) {
				if (corr[p]) { fixed.push_back(p); at_corr.push_back(p); }
			}
			for (int p = 0; p < n; p++) {
				if (!corr[p] && disp[king][p]) fixed.push_back(p);
			}
			std::vector<std::vector<Field>> lc(at_corr.size());
			for (size_t c = 0; c < at_corr.size(); c++) lc[c] = lagrange_set(S, X[at_corr[c]]);
			const Dealer& D = dealer(t, fixed);
			std::vector<std::vector<Field>> to(n, std::vector<Field>(m));
			std::vector<Field> vals(t + 1), d;
			for (size_t k = 0; k < m; k++) {
				std::fill(vals.begin(), vals.end(), Field());
				for (size_t c = 0; c < at_corr.size(); c++) {
					Field v;
					for (size_t i = 0; i < S.size(); i++) v = fadd(v, fmul(lc[c][i], sh[S[i]][k]));
					vals[1 + c] = v;
				}
				for (size_t f = fixed.size(); f <= (size_t) t; f++) vals[f] = frand(G);
				deal_vals(D, vals, d);
				for (int p = 0; p < n; p++) to[p][k] = d[p];
			}
			for (int p : T) {
				if (p != me) pack(out2[p], to[p]);
			}
			o = to[me];
		} else {
			rx_cap = packed_bytes(m) + 64;
		}
		xchg(out2, in2);
		if (me != king) {
			if (inT) unpack(in2[king], m, o, king);
			else o.assign(m, Field());	/* zero at the parties in dispute with the king */
		}
		for (size_t k = 0; k < m; k++) xs[k] = fsub(xs[k], o[k]);
	}

	/* z[j] = sum_k x[j][k] y[j][k] for every inner product j (PartialMult,
	 * after Refresh if Corr is not empty); unchecked (the caller records
	 * what must be checked). Two rounds, three with relays. */
	void inner_products(const std::vector<std::vector<Field>>& x,
			const std::vector<std::vector<Field>>& y, std::vector<Field>& z) {
		const size_t m = x.size();
		z.assign(m, Field());
		if (m == 0) return;
		bool any_corr = false;
		for (int p = 0; p < n; p++) any_corr |= corr[p];
		std::vector<std::vector<Field>> xr;
		const std::vector<std::vector<Field>> *xp = &x;
		if (any_corr) {
			/* Refresh every entry of x, flattened */
			std::vector<Field> flat;
			for (auto& v : x) flat.insert(flat.end(), v.begin(), v.end());
			refresh(flat);
			xr.resize(m);
			size_t pos = 0;
			for (size_t j = 0; j < m; j++) {
				xr[j].assign(flat.begin() + pos, flat.begin() + pos + x[j].size());
				pos += x[j].size();
			}
			xp = &xr;
		}
		if (dbl1.size() - dpos < m) refill_double(std::max(batch, m));
		std::vector<Field> e(m), r1(m);
		for (size_t j = 0; j < m; j++) {
			Field acc = dbl2[dpos + j];
			for (size_t k = 0; k < (*xp)[j].size(); k++) acc = fadd(acc, fmul((*xp)[j][k], y[j][k]));
			e[j] = acc;
			r1[j] = dbl1[dpos + j];
		}
		dpos += m;
		if (cheat == "mul" && me != king) e[0] = fadd(e[0], u64_to_field(1));
		/* round 1: shares of [e]_2t to the king, or to the relay */
		std::vector<int> relayed;	/* parties in dispute with the king, not in Corr */
		for (int p = 0; p < n; p++) {
			if (!corr[p] && disp[king][p]) relayed.push_back(p);
		}
		std::vector<octetStream> out(n), in;
		if (me != king) {
			if (!disp[me][king]) pack(out[king], e);
			else {
				const int r = relay(me);
				if (r >= 0) pack(out[r], e);
			}
		}
		rx_cap = packed_bytes(m) + 64;
		xchg(out, in);
		std::vector<std::vector<Field>> via(n);	/* at the king: relayed shares */
		if (!relayed.empty()) {
			/* round 1b: each relay forwards what it got, in party order */
			std::vector<octetStream> outr(n), inr;
			std::vector<int> mine_rel;
			for (int p : relayed) {
				if (relay(p) == me) mine_rel.push_back(p);
			}
			if (!mine_rel.empty() && me != king) {
				std::vector<Field> fw;
				for (int p : mine_rel) {
					std::vector<Field> v;
					unpack(in[p], m, v, p);
					fw.insert(fw.end(), v.begin(), v.end());
				}
				pack(outr[king], fw);
			}
			rx_cap = packed_bytes(m * n) + 64;
			xchg(outr, inr);
			if (me == king) {
				std::vector<std::vector<int>> by(n);
				for (int p : relayed) {
					const int r = relay(p);
					if (r >= 0) by[r].push_back(p);
				}
				for (int r = 0; r < n; r++) {
					if (by[r].empty()) continue;
					std::vector<Field> fw;
					unpack(inr[r], m * by[r].size(), fw, r);
					for (size_t i = 0; i < by[r].size(); i++) {
						via[by[r][i]].assign(fw.begin() + i * m, fw.begin() + (i + 1) * m);
					}
				}
			}
		}
		/* round 2: the king deals [e]_t, zero at the parties in dispute with it */
		std::vector<octetStream> out2(n), in2;
		std::vector<Field> mine(m);
		if (me == king) {
			std::vector<std::vector<Field>> sh(n);
			for (int i = 0; i < n; i++) {
				if (i == me) sh[i] = e;
				else if (corr[i]) sh[i].assign(m, Field());	/* zero after Refresh */
				else if (disp[me][i]) sh[i] = via[i].size() == m ? via[i] : std::vector<Field>(m);
				else unpack(in[i], m, sh[i], i);
			}
			std::vector<std::vector<Field>> to(n, std::vector<Field>(m));
			std::vector<Field> d;
			for (size_t j = 0; j < m; j++) {
				Field ev;
				for (int i = 0; i <= 2 * t; i++) ev = fadd(ev, fmul(lag_2t[i], sh[i][j]));
				if (cheat == "king" && j == 0) ev = fadd(ev, u64_to_field(1));
				deal(ev, t, d, &disp[me]);
				for (int i = 0; i < n; i++) to[i][j] = d[i];
			}
			for (int i = 0; i < n; i++) {
				if (talks(i)) pack(out2[i], to[i]);
			}
			mine = to[me];
		} else {
			rx_cap = packed_bytes(m) + 64;
		}
		xchg(out2, in2);
		if (me != king) {
			if (disp[me][king]) mine.assign(m, Field());
			else unpack(in2[king], m, mine, king);
		}
		for (size_t j = 0; j < m; j++) z[j] = fsub(mine[j], r1[j]);
		st_products += m;
	}

	/*------------------------------------------------------------------------*/
	/* Openings                                                               */
	/*------------------------------------------------------------------------*/

	/* every share to all this party talks to; the value from the shares it
	 * has (its own and those received), at least t + 1 of them (the honest
	 * parties are), which must lie on one polynomial of degree t, or this
	 * party aborts: with omissions only, every honest party gets the same
	 * value. Wrong shares are milestone 2d (an Output with disputes). No
	 * check of pending products: callers do. */
	void open_raw(const std::vector<Field>& mine, std::vector<Field>& sec) {
		const size_t m = mine.size();
		std::vector<octetStream> out(n), in;
		std::vector<Field> sent(mine);
		if (cheat == "open" && m > 0) sent[0] = fadd(sent[0], u64_to_field(1));
		for (int j = 0; j < n; j++) {
			if (talks(j)) pack(out[j], sent);
		}
		xchg(out, in);
		std::vector<std::vector<Field>> sh(n);
		std::vector<int> have;
		for (int i = 0; i < n; i++) {
			if (i == me) { sh[i] = mine; have.push_back(i); continue; }
			if (!talks(i)) continue;
			unpack(in[i], m, sh[i], i);
			if (talks(i) && !accuse[i]) have.push_back(i);
		}
		if ((int) have.size() < t + 1) abort_with("fewer than t + 1 shares to open");
		const std::vector<int> base(have.begin(), have.begin() + t + 1);
		const std::vector<Field> l0 = lagrange_set(base, Field());
		std::vector<std::vector<Field>> ext;
		for (size_t r = t + 1; r < have.size(); r++) ext.push_back(lagrange_set(base, X[have[r]]));
		sec.assign(m, Field());
		for (size_t v = 0; v < m; v++) {
			for (size_t r = t + 1; r < have.size(); r++) {
				Field e;
				for (int i = 0; i <= t; i++) e = fadd(e, fmul(ext[r - t - 1][i], sh[base[i]][v]));
				if (!(e == sh[have[r]][v])) abort_with("an opening is inconsistent");
			}
			Field s;
			for (int i = 0; i <= t; i++) s = fadd(s, fmul(l0[i], sh[base[i]][v]));
			sec[v] = s;
		}
		st_opened += m;
	}

	/*------------------------------------------------------------------------*/
	/* Challenges                                                             */
	/*------------------------------------------------------------------------*/

	void commit_coins(size_t k) {
		my_seeds.resize(k);
		octetStream o;
		for (size_t i = 0; i < k; i++) {
			randombytes_buf(my_seeds[i].data(), 32);
			unsigned char h[crypto_hash_sha256_BYTES];
			crypto_hash_sha256(h, my_seeds[i].data(), 32);
			o.append(h, sizeof(h));
		}
		std::vector<octetStream> got;
		std::vector<char> none;
		bcast(o, got, &none, 32 * k);
		commits.assign(n, std::vector<std::array<unsigned char, 32>>(k));
		for (int i = 0; i < n; i++) {
			if (corr[i]) continue;
			if (none[i] || got[i].get_length() != 32 * k) {
				make_corr(i);	/* its broadcast failed: everyone saw it */
				continue;
			}
			for (size_t c = 0; c < k; c++) memcpy(commits[i][c].data(), got[i].get_data() + 32 * c, 32);
		}
		cpos = 0;
	}

	/* a public 32-byte seed that no party chose */
	void coin(unsigned char seed[32]) {
		if (cpos == my_seeds.size()) commit_coins(64);
		octetStream o;
		o.append(my_seeds[cpos].data(), 32);
		std::vector<octetStream> got;
		std::vector<char> none;
		bcast(o, got, &none, 32);
		crypto_hash_sha256_state st;
		crypto_hash_sha256_init(&st);
		const uint64_t ctr = coin_ctr++;
		crypto_hash_sha256_update(&st, (const unsigned char *) "karuta/gsz/coin", 15);
		crypto_hash_sha256_update(&st, (const unsigned char *) &ctr, 8);
		for (int i = 0; i < n; i++) {
			if (corr[i]) continue;
			unsigned char h[crypto_hash_sha256_BYTES];
			if (none[i] || got[i].get_length() != 32) { make_corr(i); continue; }
			crypto_hash_sha256(h, got[i].get_data(), 32);
			/* a wrong reveal is public: its sender is corrupt */
			if (memcmp(h, commits[i][cpos].data(), 32) != 0) { make_corr(i); continue; }
			crypto_hash_sha256_update(&st, got[i].get_data(), 32);
		}
		crypto_hash_sha256_final(&st, seed);
		cpos++;
	}

	/*------------------------------------------------------------------------*/
	/* The check of products ([GS20])                                         */
	/*------------------------------------------------------------------------*/

	/* Lagrange coefficients, for the points 1..d, of the value at x */
	static std::vector<Field> lagrange_at(int d, const Field& x) {
		std::vector<Field> l(d);
		for (int i = 0; i < d; i++) {
			Field num = u64_to_field(1), den = u64_to_field(1);
			const Field xi = u64_to_field(i + 1);
			for (int j = 0; j < d; j++) {
				if (j == i) continue;
				const Field xj = u64_to_field(j + 1);
				num = fmul(num, fsub(x, xj));
				den = fmul(den, fsub(xi, xj));
			}
			l[i] = fmul(num, den.invert());
		}
		return l;
	}

	/* a challenge in F_q outside the interpolation points 1..avoid */
	Field challenge(int avoid) {
		unsigned char seed[32];
		coin(seed);
		PRNG R;
		R.SetSeed(seed);
		for (;;) {
			const Field l = frand(R);
			if (field_to_u64(l) == 0 || field_to_u64(l) > (uint64_t) avoid) return l;
		}
	}

	/* One repetition of the check of (px, py, pz). */
	bool check_once(const std::vector<Field>& qx, const std::vector<Field>& qy,
			const std::vector<Field>& qz) {
		const size_t m = qz.size();
		/* De-Linearization, with independent rho_i from a coin */
		unsigned char seed[32];
		coin(seed);
		PRNG R;
		R.SetSeed(seed);
		std::vector<Field> x(m), y(qy);
		Field z;
		for (size_t i = 0; i < m; i++) {
			const Field rho = frand(R);
			x[i] = fmul(rho, qx[i]);
			z = fadd(z, fmul(rho, qz[i]));
		}
		/* Dimension-Reduction while the tuple is longer than K */
		while (x.size() > (size_t) K) {
			const size_t L = (x.size() + K - 1) / K;
			x.resize(L * K);
			y.resize(L * K);
			/* the parts at points 1..K, and their extensions at K+1..2K-1 */
			std::vector<std::vector<Field>> fx(2 * K - 1, std::vector<Field>(L)),
					fy(2 * K - 1, std::vector<Field>(L));
			for (int j = 0; j < K; j++) {
				std::copy(x.begin() + j * L, x.begin() + (j + 1) * L, fx[j].begin());
				std::copy(y.begin() + j * L, y.begin() + (j + 1) * L, fy[j].begin());
			}
			for (int p = K; p < 2 * K - 1; p++) {
				const std::vector<Field> l = lagrange_at(K, u64_to_field(p + 1));
				for (size_t e = 0; e < L; e++) {
					Field ax, ay;
					for (int j = 0; j < K; j++) {
						ax = fadd(ax, fmul(l[j], fx[j][e]));
						ay = fadd(ay, fmul(l[j], fy[j][e]));
					}
					fx[p][e] = ax;
					fy[p][e] = ay;
				}
			}
			/* inner products at points 1..K-1 and K+1..2K-1, one king round */
			std::vector<std::vector<Field>> ax, ay;
			for (int p = 0; p < 2 * K - 1; p++) {
				if (p == K - 1) continue;
				ax.push_back(fx[p]);
				ay.push_back(fy[p]);
			}
			std::vector<Field> got;
			inner_products(ax, ay, got);
			std::vector<Field> h(2 * K - 1);
			for (int p = 0, g = 0; p < 2 * K - 1; p++) {
				if (p == K - 1) continue;
				h[p] = got[g++];
			}
			Field rest = z;
			for (int p = 0; p < K - 1; p++) rest = fsub(rest, h[p]);
			h[K - 1] = rest;
			const Field lambda = challenge(2 * K - 1);
			const std::vector<Field> lk = lagrange_at(K, lambda), l2 = lagrange_at(2 * K - 1, lambda);
			std::vector<Field> nx(L), ny(L);
			for (size_t e = 0; e < L; e++) {
				Field a, b;
				for (int j = 0; j < K; j++) {
					a = fadd(a, fmul(lk[j], fx[j][e]));
					b = fadd(b, fmul(lk[j], fy[j][e]));
				}
				nx[e] = a;
				ny[e] = b;
			}
			Field nz;
			for (int p = 0; p < 2 * K - 1; p++) nz = fadd(nz, fmul(l2[p], h[p]));
			x.swap(nx);
			y.swap(ny);
			z = nz;
		}
		/* Randomization and the last step: d single products and a random
		 * tuple (a, b, ab) as d + 1 points, extended to 2d + 1 */
		const int d = (int) x.size();
		const int D = d + 1;
		std::vector<Field> fx(2 * D - 1), fy(2 * D - 1);
		for (int j = 0; j < d; j++) {
			fx[j] = x[j];
			fy[j] = y[j];
		}
		fx[d] = next_rand();
		fy[d] = next_rand();
		for (int p = D; p < 2 * D - 1; p++) {
			const std::vector<Field> l = lagrange_at(D, u64_to_field(p + 1));
			Field a, b;
			for (int j = 0; j < D; j++) {
				a = fadd(a, fmul(l[j], fx[j]));
				b = fadd(b, fmul(l[j], fy[j]));
			}
			fx[p] = a;
			fy[p] = b;
		}
		/* products at 1..d-1, the random tuple's at d+1, and at D+1..2D-1 */
		std::vector<std::vector<Field>> ax, ay;
		for (int p = 0; p < 2 * D - 1; p++) {
			if (p == d - 1) continue;
			ax.push_back({ fx[p] });
			ay.push_back({ fy[p] });
		}
		std::vector<Field> got;
		inner_products(ax, ay, got);
		std::vector<Field> h(2 * D - 1);
		for (int p = 0, g = 0; p < 2 * D - 1; p++) {
			if (p == d - 1) continue;
			h[p] = got[g++];
		}
		Field rest = z;
		for (int p = 0; p < d - 1; p++) rest = fsub(rest, h[p]);
		h[d - 1] = rest;
		const Field lambda = challenge(2 * D - 1);
		const std::vector<Field> l1 = lagrange_at(D, lambda), l2 = lagrange_at(2 * D - 1, lambda);
		Field fa, fb, fc;
		for (int j = 0; j < D; j++) {
			fa = fadd(fa, fmul(l1[j], fx[j]));
			fb = fadd(fb, fmul(l1[j], fy[j]));
		}
		for (int p = 0; p < 2 * D - 1; p++) fc = fadd(fc, fmul(l2[p], h[p]));
		std::vector<Field> fin;
		open_raw({ fa, fb, fc }, fin);
		return fmul(fin[0], fin[1]) == fin[2];
	}

	/* Check every product since the last check. Returns 1 if they are
	 * right, 0 if the check failed, -1 if corr or disp changed meanwhile (a
	 * silent party, a failed broadcast): then the products are dropped, to
	 * be made again. With omissions only, a failure with nothing changed
	 * cannot happen; finding the cheater behind it is milestone 2c. */
	int check_products() {
		if (pz.empty()) return 1;
		const auto t0 = std::chrono::steady_clock::now();
		const size_t r0 = st_rounds, e0 = epoch;
		int ok = 1;
		if (sync()) ok = -1;
		else {
			/* the error of one repetition: 1/q for De-Linearization,
			 * 2(K-1)/q per Dimension-Reduction, 2K/q for the last step;
			 * enough repetitions for 2^-80 */
			size_t levels = 0;
			for (size_t sz = pz.size(); sz > (size_t) K; sz = (sz + K - 1) / K) levels++;
			const double err = log2(1.0 + 2.0 * (K - 1) * levels + 2.0 * K) - log2((double) RING_Q);
			const int reps = std::max(1, (int) ceil(80.0 / -err));
			for (int r = 0; r < reps && ok == 1; r++) {
				if (!check_once(px, py, pz)) ok = 0;
			}
			if (sync() || epoch != e0) ok = -1;
		}
		st_checks++;
		st_checked += pz.size();
		px.clear();
		py.clear();
		pz.clear();
		st_check_rounds += st_rounds - r0;
		check_ms += std::chrono::duration<double, std::milli>(
				std::chrono::steady_clock::now() - t0).count();
		return ok;
	}

	/* bits from squares: open a^2 (after checking it), b = (a / sqrt(a^2) + 1) / 2 */
	void refill_bits(size_t k) {
		PrepTimer pt(*this);
		std::vector<std::vector<Field>> a(k), a2(k);
		std::vector<Field> av(k);
		for (size_t i = 0; i < k; i++) {
			av[i] = next_rand();
			a[i] = { av[i] };
		}
		std::vector<Field> sq;
		for (;;) {
			const size_t e0 = epoch;
			inner_products(a, a, sq);
			for (size_t i = 0; i < k; i++) record(av[i], av[i], sq[i]);
			const int c = check_products();
			if (c == 1 && epoch == e0) break;
			if (c == 0 && epoch == e0) abort_with("the check of products failed (finding the cheater: milestone 2c)");
			st_reruns++;
			/* corr changed: the a's (from Rand) may be nonzero at Corr, which
			 * Refresh handles; make the squares again */
		}
		std::vector<Field> v;
		open_raw(sq, v);
		const Field one = u64_to_field(1), half = u64_to_field(2).invert();
		bits.erase(bits.begin(), bits.begin() + bpos);
		bpos = 0;
		for (size_t i = 0; i < k; i++) {
			if (field_to_u64(v[i]) == 0) continue;
			const Field s = sqrt_q(v[i]);
			if (field_to_u64(s) == 0) abort_with("an opened square is not a square");
			bits.push_back(fmul(fadd(fmul(av[i], s.invert()), one), half));
		}
	}

	void record(const Field& x, const Field& y, const Field& z) {
		px.push_back(x);
		py.push_back(y);
		pz.push_back(z);
	}

	/* square roots, q = 5 mod 8 (Atkin), the one below q/2 */
	static Field fpow(Field x, uint64_t e) {
		Field r = u64_to_field(1);
		for (; e; e >>= 1, x = fmul(x, x)) {
			if (e & 1) r = fmul(r, x);
		}
		return r;
	}

	Field sqrt_q(const Field& v) const {
		const Field two = u64_to_field(2), tv = fmul(two, v);
		const Field b = fpow(tv, (RING_Q - 5) / 8);
		const Field i = fmul(tv, fmul(b, b));
		const Field s = fmul(fmul(v, b), fsub(i, u64_to_field(1)));
		if (!(fmul(s, s) == v)) return Field();
		return field_to_u64(s) > RING_Q / 2 ? Field() - s : s;
	}

public:
	GszMPC(CryptoPlayer& P, size_t batch, double timeout) : P(P),
			n(P.num_players()), me(P.my_num()), t((P.num_players() - 1) / 2),
			batch(batch), timeout(timeout) {
		if (n < 3) throw std::runtime_error("gsz: needs n >= 3");
		if (sodium_init() < 0) throw std::runtime_error("gsz: libsodium");
		Field::init_field(bigint((unsigned long) RING_Q));
		conv_init();
		G.ReSeed();
		for (int i = 0; i < n; i++) X.push_back(u64_to_field(i + 1));
		M.assign(t + 1, std::vector<Field>(n));
		for (int i = 0; i < n; i++) {
			Field p = u64_to_field(1);
			for (int k = 0; k <= t; k++) {
				M[k][i] = p;
				p = fmul(p, X[i]);
			}
		}
		lag_t = lagrange0(t);
		lag_2t = lagrange0(2 * t);
		/* party j's share from the shares of parties 0..t */
		ext_t.assign(n, std::vector<Field>(t + 1));
		for (int j = 0; j < n; j++) {
			for (int i = 0; i <= t; i++) {
				Field num = u64_to_field(1), den = u64_to_field(1);
				for (int k = 0; k <= t; k++) {
					if (k == i) continue;
					num = fmul(num, fsub(X[j], X[k]));
					den = fmul(den, fsub(X[i], X[k]));
				}
				ext_t[j][i] = fmul(num, den.invert());
			}
		}
		corr.assign(n, 0);
		disp.assign(n, std::vector<char>(n, 0));
		accuse.assign(n, 0);
		live.assign(n, 1);
		/* a party absent at setup (it never started, so every party sees it
		 * absent) is in Corr from the start */
		for (int j = 0; j < n; j++) {
			if (j != me && P.is_absent(j)) {
				fprintf(stderr, "gsz: party %d: party %d absent at setup, in Corr\n", me, j);
				corr[j] = 1;
				for (int q = 0; q < n; q++) {
					if (q != j) disp[j][q] = disp[q][j] = 1;
				}
			}
		}
		while (corr[king]) king++;
		const char *c = getenv("KARUTA_CHEAT");
		if (c && atoi(c) == me && strchr(c, ':')) cheat = strchr(c, ':') + 1;
		pki_setup();
	}

	const char *name() const {
		return "honest majority, GOD against omissions ([57] milestones 1-2b)";
	}

	/* a failed region is made again until its check passes */
	bool rerun_regions() const { return true; }

	/* communication threads may still be blocked on a silent peer, so the
	 * process must not wait for them at exit */
	bool dirty_exit() const {
		for (int j = 0; j < n; j++) {
			if (j != me && !live[j]) return true;
		}
		return false;
	}

	void open(const std::vector<SShare>& v, size_t off, size_t n_,
			std::vector<uint64_t>& out) {
		/* products outside any region cannot be made again */
		const int c = check_products();
		if (c == 0) abort_with("the check of products failed (finding the cheater: milestone 2c)");
		if (c < 0) abort_with("a party failed during products outside a region");
		std::vector<Field> mine(n_), sec;
		for (size_t i = 0; i < n_; i++) mine[i] = v[off + i];
		open_raw(mine, sec);
		out.resize(n_);
		for (size_t i = 0; i < n_; i++) out[i] = field_to_u64(sec[i]);
	}

	void mul(const std::vector<SShare>& x, const std::vector<SShare>& y,
			std::vector<SShare>& z) {
		const size_t m = x.size();
		if (m == 0) {
			z.clear();
			return;
		}
		std::vector<std::vector<Field>> a(m), b(m);
		for (size_t k = 0; k < m; k++) {
			a[k] = { Field(x[k]) };
			b[k] = { Field(y[k]) };
		}
		std::vector<Field> c;
		inner_products(a, b, c);
		z.resize(m);
		for (size_t k = 0; k < m; k++) {
			record(a[k][0], b[k][0], c[k]);
			z[k] = SShare(c[k]);
		}
	}

	SShare shared_random() {
		return SShare(next_rand());
	}

	SShare bit() {
		if (bpos == bits.size()) refill_bits(batch);
		st_bits++;
		return SShare(bits[bpos++]);
	}

	void fast_begin() {
		if (!pz.empty()) {
			const int c = check_products();
			if (c == 0) abort_with("the check of products failed (finding the cheater: milestone 2c)");
			if (c < 0) abort_with("a party failed during products outside a region");
		}
		region_epoch = epoch;
	}

	/* A region ends before its results are opened: check it now. If a party
	 * failed meanwhile (corr or disp changed), the region is made again. */
	bool fast_end() {
		const int c = check_products();
		/* products made across a change of corr or disp (a party failed
		 * during the region, found by a sync within it) may be wrong: the
		 * region is made again, whatever the check said */
		if (c < 0 || epoch != region_epoch) {
			st_reruns++;
			return false;
		}
		if (c == 0) abort_with("the check of products failed (finding the cheater: milestone 2c)");
		return true;
	}

	void check() {
		const int c = check_products();
		if (c == 0) abort_with("the check of products failed (finding the cheater: milestone 2c)");
		if (c < 0) abort_with("a party failed during products outside a region");
	}

	std::vector<char> eliminated() const {
		return corr;
	}

	/* Corr from key generation (every honest party wrote the same) */
	void set_eliminated(const std::vector<char>& e) {
		for (int i = 0; i < n && i < (int) e.size(); i++) {
			if (e[i] && !corr[i]) make_corr(i);
		}
	}

	void prefill(size_t triples, size_t bits_) {
		(void) triples;
		while (bits.size() - bpos < bits_) {
			refill_bits(std::min(std::max(batch, (size_t) 1), bits_ - (bits.size() - bpos) + 16));
		}
	}

	size_t rounds() const { return st_rounds; }
	size_t products() const { return st_products; }
	size_t used_bits() const { return st_bits; }
	double prep_ms() const { return prep_total; }

	std::string stats() const {
		char b[768];
		std::string cs;
		for (int p = 0; p < n; p++) {
			if (corr[p]) cs += (cs.empty() ? "" : ",") + std::to_string(p);
		}
		snprintf(b, sizeof(b), "gsz: n = %d, t = %d, king %d; Corr {%s}, %zu disputes, "
				"%zu regions made again; %zu rounds; %zu products, "
				"%zu checks covering %zu (%zu rounds, %.0f ms); %zu values opened; %zu broadcasts "
				"(Dolev-Strong, %d rounds each; %zu syncs); sent %.1f MB",
				n, t, king, cs.c_str(), st_disputes, st_reruns, st_rounds, st_products,
				st_checks, st_checked, st_check_rounds, check_ms, st_opened, st_bcasts,
				t + 1, st_syncs, st_sent / 1e6);
		return b;
	}
};

#endif /* KARUTA_GSZ_HPP */
