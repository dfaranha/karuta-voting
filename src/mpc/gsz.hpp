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
#include <deque>
#include <stdexcept>

class GszMPC : public MPC {
	CryptoPlayer& P;
	const int n, me, t;
	size_t batch;
	double timeout;
	PRNG G;
	int king = 0;		/* the first party not in Corr */
	/* compression factor of the check: fewer levels (rounds and coins) for
	 * more local work per level; KARUTA_GSZ_K overrides */
	const int K = getenv("KARUTA_GSZ_K") ? std::max(2, atoi(getenv("KARUTA_GSZ_K"))) : 8;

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
	size_t st_syncs = 0, st_disputes = 0, st_reruns = 0, st_fault_analyses = 0, st_open_retries = 0;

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
	/* Where the double sharings came from, for finding a bad dealer
	 * (Check-DoubleRand): the element of global index g = dbl_base + i is
	 * row k of batch b of the refill containing g; refills keep the dealings
	 * this party received (from) and dealt (to) until no product made with
	 * them is unchecked. */
	struct Refill {
		size_t start, B;
		std::vector<std::vector<Field>> from, to;	/* [party][2b + w] */
	};
	std::deque<Refill> drefills;
	size_t dbl_base = 0;	/* global index of dbl1[0] */

	const Refill *find_refill(size_t g) const {
		for (auto& R : drefills) {
			if (g >= R.start && g < R.start + R.B * (t + 1)) return &R;
		}
		return nullptr;
	}
	std::vector<Field> bits;
	size_t bpos = 0;

	/* products made since the last check: shares of x, y, z */
	/* Transcripts of products ([57] section 4.4), at this party, for finding
	 * the cheater when their check fails: per product its shares of r_t,
	 * r_2t, of e_2t as sent, of e_t as received, of z, and the global index
	 * g of its double sharing; at the king, every party's share of e_2t it
	 * used and of e_t it dealt; at a relay, what it forwarded for each
	 * party. Everything is linear in the products, so the check's linear
	 * maps apply to it as to z. */
	enum { T_RT, T_R2, T_E2, T_ET, T_Z, T_SC };
	struct RecBuf {
		size_t m = 0;
		int king = -1;
		size_t epoch0 = 0;		/* the epoch when its products started */
		std::vector<Field> sc;		/* T_SC per record */
		std::vector<size_t> g;
		std::vector<Field> kk;		/* 2n per record at the king, else empty */
		std::vector<Field> rel;		/* n per record at a relay, else empty */
		void clear() { m = 0; sc.clear(); g.clear(); kk.clear(); rel.clear(); has_kk = has_rel = false; }
		/* kk and rel are kept for every record once any record has them
		 * (zeros for the others) */
		bool has_kk = false, has_rel = false;
		void append(const RecBuf& o, int nn) {
			if (m == 0) king = o.king;
			const bool okk = !o.kk.empty(), orl = !o.rel.empty();
			if (okk && !has_kk) { kk.assign(2 * nn * m, Field()); has_kk = true; }
			if (orl && !has_rel) { rel.assign(nn * m, Field()); has_rel = true; }
			sc.insert(sc.end(), o.sc.begin(), o.sc.end());
			g.insert(g.end(), o.g.begin(), o.g.end());
			if (has_kk) {
				if (okk) kk.insert(kk.end(), o.kk.begin(), o.kk.end());
				else kk.resize(kk.size() + 2 * nn * o.m, Field());
			}
			if (has_rel) {
				if (orl) rel.insert(rel.end(), o.rel.begin(), o.rel.end());
				else rel.resize(rel.size() + nn * o.m, Field());
			}
			m += o.m;
		}
	};

	/* Transcripts of Refresh ([57] section 4.3): per value its shares of x,
	 * x~, r~, of e as sent to the king (parties in T), of o as received;
	 * at the king, every party's e it used and o it dealt (2n). */
	enum { F_X, F_XT, F_R, F_E, F_O, F_SC };
	struct RefBuf {
		size_t m = 0;
		int king = -1;
		bool has_kv = false;
		std::vector<Field> sc, kv;
		void clear() { m = 0; sc.clear(); kv.clear(); has_kv = false; }
		void append(const RefBuf& o, int nn) {
			if (m == 0) king = o.king;
			if (!o.kv.empty() && !has_kv) { kv.assign(2 * nn * m, Field()); has_kv = true; }
			sc.insert(sc.end(), o.sc.begin(), o.sc.end());
			if (has_kv) {
				if (!o.kv.empty()) kv.insert(kv.end(), o.kv.begin(), o.kv.end());
				else kv.resize(kv.size() + 2 * nn * o.m, Field());
			}
			m += o.m;
		}
	};
	RefBuf pref;			/* Refreshes since the last check */

	std::vector<Field> px, py;	/* x (as multiplied, refreshed) and y */
	RecBuf pend;			/* their transcripts, z included */
	size_t pend_epoch = 0;		/* the epoch when the first of them was made */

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
		dbl_base += dbl1.size();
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
		std::vector<octetStream> got;
		bcast(o, got, nullptr, 0);
		st_syncs++;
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
	/* Every broadcast also carries each party's accusations (n bytes after
	 * the payload): they are applied as by sync, so that a separate sync is
	 * needed only where no broadcast follows. got[i] is the payload. */
	void bcast(const octetStream& mine, std::vector<octetStream>& got,
			std::vector<char> *none = nullptr, size_t maxlen = 0) {
		if (maxlen == 0) maxlen = mine.get_length();
		octetStream mm(mine);
		std::vector<uint8_t> mask(n, 0);
		for (int j = 0; j < n; j++) mask[j] = accuse[j];
		mm.append(mask.data(), n);
		std::vector<octetStream> raw;
		std::vector<char> nn;
		ds_bcast(mm, raw, &nn, maxlen + n);
		accuse.assign(n, 0);
		got.assign(n, octetStream());
		if (none) none->assign(n, 0);
		for (int i = 0; i < n; i++) {
			if (nn[i] || raw[i].get_length() < (size_t) n) {
				if (none) (*none)[i] = 1;
				if (!corr[i]) make_corr(i);
				continue;
			}
			const size_t pl = raw[i].get_length() - n;
			got[i].append(raw[i].get_data(), pl);
			if (corr[i]) continue;
			for (int j = 0; j < n; j++) {
				if (raw[i].get_data()[pl + j] && !corr[j]) dispute(i, j);
			}
		}
	}

	void ds_bcast(const octetStream& mine, std::vector<octetStream>& got,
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
	 * all zero. The dealings are checked before use ([57] Verify-Sharing,
	 * with the dispute resolved from broadcast values): every dealer also
	 * deals two random masks; after a coin, every party broadcasts its
	 * shares of two random combinations (each with a mask) of every dealer's
	 * dealings, and every dealer the same combinations of what it dealt to
	 * every party. A dealer whose own combinations are not valid sharings
	 * (degree t, degree 2t with the same secret, zero at the parties in
	 * dispute with it) is in Corr; a receiver that disagrees with a valid
	 * dealer is in dispute with it. The round is repeated until nothing
	 * changes (no dispute, no silent or malformed dealer), so that every
	 * honest party uses the same dealings, all consistent. from[i][b * width
	 * + w] (masks not included). */
	void deal_round(size_t B, bool dbl, std::vector<std::vector<Field>>& from,
			std::vector<std::vector<Field>> *dealt = nullptr) {
		const size_t w = dbl ? 2 : 1, BM = B + 2;	/* with the two masks */
		for (;;) {
			const size_t e0 = epoch;
			std::vector<octetStream> out(n), in;
			std::vector<std::vector<Field>> to(n, std::vector<Field>(w * BM));
			std::vector<Field> s1, s2;
			/* deal: an inconsistent dealing, accounted for as dealt;
			 * dealhide: one wrong share sent, the right one accounted for */
			Field hidden;
			for (size_t b = 0; b < BM; b++) {
				const Field sec = frand(G);
				deal(sec, t, s1, &disp[me]);
				if (cheat == "deal" && b == 0) s1[(me + 1) % n] = fadd(s1[(me + 1) % n], u64_to_field(1));
				if (cheat == "dealhide" && b == 0) hidden = s1[(me + 1) % n];
				if (dbl) deal(sec, 2 * t, s2, &disp[me]);
				for (int j = 0; j < n; j++) {
					to[j][w * b] = s1[j];
					if (dbl) to[j][w * b + 1] = s2[j];
				}
			}
			for (int j = 0; j < n; j++) {
				if (!talks(j)) continue;
				if (cheat == "dealhide" && j == (me + 1) % n) {
					std::vector<Field> bad(to[j]);
					bad[0] = fadd(hidden, u64_to_field(1));
					pack(out[j], bad);
				} else pack(out[j], to[j]);
			}
			xchg(out, in);
			from.assign(n, std::vector<Field>());
			for (int i = 0; i < n; i++) {
				if (i == me) from[i] = to[me];
				else if (corr[i]) from[i].assign(w * BM, Field());
				else unpack(in[i], w * BM, from[i], i);
			}
			/* the check: two combinations per dealer, each with a mask */
			unsigned char seed[32];
			coin(seed);
			if (epoch != e0) continue;
			PRNG R;
			R.SetSeed(seed);
			std::vector<std::vector<Field>> rho(2, std::vector<Field>(B));
			for (int r = 0; r < 2; r++) {
				for (size_t b = 0; b < B; b++) rho[r][b] = frand(R);
			}
			/* mine: [c: received, per dealer d, combination r, width w][D:
			 * dealt, per combination r, width w, recipient j] */
			const size_t nc = (size_t) n * 2 * w, nd = 2 * w * (size_t) n;
			std::vector<Field> msg(nc + nd);
			for (int d = 0; d < n; d++) {
				for (int r = 0; r < 2; r++) {
					for (size_t v = 0; v < w; v++) {
						Field acc = from[d][w * (B + r) + v];
						for (size_t b = 0; b < B; b++) acc = fadd(acc, fmul(rho[r][b], from[d][w * b + v]));
						msg[(d * 2 + r) * w + v] = acc;
					}
				}
			}
			for (int r = 0; r < 2; r++) {
				for (size_t v = 0; v < w; v++) {
					for (int j = 0; j < n; j++) {
						Field acc = to[j][w * (B + r) + v];
						for (size_t b = 0; b < B; b++) acc = fadd(acc, fmul(rho[r][b], to[j][w * b + v]));
						msg[nc + (r * w + v) * n + j] = acc;
					}
				}
			}
			octetStream o;
			pack(o, msg);
			std::vector<octetStream> got;
			std::vector<char> none;
			bcast(o, got, &none, packed_bytes(nc + nd));
			if (epoch != e0) continue;
			std::vector<std::vector<Field>> V(n);
			std::vector<char> A(n, 0);
			for (int i = 0; i < n; i++) {
				if (corr[i]) continue;
				if (i == me) { V[i] = msg; A[i] = 1; continue; }
				if (!unpack_bcast(got[i], nc + nd, V[i])) { make_corr(i); continue; }
				A[i] = 1;
			}
			if (epoch != e0) continue;
			const std::vector<std::vector<char>> disp0(disp);
			std::vector<char> all(n, 1);
			for (int d = 0; d < n; d++) {
				if (!A[d]) continue;
				bool dok = true;
				for (int r = 0; r < 2 && dok; r++) {
					std::vector<Field> dv1(n), dv2(n);
					for (int j = 0; j < n; j++) {
						dv1[j] = V[d][nc + (r * w + 0) * n + j];
						if (dbl) dv2[j] = V[d][nc + (r * w + 1) * n + j];
						if (j != d && disp0[d][j] && !(dv1[j] == Field() && dv2[j] == Field())) dok = false;
					}
					if (dbl) {
						Field s2;
						for (int i = 0; i <= 2 * t; i++) s2 = fadd(s2, fmul(lag_2t[i], dv2[i]));
						if (!on_poly(dv1, all, t, true, s2) || !on_poly(dv2, all, 2 * t)) dok = false;
					} else if (!on_poly(dv1, all, t)) dok = false;
				}
				if (!dok) { make_corr(d); continue; }
				for (int j = 0; j < n; j++) {
					if (j == d || !A[j]) continue;
					bool same = true;
					for (int r = 0; r < 2; r++) {
						for (size_t v = 0; v < w; v++) {
							if (!(V[j][(d * 2 + r) * w + v] == V[d][nc + (r * w + v) * n + j])) same = false;
						}
					}
					if (same) continue;
					if (!disp0[d][j]) dispute(d, j);
					else make_corr(j);	/* it got nothing from d: its combination must be 0 */
				}
			}
			if (epoch != e0) continue;
			/* drop the masks */
			for (int i = 0; i < n; i++) from[i].resize(w * B);
			for (int j = 0; j < n; j++) to[j].resize(w * B);
			if (dealt) dealt->swap(to);
			return;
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
		std::vector<std::vector<Field>> from, to;
		deal_round(B, true, from, &to);
		dbl_base += dpos;
		dbl1.erase(dbl1.begin(), dbl1.begin() + dpos);
		dbl2.erase(dbl2.begin(), dbl2.begin() + dpos);
		dpos = 0;
		Refill R;
		R.start = dbl_base + dbl1.size();
		R.B = B;
		R.from.swap(from);
		R.to.swap(to);
		for (size_t b = 0; b < B; b++) {
			for (int k = 0; k <= t; k++) {
				Field a1, a2;
				for (int i = 0; i < n; i++) {
					a1 = fadd(a1, fmul(M[k][i], R.from[i][2 * b]));
					a2 = fadd(a2, fmul(M[k][i], R.from[i][2 * b + 1]));
				}
				dbl1.push_back(a1);
				dbl2.push_back(a2);
			}
		}
		drefills.push_back(std::move(R));
	}

	/* drop the dealings no unchecked product refers to */
	void drop_refills() {
		const size_t next = dbl_base + dpos;
		while (!drefills.empty() && drefills.front().start + drefills.front().B * (t + 1) <= next) {
			drefills.pop_front();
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
	void refresh(std::vector<Field>& xs, RefBuf *rf = nullptr) {
		const size_t m = xs.size();
		if (m == 0) return;
		const std::vector<Field> x0(xs);
		std::vector<Field> rr(m);
		std::vector<int> T;
		for (int p = 0; p < n; p++) {
			if (!corr[p] && !disp[king][p]) T.push_back(p);
		}
		const bool inT = std::find(T.begin(), T.end(), me) != T.end();
		std::vector<Field> e(m);
		for (size_t k = 0; k < m; k++) {
			rr[k] = next_rand();
			e[k] = fadd(xs[k], rr[k]);
		}
		std::vector<std::vector<Field>> ksh;	/* at the king: e used */
		std::vector<octetStream> out(n), in;
		if (inT && me != king) pack(out[king], e);
		if (me == king) rx_cap = packed_bytes(m) + 64;
		xchg(out, in);
		std::vector<octetStream> out2(n), in2;
		std::vector<Field> o(m);
		if (me == king) {
			std::vector<std::vector<Field>> sh(n, std::vector<Field>(m));
			std::vector<int> S;
			for (int p : T) {
				if (p == me) sh[p] = e;
				else unpack(in[p], m, sh[p], p);
				if (S.size() < (size_t) t + 1 && (p == me || talks(p))) S.push_back(p);
			}
			ksh = sh;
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
				if (cheat == "refresh" && k == 0) vals[0] = u64_to_field(1);	/* o(0) = 1, not 0 */
				deal_vals(D, vals, d);
				for (int p = 0; p < n; p++) to[p][k] = d[p];
			}
			for (int p : T) {
				if (p != me) pack(out2[p], to[p]);
			}
			o = to[me];
			if (rf) {
				rf->kv.assign(2 * n * m, Field());
				for (size_t k = 0; k < m; k++) {
					for (int p = 0; p < n; p++) {
						rf->kv[(2 * k) * n + p] = ksh[p][k];
						rf->kv[(2 * k + 1) * n + p] = to[p][k];
					}
				}
			}
		} else {
			rx_cap = packed_bytes(m) + 64;
		}
		xchg(out2, in2);
		if (me != king) {
			if (inT) unpack(in2[king], m, o, king);
			else o.assign(m, Field());	/* zero at the parties in dispute with the king */
		}
		for (size_t k = 0; k < m; k++) xs[k] = fsub(xs[k], o[k]);
		if (rf) {
			rf->m = m;
			rf->king = king;
			rf->sc.resize(F_SC * m);
			for (size_t k = 0; k < m; k++) {
				Field *r = &rf->sc[F_SC * k];
				r[F_X] = x0[k];
				r[F_XT] = xs[k];
				r[F_R] = rr[k];
				r[F_E] = inT ? e[k] : Field();
				r[F_O] = o[k];
			}
		}
	}

	/* z[j] = sum_k x[j][k] y[j][k] for every inner product j (PartialMult,
	 * after Refresh if Corr is not empty); unchecked (the caller records
	 * what must be checked). Two rounds, three with relays. */
	/* refreshed: x is already zero at Corr (a linear combination of
	 * refreshed sharings), so no Refresh; rb: the transcripts; xused: the x
	 * actually multiplied (refreshed) */
	void inner_products(const std::vector<std::vector<Field>>& x,
			const std::vector<std::vector<Field>>& y, std::vector<Field>& z,
			RecBuf *rb = nullptr, bool refreshed = false,
			std::vector<std::vector<Field>> *xused = nullptr) {
		const size_t m = x.size();
		z.assign(m, Field());
		if (m == 0) return;
		const size_t ep0 = epoch;
		bool any_corr = false;
		for (int p = 0; p < n; p++) any_corr |= corr[p];
		std::vector<std::vector<Field>> xr;
		const std::vector<std::vector<Field>> *xp = &x;
		if (any_corr && !refreshed) {
			/* Refresh every entry of x, flattened */
			std::vector<Field> flat;
			for (auto& v : x) flat.insert(flat.end(), v.begin(), v.end());
			RefBuf rf;
			refresh(flat, &rf);
			pref.append(rf, n);
			xr.resize(m);
			size_t pos = 0;
			for (size_t j = 0; j < m; j++) {
				xr[j].assign(flat.begin() + pos, flat.begin() + pos + x[j].size());
				pos += x[j].size();
			}
			xp = &xr;
		}
		if (dbl1.size() - dpos < m) refill_double(std::max(batch, m));
		const size_t g0 = dbl_base + dpos;
		std::vector<Field> e(m), r1(m), r2(m);
		for (size_t j = 0; j < m; j++) {
			Field acc = dbl2[dpos + j];
			for (size_t k = 0; k < (*xp)[j].size(); k++) acc = fadd(acc, fmul((*xp)[j][k], y[j][k]));
			e[j] = acc;
			r1[j] = dbl1[dpos + j];
			r2[j] = dbl2[dpos + j];
		}
		dpos += m;
		/* mul: a wrong share, recorded as sent; mulhide: recorded as if right */
		const std::vector<Field> honest_e(e);
		if ((cheat == "mul" || cheat == "mulhide") && me != king) e[0] = fadd(e[0], u64_to_field(1));
		const std::vector<Field>& sent_e = cheat == "mulhide" ? honest_e : e;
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
				if (rb) rb->rel.assign(n * m, Field());
				for (int p : mine_rel) {
					std::vector<Field> v;
					unpack(in[p], m, v, p);
					if (rb) for (size_t j = 0; j < m; j++) rb->rel[j * n + p] = v[j];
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
				/* kingdeal: an inconsistent [e]_t, recorded as dealt */
				if (cheat == "kingdeal" && j == 0) d[(me + 1) % n] = fadd(d[(me + 1) % n], u64_to_field(1));
				for (int i = 0; i < n; i++) to[i][j] = d[i];
			}
			for (int i = 0; i < n; i++) {
				if (!talks(i)) continue;
				/* kingdealhide: one wrong share sent, the right one recorded */
				if (cheat == "kingdealhide" && i == (me + 1) % n && m > 0) {
					std::vector<Field> bad(to[i]);
					bad[0] = fadd(bad[0], u64_to_field(1));
					pack(out2[i], bad);
				} else pack(out2[i], to[i]);
			}
			mine = to[me];
			if (rb) {
				rb->kk.assign(2 * n * m, Field());
				for (size_t j = 0; j < m; j++) {
					for (int i = 0; i < n; i++) {
						rb->kk[(2 * j) * n + i] = sh[i][j];
						rb->kk[(2 * j + 1) * n + i] = to[i][j];
					}
				}
			}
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
		if (rb) {
			rb->m = m;
			rb->king = king;
			/* a change of corr or disp during the product (a refill's sync)
			 * makes it suspect: recorded as from before the change */
			rb->epoch0 = ep0;
			rb->sc.resize(T_SC * m);
			rb->g.resize(m);
			for (size_t j = 0; j < m; j++) {
				Field *r = &rb->sc[T_SC * j];
				r[T_RT] = r1[j];
				r[T_R2] = r2[j];
				r[T_E2] = sent_e[j];
				r[T_ET] = mine[j];
				r[T_Z] = z[j];
				rb->g[j] = g0 + j;
			}
		}
		if (xused) *xused = *xp;
	}

	/*------------------------------------------------------------------------*/
	/* Openings                                                               */
	/*------------------------------------------------------------------------*/

	/* read k packed field elements from a broadcast value, or false */
	bool unpack_bcast(const octetStream& o, size_t k, std::vector<Field>& out) const {
		out.assign(k, Field());
		if (o.get_length() != packed_bytes(k)) return false;
		std::vector<uint8_t> buf(o.get_length() + 8, 0);
		memcpy(buf.data(), o.get_data(), o.get_length());
		for (size_t i = 0; i < k; i++) {
			const size_t pos = i * Q_BITS;
			uint64_t x;
			memcpy(&x, &buf[pos >> 3], 8);
			x = (x >> (pos & 7)) & (((uint64_t) 1 << Q_BITS) - 1);
			if (x >= RING_Q) return false;
			out[i] = field_from_raw(x);
		}
		return true;
	}

	/* One opening. [57] opens through the king (Output, Protocol 36: O(n m)
	 * messages, a coin and a broadcast); with our small n, all-to-all
	 * shares are cheaper in rounds: every party sends its shares to every
	 * party it talks to and reconstructs every value itself from the shares
	 * it got (its own and its peers'), checking that they lie on one
	 * polynomial of degree t. An honest party gets every honest share (the
	 * honest parties are never in dispute with each other), at least t + 1
	 * of them, so a consistent set is the right value and any wrong share
	 * shows. Then one broadcast: each party's flag, the first value it
	 * found inconsistent (a missing share counts) or none. If no party
	 * flags, every honest party has the right values. Otherwise a second
	 * broadcast resolves every flag: all shares of the flagged values, and
	 * what each flagger got for its value from each party; a party that
	 * sent the flagger something else than it broadcasts is in dispute with
	 * it, and a flagger with nothing to show is in Corr. Returns true with
	 * the values, or false once something was identified (the caller opens
	 * again; the shares do not change). Broadcast shares that are
	 * themselves inconsistent mean a bad sharing from an earlier segment:
	 * milestone 3 (this party aborts). */
	bool open_once(const std::vector<Field>& mine, std::vector<Field>& sec) {
		const size_t m = mine.size(), e0 = epoch;
		/* open: a wrong share to one party, the right one broadcast;
		 * openshare: a wrong share to all and broadcast; openflag: a false
		 * flag */
		std::vector<Field> sent(mine);
		if ((cheat == "open" || cheat == "openshare") && m > 0) sent[0] = fadd(sent[0], u64_to_field(1));
		const std::vector<Field>& claimed = cheat == "openshare" ? sent : mine;
		std::vector<octetStream> out(n), in;
		for (int j = 0; j < n; j++) {
			if (!talks(j)) continue;
			if (cheat == "open" && j != (me + 1) % n) pack(out[j], mine);
			else pack(out[j], sent);
		}
		xchg(out, in);
		std::vector<std::vector<Field>> sh(n);
		std::vector<char> have(n, 0);
		bool missing = false;
		for (int i = 0; i < n; i++) {
			if (corr[i]) continue;
			if (i == me) { sh[i] = mine; have[i] = 1; continue; }
			if (disp[me][i]) continue;
			unpack(in[i], m, sh[i], i);
			have[i] = talks(i) && !accuse[i];
			if (!have[i]) missing = true;
		}
		std::vector<int> base;
		for (int p = 0; p < n && (int) base.size() < t + 1; p++) {
			if (have[p]) base.push_back(p);
		}
		size_t flag = 0;	/* value + 1 */
		sec.assign(m, Field());
		if (missing || (int) base.size() < t + 1) flag = m ? 1 : 0;
		else {
			const std::vector<Field> l0 = lagrange_set(base, Field());
			std::vector<std::vector<Field>> ext(n);
			for (int p = 0; p < n; p++) {
				if (have[p] && std::find(base.begin(), base.end(), p) == base.end()) ext[p] = lagrange_set(base, X[p]);
			}
			for (size_t v = 0; v < m && !flag; v++) {
				for (int p = 0; p < n; p++) {
					if (ext[p].empty()) continue;
					Field e;
					for (int i = 0; i <= t; i++) e = fadd(e, fmul(ext[p][i], sh[base[i]][v]));
					if (!(e == sh[p][v])) { flag = v + 1; break; }
				}
				Field sv;
				for (int i = 0; i <= t; i++) sv = fadd(sv, fmul(l0[i], sh[base[i]][v]));
				sec[v] = sv;
			}
		}
		if (cheat == "openflag" && m > 0) flag = 1;
		/* broadcast 1: the flags */
		std::vector<Field> f1 = { u64_to_field(flag) };
		octetStream o;
		pack(o, f1);
		std::vector<octetStream> got;
		std::vector<char> none;
		bcast(o, got, &none, packed_bytes(1));
		std::vector<size_t> fl(n, 0);
		std::vector<char> A(n, 0);
		bool any = false;
		for (int i = 0; i < n; i++) {
			if (corr[i]) continue;
			std::vector<Field> v;
			if (i == me) v = f1;
			else if (none[i] || !unpack_bcast(got[i], 1, v)) { make_corr(i); continue; }
			A[i] = 1;
			fl[i] = field_to_u64(v[0]);
			if (fl[i] > m) { make_corr(i); continue; }
			any |= fl[i] != 0;
		}
		if (epoch != e0) return false;
		if (!any) {
			st_opened += m;
			return true;
		}
		/* broadcast 2: every party's shares of the flagged values, and each
		 * flagger's view of its value (what it got, and from whom) */
		std::vector<size_t> idx;
		for (int i = 0; i < n; i++) {
			if (A[i] && fl[i] && std::find(idx.begin(), idx.end(), fl[i] - 1) == idx.end()) idx.push_back(fl[i] - 1);
		}
		std::sort(idx.begin(), idx.end());
		const size_t w = idx.size() + 2 * (size_t) n;
		std::vector<Field> b(w);
		for (size_t k = 0; k < idx.size(); k++) b[k] = claimed[idx[k]];
		if (flag) {
			for (int p = 0; p < n; p++) {
				if (have[p] && p != me) b[idx.size() + p] = sh[p][flag - 1];
				b[idx.size() + n + p] = u64_to_field(have[p]);
			}
		}
		octetStream o2;
		pack(o2, b);
		std::vector<octetStream> got2;
		std::vector<char> none2;
		bcast(o2, got2, &none2, packed_bytes(w));
		std::vector<std::vector<Field>> B(n);
		for (int i = 0; i < n; i++) {
			if (!A[i] || corr[i]) { A[i] = 0; continue; }
			if (i == me) B[i] = b;
			else if (none2[i] || !unpack_bcast(got2[i], w, B[i])) { make_corr(i); A[i] = 0; }
		}
		if (epoch != e0) return false;
		const std::vector<std::vector<char>> disp0(disp);
		for (size_t k = 0; k < idx.size(); k++) {
			std::vector<Field> sv(n);
			for (int i = 0; i < n; i++) {
				if (A[i]) sv[i] = B[i][k];
			}
			if (!on_poly(sv, A, t)) abort_with("an inconsistent sharing opened (a party misreporting its share): finding it needs the verifiable system (milestone 3b)");
		}
		for (int f = 0; f < n; f++) {
			if (!A[f] || !fl[f]) continue;
			const size_t k = std::find(idx.begin(), idx.end(), fl[f] - 1) - idx.begin();
			bool found = false;
			for (int j = 0; j < n; j++) {
				if (j == f || !A[j] || disp0[f][j]) continue;
				const bool h = !(B[f][idx.size() + n + j] == Field());
				if (!h || !(B[f][idx.size() + j] == B[j][k])) { dispute(f, j); found = true; }
			}
			if (!found) make_corr(f);	/* nothing to show: a false flag */
		}
		return false;
	}

	/* An opening, until it succeeds (each failure identifies a cheater or
	 * a dispute; the shares do not change) */
	void open_raw(const std::vector<Field>& mine, std::vector<Field>& sec) {
		for (int tries = 0;; tries++) {
			if (open_once(mine, sec)) break;
			st_open_retries++;
			if (tries > n * n) abort_with("an opening keeps failing");
		}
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

	/* a challenge from a public stream, outside the points 1..avoid */
	static Field challenge_from(PRNG& R, int avoid) {
		for (;;) {
			const Field l = frand(R);
			if (field_to_u64(l) == 0 || field_to_u64(l) > (uint64_t) avoid) return l;
		}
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

	/* The virtual transcript of an inner-product tuple during the check: the
	 * scalars of a RecBuf record, then per party (n each): this party's
	 * shares of every dealer's part of r_t and r_2t (ct, c2), the shares it
	 * dealt to every party as a dealer of r_t and r_2t (dt, d2), at the king
	 * every party's e_2t used and e_t dealt (ke, kt), at a relay what it
	 * forwarded (rl). */
	size_t W() const { return T_SC + 7 * (size_t) n; }
	size_t O_CT() const { return T_SC; }
	size_t O_C2() const { return T_SC + n; }
	size_t O_DT() const { return T_SC + 2 * n; }
	size_t O_D2() const { return T_SC + 3 * n; }
	size_t O_KE() const { return T_SC + 4 * n; }
	size_t O_KT() const { return T_SC + 5 * n; }
	size_t O_RL() const { return T_SC + 6 * n; }

	/* acc += c * (record i of rb, with the dealer parts of its double sharing) */
	void vt_add(std::vector<Field>& acc, const Field& c, const RecBuf& rb, size_t i,
			const Refill *&R) const {
		for (int k = 0; k < T_SC; k++) acc[k] = fadd(acc[k], fmul(c, rb.sc[T_SC * i + k]));
		const size_t g = rb.g[i];
		if (!R || g < R->start || g >= R->start + R->B * (t + 1)) R = find_refill(g);
		if (R) {
			const size_t idx = g - R->start, b = idx / (t + 1), k = idx % (t + 1);
			for (int d = 0; d < n; d++) {
				const Field cm = fmul(c, M[k][d]);
				acc[O_CT() + d] = fadd(acc[O_CT() + d], fmul(cm, R->from[d][2 * b]));
				acc[O_C2() + d] = fadd(acc[O_C2() + d], fmul(cm, R->from[d][2 * b + 1]));
			}
			const Field cme = fmul(c, M[k][me]);
			for (int j = 0; j < n; j++) {
				acc[O_DT() + j] = fadd(acc[O_DT() + j], fmul(cme, R->to[j][2 * b]));
				acc[O_D2() + j] = fadd(acc[O_D2() + j], fmul(cme, R->to[j][2 * b + 1]));
			}
		}
		if (!rb.kk.empty()) {
			for (int j = 0; j < n; j++) {
				acc[O_KE() + j] = fadd(acc[O_KE() + j], fmul(c, rb.kk[(2 * i) * n + j]));
				acc[O_KT() + j] = fadd(acc[O_KT() + j], fmul(c, rb.kk[(2 * i + 1) * n + j]));
			}
		}
		if (!rb.rel.empty()) {
			for (int j = 0; j < n; j++) acc[O_RL() + j] = fadd(acc[O_RL() + j], fmul(c, rb.rel[i * n + j]));
		}
	}

	static void vt_axpy(std::vector<Field>& acc, const Field& c, const std::vector<Field>& v) {
		for (size_t k = 0; k < acc.size(); k++) acc[k] = fadd(acc[k], fmul(c, v[k]));
	}

	/* whether the values v[p] at the parties marked in use (and, with
	 * at0, the value s at 0) lie on a polynomial of degree d */
	bool on_poly(const std::vector<Field>& v, const std::vector<char>& use, int d,
			bool at0 = false, const Field& s = Field()) const {
		std::vector<Field> xs, ys;
		if (at0) { xs.push_back(Field()); ys.push_back(s); }
		for (int p = 0; p < n; p++) {
			if (use[p]) { xs.push_back(X[p]); ys.push_back(v[p]); }
		}
		if ((int) xs.size() <= d + 1) return true;
		for (size_t r = d + 1; r < xs.size(); r++) {
			Field acc;
			for (int i = 0; i <= d; i++) {
				Field num = u64_to_field(1), den = u64_to_field(1);
				for (int j = 0; j <= d; j++) {
					if (j == i) continue;
					num = fmul(num, fsub(xs[r], xs[j]));
					den = fmul(den, fsub(xs[i], xs[j]));
				}
				acc = fadd(acc, fmul(ys[i], fmul(num, den.invert())));
			}
			if (!(acc == ys[r])) return false;
		}
		return true;
	}

	/* Check-Single-Mult ([57] Protocol 15), with Check-DoubleRand (Protocol
	 * 16) done by broadcast: every party broadcasts its shares of the final
	 * tuple and its virtual transcript, and everyone draws the same
	 * conclusions from them: a party whose own values break the protocol's
	 * local relations is in Corr; a king whose dealt e_t is not a sharing of
	 * what it reconstructed is in Corr; two parties that disagree on a value
	 * sent between them are in dispute (through the relay's account when
	 * they did not talk directly); an invalid double sharing is traced to a
	 * dealer, or to a dealer and a receiver in dispute. Returns -1 once
	 * something was identified. An inconsistent alpha or beta comes from an
	 * earlier segment: finding its culprit needs the verifiable system
	 * (milestone 3b), so this party aborts. */
	int check_single_mult(const Field& al, const Field& be, const std::vector<Field>& vt, int kk) {
		const size_t e0 = epoch, w = 2 + W();
		std::vector<Field> mine(w);
		mine[0] = al;
		mine[1] = be;
		std::copy(vt.begin(), vt.end(), mine.begin() + 2);
		octetStream o;
		pack(o, mine);
		std::vector<octetStream> got;
		std::vector<char> none;
		bcast(o, got, &none, packed_bytes(w));
		std::vector<std::vector<Field>> v(n);
		std::vector<char> A(n, 0);
		for (int i = 0; i < n; i++) {
			if (corr[i]) continue;
			if (i == me) { v[i] = mine; A[i] = 1; continue; }
			if (none[i] || got[i].get_length() != packed_bytes(w)) { make_corr(i); continue; }
			/* read as broadcast (not via unpack, which reads only peers this
			 * party talks to) */
			v[i].assign(w, Field());
			std::vector<uint8_t> buf(got[i].get_length() + 8, 0);
			memcpy(buf.data(), got[i].get_data(), got[i].get_length());
			bool okv = true;
			for (size_t k = 0; k < w; k++) {
				const size_t pos = k * Q_BITS;
				uint64_t x;
				memcpy(&x, &buf[pos >> 3], 8);
				x = (x >> (pos & 7)) & (((uint64_t) 1 << Q_BITS) - 1);
				if (x >= RING_Q) okv = false;
				v[i][k] = field_from_raw(x);
			}
			if (!okv) { make_corr(i); continue; }
			A[i] = 1;
		}
		if (epoch != e0) return -1;
		/* what the region was computed with: the conclusions below change
		 * corr and disp, but the protocol's expectations (zero shares from
		 * and to parties in Corr or in dispute) are those of the region */
		const std::vector<char> corr0(corr);
		const std::vector<std::vector<char>> disp0(disp);
		auto at = [&](int i, size_t off) { return v[i][2 + off]; };
		/* alpha, beta: consistent among the parties not in Corr */
		std::vector<Field> va(n), vb(n);
		for (int i = 0; i < n; i++) {
			if (A[i]) { va[i] = v[i][0]; vb[i] = v[i][1]; }
		}
		if (!on_poly(va, A, t) || !on_poly(vb, A, t)) {
			abort_with("an inconsistent input sharing (a party misreporting its share): finding it needs the verifiable system (milestone 3b)");
		}
		/* local relations of every party */
		for (int i = 0; i < n; i++) {
			if (!A[i]) continue;
			bool ok = at(i, T_E2) == fadd(fmul(va[i], vb[i]), at(i, T_R2))
					&& at(i, T_Z) == fsub(at(i, T_ET), at(i, T_RT));
			Field st, s2;
			for (int d = 0; d < n; d++) {
				st = fadd(st, at(i, O_CT() + d));
				s2 = fadd(s2, at(i, O_C2() + d));
			}
			ok = ok && st == at(i, T_RT) && s2 == at(i, T_R2);
			if (kk >= 0 && i != kk && disp0[kk][i] && !(at(i, T_ET) == Field())) ok = false;
			for (int d = 0; d < n && ok; d++) {
				if (corr0[d] && !(at(i, O_CT() + d) == Field() && at(i, O_C2() + d) == Field())) ok = false;
			}
			if (!ok) make_corr(i);
		}
		/* the king, and what passed between it and every party */
		if (kk >= 0 && A[kk] && !corr[kk]) {
			bool kok = at(kk, O_KE() + kk) == at(kk, T_E2) && at(kk, O_KT() + kk) == at(kk, T_ET);
			for (int c = 0; c < n; c++) {
				if (corr0[c] && !(at(kk, O_KE() + c) == Field())) kok = false;
			}
			Field sec;
			for (int i = 0; i <= 2 * t; i++) sec = fadd(sec, fmul(lag_2t[i], at(kk, O_KE() + i)));
			std::vector<Field> kt(n);
			std::vector<char> all(n, 1);
			for (int j = 0; j < n; j++) {
				kt[j] = at(kk, O_KT() + j);
				if (j != kk && disp0[kk][j] && !(kt[j] == Field())) kok = false;
			}
			if (!on_poly(kt, all, t, true, sec)) kok = false;
			if (!kok) make_corr(kk);
			else {
				for (int i = 0; i < n; i++) {
					if (!A[i] || i == kk || corr0[i]) continue;
					if (!disp0[kk][i]) {
						if (!(at(kk, O_KE() + i) == at(i, T_E2)) || !(at(kk, O_KT() + i) == at(i, T_ET))) dispute(kk, i);
					} else {
						const int r = relay(i);
						if (r < 0 || !A[r]) continue;
						if (!(at(r, O_RL() + i) == at(i, T_E2))) dispute(r, i);
						else if (!(at(kk, O_KE() + i) == at(r, O_RL() + i))) dispute(r, kk);
					}
				}
			}
		}
		/* the double sharing: valid unless some dealer's part is not */
		std::vector<Field> rt(n), r2(n);
		for (int i = 0; i < n; i++) {
			if (A[i]) { rt[i] = at(i, T_RT); r2[i] = at(i, T_R2); }
		}
		std::vector<char> all(n, 1);
		Field s2;
		for (int i = 0; i <= 2 * t; i++) s2 = fadd(s2, fmul(lag_2t[i], r2[i]));
		if (epoch == e0 && (!on_poly(rt, all, t, true, s2) || !on_poly(r2, all, 2 * t))) {
			/* Check-DoubleRand: each dealer's part, as it dealt it and as its
			 * receivers got it */
			for (int d = 0; d < n; d++) {
				if (!A[d]) continue;
				std::vector<Field> dt(n), d2(n);
				bool dok = true;
				for (int j = 0; j < n; j++) {
					dt[j] = at(d, O_DT() + j);
					d2[j] = at(d, O_D2() + j);
					if (j != d && disp0[d][j] && !(dt[j] == Field() && d2[j] == Field())) dok = false;
				}
				Field sd;
				for (int i = 0; i <= 2 * t; i++) sd = fadd(sd, fmul(lag_2t[i], d2[i]));
				if (!dok || !on_poly(dt, all, t, true, sd) || !on_poly(d2, all, 2 * t)) {
					make_corr(d);
					continue;
				}
				for (int j = 0; j < n; j++) {
					if (!A[j]) continue;
					const bool same = at(j, O_CT() + d) == dt[j] && at(j, O_C2() + d) == d2[j];
					if (same) continue;
					if (j == d) make_corr(d);
					else if (!disp0[d][j]) dispute(d, j);
					else make_corr(j);	/* it got nothing from d: its part must be 0 */
				}
			}
		}
		if (epoch != e0) return -1;
		abort_with("the check of products failed and nothing explains it");
	}

	/* Check-Refresh ([57] Protocol 8): the Refreshes since the last check,
	 * combined with public random coefficients and masked by the
	 * transcript of a fresh Refresh of a random value, are broadcast, and
	 * everyone checks the protocol's relations on them: x~ = x - o at every
	 * party, e = x + r~ at the parties of T, o = 0 at the others; the king's
	 * e and o agree with each party's (else a dispute), and its o is a
	 * sharing of 0, zero at the parties in dispute with it, equal at Corr to
	 * the e it reconstructed (else it is in Corr). Returns 1 if all hold, -1
	 * once something was identified (or corr or disp changed). Every
	 * dealing is checked when dealt, so an inconsistent x or r~ means a
	 * party misreporting its share (milestone 3b): this party aborts. */
	int check_refresh() {
		if (pref.m == 0) return 1;
		const size_t e0 = epoch, m = pref.m;
		const int kk = pref.king;
		unsigned char seed[32];
		coin(seed);
		if (epoch != e0) return -1;
		PRNG R;
		R.SetSeed(seed);
		/* the mask: a fresh Refresh of a random value */
		std::vector<Field> xm = { next_rand() };
		RefBuf mb;
		refresh(xm, &mb);
		if (epoch != e0) return -1;
		const size_t w = F_SC + 2 * (size_t) n;
		std::vector<Field> c(w);
		auto add = [&](const RefBuf& b, size_t i, const Field& co) {
			for (int k = 0; k < F_SC; k++) c[k] = fadd(c[k], fmul(co, b.sc[F_SC * i + k]));
			if (b.has_kv || !b.kv.empty()) {
				for (int j = 0; j < 2 * n; j++) c[F_SC + j] = fadd(c[F_SC + j], fmul(co, b.kv[2 * n * i + j]));
			}
		};
		for (size_t i = 0; i < m; i++) add(pref, i, frand(R));
		add(mb, 0, u64_to_field(1));
		octetStream o;
		pack(o, c);
		std::vector<octetStream> got;
		std::vector<char> none;
		bcast(o, got, &none, packed_bytes(w));
		std::vector<std::vector<Field>> v(n);
		std::vector<char> A(n, 0);
		for (int i = 0; i < n; i++) {
			if (corr[i]) continue;
			if (i == me) { v[i] = c; A[i] = 1; continue; }
			if (none[i] || got[i].get_length() != packed_bytes(w)) { make_corr(i); continue; }
			v[i].assign(w, Field());
			std::vector<uint8_t> buf(got[i].get_length() + 8, 0);
			memcpy(buf.data(), got[i].get_data(), got[i].get_length());
			bool okv = true;
			for (size_t k = 0; k < w; k++) {
				const size_t pos = k * Q_BITS;
				uint64_t x;
				memcpy(&x, &buf[pos >> 3], 8);
				x = (x >> (pos & 7)) & (((uint64_t) 1 << Q_BITS) - 1);
				if (x >= RING_Q) okv = false;
				v[i][k] = field_from_raw(x);
			}
			if (!okv) { make_corr(i); continue; }
			A[i] = 1;
		}
		if (epoch != e0) return -1;
		const std::vector<char> corr0(corr);
		const std::vector<std::vector<char>> disp0(disp);
		std::vector<char> T0(n, 0);
		std::vector<int> Tl;
		for (int p = 0; p < n; p++) {
			if (!corr0[p] && !disp0[kk][p]) { T0[p] = 1; Tl.push_back(p); }
		}
		std::vector<Field> vx(n), vr(n);
		for (int i = 0; i < n; i++) {
			if (A[i]) { vx[i] = v[i][F_X]; vr[i] = v[i][F_R]; }
		}
		if (!on_poly(vx, A, t)) {
			abort_with("an inconsistent input sharing (a party misreporting its share): finding it needs the verifiable system (milestone 3b)");
		}
		std::vector<char> all(n, 1);
		/* every dealing was checked when dealt (deal_round): an inconsistent
		 * r~ means a party misreports its share, which only the verifiable
		 * system can show (milestone 3b) */
		if (!on_poly(vr, all, t)) abort_with("a party misreports its share: finding it needs the verifiable system (milestone 3b)");
		bool fine = true;
		/* every party's own relations */
		for (int i = 0; i < n; i++) {
			if (!A[i]) continue;
			bool ok = v[i][F_XT] == fsub(v[i][F_X], v[i][F_O]);
			if (T0[i]) ok = ok && v[i][F_E] == fadd(v[i][F_X], v[i][F_R]);
			else ok = ok && v[i][F_O] == Field();
			if (!ok) { make_corr(i); fine = false; }
		}
		/* the king */
		if (kk >= 0 && A[kk] && !corr[kk]) {
			auto ke = [&](int p) { return v[kk][F_SC + p]; };
			auto ko = [&](int p) { return v[kk][F_SC + n + p]; };
			bool kok = ke(kk) == v[kk][F_E] && ko(kk) == v[kk][F_O];
			std::vector<Field> ov(n);
			for (int p = 0; p < n; p++) {
				ov[p] = ko(p);
				if (!corr0[p] && disp0[kk][p] && !(ov[p] == Field())) kok = false;
			}
			if (!on_poly(ov, all, t, true, Field())) kok = false;
			if ((int) Tl.size() >= t + 1) {
				const std::vector<int> S(Tl.begin(), Tl.begin() + t + 1);
				for (int c2 = 0; c2 < n; c2++) {
					if (!corr0[c2]) continue;
					const std::vector<Field> l = lagrange_set(S, X[c2]);
					Field ec;
					for (int i = 0; i <= t; i++) ec = fadd(ec, fmul(l[i], ke(S[i])));
					if (!(ov[c2] == ec)) kok = false;
				}
			}
			if (!kok) { make_corr(kk); fine = false; }
			else {
				for (int p : Tl) {
					if (p == kk || !A[p]) continue;
					if (!(ke(p) == v[p][F_E]) || !(ko(p) == v[p][F_O])) { dispute(kk, p); fine = false; }
				}
			}
		}
		if (epoch != e0) return -1;
		if (!fine) abort_with("Check-Refresh failed and nothing explains it");
		return 1;
	}

	/* The king's dealings of [e]_t in a segment ([57] Verify-Sharing for the
	 * sharings Pking deals): the king deals a random mask (zero at the
	 * parties in dispute with it); after a coin, every party broadcasts its
	 * share of the mask plus a random combination of every e_t it got, and
	 * the king the same combination of what it dealt to every party. A king
	 * whose combination is not a sharing of degree t, zero at the parties in
	 * dispute with it, is in Corr; a party that disagrees with a valid king
	 * is in dispute with it (a party in dispute with it, which got nothing,
	 * must have 0). Returns 1 if all hold, -1 once something was
	 * identified. */
	int check_king_dealings(const std::vector<const RecBuf *>& rbs, int kk) {
		const size_t e0 = epoch;
		if (kk < 0 || corr[kk]) return -1;
		/* the mask */
		std::vector<octetStream> out(n), in;
		std::vector<Field> mk;
		if (me == kk) {
			deal(frand(G), t, mk, &disp[me]);
			for (int j = 0; j < n; j++) {
				if (talks(j)) pack(out[j], { mk[j] });
			}
		}
		rx_cap = packed_bytes(1) + 64;
		xchg(out, in);
		Field my_mask;
		if (me == kk) my_mask = mk[me];
		else if (!disp[me][kk]) {
			std::vector<Field> v;
			unpack(in[kk], 1, v, kk);
			my_mask = v[0];
		}
		unsigned char seed[32];
		coin(seed);
		if (epoch != e0) return -1;
		PRNG R;
		R.SetSeed(seed);
		Field E = my_mask;
		std::vector<Field> kv(n);
		if (me == kk) kv = mk;
		for (const RecBuf *rb : rbs) {
			for (size_t i = 0; i < rb->m; i++) {
				const Field rho = frand(R);
				E = fadd(E, fmul(rho, rb->sc[T_SC * i + T_ET]));
				if (me == kk && !rb->kk.empty()) {
					for (int j = 0; j < n; j++) kv[j] = fadd(kv[j], fmul(rho, rb->kk[(2 * i + 1) * n + j]));
				}
			}
		}
		std::vector<Field> msg(1 + n);
		msg[0] = E;
		if (me == kk) std::copy(kv.begin(), kv.end(), msg.begin() + 1);
		octetStream o;
		pack(o, msg);
		std::vector<octetStream> got;
		std::vector<char> none;
		bcast(o, got, &none, packed_bytes(1 + n));
		if (epoch != e0) return -1;
		std::vector<std::vector<Field>> V(n);
		std::vector<char> A(n, 0);
		for (int i = 0; i < n; i++) {
			if (corr[i]) continue;
			if (i == me) { V[i] = msg; A[i] = 1; continue; }
			if (!unpack_bcast(got[i], 1 + n, V[i])) { make_corr(i); continue; }
			A[i] = 1;
		}
		if (epoch != e0) return -1;
		if (!A[kk]) return -1;
		const std::vector<std::vector<char>> disp0(disp);
		std::vector<Field> kd(V[kk].begin() + 1, V[kk].end());
		bool kok = kd[kk] == V[kk][0];
		for (int j = 0; j < n; j++) {
			if (j != kk && disp0[kk][j] && !(kd[j] == Field())) kok = false;
		}
		std::vector<char> all(n, 1);
		if (!on_poly(kd, all, t)) kok = false;
		if (!kok) { make_corr(kk); return -1; }
		for (int j = 0; j < n; j++) {
			if (j == kk || !A[j] || V[j][0] == kd[j]) continue;
			if (!disp0[kk][j]) dispute(kk, j);
			else make_corr(j);
		}
		return epoch == e0 ? 1 : -1;
	}

	/* The check of the pending products, its R repetitions in lockstep (one
	 * coin per stage expanded for all of them, one king round per level, one
	 * opening at the end): 1 if right, -1 if a cheater or a dispute was
	 * found (or corr or disp changed). */
	int check_reps(const std::vector<Field>& qx, const std::vector<Field>& qy,
			const RecBuf& qr, int Rn) {
		const size_t m = qr.m, e0 = epoch;
		const int kk = qr.king;
		std::deque<RecBuf> level_rbs;	/* the check's own products, for the dealing check */
		/* De-Linearization, with independent rho_i from one coin */
		unsigned char seed[32];
		coin(seed);
		if (epoch != e0) return -1;
		PRNG R;
		R.SetSeed(seed);
		std::vector<std::vector<Field>> x(Rn, std::vector<Field>(m)), y(Rn, qy), vt(Rn, std::vector<Field>(W()));
		for (int r = 0; r < Rn; r++) {
			const Refill *rc = nullptr;
			for (size_t i = 0; i < m; i++) {
				const Field rho = frand(R);
				x[r][i] = fmul(rho, qx[i]);
				vt_add(vt[r], rho, qr, i, rc);
			}
		}
		/* Dimension-Reduction while the tuples are longer than K */
		while (x[0].size() > (size_t) K) {
			const size_t L = (x[0].size() + K - 1) / K;
			std::vector<std::vector<std::vector<Field>>> fx(Rn), fy(Rn);
			std::vector<std::vector<Field>> ax, ay;
			for (int r = 0; r < Rn; r++) {
				x[r].resize(L * K);
				y[r].resize(L * K);
				fx[r].assign(2 * K - 1, std::vector<Field>(L));
				fy[r].assign(2 * K - 1, std::vector<Field>(L));
				for (int j = 0; j < K; j++) {
					std::copy(x[r].begin() + j * L, x[r].begin() + (j + 1) * L, fx[r][j].begin());
					std::copy(y[r].begin() + j * L, y[r].begin() + (j + 1) * L, fy[r][j].begin());
				}
				for (int p = K; p < 2 * K - 1; p++) {
					const std::vector<Field> l = lagrange_at(K, u64_to_field(p + 1));
					for (size_t e = 0; e < L; e++) {
						Field a1, a2;
						for (int j = 0; j < K; j++) {
							a1 = fadd(a1, fmul(l[j], fx[r][j][e]));
							a2 = fadd(a2, fmul(l[j], fy[r][j][e]));
						}
						fx[r][p][e] = a1;
						fy[r][p][e] = a2;
					}
				}
				for (int p = 0; p < 2 * K - 1; p++) {
					if (p == K - 1) continue;
					ax.push_back(fx[r][p]);
					ay.push_back(fy[r][p]);
				}
			}
			/* inner products of every repetition, one king round */
			std::vector<Field> got;
			level_rbs.emplace_back();
			RecBuf& rb = level_rbs.back();
			inner_products(ax, ay, got, &rb, true);
			if (epoch != e0) return -1;
			unsigned char ls[32];
			coin(ls);
			if (epoch != e0) return -1;
			PRNG RL;
			RL.SetSeed(ls);
			const Refill *rc2 = nullptr;
			size_t g = 0;
			for (int r = 0; r < Rn; r++) {
				std::vector<std::vector<Field>> vp(2 * K - 1, std::vector<Field>(W()));
				for (int p = 0; p < 2 * K - 1; p++) {
					if (p == K - 1) continue;
					vt_add(vp[p], u64_to_field(1), rb, g++, rc2);
				}
				vp[K - 1] = vt[r];
				for (int p = 0; p < K - 1; p++) vt_axpy(vp[K - 1], Field() - u64_to_field(1), vp[p]);
				const Field lambda = challenge_from(RL, 2 * K - 1);
				const std::vector<Field> lk = lagrange_at(K, lambda), l2 = lagrange_at(2 * K - 1, lambda);
				std::vector<Field> nx(L), ny(L);
				for (size_t e = 0; e < L; e++) {
					Field a1, a2;
					for (int j = 0; j < K; j++) {
						a1 = fadd(a1, fmul(lk[j], fx[r][j][e]));
						a2 = fadd(a2, fmul(lk[j], fy[r][j][e]));
					}
					nx[e] = a1;
					ny[e] = a2;
				}
				std::fill(vt[r].begin(), vt[r].end(), Field());
				for (int p = 0; p < 2 * K - 1; p++) vt_axpy(vt[r], l2[p], vp[p]);
				x[r].swap(nx);
				y[r].swap(ny);
			}
		}
		/* Randomization and the last step, for every repetition: d single
		 * products and a random tuple as d + 1 points, extended to 2d + 1 */
		const int d = (int) x[0].size();
		const int D = d + 1;
		std::vector<std::vector<Field>> fx(Rn, std::vector<Field>(2 * D - 1)), fy(Rn, std::vector<Field>(2 * D - 1));
		std::vector<std::vector<Field>> ax, ay;
		for (int r = 0; r < Rn; r++) {
			for (int j = 0; j < d; j++) {
				fx[r][j] = x[r][j];
				fy[r][j] = y[r][j];
			}
			fx[r][d] = next_rand();
			fy[r][d] = next_rand();
		}
		if (epoch != e0) return -1;
		for (int r = 0; r < Rn; r++) {
			for (int p = D; p < 2 * D - 1; p++) {
				const std::vector<Field> l = lagrange_at(D, u64_to_field(p + 1));
				Field a1, a2;
				for (int j = 0; j < D; j++) {
					a1 = fadd(a1, fmul(l[j], fx[r][j]));
					a2 = fadd(a2, fmul(l[j], fy[r][j]));
				}
				fx[r][p] = a1;
				fy[r][p] = a2;
			}
			for (int p = 0; p < 2 * D - 1; p++) {
				if (p == d - 1) continue;
				ax.push_back({ fx[r][p] });
				ay.push_back({ fy[r][p] });
			}
		}
		std::vector<Field> got;
		RecBuf rb;
		inner_products(ax, ay, got, &rb, true);
		if (epoch != e0) return -1;
		unsigned char ls[32];
		coin(ls);
		if (epoch != e0) return -1;
		PRNG RL;
		RL.SetSeed(ls);
		const Refill *rc2 = nullptr;
		size_t g = 0;
		std::vector<Field> fa(Rn), fb(Rn), op;
		for (int r = 0; r < Rn; r++) {
			std::vector<std::vector<Field>> vp(2 * D - 1, std::vector<Field>(W()));
			for (int p = 0; p < 2 * D - 1; p++) {
				if (p == d - 1) continue;
				vt_add(vp[p], u64_to_field(1), rb, g++, rc2);
			}
			vp[d - 1] = vt[r];
			for (int p = 0; p < d - 1; p++) vt_axpy(vp[d - 1], Field() - u64_to_field(1), vp[p]);
			const Field lambda = challenge_from(RL, 2 * D - 1);
			const std::vector<Field> l1 = lagrange_at(D, lambda), l2 = lagrange_at(2 * D - 1, lambda);
			for (int j = 0; j < D; j++) {
				fa[r] = fadd(fa[r], fmul(l1[j], fx[r][j]));
				fb[r] = fadd(fb[r], fmul(l1[j], fy[r][j]));
			}
			std::fill(vt[r].begin(), vt[r].end(), Field());
			for (int p = 0; p < 2 * D - 1; p++) vt_axpy(vt[r], l2[p], vp[p]);
			op.push_back(fa[r]);
			op.push_back(fb[r]);
			op.push_back(vt[r][T_Z]);
		}
		/* every [e]_t the king dealt in this segment must be consistent before
		 * anything made with them is opened */
		{
			std::vector<const RecBuf *> all_rb = { &qr };
			for (auto& x2 : level_rbs) all_rb.push_back(&x2);
			all_rb.push_back(&rb);
			const int c = check_king_dealings(all_rb, kk);
			if (c < 0 || epoch != e0) return -1;
		}
		std::vector<Field> fin;
		open_raw(op, fin);
		if (epoch != e0) return -1;
		for (int r = 0; r < Rn; r++) {
			if (!(fmul(fin[3 * r], fin[3 * r + 1]) == fin[3 * r + 2])) {
				st_fault_analyses++;
				return check_single_mult(fa[r], fb[r], vt[r], kk);
			}
		}
		return 1;
	}

	/* Check every product since the last check. Returns 1 if they are
	 * right, -1 if corr or disp changed meanwhile (a silent party, a failed
	 * broadcast, or a cheater or dispute found by the check): then the
	 * products are dropped, to be made again. */
	int check_products() {
		if (pend.m == 0) return 1;
		const auto t0 = std::chrono::steady_clock::now();
		const size_t r0 = st_rounds, e0 = epoch, m = pend.m;
		int ok = 1;
		/* products made across a change of corr or disp (a party failed
		 * meanwhile, already accounted for) may be wrong without anyone to
		 * blame: they are made again, unchecked */
		/* accusations pending from the products are applied by the
		 * check's first broadcast (its coin): a change then fails the
		 * check with -1 */
		if (epoch != pend_epoch) ok = -1;
		else if (check_refresh() < 0) ok = -1;
		else {
			/* the error of one repetition: 1/q for De-Linearization,
			 * 2(K-1)/q per Dimension-Reduction, 2K/q for the last step;
			 * enough repetitions for 2^-80 */
			size_t levels = 0;
			for (size_t sz = m; sz > (size_t) K; sz = (sz + K - 1) / K) levels++;
			const double err = log2(1.0 + 2.0 * (K - 1) * levels + 2.0 * K) - log2((double) RING_Q);
			const int reps = std::max(1, (int) ceil(80.0 / -err));
			ok = check_reps(px, py, pend, reps);
			if (ok == 1 && epoch != e0) ok = -1;
		}
		st_checks++;
		st_checked += m;
		px.clear();
		py.clear();
		pend.clear();
		pref.clear();
		drop_refills();
		st_check_rounds += st_rounds - r0;
		check_ms += std::chrono::duration<double, std::milli>(
				std::chrono::steady_clock::now() - t0).count();
		return ok;
	}

	/* bits from squares: open a^2 (after checking it), b = (a / sqrt(a^2) + 1) / 2 */
	void refill_bits(size_t k) {
		PrepTimer pt(*this);
		std::vector<std::vector<Field>> a(k);
		std::vector<Field> av(k);
		for (size_t i = 0; i < k; i++) {
			av[i] = next_rand();
			a[i] = { av[i] };
		}
		std::vector<Field> sq;
		for (;;) {
			const size_t e0 = epoch;
			RecBuf rb;
			std::vector<std::vector<Field>> used;
			inner_products(a, a, sq, &rb, false, &used);
			record(used, a, rb);
			const int c = check_products();
			if (c == 1 && epoch == e0) break;
			st_reruns++;
			/* a party failed or was found cheating: make the squares again */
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

	/* products to be checked: x as multiplied, y, and their transcripts */
	void record(const std::vector<std::vector<Field>>& x, const std::vector<std::vector<Field>>& y,
			const RecBuf& rb) {
		/* products are checked only if all of them were made, start to end,
		 * with the current corr and disp */
		if (pend.m == 0) pend_epoch = rb.epoch0;
		else if (rb.epoch0 != pend_epoch) pend_epoch = (size_t) -1;
		for (size_t j = 0; j < x.size(); j++) {
			px.push_back(x[j][0]);
			py.push_back(y[j][0]);
		}
		pend.append(rb, n);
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
		/* tests: a second deviating party */
		const char *c2 = getenv("KARUTA_CHEAT2");
		if (c2 && atoi(c2) == me && strchr(c2, ':')) cheat = strchr(c2, ':') + 1;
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
		RecBuf rb;
		std::vector<std::vector<Field>> used;
		inner_products(a, b, c, &rb, false, &used);
		record(used, b, rb);
		z.resize(m);
		for (size_t k = 0; k < m; k++) z[k] = SShare(c[k]);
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
		if (pend.m) {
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
				"%zu regions made again, %zu failed checks analysed, %zu openings retried; %zu rounds; %zu products, "
				"%zu checks covering %zu (%zu rounds, %.0f ms); %zu values opened; %zu broadcasts "
				"(Dolev-Strong, %d rounds each; %zu syncs); sent %.1f MB",
				n, t, king, cs.c_str(), st_disputes, st_reruns, st_fault_analyses, st_open_retries, st_rounds, st_products,
				st_checks, st_checked, st_check_rounds, check_ms, st_opened, st_bcasts,
				t + 1, st_syncs, st_sent / 1e6);
		return b;
	}
};

#endif /* KARUTA_GSZ_HPP */
