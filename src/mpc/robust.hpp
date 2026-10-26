/**
 * @file
 *
 * A robust Shamir backend with guaranteed output delivery, for n >= 4 parties
 * and t = 1 corruption (n >= 3t + 1), on MP-SPDZ's networking (Player, over
 * TLS) and field (gfp). Single-threaded.
 *
 * Invariant: every sharing that honest parties hold is consistent (their
 * shares lie on one line). Given it, an opening never fails: each party
 * sends its share to all and every honest party Reed-Solomon decodes the same
 * value, whatever the corrupt party sends (Section "open").
 *
 * Sharings enter only by dealing, in preprocessing batches. Each batch of
 * dealings is checked by every dealer's blinded random linear combinations,
 * broadcast (OM(1), Lamport-Shostak-Pease, which suffices for t = 1 and
 * n >= 4) with a joint coin from commit-and-reveal ("vss"). A dealer with
 * more than t complaints is disqualified; with at most t, it publishes the
 * complainers' shares, which they adopt, and the check is repeated with fresh
 * blinds, where any complaint disqualifies it.
 *
 * Products are dealt by all n parties, each resharing its degree-2t point
 * a_i b_i. Those n points lie on a polynomial of degree 2t < n - 1, so the
 * parity check sum_i mu_i [d_i] = 0 holds for honest dealers; a batched
 * random combination of it is opened ("syndrome"). If it fails, the batch's
 * random a, b are opened (they are throwaway), so everyone knows what each
 * dealer should have dealt, and per-dealer combinations identify the cheater.
 *
 * Identified parties (a bad commitment, a disqualified dealer, a wrong
 * product) are eliminated, the same way at every honest party: their
 * messages are ignored from then on, and with t = 1 everyone left is honest.
 * The online phase multiplies with Beaver triples, so it only opens.
 *
 * Omissions: every round has a deadline (KARUTA_TIMEOUT seconds, default 60,
 * patch M2 in MP-SPDZ's CryptoPlayer). A peer that misses one, or whose
 * connection fails, is silent from then on at this party: nothing more is
 * sent to it and its messages are empty. That is a deviation in content,
 * which the checks above already handle consistently: its shares in an
 * opening are errors that the decoding corrects, and it is eliminated at the
 * next dealing check, whose broadcast it misses.
 *
 * The protocol is GOD in the synchronous model: lock-step rounds on
 * synchronised clocks, every honest message delivered within a known bound.
 * The deadlines here approximate that per party (each starts when the party
 * sends), which is not lock-step: the corrupt party can hold an honest party
 * B until B's deadline, so that B's next message reaches another honest
 * party A just before A's. Then if B's processing in between exceeds A's by
 * more than A's remaining margin, A counts B as silent. What the corrupt
 * party controls is its own messages, so every step whose cost depends on
 * them does the same work whatever they are: openings decode with two
 * candidate lines always (ropen), lean openings and their fallbacks are
 * decided on broadcast values, messages are capped (patch M5), and a
 * malformed one is read as zeros. The remaining differences between honest
 * parties are the machines' and the network's, far below the deadline. The
 * corrupt party can also make every round last up to the deadline, which
 * the model allows.
 */

#ifndef KARUTA_ROBUST_HPP
#define KARUTA_ROBUST_HPP

#include "mpc.hpp"

#include <sodium.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <memory>
#include <stdexcept>

class RobustMPC : public MPC {
	CryptoPlayer& P;
	const int n, me, t;
	/* check repetitions, 1/q each. Two, for 2^-82 at q = 2^41 - 859: the
	 * ceil(40 / log2 q) of the paper's suggestion would give one, 2^-41. */
	const int reps;
	size_t batch;
	std::vector<char> elim;
	std::vector<char> live;	/* peers that met every deadline (local view) */
	const bool no_prss = getenv("KARUTA_NO_PRSS") != nullptr;

	/* Disputes {dealer, complainer}: with one corrupt party, each contains
	 * it. A disputed dealer is kept out of recombination when possible, so
	 * further complaints against it cost nothing, and a party in disputes
	 * with two different parties is the corrupt one. The same at every
	 * honest party: complaints are decided on broadcast values. */
	std::vector<std::pair<int, int>> disputes;
	std::vector<char> disputed;
	std::vector<char> complained;	/* dealers complained about, since reset */

	void dispute(int dealer, int complainer) {
		disputes.push_back({ dealer, complainer });
		disputed[dealer] = 1;
		complained[dealer] = 1;
		for (int p = 0; p < n; p++) {
			int other = -1;
			bool two = false;
			for (auto& d : disputes) {
				int o = d.first == p ? d.second : d.second == p ? d.first : -1;
				if (o < 0) continue;
				if (other >= 0 && o != other) two = true;
				other = o;
			}
			if (two && !elim[p]) eliminate(p);
		}
	}
	double timeout;
	PRNG G;
	std::vector<Field> X;	/* evaluation points x_i = i + 1 */
	std::vector<std::vector<Field>> inv_dx;	/* inv_dx[u][v] = 1 / (X[v] - X[u]) */
	std::vector<Field> mu;	/* parity check of n points of degree <= n - 2 */

	/* preprocessing buffers */
	std::vector<Field> rnd;
	size_t rpos = 0;
	std::vector<Field> ta, tb, tc;
	size_t tpos = 0;
	std::vector<Field> bits;
	size_t bpos = 0;

	/* testing: the cheating mode of this party, from KARUTA_CHEAT=party:mode */
	std::string cheat;

	/* statistics */
	size_t st_corrected = 0, st_conflicts = 0, st_published = 0;
	size_t st_disq = 0, st_synfail = 0, st_badcoin = 0, st_rounds = 0;
	size_t st_silent = 0, st_triples = 0, st_bits = 0, st_sent = 0, st_badbcast = 0;
	size_t st_lean_reopened = 0, st_bits_made = 0, st_vss_calls = 0;

	/* bytes sent by purpose: the innermost purpose set by a Purpose guard */
	enum { P_RANDOM, P_PRODUCTS, P_BITS, P_BEAVER, P_OPEN, P_FAST, P_COUNT };
	int purpose = P_OPEN;
	size_t st_by[P_COUNT] = { 0 }, st_rounds_by[P_COUNT] = { 0 };
	struct Purpose {
		RobustMPC& m;
		int saved;
		Purpose(RobustMPC& m, int p) : m(m), saved(m.purpose) { m.purpose = p; }
		~Purpose() { m.purpose = saved; }
	};

	/* time spent producing preprocessing material (randoms, triples, bits),
	 * in ms: the outermost refill is timed */
	double prep_total = 0;
	int prep_depth = 0;
	struct PrepTimer {
		RobustMPC& m;
		std::chrono::steady_clock::time_point t0;
		PrepTimer(RobustMPC& m) : m(m), t0(std::chrono::steady_clock::now()) {
			m.prep_depth++;
		}
		~PrepTimer() {
			if (--m.prep_depth == 0) {
				m.prep_total += std::chrono::duration<double, std::milli>(
						std::chrono::steady_clock::now() - t0).count();
			}
		}
	};

	/*------------------------------------------------------------------------*/
	/* Helpers                                                                */
	/*------------------------------------------------------------------------*/

	int t_left() const {
		int e = 0;
		for (int i = 0; i < n; i++) e += elim[i];
		return std::max(0, t - e);
	}

	std::vector<int> active() const {
		std::vector<int> a;
		for (int i = 0; i < n; i++) {
			if (!elim[i]) a.push_back(i);
		}
		return a;
	}

	void eliminate(int i) {
		if (!elim[i]) {
			elim[i] = 1;
			if (me == 0) {
				fprintf(stderr, "robust: party %d eliminated\n", i);
			}
		}
	}

	/* Every message is one array of field elements, sent at Q_BITS = 41 bits
	 * each (the internal representation is below q < 2^41) instead of a
	 * 64-bit limb: 36% less traffic. */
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

	/* k field elements from o, or false if o has another length; reduced, so
	 * that malformed input is just a wrong value */
	static bool unpack(octetStream& o, size_t k, std::vector<Field>& out) {
		out.assign(k, Field());
		const size_t nb = packed_bytes(k);
		if (o.get_length() != nb) {
			return false;
		}
		std::vector<uint8_t> buf(nb + 8, 0);
		memcpy(buf.data(), o.get_data(), nb);
		const uint64_t mask = ((uint64_t) 1 << Q_BITS) - 1;
		for (size_t i = 0; i < k; i++) {
			const size_t pos = i * Q_BITS;
			uint64_t w;
			memcpy(&w, &buf[pos >> 3], 8);
			out[i] = field_from_raw(((w >> (pos & 7)) & mask) % RING_Q);
		}
		return true;
	}

	static void put_u64(octetStream& o, uint64_t v) {
		o.append((const octet *) &v, sizeof(v));
	}

	/* out[j] to each j, in[j] from each j, in one round with a deadline.
	 * in[j] is empty for a silent peer. The buffers handed to the
	 * communication threads live on the heap: a peer that misses the deadline
	 * keeps its pending request, so its two buffers are leaked on purpose. */
	/* KARUTA_XCHG_STATS: wall time of the exchanges, by the largest message
	 * sent in them (< 64 KB, < 512 KB, < 4 MB, more), for the stats line */
	const bool xchg_stats = getenv("KARUTA_XCHG_STATS") != nullptr;
	size_t xs_n[4] = { 0 }, xs_bytes[4] = { 0 };
	double xs_ms[4] = { 0 };

	/* cap: the most bytes accepted from a peer (patch M5: checked before
	 * allocating; a peer that sends more is silent from then on). By default
	 * the largest message this party sends in the round: every round is
	 * symmetric, each party sending what it expects to receive, except those
	 * passing a cap. */
	void xchg(std::vector<octetStream>& out, std::vector<octetStream>& in,
			size_t cap = 0) {
		out.resize(n);
		if (cap == 0) {
			for (int j = 0; j < n; j++) cap = std::max(cap, out[j].get_length());
		}
		cap += 64;
		/* long: from round 50 on, messages 1 MB longer than expected */
		if (cheat == "long" && st_rounds + 1 >= 50) {
			std::vector<octet> pad(1 << 20, 0);
			for (int j = 0; j < n; j++) out[j].append(pad.data(), pad.size());
		}
		in.assign(n, octetStream());
		st_rounds++;
		st_rounds_by[purpose]++;
		if (cheat.rfind("crash@", 0) == 0 && st_rounds >= strtoul(cheat.c_str() + 6, nullptr, 10)) {
			fflush(stdout);
			_exit(3);
		}
		if (cheat.rfind("silent@", 0) == 0 && st_rounds >= strtoul(cheat.c_str() + 7, nullptr, 10)) {
			for (;;) pause();
		}
		/* no communication with eliminated parties (their messages would be
		 * ignored anyway, and waiting for them would let them slow every
		 * round to the deadline); an eliminated party stops communicating */
		if (elim[me]) {
			/* only a corrupt party is ever eliminated (honest parties agree on
			 * it from broadcast values); with nothing left to contribute, and
			 * its own values now meaningless, it stops */
			fprintf(stderr, "robust: party %d: eliminated, stopping\n", me);
			fflush(stdout);
			fflush(stderr);
			_exit(2);
		}
		std::vector<octetStream *> os(n, nullptr), is(n, nullptr);
		std::vector<char> ok(n, 0);
		for (int j = 0; j < n; j++) {
			if (j == me || !live[j] || elim[j]) continue;
			ok[j] = 1;
			os[j] = new octetStream(out[j]);
			is[j] = new octetStream();
			is[j]->max_receive = cap;
		}
		for (int j = 0; j < n; j++) {
			if (os[j]) {
				st_sent += os[j]->get_length();
				st_by[purpose] += os[j]->get_length();
			}
		}
		size_t big = 0;
		for (int j = 0; j < n; j++) {
			if (os[j]) big = std::max(big, os[j]->get_length());
		}
		const auto x0 = std::chrono::steady_clock::now();
		P.send_receive_live(os, is, ok, timeout);
		if (xchg_stats) {
			const int b = big < (64 << 10) ? 0 : big < (512 << 10) ? 1 : big < (4 << 20) ? 2 : 3;
			xs_n[b]++;
			xs_bytes[b] += big;
			xs_ms[b] += std::chrono::duration<double, std::milli>(
					std::chrono::steady_clock::now() - x0).count();
		}
		for (int j = 0; j < n; j++) {
			if (j == me || !live[j] || elim[j]) continue;
			if (!ok[j]) {
				live[j] = 0;
				st_silent++;
				fprintf(stderr, "robust: party %d: no message from party %d in "
						"%.0f s, or its connection failed; silent from now on\n",
						me, j, timeout);
				continue;
			}
			in[j] = *is[j];
			delete os[j];
			delete is[j];
		}
	}

	/* x^((q - 5) / 8) by an addition chain: 39 squarings and 9 products for
	 * q = 2^41 - 859, instead of about 76 for square-and-multiply. The
	 * exponent is 2^38 - 108 = 4 (32 (2^31 - 1) + 5), and x^(2^31 - 1) comes
	 * from the chain 1, 2, 3, 6, 12, 24, 30, 31. Other q: the generic power. */
	static Field pow_q5_8(const Field& x) {
		if (RING_Q != (((uint64_t) 1 << 41) - 859)) return fpow(x, (RING_Q - 5) / 8);
		auto sq = [](Field y, int k) {
			for (int i = 0; i < k; i++) y = fmul(y, y);
			return y;
		};
		const Field t1 = x;
		const Field t2 = fmul(sq(t1, 1), t1);	/* x^(2^2 - 1) */
		const Field t3 = fmul(sq(t2, 1), t1);	/* x^(2^3 - 1) */
		const Field t6 = fmul(sq(t3, 3), t3);
		const Field t12 = fmul(sq(t6, 6), t6);
		const Field t24 = fmul(sq(t12, 12), t12);
		const Field t30 = fmul(sq(t24, 6), t6);
		const Field t31 = fmul(sq(t30, 1), t1);		/* x^(2^31 - 1) */
		const Field x5 = fmul(sq(t1, 2), t1);		/* x^5 */
		return sq(fmul(sq(t31, 5), x5), 2);		/* ((x^(2^31-1))^32 x^5)^4 */
	}

	/* x^e */
	static Field fpow(Field x, uint64_t e) {
		Field r = u64_to_field(1);
		for (; e; e >>= 1, x = fmul(x, x)) {
			if (e & 1) r = fmul(r, x);
		}
		return r;
	}

	/* The square root of a square v in F_q, q = 5 mod 8 (Atkin), normalised to
	 * the one below q/2 so that every party picks the same. */
	Field sqrt_q(const Field& v) const {
		const Field two = u64_to_field(2), tv = fmul(two, v);
		Field b = pow_q5_8(tv);
		Field i = fmul(tv, fmul(b, b));
		Field s = fmul(fmul(v, b), fsub(i, u64_to_field(1)));
		if (!(fmul(s, s) == v)) {
			/* impossible for honest parties, whose opened squares are right; an
			 * eliminated party's own view may be garbage */
			return Field();
		}
		return field_to_u64(s) > RING_Q / 2 ? Field() - s : s;
	}

	/* PRNG seeded from a 32-byte seed and a label */
	static void seeded(PRNG& R, const unsigned char seed[32], const char *label) {
		unsigned char h[crypto_hash_sha256_BYTES];
		crypto_hash_sha256_state st;
		crypto_hash_sha256_init(&st);
		crypto_hash_sha256_update(&st, seed, 32);
		crypto_hash_sha256_update(&st, (const unsigned char *) label, strlen(label));
		crypto_hash_sha256_final(&st, h);
		R.SetSeed(h);
	}

	/* reps vectors of m challenge coefficients */
	void challenges(const unsigned char seed[32], const char *label, size_t m,
			std::vector<std::vector<Field>>& e) {
		PRNG R;
		seeded(R, seed, label);
		e.assign(reps, std::vector<Field>(m));
		for (int r = 0; r < reps; r++) {
			for (size_t k = 0; k < m; k++) {
				e[r][k] = frand(R);
			}
		}
	}

	/*------------------------------------------------------------------------*/
	/* Broadcast (OM(1)) and the coin                                         */
	/*------------------------------------------------------------------------*/

	/* got[s] = the message s broadcast, agreed by all honest parties; s's own
	 * if s is honest. Round 1 sends, round 2 relays everything received, and
	 * each party takes the most frequent of the n - 1 copies (ties to the
	 * smallest): with one corrupt party, an honest sender's copies are right
	 * but one, and a corrupt sender's copies are the same multiset at every
	 * honest party. With t_left = 0, everyone left is honest: one round. */
	/* cap: the longest message any party may broadcast, if not mine's
	 * length (a symmetric broadcast) */
	void bcast(const octetStream& mine, std::vector<octetStream>& got,
			size_t cap = 0) {
		std::vector<octetStream> out(n), r1;
		if (cap == 0) cap = mine.get_length();
		for (int j = 0; j < n; j++) {
			out[j] = mine;
		}
		if (cheat == "bcast") {
			out[(me + 1) % n].append((const octet *) "!", 1);
		}
		xchg(out, r1, cap);
		got.assign(n, octetStream());
		got[me] = mine;
		if (t_left() == 0) {
			for (int s = 0; s < n; s++) {
				if (s != me && !elim[s]) got[s] = r1[s];
			}
			return;
		}
		octetStream relay;
		for (int j = 0; j < n; j++) {
			if (j == me) continue;
			put_u64(relay, j);
			put_u64(relay, r1[j].get_length());
			relay.append(r1[j].get_data(), r1[j].get_length());
		}
		std::vector<octetStream> out2(n, relay), r2;
		/* a relay carries n - 1 copies, each at most cap + 64 bytes */
		xchg(out2, r2, (n - 1) * (cap + 64 + 16));
		typedef std::pair<const octet *, size_t> Copy;
		std::vector<std::vector<Copy>> copies(n);
		for (int s = 0; s < n; s++) {
			if (s != me) copies[s].push_back({ r1[s].get_data(), r1[s].get_length() });
		}
		for (int u = 0; u < n; u++) {
			if (u == me || elim[u]) continue;
			const octet *p = r2[u].get_data();
			size_t len = r2[u].get_length(), pos = 0;
			std::vector<char> seen(n, 0);
			while (pos + 16 <= len) {
				uint64_t j, l;
				memcpy(&j, p + pos, 8);
				memcpy(&l, p + pos + 8, 8);
				pos += 16;
				if (l > len - pos) break;
				if (j < (uint64_t) n && (int) j != me && (int) j != u && !seen[j]) {
					seen[j] = 1;
					copies[j].push_back({ p + pos, (size_t) l });
				}
				pos += l;
			}
		}
		for (int s = 0; s < n; s++) {
			if (s == me || elim[s]) continue;
			auto& c = copies[s];
			auto less = [](const Copy& a, const Copy& b) {
				if (a.second != b.second) return a.second < b.second;
				return memcmp(a.first, b.first, a.second) < 0;
			};
			auto same = [](const Copy& a, const Copy& b) {
				return a.second == b.second && memcmp(a.first, b.first, a.second) == 0;
			};
			std::sort(c.begin(), c.end(), less);
			size_t best = 0, bestc = 0;
			for (size_t i = 0; i < c.size();) {
				size_t j = i;
				while (j < c.size() && same(c[i], c[j])) j++;
				if (j - i > bestc) { bestc = j - i; best = i; }
				i = j;
			}
			got[s].reset_write_head();
			if (bestc > 0) got[s].append(c[best].first, c[best].second);
		}
	}

	static void commit(unsigned char h[32], int who, const unsigned char s[32]) {
		crypto_hash_sha256_state st;
		crypto_hash_sha256_init(&st);
		crypto_hash_sha256_update(&st, (const unsigned char *) "karuta/coin", 11);
		unsigned char w = (unsigned char) who;
		crypto_hash_sha256_update(&st, &w, 1);
		crypto_hash_sha256_update(&st, s, 32);
		crypto_hash_sha256_final(&st, h);
	}

	/* A joint random seed. With PRSS, a barrier round, then open three fresh
	 * PRSS randoms (111 bits) and hash them: 2 rounds, and unpredictable
	 * before the opening since the corrupt party lacks one key. Otherwise
	 * (KARUTA_NO_PRSS) commit and reveal: 2 broadcasts. */
	void coin(unsigned char out[32]) {
		if (no_prss) {
			coin_commit(out);
			return;
		}
		if (!prss_ready) prss_setup();
		/* a barrier first: a party finishes a round once its own messages are
		 * in, so an honest party can be a round ahead of another. Without the
		 * barrier its coin shares could reach the corrupt party, which then
		 * knows the coin, while another honest party still waits for the
		 * corrupt party's dealing, which can then be adapted to the coin.
		 * After it, every honest party has finished every earlier round. */
		{
			std::vector<octetStream> o(n), i;
			xchg(o, i);
		}
		std::vector<Field> v(3), sec;
		for (auto& x : v) x = prss_random();
		ropen(v, sec);
		crypto_hash_sha256_state st;
		crypto_hash_sha256_init(&st);
		crypto_hash_sha256_update(&st, (const unsigned char *) "karuta/coin/prss", 16);
		for (auto& x : sec) {
			uint64_t r = field_to_u64(x);
			crypto_hash_sha256_update(&st, (const unsigned char *) &r, sizeof(r));
		}
		crypto_hash_sha256_final(&st, out);
	}

	/* commit and reveal over the broadcast; a party whose opening does not
	 * match is eliminated */
	void coin_commit(unsigned char out[32]) {
		unsigned char s[32], h[32];
		G.get_octets(s, 32);
		commit(h, me, s);
		octetStream oh, os;
		oh.append(h, 32);
		os.append(s, 32);
		std::vector<octetStream> H, S;
		bcast(oh, H);
		bcast(os, S);
		crypto_hash_sha256_state st;
		crypto_hash_sha256_init(&st);
		for (int j = 0; j < n; j++) {
			if (elim[j]) continue;
			if (j != me) {
				unsigned char hj[32];
				bool ok = S[j].get_length() == 32 && H[j].get_length() == 32;
				if (ok) {
					commit(hj, j, S[j].get_data());
					ok = memcmp(hj, H[j].get_data(), 32) == 0;
				}
				if (!ok) {
					st_badcoin++;
					eliminate(j);
					continue;
				}
			}
			crypto_hash_sha256_update(&st, j == me ? s : S[j].get_data(), 32);
		}
		crypto_hash_sha256_final(&st, out);
	}

	/*------------------------------------------------------------------------*/
	/* Openings                                                               */
	/*------------------------------------------------------------------------*/

	/* Open degree-1 sharings: sec[k] = f_k(0), and slope[k] if asked. The fast
	 * path interpolates the first two active parties' shares and checks the
	 * others; otherwise the line agreeing with all active shares but t_left is
	 * found among the pairs. */
	void ropen(const std::vector<Field>& mine, std::vector<Field>& sec,
			std::vector<Field> *slope = nullptr) {
		const size_t K = mine.size();
		std::vector<octetStream> out(n), in;
		for (int j = 0; j < n; j++) {
			if (j == me) continue;
			if (cheat == "open") {
				std::vector<Field> bad(mine);
				for (auto& v : bad) v = v + u64_to_field(1 + j);
				pack(out[j], bad);
			} else {
				pack(out[j], mine);
			}
		}
		xchg(out, in);
		std::vector<std::vector<Field>> sh(n);
		for (int j = 0; j < n; j++) {
			if (j == me) sh[j] = mine;
			else if (!elim[j]) unpack(in[j], K, sh[j]);
		}
		const std::vector<int> act = active();
		const int na = act.size(), a = act[0], b = act[1];
		const Field inv_ab = inv_dx[a][b];
		sec.resize(K);
		if (slope) slope->resize(K);
		if (na == 4 && t_left() == 1) {
			/* The usual case, decoded with the same work whatever the shares:
			 * with at most one wrong share, either the line through a and b
			 * agrees with 3 of the 4 shares, or one of a and b is the wrong
			 * one and the line through the other two does. Both lines are
			 * always computed, so a corrupt party sending garbage cannot slow
			 * an honest party's decoding down relative to the others', which
			 * would bring it closer to missing their deadlines. */
			const int c3 = act[2], d = act[3];
			const Field inv_cd = inv_dx[c3][d];
			for (size_t k = 0; k < K; k++) {
				const Field m1 = fmul(fsub(sh[b][k], sh[a][k]), inv_ab);
				const Field c1 = fsub(sh[a][k], fmul(m1, X[a]));
				const Field m2 = fmul(fsub(sh[d][k], sh[c3][k]), inv_cd);
				const Field c2 = fsub(sh[c3][k], fmul(m2, X[c3]));
				const int ag1 = 2 + (sh[c3][k] == fadd(c1, fmul(m1, X[c3])))
						+ (sh[d][k] == fadd(c1, fmul(m1, X[d])));
				const int ag2 = 2 + (sh[a][k] == fadd(c2, fmul(m2, X[a])))
						+ (sh[b][k] == fadd(c2, fmul(m2, X[b])));
				if (ag1 >= 3) {
					sec[k] = c1;
					if (slope) (*slope)[k] = m1;
					st_corrected += ag1 < 4;
				} else if (ag2 >= 3) {
					sec[k] = c2;
					if (slope) (*slope)[k] = m2;
					st_corrected++;
				} else {
					throw std::runtime_error("robust: undecodable opening");
				}
			}
			return;
		}
		for (size_t k = 0; k < K; k++) {
			Field m = fmul(fsub(sh[b][k], sh[a][k]), inv_ab);
			Field c = fsub(sh[a][k], fmul(m, X[a]));
			bool ok = true;
			for (int i = 2; i < na && ok; i++) {
				ok = sh[act[i]][k] == fadd(c, fmul(m, X[act[i]]));
			}
			if (!ok) {
				ok = false;
				for (int u = 0; u < na && !ok; u++) {
					for (int v = u + 1; v < na && !ok; v++) {
						int pu = act[u], pv = act[v];
						Field mm = (sh[pv][k] - sh[pu][k]) * inv_dx[pu][pv];
						Field cc = sh[pu][k] - mm * X[pu];
						int agree = 0;
						for (int w = 0; w < na; w++) {
							agree += sh[act[w]][k] == cc + mm * X[act[w]];
						}
						if (agree >= na - t_left()) {
							m = mm;
							c = cc;
							ok = true;
						}
					}
				}
				if (!ok) {
					throw std::runtime_error("robust: undecodable opening");
				}
				st_corrected++;
			}
			sec[k] = c;
			if (slope) (*slope)[k] = m;
		}
	}

	/* Decode agreed shares (the same at every honest party, e.g. from a
	 * broadcast): sec[k] from the line agreeing with all active shares but
	 * t_left. False if impossible. */
	bool decode_agreed(const std::vector<std::vector<Field>>& sh, size_t K,
			std::vector<Field>& sec) {
		const std::vector<int> act = active();
		const int na = act.size();
		sec.assign(K, Field());
		for (size_t k = 0; k < K; k++) {
			bool ok = false;
			for (int u = 0; u < na && !ok; u++) {
				for (int v = u + 1; v < na && !ok; v++) {
					const int pu = act[u], pv = act[v];
					if (sh[pu].size() <= k || sh[pv].size() <= k) continue;
					Field mm = (sh[pv][k] - sh[pu][k]) * inv_dx[pu][pv];
					Field cc = sh[pu][k] - mm * X[pu];
					int agree = 0;
					for (int w = 0; w < na; w++) {
						agree += sh[act[w]].size() > k && sh[act[w]][k] == cc + mm * X[act[w]];
					}
					if (agree >= na - t_left()) {
						sec[k] = cc;
						ok = true;
					}
				}
			}
			if (!ok) return false;
		}
		return true;
	}

	/* Open a large batch with one share per party: each active party sends
	 * its shares to its next active party only, and every party decodes the
	 * line through its own share and the one received. Then every party
	 * broadcasts a SHA-256 of what it decoded. With one corrupt party, at
	 * most one honest receiver has it as sender, so at least two honest
	 * receivers are right, and equal hashes mean every honest party holds
	 * those values. A mismatch (agreed, by the broadcast) reopens the batch
	 * with ropen. One element per party and value instead of two (lazy) or
	 * three (ropen); 3 rounds. */
	void ropen_lean(const std::vector<Field>& mine, std::vector<Field>& sec) {
		const std::vector<int> act = active();
		const int na = act.size();
		if (elim[me] || t_left() == 0 || na != 4) {
			ropen_lazy(mine, sec);	/* t_left = 0: one share; otherwise ropen */
			return;
		}
		const size_t K = mine.size();
		const int pos = std::find(act.begin(), act.end(), me) - act.begin();
		const int to = act[(pos + 1) % na], from = act[(pos - 1 + na) % na];
		std::vector<octetStream> out(n), in;
		if (cheat == "open") {
			std::vector<Field> bad(mine);
			for (auto& v : bad) v = v + u64_to_field(1 + to);
			pack(out[to], bad);
		} else {
			pack(out[to], mine);
		}
		xchg(out, in);
		std::vector<Field> other;
		unpack(in[from], K, other);
		sec.resize(K);
		const Field inv = inv_dx[me][from];
		crypto_hash_sha256_state st;
		crypto_hash_sha256_init(&st);
		for (size_t k = 0; k < K; k++) {
			Field m = (other[k] - mine[k]) * inv;
			sec[k] = mine[k] - m * X[me];
			uint64_t r = field_raw(sec[k]);
			crypto_hash_sha256_update(&st, (const unsigned char *) &r, sizeof(r));
		}
		unsigned char h[32];
		crypto_hash_sha256_final(&st, h);
		octetStream hm;
		hm.append(h, 32);
		std::vector<octetStream> hs;
		bcast(hm, hs);
		bool same = true;
		for (int j : act) {
			same = same && hs[j].get_length() == 32 && memcmp(hs[j].get_data(), h, 32) == 0;
		}
		if (!same) {
			st_lean_reopened++;
			ropen(mine, sec);
		}
	}

	/* Open when everyone left is honest (t_left = 0): one share from the
	 * previous active party suffices, a third of the traffic of ropen. With
	 * a corrupt party possibly left it falls back to ropen (ropen_lean only
	 * calls it with t_left = 0, or when eliminated itself). */
	void ropen_lazy(const std::vector<Field>& mine, std::vector<Field>& sec) {
		const std::vector<int> act = active();
		const int na = act.size();
		if (elim[me]) {
			/* eliminated (in its own view too): keep the message pattern of
			 * the t_left = 0 case, one exchange, and decode nothing */
			std::vector<octetStream> out(n), in;
			xchg(out, in);
			/* any nonzero square keeps the bit buffer filling */
			sec.assign(mine.size(), u64_to_field(1));
			return;
		}
		if (t_left() > 0) {
			ropen(mine, sec);
			return;
		}
		const size_t K = mine.size();
		const int pos = std::find(act.begin(), act.end(), me) - act.begin();
		const int to = act[(pos + 1) % na], from = act[(pos - 1 + na) % na];
		std::vector<octetStream> out(n), in;
		pack(out[to], mine);
		xchg(out, in);
		std::vector<Field> other;
		unpack(in[from], K, other);
		const Field inv = inv_dx[me][from];
		sec.resize(K);
		for (size_t k = 0; k < K; k++) {
			Field m = (other[k] - mine[k]) * inv;
			sec[k] = mine[k] - m * X[me];
		}
	}

	/*------------------------------------------------------------------------*/
	/* Dealing and its check                                                  */
	/*------------------------------------------------------------------------*/

	/* One batch: each party deals m values and 2 reps blinds; sh[i][k] is my
	 * share of dealer i's k-th sharing, (v, r) my own polynomials. */
	struct Dealing {
		size_t m, w;
		std::vector<std::vector<Field>> sh;
		std::vector<Field> v, r;
	};

	/* Pairwise keys: pw_to[j] is shared with j for my dealings, pw_from[i]
	 * with dealer i. In a dealing, the share of the dealer's first active
	 * successor is pseudo-random from their key, so it is not sent, and it
	 * fixes the slope: a degree-1 sharing has two degrees of freedom, so one
	 * share can be chosen freely, and one share alone reveals nothing. That
	 * saves a third of the dealing traffic. The key is pairwise (not a PRSS
	 * key, whose third holder could then reconstruct). A wrong key or share
	 * is an inconsistent dealing, which vss catches. */
	std::vector<std::unique_ptr<PRNG>> pw_to, pw_from;
	bool pw_ready = false;

	void pair_setup() {
		std::vector<octetStream> out(n), in;
		std::vector<std::array<unsigned char, 32>> mine(n);
		for (int j = 0; j < n; j++) {
			if (j == me) continue;
			G.get_octets(mine[j].data(), 32);
			out[j].append(mine[j].data(), 32);
		}
		xchg(out, in);
		pw_to.resize(n);
		pw_from.resize(n);
		for (int j = 0; j < n; j++) {
			if (j == me) continue;
			unsigned char k[32] = { 0 }, seed[32];
			if (in[j].get_length() == 32) memcpy(k, in[j].get_data(), 32);
			prss_hash(seed, "karuta/pair", (unsigned) (j * n + me), mine[j].data());
			pw_to[j].reset(new PRNG);
			pw_to[j]->SetSeed(seed);
			prss_hash(seed, "karuta/pair", (unsigned) (me * n + j), k);
			pw_from[j].reset(new PRNG);
			pw_from[j]->SetSeed(seed);
		}
		pw_ready = true;
	}

	/* the receiver whose share of dealer i's sharings is pseudo-random */
	int derived(int i) const {
		for (int d = 1; d < n; d++) {
			int j = (i + d) % n;
			if (!elim[j]) return j;
		}
		return -1;
	}

	void deal(const std::vector<Field>& secrets, Dealing& D) {
		if (!pw_ready) pair_setup();
		D.m = secrets.size();
		D.w = D.m + 2 * reps;
		D.v = secrets;
		D.v.resize(D.w);
		D.r.resize(D.w);
		for (size_t k = D.m; k < D.w; k++) D.v[k] = frand(G);
		/* the slope from the derived receiver's pseudo-random share */
		const int jd = derived(me);
		const Field inv_xd = X[jd].invert();
		for (size_t k = 0; k < D.w; k++) {
			const Field sd = frand(*pw_to[jd]);
			D.r[k] = fmul(fsub(sd, D.v[k]), inv_xd);
		}
		std::vector<octetStream> out(n), in;
		int sent = 0;
		for (int j = 0; j < n; j++) {
			if (j == me || j == jd) continue;
			std::vector<Field> sj(D.w);
			for (size_t k = 0; k < D.w; k++) {
				sj[k] = fadd(D.v[k], fmul(D.r[k], X[j]));
			}
			/* deal1: one receiver gets an inconsistent share; deal2: two */
			if ((cheat == "deal1" && sent == 0) || cheat == "deal2") {
				sj[0] = sj[0] + u64_to_field(1);
			}
			sent++;
			pack(out[j], sj);
		}
		xchg(out, in);
		D.sh.assign(n, std::vector<Field>());
		for (int i = 0; i < n; i++) {
			if (i == me) {
				D.sh[i].resize(D.w);
				for (size_t k = 0; k < D.w; k++) D.sh[i][k] = fadd(D.v[k], fmul(D.r[k], X[me]));
			} else if (elim[i]) {
				D.sh[i].assign(D.w, Field());
			} else if (derived(i) == me) {
				D.sh[i].resize(D.w);
				for (size_t k = 0; k < D.w; k++) D.sh[i][k] = frand(*pw_from[i]);
			} else {
				unpack(in[i], D.w, D.sh[i]);
			}
		}
	}

	static Field comb(const std::vector<Field>& s, const std::vector<Field>& e,
			size_t m, size_t blind) {
		Field y = s[blind];
		for (size_t k = 0; k < m; k++) y = fadd(y, fmul(e[k], s[k]));
		return y;
	}

	/* Check every active dealer's sharings (see the file comment). Afterwards
	 * the sharings of the dealers still active are consistent, except with
	 * probability about 2^-82. */
	/* extra: values to send in the first broadcast as well (the syndrome
	 * shares, saving their own opening round); extra_got receives every
	 * party's agreed copy. */
	void vss(Dealing& D, const unsigned char *seed0 = nullptr,
			const std::vector<Field> *extra = nullptr,
			std::vector<std::vector<Field>> *extra_got = nullptr) {
		if (t_left() == 0) return;
		st_vss_calls++;
		const size_t m = D.m, w = D.w;
		std::vector<char> todo(n, 0);
		for (int i = 0; i < n; i++) todo[i] = !elim[i];
		/* pub[i][j]: j's shares of dealer i's sharings, published by i */
		std::vector<std::vector<std::vector<Field>>> pub(n, std::vector<std::vector<Field>>(n));
		for (int round = 0; round < 2; round++) {
			unsigned char seed[32];
			if (round == 0 && seed0) memcpy(seed, seed0, 32);
			else coin(seed);
			std::vector<std::vector<Field>> e;
			challenges(seed, "vss", m, e);
			std::vector<Field> mv;
			for (int i = 0; i < n; i++) {
				for (int r = 0; r < reps; r++) {
					Field y;
					if (todo[i] && !elim[i]) y = comb(D.sh[i], e[r], m, m + round * reps + r);
					if (cheat == "vss" && round == 0 && i == (me + 1) % n) y = y + u64_to_field(1);
					/* vss2: false complaints against two dealers, alternately */
					if (cheat == "vss2" && round == 0 && i == (me + 1 + (int) (st_vss_calls % 2)) % n)
						y = y + u64_to_field(1);
					mv.push_back(y);
				}
			}
			for (int r = 0; r < reps; r++) {
				mv.push_back(comb(D.v, e[r], m, m + round * reps + r));
				mv.push_back(comb(D.r, e[r], m, m + round * reps + r));
			}
			const size_t base = mv.size();
			if (round == 0 && extra) mv.insert(mv.end(), extra->begin(), extra->end());
			octetStream msg;
			pack(msg, mv);
			std::vector<octetStream> got;
			bcast(msg, got);
			const size_t len = mv.size();
			std::vector<std::vector<Field>> g(n);
			for (int j = 0; j < n; j++) {
				/* every active party must broadcast this message; the broadcast
				 * makes a missing or malformed one the same at every honest
				 * party, so its sender is eliminated (this is how a silent
				 * party is caught) */
				if (!unpack(got[j], len, g[j]) && !elim[j] && j != me) {
					st_badbcast++;
					eliminate(j);
				}
			}
			if (round == 0 && extra && extra_got) {
				extra_got->assign(n, std::vector<Field>());
				for (int j = 0; j < n; j++) {
					(*extra_got)[j].assign(g[j].begin() + base, g[j].end());
				}
			}
			std::vector<std::vector<int>> C(n);
			std::vector<char> next(n, 0);
			for (int i = 0; i < n; i++) {
				if (!todo[i] || elim[i]) continue;
				for (int j = 0; j < n; j++) {
					if (j == i || elim[j]) continue;
					for (int r = 0; r < reps; r++) {
						Field yj = pub[i][j].empty() ? g[j][i * reps + r]
								: comb(pub[i][j], e[r], m, m + round * reps + r);
						Field Yc = g[i][n * reps + 2 * r], Ys = g[i][n * reps + 2 * r + 1];
						if (!(yj == Yc + Ys * X[j])) {
							C[i].push_back(j);
							break;
						}
					}
				}
				if (C[i].empty()) continue;
				st_conflicts += C[i].size();
				for (int j : C[i]) dispute(i, j);
			}
			/* then judge each dealer on complaints from parties still active
			 * (a complainer eliminated by the disputes just recorded no longer
			 * counts, nor does a dealer already eliminated) */
			for (int i = 0; i < n; i++) {
				if (elim[i]) continue;
				std::vector<int> live_c;
				for (int j : C[i]) {
					if (!elim[j]) live_c.push_back(j);
				}
				C[i] = live_c;
				if (C[i].empty()) continue;
				if (round == 1 || (int) C[i].size() > t_left()) {
					st_disq++;
					eliminate(i);
				} else {
					next[i] = 1;
				}
			}
			bool any = false;
			for (int i = 0; i < n; i++) any |= next[i] && !elim[i];
			if (round == 1 || !any) break;
			/* dealers with complaints publish the complainers' shares */
			octetStream pm;
			if (next[me]) {
				std::vector<Field> pv;
				for (int j : C[me]) {
					for (size_t k = 0; k < w; k++) pv.push_back(D.v[k] + D.r[k] * X[j]);
				}
				pack(pm, pv);
			}
			std::vector<octetStream> pg;
			/* asymmetric: a dealer publishes up to n - 1 complainers' w
			 * values, packed at Q_BITS bits */
			bcast(pm, pg, ((size_t) (n - 1) * w * Q_BITS + 7) / 8 + 16);
			for (int i = 0; i < n; i++) {
				if (!next[i] || elim[i]) continue;
				std::vector<Field> all;
				if (!unpack(pg[i], C[i].size() * w, all)) {
					st_disq++;
					eliminate(i);
					continue;
				}
				st_published += C[i].size();
				for (size_t c = 0; c < C[i].size(); c++) {
					int j = C[i][c];
					pub[i][j].assign(all.begin() + c * w, all.begin() + (c + 1) * w);
					if (j == me) D.sh[i] = pub[i][j];
				}
			}
			todo = next;
		}
	}

	/*------------------------------------------------------------------------*/
	/* Preprocessing                                                          */
	/*------------------------------------------------------------------------*/

	/* Random sharings: each party deals m values; column k gives n - t
	 * randoms sum_i x_i^j s_ik (j < n - t), uniform as long as n - t dealers
	 * are honest (any n - t columns of the Vandermonde matrix are
	 * invertible). Eliminated dealers count as 0. */
	/*------------------------------------------------------------------------*/
	/* Random sharings by PRSS                                                */
	/*------------------------------------------------------------------------*/

	/* Pseudo-random secret sharing (Cramer-Damgard-Ishai): one key k_A per
	 * set A of n - t parties, known to its members. A random sharing is
	 * r = sum_A PRF(k_A), party i's share sum_(A containing i) PRF(k_A)
	 * f_A(x_i), with f_A of degree t, f_A(0) = 1 and f_A = 0 on the parties
	 * outside A. No communication; consistent by construction once the
	 * members of each set agree on its key.
	 *
	 * Setup: the leader of each set (its smallest member) sends k_A to the
	 * other members, and every member broadcasts a hash of the key it holds.
	 * A set whose members' hashes differ is dropped by every honest party.
	 * Only the corrupt party can cause that, so a dropped set contains it,
	 * and the set it is not in, whose key keeps r secret from it, has only
	 * honest members and is always kept. */
	struct PrssSet {
		unsigned mask;
		Field coef;		/* f_A(x_me) */
		Field zcoef;	/* g_A(x_me) = x_me (x_me - x_out), for zero-sharings */
		std::unique_ptr<PRNG> G;
	};
	std::vector<PrssSet> prss;
	bool prss_ready = false;
	size_t st_prss_dropped = 0;

	static void prss_hash(unsigned char out[32], const char *label, unsigned mask,
			const unsigned char key[32]) {
		crypto_hash_sha256_state st;
		crypto_hash_sha256_init(&st);
		crypto_hash_sha256_update(&st, (const unsigned char *) label, strlen(label));
		crypto_hash_sha256_update(&st, (const unsigned char *) &mask, sizeof(mask));
		crypto_hash_sha256_update(&st, key, 32);
		crypto_hash_sha256_final(&st, out);
	}

	void prss_setup() {
		Purpose pu(*this, P_RANDOM);
		std::vector<unsigned> sets;
		for (unsigned m = 0; m < (1u << n); m++) {
			if (__builtin_popcount(m) == n - t) sets.push_back(m);
		}
		const size_t ns = sets.size();
		auto leader = [](unsigned m) { return __builtin_ctz(m); };
		auto in = [](unsigned m, int i) { return (m >> i) & 1; };
		std::vector<std::array<unsigned char, 32>> key(ns);
		/* leaders send their keys; prss cheat: a different key to one member */
		std::vector<octetStream> out(n), got;
		for (size_t a = 0; a < ns; a++) {
			if (leader(sets[a]) != me) continue;
			G.get_octets(key[a].data(), 32);
			bool first = true;
			for (int j = 0; j < n; j++) {
				if (j == me || !in(sets[a], j)) continue;
				auto k = key[a];
				if (cheat == "prss" && !first) k[0] ^= 1;
				first = false;
				out[j].append(k.data(), 32);
			}
		}
		/* asymmetric: leaders send, the others may send nothing; a party
		 * receives at most one key per set */
		xchg(out, got, 32 * ns);
		for (int j = 0; j < n; j++) {
			if (j == me) continue;
			size_t cnt = 0;
			for (size_t a = 0; a < ns; a++) cnt += leader(sets[a]) == j && in(sets[a], me);
			const bool ok = got[j].get_length() == 32 * cnt;
			size_t c = 0;
			for (size_t a = 0; a < ns; a++) {
				if (leader(sets[a]) != j || !in(sets[a], me)) continue;
				if (ok) memcpy(key[a].data(), got[j].get_data() + 32 * c, 32);
				else key[a].fill(0);
				c++;
			}
		}
		/* every member broadcasts the hashes of its keys, in set order */
		octetStream hm;
		for (size_t a = 0; a < ns; a++) {
			if (!in(sets[a], me)) continue;
			unsigned char h[32];
			prss_hash(h, "karuta/prss/check", sets[a], key[a].data());
			if (cheat == "prss") h[0] ^= 1;
			hm.append(h, 32);
		}
		std::vector<octetStream> hs;
		bcast(hm, hs);
		for (size_t a = 0; a < ns; a++) {
			bool keep = true;
			const unsigned char *ref = nullptr;
			for (int j = 0; j < n && keep; j++) {
				if (!in(sets[a], j) || elim[j]) continue;
				size_t mine = 0, idx = 0;
				for (size_t b = 0; b < ns; b++) {
					if (!in(sets[b], j)) continue;
					if (b == a) idx = mine;
					mine++;
				}
				if (hs[j].get_length() != 32 * mine) {
					keep = false;
					break;
				}
				const unsigned char *h = hs[j].get_data() + 32 * idx;
				if (ref && memcmp(ref, h, 32) != 0) keep = false;
				ref = h;
			}
			if (!keep) {
				st_prss_dropped++;
				continue;
			}
			if (!in(sets[a], me)) continue;
			PrssSet ps;
			ps.mask = sets[a];
			ps.coef = u64_to_field(1);
			ps.zcoef = X[me];
			for (int z = 0; z < n; z++) {
				if (!in(sets[a], z)) {
					ps.coef = ps.coef * (u64_to_field(1) - X[me] * X[z].invert());
					ps.zcoef = ps.zcoef * (X[me] - X[z]);
				}
			}
			unsigned char seed[32];
			prss_hash(seed, "karuta/prss/key", sets[a], key[a].data());
			ps.G.reset(new PRNG);
			ps.G->SetSeed(seed);
			prss.push_back(std::move(ps));
		}
		prss_ready = true;
	}

	/* this party's point of a pseudo-random degree-2 sharing of zero
	 * (CDI's PRZS): sum over the sets of z_A x (x - x_out(A)), which is 0 at
	 * 0 and at A's outsider. For t = 1 it hides a degree-2 sharing's points
	 * beyond its value: the adversary's uncertainty about the polynomial is
	 * a multiple of x (x - x_z), which the set without it masks uniformly. */
	Field przs2() {
		Field acc;
		for (auto& ps : prss) {
			Field z;
			acc = fadd(acc, fmul(frand(*ps.G), ps.zcoef));
		}
		return acc;
	}

	/* Open degree-2 points P (one per value): each active party sends them to
	 * its next two active parties and decodes the degree-2 polynomial through
	 * its own and the two received; with t_left = 1 every party then
	 * broadcasts a hash of its values. The party three after a cheater has
	 * only honest points, so equal hashes mean right values. False on a
	 * mismatch (agreed): the caller falls back. */
	bool open2_lean(const std::vector<Field>& P, std::vector<Field>& v) {
		const size_t K = P.size();
		const std::vector<int> act = active();
		const int na = act.size();
		std::vector<octetStream> out(n), in;
		if (elim[me] || na < 3) {
			xchg(out, in);
			v.assign(K, u64_to_field(1));
			return true;
		}
		const int pos = std::find(act.begin(), act.end(), me) - act.begin();
		const int nsend = std::min(2, na - 1);
		std::vector<int> from;
		for (int d = 1; d <= nsend; d++) {
			const int j = act[(pos + d) % na];
			if (cheat == "open") {
				std::vector<Field> bad(P);
				for (auto& x : bad) x = x + u64_to_field(1 + j);
				pack(out[j], bad);
			} else {
				pack(out[j], P);
			}
			from.push_back(act[(pos - d + na) % na]);
		}
		xchg(out, in);
		std::vector<std::vector<Field>> sh(n);
		for (int j : from) unpack(in[j], K, sh[j]);
		/* Lagrange at 0 for the points of me and the two senders */
		const int pts[3] = { me, from[0], from[1] };
		Field lam[3];
		for (int u = 0; u < 3; u++) {
			Field num = u64_to_field(1), den = u64_to_field(1);
			for (int w = 0; w < 3; w++) {
				if (w == u) continue;
				num = num * X[pts[w]];
				den = den * (X[pts[w]] - X[pts[u]]);
			}
			lam[u] = num * den.invert();
		}
		v.resize(K);
		crypto_hash_sha256_state st;
		crypto_hash_sha256_init(&st);
		for (size_t k = 0; k < K; k++) {
			v[k] = fadd(fadd(fmul(lam[0], P[k]), fmul(lam[1], sh[from[0]][k])), fmul(lam[2], sh[from[1]][k]));
			uint64_t r = field_raw(v[k]);
			crypto_hash_sha256_update(&st, (const unsigned char *) &r, sizeof(r));
		}
		if (t_left() == 0) return true;	/* everyone left is honest */
		unsigned char h[32];
		crypto_hash_sha256_final(&st, h);
		octetStream hm;
		hm.append(h, 32);
		std::vector<octetStream> hs;
		bcast(hm, hs);
		for (int j : act) {
			if (hs[j].get_length() != 32 || memcmp(hs[j].get_data(), h, 32) != 0) {
				st_lean_reopened++;
				return false;
			}
		}
		return true;
	}

	/* this party's share of one fresh PRSS random */
	Field prss_random() {
		Field acc;
		for (auto& ps : prss) {
			Field r;
			acc = fadd(acc, fmul(frand(*ps.G), ps.coef));
		}
		return acc;
	}

	void refill_random(size_t need) {
		if (no_prss) {
			refill_random_dealt(need);
			return;
		}
		PrepTimer pt(*this);
		if (!prss_ready) prss_setup();
		std::vector<Field> fresh(need);
		for (size_t k = 0; k < need; k++) fresh[k] = prss_random();
		rnd.erase(rnd.begin(), rnd.begin() + rpos);
		rpos = 0;
		rnd.insert(rnd.end(), fresh.begin(), fresh.end());
	}

	/* Random sharings by dealing (KARUTA_NO_PRSS, for comparison): each party
	 * deals m values, checked by vss; column k gives n - t randoms. */
	void refill_random_dealt(size_t need) {
		PrepTimer pt(*this);
		Purpose pu(*this, P_RANDOM);
		const size_t m = (need + (n - t) - 1) / (n - t);
		std::vector<Field> s(m);
		for (auto& x : s) x = frand(G);
		Dealing D;
		deal(s, D);
		vss(D);
		std::vector<std::vector<Field>> pw(n - t, std::vector<Field>(n));
		for (int j = 0; j < n - t; j++) {
			for (int i = 0; i < n; i++) pw[j][i] = elim[i] ? Field() : fpow(X[i], j);
		}
		std::vector<Field> fresh;
		fresh.reserve(m * (n - t));
		for (size_t k = 0; k < m; k++) {
			for (int j = 0; j < n - t; j++) {
				Field acc;
				for (int i = 0; i < n; i++) acc = acc + pw[j][i] * D.sh[i][k];
				fresh.push_back(acc);
			}
		}
		rnd.erase(rnd.begin(), rnd.begin() + rpos);
		rpos = 0;
		rnd.insert(rnd.end(), fresh.begin(), fresh.end());
	}

	Field random() {
		if (rpos == rnd.size()) refill_random(batch);
		return rnd[rpos++];
	}

	/* Lagrange coefficients at 0 for the degree-2t points of 2t + 1 active
	 * parties, undisputed ones first */
	void recomb(std::vector<int>& act, std::vector<Field>& lam) {
		act.clear();
		for (int pass = 0; pass < 2; pass++) {
			for (int i : active()) {
				if ((size_t) act.size() < (size_t) (2 * t + 1) && (bool) disputed[i] == (bool) pass) {
					act.push_back(i);
				}
			}
		}
		lam.resize(act.size());
		for (size_t u = 0; u < act.size(); u++) {
			Field num = u64_to_field(1), den = u64_to_field(1);
			for (size_t v = 0; v < act.size(); v++) {
				if (u == v) continue;
				num = num * X[act[v]];
				den = den * (X[act[v]] - X[act[u]]);
			}
			lam[u] = num * den.invert();
		}
	}

	/*------------------------------------------------------------------------*/
	/* Fast regions: products by resharing, checked once at the end           */
	/*------------------------------------------------------------------------*/

	/* In a fast region a product costs one dealing (3 field elements per
	 * party) instead of a Beaver opening plus a preprocessed triple (9). The
	 * dealings are recombined at once, so later products can use them, and
	 * checked together at fast_end: one coin, one vss over all of them, one
	 * syndrome opening. A failure cannot be localised (the inputs are
	 * secret), so the caller recomputes the region with Beaver triples. */
	bool fast = false;
	std::vector<Dealing> pend;
	std::vector<char> region_recomb;	/* dealers the region's products used */
	std::vector<char> region_elim;	/* the eliminations when the region began */
	bool fast_off = false;	/* set by a failed product check in a region */
	size_t st_fast_mults = 0, st_fast_fail = 0;

	void fast_mul(const std::vector<SShare>& x, const std::vector<SShare>& y,
			std::vector<SShare>& z) {
		Purpose pu(*this, P_FAST);
		const size_t K = x.size();
		std::vector<Field> d(K);
		for (size_t k = 0; k < K; k++) d[k] = fmul(x[k], y[k]);
		/* fastmul: a wrong product in fast regions (and in the fallback's
		 * triples, see products); fastonly: in fast regions only */
		if ((cheat == "fastmul" || cheat == "fastonly") && K) d[0] = d[0] + u64_to_field(1);
		Dealing D;
		deal(d, D);
		std::vector<int> act;
		std::vector<Field> lam;
		recomb(act, lam);
		for (int i : act) region_recomb[i] = 1;
		z.resize(K);
		for (size_t k = 0; k < K; k++) {
			Field c;
			for (size_t u = 0; u < act.size(); u++) c = fadd(c, fmul(lam[u], D.sh[act[u]][k]));
			z[k] = SShare(c);
		}
		st_fast_mults += K;
		if (t_left() > 0) pend.push_back(std::move(D));
	}

	bool fast_check() {
		/* a dealer the products used, eliminated during the region (with
		 * KARUTA_NO_PRSS, randoms are dealt and checked inside regions): its
		 * products cannot be trusted, and with t_left = 0 nothing below
		 * would check them */
		for (int i = 0; i < n; i++) {
			if (region_recomb[i] && elim[i] && !region_elim[i]) {
				pend.clear();
				return false;
			}
		}
		if (pend.empty() || t_left() == 0) {
			pend.clear();
			return true;
		}
		Purpose pu(*this, P_FAST);
		/* one dealing: every region's values, then the first one's blinds */
		Dealing M;
		M.m = 0;
		for (auto& D : pend) M.m += D.m;
		M.w = M.m + 2 * reps;
		M.sh.assign(n, std::vector<Field>());
		for (int i = 0; i < n; i++) M.sh[i].reserve(M.w);
		M.v.reserve(M.w);
		M.r.reserve(M.w);
		for (auto& D : pend) {
			for (int i = 0; i < n; i++) {
				M.sh[i].insert(M.sh[i].end(), D.sh[i].begin(), D.sh[i].begin() + D.m);
			}
			M.v.insert(M.v.end(), D.v.begin(), D.v.begin() + D.m);
			M.r.insert(M.r.end(), D.r.begin(), D.r.begin() + D.m);
		}
		const Dealing& F = pend[0];
		for (int i = 0; i < n; i++) {
			M.sh[i].insert(M.sh[i].end(), F.sh[i].begin() + F.m, F.sh[i].end());
		}
		M.v.insert(M.v.end(), F.v.begin() + F.m, F.v.end());
		M.r.insert(M.r.end(), F.r.begin() + F.m, F.r.end());
		pend.clear();
		const std::vector<char> e0 = elim;
		complained.assign(n, 0);
		unsigned char seed[32];
		coin(seed);
		/* the syndrome shares travel in the check's broadcast */
		std::vector<Field> S = syndrome_shares(M, M.m, seed, "fast/syndrome"), Sv;
		std::vector<std::vector<Field>> Sg;
		vss(M, seed, &S, &Sg);
		/* recompute only if an elimination or a complaint concerns a dealer
		 * the products were recombined from (its shares at the complainer
		 * changed); otherwise the region stands */
		bool any = false;
		for (int i = 0; i < n; i++) {
			if (!region_recomb[i]) continue;
			if (elim[i] != e0[i] || complained[i]) return false;
		}
		for (int i = 0; i < n; i++) any |= complained[i] || elim[i] != e0[i];
		if (t_left() == 0) return true;	/* everyone left is honest */
		if (any) {
			/* published shares changed some shares: open the syndrome anew */
			ropen(syndrome_shares(M, M.m, seed, "fast/syndrome"), Sv);
		} else if (!decode_agreed(Sg, reps, Sv)) {
			return false;
		}
		for (auto& v : Sv) {
			if (!v.is_zero()) {
				/* a wrong product, which cannot be localised: stop using fast
				 * regions (decided on an opened value, so at every party) */
				fast_off = true;
				return false;
			}
		}
		return true;
	}

	/* K checked products c = a b of fresh random a, b (b = a for squares). */
	void products(size_t K, bool square, std::vector<Field>& a,
			std::vector<Field>& b, std::vector<Field>& c) {
		Purpose pu(*this, P_PRODUCTS);
		for (;;) {
			if (rnd.size() - rpos < (square ? 1 : 2) * K) {
				refill_random((square ? 1 : 2) * K);
			}
			a.resize(K);
			b.resize(K);
			for (size_t k = 0; k < K; k++) {
				a[k] = random();
				b[k] = square ? a[k] : random();
			}
			std::vector<Field> d(K);
			for (size_t k = 0; k < K; k++) d[k] = a[k] * b[k];
			/* mul: a wrong product share in preprocessing; fastmul too, so that
			 * the fallback's triples identify it */
			if (cheat == "mul" || cheat == "fastmul") d[0] = d[0] + u64_to_field(1);
			Dealing D;
			deal(d, D);
			/* one coin for both checks of the batch; the syndrome shares travel
			 * in the check's broadcast unless a complaint changed shares */
			unsigned char seed[32];
			std::vector<Field> S;
			std::vector<std::vector<Field>> Sg;
			const size_t c0 = st_conflicts;
			if (t_left() > 0) {
				coin(seed);
				S = syndrome_shares(D, K, seed);
			}
			vss(D, seed, &S, &Sg);
			std::vector<Field> Sv;
			const bool piggy = t_left() > 0 && st_conflicts == c0
					&& decode_agreed(Sg, reps, Sv);
			if (t_left() > 0 && !syndrome(D, K, a, b, seed, piggy ? &Sv : nullptr)) {
				continue;	/* a dealer was identified; redo the batch */
			}
			/* c = sum over 2t + 1 active dealers of lambda_i d_i */
			std::vector<int> act;
			std::vector<Field> lam;
			recomb(act, lam);
			c.assign(K, Field());
			for (size_t k = 0; k < K; k++) {
				for (size_t u = 0; u < act.size(); u++) {
					c[k] = fadd(c[k], fmul(lam[u], D.sh[act[u]][k]));
				}
			}
			return;
		}
	}

	/* The parity check of the dealt products; on failure, identify and
	 * eliminate the dealer whose combination differs from what its shares of
	 * the (opened, discarded) a and b give. */
	/* my shares of the reps syndrome combinations */
	std::vector<Field> syndrome_shares(const Dealing& D, size_t K,
			const unsigned char seed[32], const char *label = "syndrome") {
		std::vector<std::vector<Field>> e;
		challenges(seed, label, K, e);
		std::vector<Field> S(reps);
		for (size_t k = 0; k < K; k++) {
			Field par;
			for (int i = 0; i < n; i++) par = fadd(par, fmul(mu[i], D.sh[i][k]));
			for (int r = 0; r < reps; r++) S[r] = fadd(S[r], fmul(e[r][k], par));
		}
		return S;
	}

	bool syndrome(const Dealing& D, size_t K, const std::vector<Field>& a,
			const std::vector<Field>& b, const unsigned char seed[32],
			const std::vector<Field> *opened = nullptr) {
		std::vector<std::vector<Field>> e;
		challenges(seed, "syndrome", K, e);
		std::vector<Field> Sv;
		if (opened) Sv = *opened;
		else ropen(syndrome_shares(D, K, seed), Sv);
		int bad = -1;
		for (int r = 0; r < reps; r++) {
			if (!Sv[r].is_zero()) bad = r;
		}
		if (bad < 0) {
			return true;
		}
		st_synfail++;
		std::vector<Field> av, as, bv, bs;
		ropen(a, av, &as);
		ropen(b, bv, &bs);
		std::vector<Field> U(n), Uv;
		for (int i = 0; i < n; i++) {
			for (size_t k = 0; k < K; k++) U[i] = U[i] + e[bad][k] * D.sh[i][k];
		}
		ropen(U, Uv);
		int found = 0;
		for (int i = 0; i < n; i++) {
			if (elim[i]) continue;
			Field expect;
			for (size_t k = 0; k < K; k++) {
				expect = expect + e[bad][k] * (av[k] + as[k] * X[i]) * (bv[k] + bs[k] * X[i]);
			}
			if (!(expect == Uv[i])) {
				eliminate(i);
				found++;
			}
		}
		if (!found) {
			throw std::logic_error("robust: failed product check without a culprit");
		}
		return false;
	}

	void refill_triples(size_t K) {
		PrepTimer pt(*this);
		std::vector<Field> a, b, c;
		products(K, false, a, b, c);
		ta.erase(ta.begin(), ta.begin() + tpos);
		tb.erase(tb.begin(), tb.begin() + tpos);
		tc.erase(tc.begin(), tc.begin() + tpos);
		tpos = 0;
		ta.insert(ta.end(), a.begin(), a.end());
		tb.insert(tb.end(), b.begin(), b.end());
		tc.insert(tc.end(), c.begin(), c.end());
	}

	/* Bits from squares: open a^2, b = (a / sqrt(a^2) + 1) / 2. */
	void refill_bits(size_t K) {
		PrepTimer pt(*this);
		std::vector<Field> a, b, c, v;
		bool done = false;
		if (!no_prss && t == 1) {
			/* a^2 opened from the degree-2 points a_i^2, masked by a PRZS:
			 * no resharing of the square at all */
			if (!prss_ready) prss_setup();
			Purpose pu(*this, P_BITS);
			a.resize(K);
			std::vector<Field> P(K);
			for (size_t k = 0; k < K; k++) {
				a[k] = random();
				P[k] = fadd(fmul(a[k], a[k]), przs2());
			}
			done = open2_lean(P, v);
		}
		if (!done) {
			/* fall back: reshare the squares, check them, open them */
			products(K, true, a, b, c);
			Purpose pu(*this, P_BITS);
			ropen_lean(c, v);
		}
		std::vector<Field> s, as;
		for (size_t k = 0; k < K; k++) {
			if (v[k].is_zero()) continue;
			const Field root = sqrt_q(v[k]);
			if (root.is_zero()) continue;
			s.push_back(root);
			as.push_back(a[k]);
		}
		/* batch inversion of the roots */
		std::vector<Field> pre(s.size() + 1);
		pre[0] = u64_to_field(1);
		for (size_t k = 0; k < s.size(); k++) pre[k + 1] = fmul(pre[k], s[k]);
		Field inv = pre[s.size()].invert();
		const Field one = u64_to_field(1), half = u64_to_field(2).invert();
		std::vector<Field> fresh(s.size());
		for (size_t k = s.size(); k-- > 0;) {
			Field ik = fmul(inv, pre[k]);
			inv = fmul(inv, s[k]);
			fresh[k] = fmul(fadd(fmul(as[k], ik), one), half);
		}
		bits.erase(bits.begin(), bits.begin() + bpos);
		bpos = 0;
		bits.insert(bits.end(), fresh.begin(), fresh.end());
		st_bits_made += K;	/* squares opened (a zero square, prob 1/q, gives no bit) */
	}

public:
	RobustMPC(CryptoPlayer& P, size_t batch, double timeout) : P(P),
			n(P.num_players()), me(P.my_num()), t(1), reps(2),
			batch(batch), elim(n, 0), live(n, 1), timeout(timeout),
			disputed(n, 0), complained(n, 0) {
		if (n < 3 * t + 1) {
			throw std::runtime_error("robust: needs n >= 4 for t = 1");
		}
		region_recomb.assign(n, 0);
		region_elim.assign(n, 0);
		Field::init_field(bigint((unsigned long) RING_Q));
		conv_init();
		G.ReSeed();
		for (int i = 0; i < n; i++) X.push_back(u64_to_field(i + 1));
		/* 1 / (X[v] - X[u]): the decoders' only inversions, precomputed, so
		 * that correcting a wrong share costs a few field operations and not
		 * an exponentiation per value. A corrupt party sending garbage then
		 * barely slows an honest party's decoding, which matters for the
		 * deadlines: an honest party made much slower than the others could
		 * miss theirs (see the file comment on omissions). */
		inv_dx.assign(n, std::vector<Field>(n));
		for (int u = 0; u < n; u++) {
			for (int v = 0; v < n; v++) {
				if (u != v) inv_dx[u][v] = (X[v] - X[u]).invert();
			}
		}
		for (int i = 0; i < n; i++) {
			Field den = u64_to_field(1);
			for (int j = 0; j < n; j++) {
				if (j != i) den = den * (X[i] - X[j]);
			}
			mu.push_back(den.invert());
		}
		/* peers that did not connect at setup start out silent */
		for (int j = 0; j < n; j++) {
			if (j != me && P.is_absent(j)) {
				live[j] = 0;
				st_silent++;
				fprintf(stderr, "robust: party %d: party %d absent at setup; silent "
						"from the start\n", me, j);
			}
		}
		const char *c = getenv("KARUTA_CHEAT");
		if (c && atoi(c) == me && strchr(c, ':')) {
			cheat = strchr(c, ':') + 1;
		}
	}

	const char *name() const {
		return "guaranteed output delivery (robust Shamir, t = 1)";
	}

	void open(const std::vector<SShare>& v, size_t off, size_t n_,
			std::vector<uint64_t>& out) {
		std::vector<Field> mine(n_), sec;
		for (size_t i = 0; i < n_; i++) mine[i] = v[off + i];
		ropen(mine, sec);
		out.resize(n_);
		for (size_t i = 0; i < n_; i++) out[i] = field_to_u64(sec[i]);
	}

	/* Beaver: open d = x - a and e = y - b, z = c + d b + e a + d e */
	void fast_begin() {
		if (fast) throw std::logic_error("robust: nested fast region");
		/* KARUTA_FAST=0: Beaver triples throughout, for measuring the trade-off */
		static const bool off = getenv("KARUTA_FAST") && !strcmp(getenv("KARUTA_FAST"), "0");
		/* off after a failed product check, so a cheater cannot make every
		 * region run twice (fast, then with Beaver triples): the worst case
		 * is the Beaver cost alone. Back on once it is eliminated, when
		 * everyone left is honest and regions need no check. */
		fast = !off && (!fast_off || t_left() == 0);
		pend.clear();
		region_recomb.assign(n, 0);
		region_elim = elim;
	}

	bool fast_end() {
		fast = false;
		const bool ok = fast_check();
		if (!ok) st_fast_fail++;
		return ok;
	}

	void mul(const std::vector<SShare>& x, const std::vector<SShare>& y,
			std::vector<SShare>& z) {
		/* nothing to multiply: no round (the count is public, so every party
		 * skips alike) */
		if (x.empty()) {
			z.clear();
			return;
		}
		if (fast) {
			fast_mul(x, y, z);
			return;
		}
		const size_t K = x.size();
		if (ta.size() - tpos < K) {
			refill_triples(std::max(batch, K - (ta.size() - tpos)));
		}
		Purpose pu(*this, P_BEAVER);
		std::vector<Field> de(2 * K), op;
		for (size_t k = 0; k < K; k++) {
			de[2 * k] = Field(x[k]) - ta[tpos + k];
			de[2 * k + 1] = Field(y[k]) - tb[tpos + k];
		}
		ropen(de, op);
		z.resize(K);
		for (size_t k = 0; k < K; k++) {
			const Field& d = op[2 * k];
			const Field& e = op[2 * k + 1];
			z[k] = SShare(tc[tpos + k] + d * tb[tpos + k] + e * ta[tpos + k] + d * e);
		}
		tpos += K;
		st_triples += K;
	}

	SShare shared_random() {
		return SShare(random());
	}

	SShare bit() {
		if (bpos == bits.size()) refill_bits(batch);
		st_bits++;
		return SShare(bits[bpos++]);
	}

	void check() {
	}

	/* communication threads may still be blocked on a silent peer, so the
	 * process must not wait for them at exit */
	bool dirty_exit() const {
		return st_silent > 0;
	}

	double prep_ms() const {
		return prep_total;
	}

	std::vector<char> eliminated() const {
		return elim;
	}

	/* from an earlier run: these parties are ignored from the start, and the
	 * checks are skipped once t of them are known. An eliminated party applies
	 * this to itself too, as it does within a run, which keeps its message
	 * pattern in step with the others. */
	void set_eliminated(const std::vector<char>& e) {
		for (int i = 0; i < n && i < (int) e.size(); i++) {
			if (e[i]) eliminate(i);
		}
	}

	size_t rounds() const {
		return st_rounds;
	}

	size_t products() const {
		return st_fast_mults + st_triples;
	}

	size_t used_triples() const {
		return st_triples;
	}

	size_t used_bits() const {
		return st_bits;
	}

	/* at least `triples` triples and `bits` bits ready, made in batches */
	void prefill(size_t triples, size_t bits_) {
		while (ta.size() - tpos < triples) {
			refill_triples(std::min(std::max(batch, (size_t) 1), triples - (ta.size() - tpos)));
		}
		while (bits.size() - bpos < bits_) {
			/* about 1 in q squares is 0 and yields no bit */
			refill_bits(std::min(std::max(batch, (size_t) 1), bits_ - (bits.size() - bpos) + 16));
		}
	}

	std::string stats() const {
		std::string el;
		for (int i = 0; i < n; i++) {
			if (elim[i]) el += (el.empty() ? "" : ",") + std::to_string(i);
		}
		char buf[4096];
		snprintf(buf, sizeof(buf), "robust: eliminated {%s}; %zu openings "
				"corrected locally, %zu complaints, %zu shares published, %zu "
				"dealers disqualified, %zu failed product checks, %zu bad coin "
				"openings, %zu missing broadcasts, %zu peers silent; %zu rounds; consumed %zu triples and "
				"%zu bits; %zu lean openings reopened; %zu PRSS sets dropped; %zu products in fast regions, %zu "
				"regions recomputed; sent %.1f MB (random sharings %.1f, products %.1f, "
				"opening squares for bits %.1f, Beaver openings %.1f, other "
				"openings %.1f, fast products %.1f)", el.c_str(), st_corrected, st_conflicts,
				st_published, st_disq, st_synfail, st_badcoin, st_badbcast, st_silent, st_rounds,
				st_triples, st_bits, st_lean_reopened, st_prss_dropped, st_fast_mults, st_fast_fail,
				st_sent / 1e6, st_by[P_RANDOM] / 1e6,
				st_by[P_PRODUCTS] / 1e6, st_by[P_BITS] / 1e6, st_by[P_BEAVER] / 1e6,
				st_by[P_OPEN] / 1e6, st_by[P_FAST] / 1e6);
		snprintf(buf + strlen(buf), sizeof(buf) - strlen(buf), "; unit costs: %.3f bytes "
				"per square opened (%zu), %.3f bytes per fast product (%zu)",
				st_bits_made ? (double) st_by[P_BITS] / st_bits_made : 0.0, st_bits_made,
				st_fast_mults ? (double) st_by[P_FAST] / st_fast_mults : 0.0, st_fast_mults);
		snprintf(buf + strlen(buf), sizeof(buf) - strlen(buf), "; rounds by purpose: "
				"random sharings %zu, products %zu, bits %zu, Beaver %zu, other %zu, "
				"fast %zu", st_rounds_by[P_RANDOM], st_rounds_by[P_PRODUCTS],
				st_rounds_by[P_BITS], st_rounds_by[P_BEAVER], st_rounds_by[P_OPEN],
				st_rounds_by[P_FAST]);
		if (xchg_stats) {
			static const char *lab[4] = { "<64K", "<512K", "<4M", ">=4M" };
			snprintf(buf + strlen(buf), sizeof(buf) - strlen(buf), "; exchanges by largest message:");
			for (int b = 0; b < 4; b++) {
				snprintf(buf + strlen(buf), sizeof(buf) - strlen(buf),
						" %s %zu rounds %.0f ms (%.1f ms each, %.0f KB avg)", lab[b], xs_n[b],
						xs_ms[b], xs_n[b] ? xs_ms[b] / xs_n[b] : 0.0,
						xs_n[b] ? xs_bytes[b] / 1024.0 / xs_n[b] : 0.0);
			}
		}
		return buf;
	}
};

#endif
