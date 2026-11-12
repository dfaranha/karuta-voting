/**
 * @file
 *
 * The trustees' MPC interface, field conversions and the security-with-abort
 * backend (MP-SPDZ's malicious honest-majority Shamir). The robust backend
 * with guaranteed output delivery is in robust.hpp.
 */

#ifndef KARUTA_MPC_HPP
#define KARUTA_MPC_HPP

#include "Protocols/MaliciousShamirShare.h"
#include "Protocols/ShamirOptions.h"
#include "Protocols/ProtocolSet.h"
#include "Networking/CryptoPlayer.h"
#include "Math/gfp.hpp"
#include "Machines/MalRep.hpp"
#include "Machines/Shamir.hpp"

#include <cstring>
#include <vector>

typedef MaliciousShamirShare<gfp_<0, 1>> SShare;
typedef SShare::clear Field;

/*----------------------------------------------------------------------------*/
/* Field conversions                                                          */
/*----------------------------------------------------------------------------*/

/* gfp_<0, 1> keeps one 64-bit limb, x R mod q with R = 2^64 in Montgomery
 * form. Converting through it directly avoids MP-SPDZ's bigint path (GMP),
 * which dominated the shares-to-polynomial conversions; conv_init checks the
 * representation and falls back to bigint if it is not the expected one. */
static uint64_t conv_R, conv_Rinv;
static bool conv_fast;

static inline uint64_t mulmod_q(uint64_t a, uint64_t b) {
	return (uint64_t) ((unsigned __int128) a * b % RING_Q);
}

static inline uint64_t powmod_q(uint64_t a, uint64_t e) {
	uint64_t r = 1;
	for (; e; e >>= 1, a = mulmod_q(a, a)) {
		if (e & 1) r = mulmod_q(r, a);
	}
	return r;
}

static inline uint64_t field_raw(const Field& x) {
	uint64_t r;
	memcpy(&r, x.get_ptr(), sizeof(r));
	return r;
}

static inline Field field_from_raw(uint64_t r) {
	Field f;
	memcpy(f.get_ptr(), &r, sizeof(r));
	return f;
}

/* Inline Montgomery arithmetic on that limb (R = 2^64, q < 2^63), for the
 * hot loops: gfp_'s operators are out-of-line calls into libSPDZ.so through
 * generic multi-limb code. conv_init checks them against gfp_. */
static uint64_t mont_qinv;	/* -q^-1 mod 2^64 */
static uint64_t mont_R2;	/* R^2 mod q */

static inline uint64_t redc(unsigned __int128 t) {
	const uint64_t m = (uint64_t) t * mont_qinv;
	uint64_t u = (uint64_t) ((t + (unsigned __int128) m * RING_Q) >> 64);
	return u >= RING_Q ? u - RING_Q : u;
}

static inline Field fmul(const Field& a, const Field& b) {
	return field_from_raw(redc((unsigned __int128) field_raw(a) * field_raw(b)));
}

static inline Field fadd(const Field& a, const Field& b) {
	uint64_t r = field_raw(a) + field_raw(b);
	return field_from_raw(r >= RING_Q ? r - RING_Q : r);
}

static inline Field fsub(const Field& a, const Field& b) {
	const uint64_t x = field_raw(a), y = field_raw(b);
	return field_from_raw(x >= y ? x - y : x + RING_Q - y);
}

/* a uniform field element: Q_BITS random bits until below q (acceptance
 * 1 - 2^-31.0); uniform raw values are uniform field elements */
static inline Field frand(PRNG& G) {
	for (;;) {
		const uint64_t w = G.get_word() & (((uint64_t) 1 << Q_BITS) - 1);
		if (w < RING_Q) return field_from_raw(w);
	}
}

static void conv_init() {
	conv_R = (uint64_t) (((unsigned __int128) 1 << 64) % RING_Q);
	conv_Rinv = powmod_q(conv_R, RING_Q - 2);
	const uint64_t probe[] = { 0, 1, 2, 3, 12345, RING_Q / 2, RING_Q - 1 };
	conv_fast = Field::size() == sizeof(uint64_t);
	for (uint64_t v : probe) {
		Field f(bigint((unsigned long) v));
		conv_fast = conv_fast && mulmod_q(field_raw(f), conv_Rinv) == v
				&& field_from_raw(mulmod_q(v, conv_R)) == f;
	}
	uint64_t inv = RING_Q;	/* q^-1 mod 2^64 by Newton */
	for (int i = 0; i < 6; i++) inv *= 2 - RING_Q * inv;
	mont_qinv = -inv;
	mont_R2 = mulmod_q(conv_R, conv_R);
	/* the inline arithmetic must agree with gfp_ */
	uint64_t x = 0x9e3779b97f4a7c15ULL;
	for (int i = 0; i < 1000 && conv_fast; i++) {
		x ^= x << 13; x ^= x >> 7; x ^= x << 17;
		const Field a = field_from_raw(x % RING_Q), b = field_from_raw((x >> 11) % RING_Q);
		conv_fast = fmul(a, b) == a * b && fadd(a, b) == a + b && fsub(a, b) == a - b;
	}
	if (!conv_fast) {
		throw std::runtime_error("field: unexpected gfp_ representation");
	}
}

static inline uint64_t field_to_u64(const Field& x) {
	return redc(field_raw(x));	/* x R R^-1 */
}

static inline Field u64_to_field(uint64_t v) {
	return field_from_raw(redc((unsigned __int128) (v % RING_Q) * mont_R2));
}

static inline SShare cst(uint64_t v) {
	return SShare(u64_to_field(v));
}

/*----------------------------------------------------------------------------*/
/* The interface                                                              */
/*----------------------------------------------------------------------------*/

/* What the trustee code needs from the MPC: opening, a vector of products in
 * one round, shared random bits and a final check. Shares are Shamir shares
 * of degree t at the points 1..n in both backends, so linear operations and
 * public constants (cst) are local and the same. */
struct MPC {
	virtual ~MPC() {}
	virtual const char *name() const = 0;
	/* out[i] = the value of v[off + i], in [0, q) */
	virtual void open(const std::vector<SShare>& v, size_t off, size_t n,
			std::vector<uint64_t>& out) = 0;
	/* c[i] = a[i] b[i] */
	virtual void mul(const std::vector<SShare>& a,
			const std::vector<SShare>& b, std::vector<SShare>& c) = 0;
	virtual SShare bit() = 0;
	/* a shared uniform field element */
	virtual SShare shared_random() = 0;
	/* A fast region: multiplications in between may be checked only at
	 * fast_end, so nothing computed from them may be opened before it. If
	 * fast_end returns false, the region's products are not to be trusted
	 * and the caller recomputes it outside a fast region. */
	/* rounds of communication so far, or 0 if not counted */
	virtual size_t rounds() const { return 0; }
	/* products computed so far (fast regions and Beaver), or 0 */
	virtual size_t products() const { return 0; }
	virtual void fast_begin() {}
	virtual bool fast_end() { return true; }
	virtual void check() = 0;
	/* a line of statistics for the report, or empty */
	virtual std::string stats() const { return ""; }
	/* true if the process must end with _exit (blocked communication threads) */
	virtual bool dirty_exit() const { return false; }
	/* cumulative ms spent generating preprocessing material, or < 0 if the
	 * backend does not measure it */
	virtual double prep_ms() const { return -1; }
	/* material consumed so far, and making sure that at least this much is
	 * ready; backends that cannot do this report 0 and ignore prefill */
	virtual size_t used_triples() const { return 0; }
	virtual size_t used_bits() const { return 0; }
	virtual void prefill(size_t triples, size_t bits) { (void) triples; (void) bits; }
	/* the parties identified as corrupt, to carry over between runs (the same
	 * at every honest party); empty for backends without elimination */
	/* whether a region whose check fails is made again as a region until it
	 * passes (gsz: each failure identifies a new dispute), rather than once
	 * more outside a region (robust: with Beaver triples) */
	virtual bool rerun_regions() const { return false; }
	virtual std::vector<char> eliminated() const { return {}; }
	virtual void set_eliminated(const std::vector<char>& e) { (void) e; }
};

/*----------------------------------------------------------------------------*/
/* Security with abort: MP-SPDZ's malicious Shamir                            */
/*----------------------------------------------------------------------------*/

class AbortMPC : public MPC {
	Player& P;
	ProtocolSetup<SShare> setup;
	ProtocolSet<SShare> set;

public:
	AbortMPC(Player& P) : P(P), setup(bigint((unsigned long) RING_Q), P),
			set(P, setup) {
	}

	const char *name() const { return "abort (MP-SPDZ malicious Shamir)"; }

	void open(const std::vector<SShare>& v, size_t off, size_t n,
			std::vector<uint64_t>& out) {
		auto& output = set.output;
		output.init_open(P, n);
		for (size_t i = 0; i < n; i++) {
			output.prepare_open(v[off + i]);
		}
		output.exchange(P);
		out.resize(n);
		for (size_t i = 0; i < n; i++) {
			out[i] = field_to_u64(output.finalize_open());
		}
	}

	void mul(const std::vector<SShare>& a, const std::vector<SShare>& b,
			std::vector<SShare>& c) {
		auto& prot = set.protocol;
		prot.init_mul();
		for (size_t i = 0; i < a.size(); i++) {
			prot.prepare_mul(a[i], b[i]);
		}
		prot.exchange();
		c.resize(a.size());
		for (size_t i = 0; i < a.size(); i++) {
			c[i] = prot.finalize_mul();
		}
	}

	SShare bit() {
		return set.preprocessing.get_bit();
	}

	SShare shared_random() {
		return set.preprocessing.get_random();
	}

	void check() {
		set.check();
	}
};

#endif
