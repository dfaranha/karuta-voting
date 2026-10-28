/**
 * @file
 *
 * Arithmetic in R_q = Z_q[X]/(X^N + 1) for q = 5 mod 8.
 */

#include <string.h>
#include <flint/nmod.h>

#include "ring.h"

/*============================================================================*/
/* Private definitions                                                        */
/*============================================================================*/

static nmod_t mod;

/* r with r^2 = -1, (2r)^-1, and the CRT factors X^HALF - r and X^HALF + r. */
static uint64_t sqrt_m1, inv_2r;
static nmod_poly_t factor[2];

/* Scratch space for products. */
static nmod_poly_t mul_tmp;

/**
 * Reduce a polynomial modulo x^m + r, by folding each block of m coefficients
 * onto the lowest one, scaled by (-r)^k. From lattice-voting-ctrsa21, where it
 * made ring multiplication about 3x faster than nmod_poly_mulmod. c may alias a.
 */
static void fold_mod(nmod_poly_t c, const nmod_poly_t a, slong m, ulong r) {
	slong len = a->length;
	ulong f = 1;

	nmod_poly_fit_length(c, m);
	for (slong j = 0; j < m; j++) {
		c->coeffs[j] = (j < len) ? a->coeffs[j] : 0;
	}
	for (slong base = m; base < len; base += m) {
		f = nmod_neg(nmod_mul(f, r, mod), mod);
		for (slong j = 0; j < m && base + j < len; j++) {
			c->coeffs[j] = nmod_add(c->coeffs[j],
					nmod_mul(a->coeffs[base + j], f, mod), mod);
		}
	}
	c->length = m;
	_nmod_poly_normalise(c);
}

static uint64_t get_coeff(const nmod_poly_t a, slong i) {
	return (i < a->length) ? a->coeffs[i] : 0;
}

/* Fill buf with random bytes, from prg or from the global stream. */
static void rand_bytes(prg_t *prg, unsigned char *buf, unsigned long long len) {
	if (prg != NULL) {
		prg_bytes(prg, buf, len);
	} else {
		fastrandombytes(buf, len);
	}
}

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

void ring_setup(void) {
	nmod_init(&mod, RING_Q);
	nmod_poly_init(mul_tmp, RING_Q);

	/* q = 5 mod 8 makes 2 a non-residue, so 2^((q-1)/4) is a square root of
	 * -1. */
	sqrt_m1 = nmod_pow_ui(2, (RING_Q - 1) / 4, mod);
	inv_2r = nmod_inv(nmod_add(sqrt_m1, sqrt_m1, mod), mod);

	for (int i = 0; i < 2; i++) {
		nmod_poly_init(factor[i], RING_Q);
		nmod_poly_set_coeff_ui(factor[i], HALF, 1);
	}
	nmod_poly_set_coeff_ui(factor[0], 0, nmod_neg(sqrt_m1, mod));
	nmod_poly_set_coeff_ui(factor[1], 0, sqrt_m1);
}

void ring_finish(void) {
	for (int i = 0; i < 2; i++) {
		nmod_poly_clear(factor[i]);
	}
	nmod_poly_clear(mul_tmp);
}

nmod_t ring_mod(void) {
	return mod;
}

uint64_t ring_sqrt_m1(void) {
	return sqrt_m1;
}

void ring_init(nmod_poly_t a) {
	nmod_poly_init(a, RING_Q);
}

void ring_clear(nmod_poly_t a) {
	nmod_poly_clear(a);
}

void ring_mul(nmod_poly_t c, const nmod_poly_t a, const nmod_poly_t b) {
	nmod_poly_mul(mul_tmp, a, b);
	fold_mod(c, mul_tmp, RING_N, 1);
}

void ring_addmul(nmod_poly_t c, const nmod_poly_t a, const nmod_poly_t b) {
	nmod_poly_mul(mul_tmp, a, b);
	fold_mod(mul_tmp, mul_tmp, RING_N, 1);
	nmod_poly_add(c, c, mul_tmp);
}

void ring_reduce(nmod_poly_t c, const nmod_poly_t a) {
	fold_mod(c, a, RING_N, 1);
}

/* Writing a = lo + X^HALF hi, the components are lo + r hi modulo X^HALF - r
 * and lo - r hi modulo X^HALF + r. */
void ring_crt(nmod_poly_t c[2], const nmod_poly_t a) {
	nmod_poly_fit_length(c[0], HALF);
	nmod_poly_fit_length(c[1], HALF);
	for (slong j = 0; j < HALF; j++) {
		uint64_t lo = get_coeff(a, j), hi = get_coeff(a, j + HALF);
		uint64_t rh = nmod_mul(hi, sqrt_m1, mod);
		c[0]->coeffs[j] = nmod_add(lo, rh, mod);
		c[1]->coeffs[j] = nmod_sub(lo, rh, mod);
	}
	for (int i = 0; i < 2; i++) {
		c[i]->length = HALF;
		_nmod_poly_normalise(c[i]);
	}
}

/* (X^HALF + r) is 2r modulo X^HALF - r, so the CRT lift is
 * a = a1 + (X^HALF + r) t with t = (a0 - a1) / 2r, needing no product. */
void ring_uncrt(nmod_poly_t c, nmod_poly_t a[2]) {
	nmod_poly_fit_length(c, RING_N);
	for (slong j = 0; j < HALF; j++) {
		uint64_t a0 = get_coeff(a[0], j), a1 = get_coeff(a[1], j);
		uint64_t t = nmod_mul(nmod_sub(a0, a1, mod), inv_2r, mod);
		c->coeffs[j] = nmod_add(a1, nmod_mul(t, sqrt_m1, mod), mod);
		c->coeffs[j + HALF] = t;
	}
	c->length = RING_N;
	_nmod_poly_normalise(c);
}

int ring_is_unit(const nmod_poly_t a) {
	nmod_poly_t c[2];
	int unit;

	nmod_poly_init(c[0], RING_Q);
	nmod_poly_init(c[1], RING_Q);
	ring_crt(c, a);
	unit = !nmod_poly_is_zero(c[0]) && !nmod_poly_is_zero(c[1]);
	nmod_poly_clear(c[0]);
	nmod_poly_clear(c[1]);
	return unit;
}

int ring_inv(nmod_poly_t c, const nmod_poly_t a) {
	nmod_poly_t comp[2];
	int ok = 1;

	nmod_poly_init(comp[0], RING_Q);
	nmod_poly_init(comp[1], RING_Q);
	ring_crt(comp, a);
	for (int i = 0; i < 2 && ok; i++) {
		/* Each factor is irreducible, so a non-zero component is invertible. */
		ok = !nmod_poly_is_zero(comp[i])
				&& nmod_poly_invmod(comp[i], comp[i], factor[i]);
	}
	if (ok) {
		ring_uncrt(c, comp);
	}
	nmod_poly_clear(comp[0]);
	nmod_poly_clear(comp[1]);
	return ok;
}

/* a(X^-1) = a_0 - sum_{i >= 1} a_i X^(N - i), since X^-i = -X^(N - i). */
void ring_auto(nmod_poly_t c, const nmod_poly_t a) {
	nmod_poly_fit_length(c, RING_N);
	c->coeffs[0] = get_coeff(a, 0);
	for (slong i = 1; i < RING_N; i++) {
		c->coeffs[RING_N - i] = nmod_neg(get_coeff(a, i), mod);
	}
	c->length = RING_N;
	_nmod_poly_normalise(c);
}

int64_t ring_centre(uint64_t x) {
	return (x > RING_Q / 2) ? (int64_t) x - (int64_t) RING_Q : (int64_t) x;
}

uint64_t ring_from_signed(int64_t x) {
	int64_t r = x % (int64_t) RING_Q;
	return (uint64_t) (r < 0 ? r + (int64_t) RING_Q : r);
}

void ring_set_signed(nmod_poly_t a, const int64_t v[RING_N]) {
	nmod_poly_fit_length(a, RING_N);
	for (slong i = 0; i < RING_N; i++) {
		a->coeffs[i] = ring_from_signed(v[i]);
	}
	a->length = RING_N;
	_nmod_poly_normalise(a);
}

uint64_t ring_norm_inf(const nmod_poly_t a) {
	uint64_t norm = 0;

	for (slong i = 0; i < a->length; i++) {
		int64_t c = ring_centre(a->coeffs[i]);
		uint64_t abs = (uint64_t) (c < 0 ? -c : c);
		norm = (abs > norm) ? abs : norm;
	}
	return norm;
}

/* Centred coefficients are below 2^37, so each square is below 2^74 and the
 * sum of N of them below 2^84: exact in 128 bits whatever the input. */
unsigned __int128 ring_norm2_sqr(const nmod_poly_t a) {
	unsigned __int128 norm = 0;

	for (slong i = 0; i < a->length; i++) {
		int64_t c = ring_centre(a->coeffs[i]);
		norm += (unsigned __int128) ((__int128) c * c);
	}
	return norm;
}

/* Rejection on Q_BITS-bit words: q is within 1035 of 2^41, so a redraw happens
 * with probability 2^-31.0 per coefficient. */
void ring_sample_uniform(nmod_poly_t a, prg_t *prg) {
	uint64_t buf[RING_N];
	const uint64_t mask = ((uint64_t) 1 << Q_BITS) - 1;

	rand_bytes(prg, (unsigned char *) buf, sizeof(buf));
	nmod_poly_fit_length(a, RING_N);
	for (slong i = 0; i < RING_N; i++) {
		uint64_t x = buf[i] & mask;
		while (x >= RING_Q) {
			rand_bytes(prg, (unsigned char *) &x, sizeof(x));
			x &= mask;
		}
		a->coeffs[i] = x;
	}
	a->length = RING_N;
	_nmod_poly_normalise(a);
}

/* Each byte yields four coefficients, two bits each. */
void ring_sample_cbd1(nmod_poly_t a, prg_t *prg) {
	unsigned char buf[RING_N / 4];

	rand_bytes(prg, buf, sizeof(buf));
	nmod_poly_fit_length(a, RING_N);
	for (slong i = 0; i < RING_N; i++) {
		int b = buf[i / 4] >> (2 * (i % 4));
		int64_t v = (int64_t) (b & 1) - (int64_t) ((b >> 1) & 1);
		a->coeffs[i] = ring_from_signed(v);
	}
	a->length = RING_N;
	_nmod_poly_normalise(a);
}
