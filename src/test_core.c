/**
 * @file
 *
 * Tests and benchmarks for the ring and BGV modules.
 */

#include <math.h>
#include <stdio.h>
#include <string.h>
#include <flint/nmod.h>

#include "params.h"
#include "ring.h"
#include "bgv.h"
#include "test.h"
#include "bench.h"
#include "randombytes.h"

/* A random plaintext with centred coefficients in {-1, 0, 1}. */
static void sample_message(nmod_poly_t m) {
	ring_sample_cbd1(m, NULL);
}

/* Whether a - b = p E over Z coefficient-wise, i.e. centre(a - b) = p * centre(E). */
static int is_p_multiple(const nmod_poly_t x, const nmod_poly_t m,
		const nmod_poly_t E) {
	nmod_poly_t d;
	int ok = 1;

	ring_init(d);
	nmod_poly_sub(d, x, m);
	for (slong i = 0; i < RING_N && ok; i++) {
		int64_t dv = ring_centre(nmod_poly_get_coeff_ui(d, i));
		int64_t ev = ring_centre(nmod_poly_get_coeff_ui(E, i));
		ok = (dv == BGV_P * ev);
	}
	ring_clear(d);
	return ok;
}

static void test_ring(flint_rand_t rand) {
	nmod_t mod = ring_mod();
	nmod_poly_t a, b, c, d, e, cyclo;
	nmod_poly_t comp[2];

	ring_init(a);
	ring_init(b);
	ring_init(c);
	ring_init(d);
	ring_init(e);
	ring_init(cyclo);
	ring_init(comp[0]);
	ring_init(comp[1]);
	nmod_poly_set_coeff_ui(cyclo, RING_N, 1);
	nmod_poly_set_coeff_ui(cyclo, 0, 1);

	TEST_ONCE("q is 5 mod 8 and r is a square root of -1") {
		uint64_t r = ring_sqrt_m1();
		TEST_ASSERT(RING_Q % 8 == 5, end);
		TEST_ASSERT(nmod_mul(r, r, mod) == RING_Q - 1, end);
		TEST_ASSERT((RING_Q - 1) % GAMMA == 0, end);
		TEST_ASSERT(RING_Q < ((uint64_t) 1 << Q_BITS) && RING_Q > ((uint64_t) 1 << (Q_BITS - 1)), end);
	} TEST_END;

	TEST_BEGIN("ring multiplication agrees with FLINT modulo X^N + 1") {
		ring_sample_uniform(a, NULL);
		ring_sample_uniform(b, NULL);
		ring_mul(c, a, b);
		nmod_poly_mulmod(d, a, b, cyclo);
		TEST_ASSERT(nmod_poly_equal(c, d), end);
		/* aliasing */
		nmod_poly_set(d, a);
		ring_mul(d, d, b);
		TEST_ASSERT(nmod_poly_equal(c, d), end);
	} TEST_END;

	TEST_BEGIN("CRT components are the reductions and lift back") {
		ring_sample_uniform(a, NULL);
		ring_crt(comp, a);
		for (int i = 0; i < 2; i++) {
			nmod_poly_t f;
			ring_init(f);
			nmod_poly_set_coeff_ui(f, HALF, 1);
			nmod_poly_set_coeff_ui(f, 0, i == 0 ? RING_Q - ring_sqrt_m1() : ring_sqrt_m1());
			nmod_poly_rem(d, a, f);
			ring_clear(f);
			TEST_ASSERT(nmod_poly_equal(d, comp[i]), end);
		}
		ring_uncrt(c, comp);
		TEST_ASSERT(nmod_poly_equal(a, c), end);
	} TEST_END;

	TEST_BEGIN("inversion gives a unit's inverse") {
		ring_sample_uniform(a, NULL);
		TEST_ASSERT(ring_is_unit(a), end);
		TEST_ASSERT(ring_inv(b, a), end);
		ring_mul(c, a, b);
		TEST_ASSERT(nmod_poly_is_one(c), end);
	} TEST_END;

	TEST_BEGIN("zero divisors are detected in either component") {
		/* A multiple of one factor is zero in that component only. */
		int which = n_randint(rand, 2);
		ring_sample_uniform(a, NULL);
		ring_crt(comp, a);
		nmod_poly_zero(comp[which]);
		ring_uncrt(b, comp);
		TEST_ASSERT(!nmod_poly_is_zero(b), end);
		TEST_ASSERT(!ring_is_unit(b), end);
		TEST_ASSERT(!ring_inv(c, b), end);
		/* and its product with anything non-zero there is still zero there */
		ring_sample_uniform(c, NULL);
		ring_mul(d, b, c);
		ring_crt(comp, d);
		TEST_ASSERT(nmod_poly_is_zero(comp[which]), end);
	} TEST_END;

	TEST_BEGIN("sigma_-1 is an involutive ring automorphism") {
		ring_sample_uniform(a, NULL);
		ring_sample_uniform(b, NULL);
		ring_auto(c, a);
		ring_auto(d, c);
		TEST_ASSERT(nmod_poly_equal(a, d), end);
		ring_mul(e, a, b);
		ring_auto(c, e);
		ring_auto(d, a);
		ring_auto(e, b);
		ring_mul(d, d, e);
		TEST_ASSERT(nmod_poly_equal(c, d), end);
	} TEST_END;

	TEST_BEGIN("sigma_-1 swaps the CRT components up to the factor") {
		/* sigma(a) vanishes modulo one factor iff a vanishes modulo the other:
		 * the reason a sigma-stable element is a unit or zero. */
		int which = n_randint(rand, 2);
		ring_sample_uniform(a, NULL);
		ring_crt(comp, a);
		nmod_poly_zero(comp[which]);
		ring_uncrt(b, comp);
		ring_auto(c, b);
		ring_crt(comp, c);
		TEST_ASSERT(nmod_poly_is_zero(comp[1 - which]), end);
		TEST_ASSERT(!nmod_poly_is_zero(comp[which]), end);
	} TEST_END;

	TEST_BEGIN("the constant coefficient of sigma(a) b is <a, b>") {
		/* ct(sigma(a) b) = sum_i a_i b_i, the identity LNP uses for inner
		 * products. */
		int64_t va[RING_N], vb[RING_N];
		__int128 ip = 0;
		for (int i = 0; i < RING_N; i++) {
			va[i] = (int64_t) n_randint(rand, 2001) - 1000;
			vb[i] = (int64_t) n_randint(rand, 2001) - 1000;
			ip += (__int128) va[i] * vb[i];
		}
		ring_set_signed(a, va);
		ring_set_signed(b, vb);
		ring_auto(c, a);
		ring_mul(d, c, b);
		TEST_ASSERT(ring_centre(nmod_poly_get_coeff_ui(d, 0)) == (int64_t) ip, end);
	} TEST_END;

	TEST_BEGIN("norms are exact for centred coefficients") {
		int64_t v[RING_N];
		unsigned __int128 n2 = 0;
		uint64_t ninf = 0;
		for (int i = 0; i < RING_N; i++) {
			v[i] = (int64_t) n_randint(rand, RING_Q) - (int64_t) (RING_Q / 2);
			n2 += (unsigned __int128) ((__int128) v[i] * v[i]);
			uint64_t abs = (uint64_t) (v[i] < 0 ? -v[i] : v[i]);
			ninf = abs > ninf ? abs : ninf;
		}
		ring_set_signed(a, v);
		TEST_ASSERT(ring_norm2_sqr(a) == n2, end);
		TEST_ASSERT(ring_norm_inf(a) == ninf, end);
	} TEST_END;

	TEST_BEGIN("CBD_1 samples are ternary with the right moments") {
		long counts[3] = { 0, 0, 0 };
		ring_sample_cbd1(a, NULL);
		TEST_ASSERT(ring_norm_inf(a) <= 1, end);
		for (int i = 0; i < RING_N; i++) {
			counts[ring_centre(nmod_poly_get_coeff_ui(a, i)) + 1]++;
		}
		/* 1/4, 1/2, 1/4 of N, within a generous 6 sigma (sigma <= sqrt(N) / 2) */
		const long sig6 = 3 * (long) sqrt((double) RING_N);
		TEST_ASSERT(counts[1] > RING_N / 2 - sig6 && counts[1] < RING_N / 2 + sig6, end);
		TEST_ASSERT(counts[0] > RING_N / 4 - sig6 && counts[2] > RING_N / 4 - sig6, end);
	} TEST_END;

  end:
	ring_clear(a);
	ring_clear(b);
	ring_clear(c);
	ring_clear(d);
	ring_clear(e);
	ring_clear(cyclo);
	ring_clear(comp[0]);
	ring_clear(comp[1]);
}

static void test_bgv(void) {
	bgv_pk_t pk;
	bgv_sk_t sk;
	bgv_ct_t c, c2;
	bgv_rand_t e;
	bgv_bounds_t bounds;
	nmod_poly_t m, m2, x, E, Ei;
	unsigned char seed[32];

	bgv_pk_init(&pk);
	bgv_sk_init(&sk);
	bgv_ct_init(&c);
	bgv_ct_init(&c2);
	bgv_rand_init(&e);
	ring_init(m);
	ring_init(m2);
	ring_init(x);
	ring_init(E);
	ring_init(Ei);
	randombytes(seed, sizeof(seed));
	bgv_keygen(&pk, &sk, seed);
	bgv_bounds(&bounds, XI1);

	TEST_ONCE("the noise bounds of (4) are as in Appendix E") {
		/* B_E = 21,113 ~ 2^14.37 and B_Dec = 63,340 ~ 2^15.95 at xi_1 = 4
		 * (Appendix E). */
		TEST_ASSERT(bounds.bE == 21113, end);
		TEST_ASSERT(bounds.bdec == 63340, end);
		TEST_ASSERT(bounds.bdec <= RING_Q / 2, end);
	} TEST_END;

	TEST_BEGIN("decryption inverts encryption") {
		sample_message(m);
		bgv_rand_sample(&e, NULL);
		bgv_encrypt(&c, &pk, m, &e);
		bgv_decrypt(m2, &sk, &c);
		TEST_ASSERT(nmod_poly_equal(m, m2), end);
	} TEST_END;

	TEST_BEGIN("c2 - <s, c1> = p E + m over Z with E = <k, e>") {
		sample_message(m);
		bgv_rand_sample(&e, NULL);
		bgv_encrypt(&c, &pk, m, &e);
		bgv_partial(x, &sk, &c);
		bgv_quotient(E, &sk, &e);
		TEST_ASSERT(is_p_multiple(x, m, E), end);
	} TEST_END;

	TEST_BEGIN("xi_1 re-encryptions keep the message and add <k, e'> to E") {
		sample_message(m);
		bgv_rand_sample(&e, NULL);
		bgv_encrypt(&c, &pk, m, &e);
		bgv_quotient(E, &sk, &e);
		for (int j = 0; j < XI1; j++) {
			bgv_rand_sample(&e, NULL);
			bgv_reencrypt(&c2, &c, &pk, &e);
			/* re-encryption changes the ciphertext */
			TEST_ASSERT(!nmod_poly_equal(c2.c2, c.c2), end);
			bgv_reencrypt(&c, &c, &pk, &e);
			TEST_ASSERT(nmod_poly_equal(c2.c2, c.c2), end);
			bgv_quotient(Ei, &sk, &e);
			nmod_poly_add(E, E, Ei);
		}
		bgv_partial(x, &sk, &c);
		TEST_ASSERT(is_p_multiple(x, m, E), end);
		TEST_ASSERT(ring_norm_inf(E) <= bounds.bE, end);
		TEST_ASSERT(ring_norm_inf(x) <= bounds.bdec, end);
		bgv_decrypt(m2, &sk, &c);
		TEST_ASSERT(nmod_poly_equal(m, m2), end);
	} TEST_END;

	TEST_BEGIN("encryption is additively homomorphic") {
		/* m + m2 may leave {-1, 0, 1}; decryption returns it mod p. */
		bgv_ct_t s;
		bgv_ct_init(&s);
		sample_message(m);
		sample_message(m2);
		bgv_rand_sample(&e, NULL);
		bgv_encrypt(&c, &pk, m, &e);
		bgv_rand_sample(&e, NULL);
		bgv_encrypt(&c2, &pk, m2, &e);
		bgv_add(&s, &c, &c2);
		nmod_poly_add(x, m, m2);
		bgv_round(x, x);
		bgv_decrypt(E, &sk, &s);
		bgv_ct_clear(&s);
		TEST_ASSERT(nmod_poly_equal(E, x), end);
	} TEST_END;

  end:
	bgv_pk_clear(&pk);
	bgv_sk_clear(&sk);
	bgv_ct_clear(&c);
	bgv_ct_clear(&c2);
	bgv_rand_clear(&e);
	ring_clear(m);
	ring_clear(m2);
	ring_clear(x);
	ring_clear(E);
	ring_clear(Ei);
}

static void bench_core(void) {
	bgv_pk_t pk;
	bgv_sk_t sk;
	bgv_ct_t c;
	bgv_rand_t e;
	nmod_poly_t a, b, m;
	unsigned char seed[32];

	bgv_pk_init(&pk);
	bgv_sk_init(&sk);
	bgv_ct_init(&c);
	bgv_rand_init(&e);
	ring_init(a);
	ring_init(b);
	ring_init(m);
	randombytes(seed, sizeof(seed));
	bgv_keygen(&pk, &sk, seed);
	ring_sample_uniform(a, NULL);
	ring_sample_uniform(b, NULL);
	sample_message(m);
	bgv_rand_sample(&e, NULL);

	BENCH_BEGIN("ring_mul") {
		BENCH_ADD(ring_mul(a, a, b));
	} BENCH_END;

	BENCH_BEGIN("ring_inv") {
		BENCH_ADD(ring_inv(a, b));
	} BENCH_END;

	BENCH_BEGIN("bgv_encrypt") {
		BENCH_ADD(bgv_encrypt(&c, &pk, m, &e));
	} BENCH_END;

	BENCH_BEGIN("bgv_reencrypt") {
		BENCH_ADD(bgv_reencrypt(&c, &c, &pk, &e));
	} BENCH_END;

	BENCH_BEGIN("bgv_decrypt") {
		BENCH_ADD(bgv_decrypt(a, &sk, &c));
	} BENCH_END;

	bgv_pk_clear(&pk);
	bgv_sk_clear(&sk);
	bgv_ct_clear(&c);
	bgv_rand_clear(&e);
	ring_clear(a);
	ring_clear(b);
	ring_clear(m);
}

int main(int argc, char *argv[]) {
	flint_rand_t rand;
	int run_test = (argc < 2 || strcmp(argv[1], "test") == 0);
	int run_bench = (argc < 2 || strcmp(argv[1], "bench") == 0);

	flint_rand_init(rand);
	ring_setup();

	if (run_test) {
		printf("\n** Tests for the ring and BGV:\n\n");
		test_ring(rand);
		test_bgv();
	}
	if (run_bench) {
		printf("\n** Benchmarks for the ring and BGV:\n\n");
		bench_core();
	}

	ring_finish();
	flint_rand_clear(rand);
	return run_test ? test_failures() != 0 : 0;
}
