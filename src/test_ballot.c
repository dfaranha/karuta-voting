/**
 * @file
 *
 * Tests and benchmarks for the ballot well-formedness proof.
 */

#include <stdio.h>
#include <string.h>

#include "params.h"
#include "ring.h"
#include "bgv.h"
#include "ballot.h"
#include "shuffle.h"
#include "test.h"
#include "bench.h"
#include "randombytes.h"

static int run_test = 1, run_bench = 1;

static void *work(void *arg) {
	bgv_pk_t pk;
	bgv_sk_t sk;
	bgv_ct_t c, c2;
	bgv_rand_t e, e2;
	nmod_poly_t m, m2;
	unsigned char seed[32];
	ballot_proof_t *pf;
	uint8_t ctx[BALLOT_CTX_BYTES];

	(void) arg;
	ballot_setup();
	bgv_pk_init(&pk);
	bgv_sk_init(&sk);
	bgv_ct_init(&c);
	bgv_ct_init(&c2);
	bgv_rand_init(&e);
	bgv_rand_init(&e2);
	ring_init(m);
	ring_init(m2);
	randombytes(seed, sizeof(seed));
	bgv_keygen(&pk, &sk, seed);
	ring_sample_cbd1(m, NULL);
	bgv_rand_sample(&e, NULL);
	bgv_encrypt(&c, &pk, m, &e);
	pf = ballot_proof_new();
	ballot_context(ctx, (const uint8_t *) "election-1", 10,
			(const uint8_t *) "voter-1", 7);

	if (run_test) {
		printf("\n** Tests for the ballot proof:\n\n");

		TEST_ONCE("an honest ballot verifies") {
			TEST_ASSERT(ballot_prove(pf, ctx, &c, &pk, m, &e), end);
			TEST_ASSERT(ballot_verify(pf, ctx, &c, &pk), end);
		} TEST_END;

		TEST_ONCE("a copied ballot does not verify for another voter") {
			uint8_t other[BALLOT_CTX_BYTES];
			ballot_context(other, (const uint8_t *) "election-1", 10,
					(const uint8_t *) "voter-2", 7);
			TEST_ASSERT(ballot_prove(pf, ctx, &c, &pk, m, &e), end);
			TEST_ASSERT(!ballot_verify(pf, other, &c, &pk), end);
		} TEST_END;

		TEST_ONCE("a copied ballot does not verify in another election") {
			uint8_t other[BALLOT_CTX_BYTES];
			ballot_context(other, (const uint8_t *) "election-2", 10,
					(const uint8_t *) "voter-1", 7);
			TEST_ASSERT(ballot_prove(pf, ctx, &c, &pk, m, &e), end);
			TEST_ASSERT(!ballot_verify(pf, other, &c, &pk), end);
			TEST_ASSERT(ballot_verify(pf, ctx, &c, &pk), end);
		} TEST_END;

		TEST_ONCE("the proof does not verify for another ballot") {
			ring_sample_cbd1(m2, NULL);
			bgv_rand_sample(&e2, NULL);
			bgv_encrypt(&c2, &pk, m2, &e2);
			TEST_ASSERT(!ballot_verify(pf, ctx, &c2, &pk), end);
		} TEST_END;

		TEST_ONCE("the proof does not verify for a re-randomised ballot") {
			bgv_rand_sample(&e2, NULL);
			bgv_reencrypt(&c2, &c, &pk, &e2);
			TEST_ASSERT(!ballot_verify(pf, ctx, &c2, &pk), end);
		} TEST_END;

		TEST_ONCE("a tampered proof does not verify") {
			ballot_proof_t *pf2 = ballot_proof_new();
			TEST_ASSERT(ballot_prove(pf2, ctx, &c, &pk, m, &e), end);
			ballot_proof_tamper(pf2);
			TEST_ASSERT(!ballot_verify(pf2, ctx, &c, &pk), end);
			ballot_proof_free(pf2);
		} TEST_END;

		TEST_ONCE("overlapping m+ and m- do not verify") {
			/* At a zero coefficient of m, set both m+ and m- to 1: the
			 * ciphertext still encrypts m = m+ - m-, both are binary and the
			 * norm bound holds, so only <m+, m-> = 0 is violated. */
			nmod_poly_t mp, mn;
			slong z = 0;
			ring_init(mp);
			ring_init(mn);
			for (slong i = 0; i < RING_N; i++) {
				int64_t v = ring_centre(nmod_poly_get_coeff_ui(m, i));
				nmod_poly_set_coeff_ui(mp, i, v == 1);
				nmod_poly_set_coeff_ui(mn, i, v == -1);
				if (v == 0) {
					z = i;
				}
			}
			nmod_poly_set_coeff_ui(mp, z, 1);
			nmod_poly_set_coeff_ui(mn, z, 1);
			ballot_proof_t *pf2 = ballot_proof_new();
			ballot_prove_raw(pf2, ctx, &c, &pk, mp, mn, &e);
			int ok = ballot_verify(pf2, ctx, &c, &pk);
			ballot_proof_free(pf2);
			ring_clear(mp);
			ring_clear(mn);
			TEST_ASSERT(!ok, end);
		} TEST_END;

		TEST_ONCE("the prover refuses a plaintext that is not ternary") {
			/* m2 with one coefficient 2, still a valid BGV plaintext mod 3 */
			nmod_poly_set(m2, m);
			nmod_poly_set_coeff_ui(m2, 7, 2);
			bgv_encrypt(&c2, &pk, m2, &e);
			TEST_ASSERT(!ballot_prove(pf, ctx, &c2, &pk, m2, &e), end);
		} TEST_END;
	}

	if (run_bench) {
		printf("\n** Benchmarks for the ballot proof:\n\n");
		BENCH_SMALL("ballot_prove", ballot_prove(pf, ctx, &c, &pk, m, &e));
		BENCH_SMALL("ballot_verify", ballot_verify(pf, ctx, &c, &pk));
		printf("\nSIZE: ballot proof %.2f KB (LaZer's estimate), ciphertext %.2f KB\n",
				ballot_proof_size() / 1e3, (BGV_K + 1.0) * RING_N * Q_BITS / 8 / 1e3);
	}

  end:
	ballot_proof_free(pf);
	bgv_pk_clear(&pk);
	bgv_sk_clear(&sk);
	bgv_ct_clear(&c);
	bgv_ct_clear(&c2);
	bgv_rand_clear(&e);
	bgv_rand_clear(&e2);
	ring_clear(m);
	ring_clear(m2);
	return NULL;
}

int main(int argc, char *argv[]) {
	if (argc >= 2) {
		run_test = strcmp(argv[1], "test") == 0;
		run_bench = strcmp(argv[1], "bench") == 0;
	}
	ring_setup();
	shuffle_run_big_stack(work, NULL);
	ring_finish();
	return run_test ? test_failures() != 0 : 0;
}
