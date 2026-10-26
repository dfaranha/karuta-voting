/**
 * @file
 *
 * Tests and benchmarks for the proof of shuffle.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "params.h"
#include "ring.h"
#include "bgv.h"
#include "shuffle.h"
#include "test.h"
#include "bench.h"
#include "randombytes.h"
#include "cpucycles.h"
#ifdef LAZER_TIMERS
#include "lazer.h"
#endif

#ifndef TAU
#define TAU 	8
#endif

static int run_test = 1, run_bench = 1;

/* Whether the decryptions of out are a permutation of those of in. */
static int same_multiset(const bgv_sk_t *sk, const bgv_ct_t *in,
		const bgv_ct_t *out, int tau) {
	nmod_poly_t a, b;
	int *used = calloc(tau, sizeof(int)), ok = 1;

	ring_init(a);
	ring_init(b);
	for (int i = 0; i < tau && ok; i++) {
		int found = 0;
		bgv_decrypt(a, sk, &out[i]);
		for (int j = 0; j < tau && !found; j++) {
			if (!used[j]) {
				bgv_decrypt(b, sk, &in[j]);
				if (nmod_poly_equal(a, b)) {
					used[j] = found = 1;
				}
			}
		}
		ok = found;
	}
	ring_clear(a);
	ring_clear(b);
	free(used);
	return ok;
}

static void *work(void *arg) {
	bgv_pk_t pk;
	bgv_sk_t sk;
	bgv_ct_t in[TAU], out[TAU], tmp;
	bgv_rand_t e;
	nmod_poly_t m;
	unsigned char seed[32];
	shuffle_proof_t *pf;
	shuffle_size_t sz;

	(void) arg;
	shuffle_setup();
	bgv_pk_init(&pk);
	bgv_sk_init(&sk);
	bgv_rand_init(&e);
	bgv_ct_init(&tmp);
	ring_init(m);
	randombytes(seed, sizeof(seed));
	bgv_keygen(&pk, &sk, seed);
	for (int i = 0; i < TAU; i++) {
		bgv_ct_init(&in[i]);
		bgv_ct_init(&out[i]);
		ring_sample_cbd1(m, NULL);
		bgv_rand_sample(&e, NULL);
		bgv_encrypt(&in[i], &pk, m, &e);
	}
	pf = shuffle_proof_new(TAU);

	if (run_test) {
		printf("\n** Tests for the proof of shuffle (tau = %d):\n\n", TAU);

		TEST_ONCE("an honest shuffle verifies") {
			TEST_ASSERT(shuffle_prove(out, pf, in, TAU, &pk), end);
			TEST_ASSERT(shuffle_verify(out, pf, in, TAU, &pk), end);
		} TEST_END;

		TEST_ONCE("the outputs decrypt to a permutation of the inputs") {
			TEST_ASSERT(same_multiset(&sk, in, out, TAU), end);
		} TEST_END;

		TEST_ONCE("a tampered v_j is rejected") {
			int j = 1 + (int) (cpucycles() % (TAU - 1));
			shuffle_proof_t *pf2 = shuffle_proof_new(TAU);
			TEST_ASSERT(shuffle_prove(out, pf2, in, TAU, &pk), end);
			shuffle_proof_tamper_v(pf2, j);
			TEST_ASSERT(!shuffle_verify(out, pf2, in, TAU, &pk), end);
			shuffle_proof_free(pf2);
		} TEST_END;

		TEST_ONCE("a tampered LNP response (z_1 of the last batch) is rejected") {
			shuffle_proof_t *pf2 = shuffle_proof_new(TAU);
			TEST_ASSERT(shuffle_prove(out, pf2, in, TAU, &pk), end);
			TEST_ASSERT(shuffle_verify(out, pf2, in, TAU, &pk), end);
			shuffle_proof_tamper_z1(pf2, TAU / SHUFFLE_W - 1);
			TEST_ASSERT(!shuffle_verify(out, pf2, in, TAU, &pk), end);
			shuffle_proof_free(pf2);
		} TEST_END;

		TEST_ONCE("a proof claiming fewer batches is rejected") {
			/* with no batch, no output would be checked at all */
			shuffle_proof_t *pf2 = shuffle_proof_new(TAU);
			TEST_ASSERT(shuffle_prove(out, pf2, in, TAU, &pk), end);
			shuffle_proof_tamper_nb(pf2, 0);
			TEST_ASSERT(!shuffle_verify(out, pf2, in, TAU, &pk), end);
			shuffle_proof_tamper_nb(pf2, TAU / SHUFFLE_W - 1);
			TEST_ASSERT(!shuffle_verify(out, pf2, in, TAU, &pk), end);
			shuffle_proof_tamper_nb(pf2, TAU / SHUFFLE_W);
			TEST_ASSERT(shuffle_verify(out, pf2, in, TAU, &pk), end);
			shuffle_proof_free(pf2);
		} TEST_END;

		TEST_ONCE("an output re-encrypted again is rejected") {
			/* Same plaintexts, so only the proof can tell. */
			TEST_ASSERT(shuffle_prove(out, pf, in, TAU, &pk), end);
			bgv_rand_sample(&e, NULL);
			bgv_reencrypt(&out[0], &out[0], &pk, &e);
			TEST_ASSERT(same_multiset(&sk, in, out, TAU), end);
			TEST_ASSERT(!shuffle_verify(out, pf, in, TAU, &pk), end);
		} TEST_END;

		TEST_ONCE("an output with a changed plaintext is rejected") {
			TEST_ASSERT(shuffle_prove(out, pf, in, TAU, &pk), end);
			nmod_poly_add(out[1].c2, out[1].c2, m);
			TEST_ASSERT(!shuffle_verify(out, pf, in, TAU, &pk), end);
		} TEST_END;

		TEST_ONCE("a proof does not verify for re-randomised inputs") {
			/* Swap in[0] for a re-encryption of itself: same plaintexts. */
			int ok;
			TEST_ASSERT(shuffle_prove(out, pf, in, TAU, &pk), end);
			bgv_rand_sample(&e, NULL);
			bgv_reencrypt(&tmp, &in[0], &pk, &e);
			bgv_ct_t saved = in[0];
			in[0] = tmp;
			ok = shuffle_verify(out, pf, in, TAU, &pk);
			in[0] = saved;
			TEST_ASSERT(!ok, end);
		} TEST_END;
	}

	if (run_bench) {
		printf("\n** Benchmarks for the proof of shuffle (tau = %d):\n\n", TAU);
		BENCH_ONCE("shuffle_prove", shuffle_prove(out, pf, in, TAU, &pk));
		BENCH_ONCE("shuffle_verify", shuffle_verify(out, pf, in, TAU, &pk));
		shuffle_timing_print();
#ifdef LAZER_TIMERS
		print_stopwatch_lnp_tbox_prove(2);
		print_stopwatch_lnp_tbox_verify(2);
#endif
		shuffle_proof_size(&sz, pf);
		printf("\nSIZE: v_j %.2f KB, LNP proofs (incl. t_A, t_B) %.2f KB, "
				"total %.2f KB, per ballot %.2f KB\n", sz.v / 1e3, sz.lnp / 1e3,
				sz.total / 1e3, sz.total / 1e3 / TAU);
	}

  end:
	shuffle_proof_free(pf);
	for (int i = 0; i < TAU; i++) {
		bgv_ct_clear(&in[i]);
		bgv_ct_clear(&out[i]);
	}
	bgv_ct_clear(&tmp);
	bgv_pk_clear(&pk);
	bgv_sk_clear(&sk);
	bgv_rand_clear(&e);
	ring_clear(m);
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
