/**
 * @file
 *
 * The public side of an election, end to end (Phase 4), between the
 * trustees' key generation and decryption (src/mpc/trustee.cpp; driven by
 * scripts/e2e.sh):
 *
 *   e2e cast <dir> <tau> [candidates = 8]
 *       tau voters each pick a candidate j and cast Enc(pk, X^j) with a
 *       Pi_Ballot proof, which the bulletin board verifies; then XI1 mix
 *       servers in turn shuffle the batch with a Pi_Shuffle proof, each
 *       verified before the next server runs. Reads <dir>/pk.bin; writes
 *       <dir>/ballots.bin, <dir>/mixed.bin and, as a test oracle only,
 *       <dir>/votes.bin (the votes in the order cast).
 *
 *   e2e check <dir> [tally file = tally.bin]
 *       Compares a trustee's plaintexts (<dir>/<tally file>) with the votes
 *       as multisets, and prints the tally.
 *
 * Single-threaded; the LaZer proofs run on one thread with a large stack.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "params.h"
#include "ring.h"
#include "bgv.h"
#include "ballot.h"
#include "shuffle.h"
#include "io.h"
#include "fastrandombytes.h"

static const char *dir, *tally_name = "tally.bin";
static int tau, ncand = 8, status = 0;

static double now(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + 1e-9 * ts.tv_nsec;
}

static void path(char *buf, size_t len, const char *name) {
	snprintf(buf, len, "%s/%s", dir, name);
}

static void *cast(void *arg) {
	char p[4096];
	bgv_pk_t pk;
	bgv_rand_t e;
	nmod_poly_struct *votes;
	bgv_ct_t *ballots, *out;
	double t_bp = 0, t_bv = 0, t_sp = 0, t_sv = 0, t0;
	int ok = 1;

	ballot_setup();
	shuffle_setup();
	bgv_pk_init(&pk);
	path(p, sizeof(p), "pk.bin");
	if (!io_read_pk(p, &pk)) {
		fprintf(stderr, "e2e: cannot read %s\n", p);
		status = 1;
		return NULL;
	}
	bgv_rand_init(&e);
	votes = malloc(sizeof(nmod_poly_struct) * tau);
	ballots = malloc(sizeof(bgv_ct_t) * tau);
	out = malloc(sizeof(bgv_ct_t) * tau);

	/* voters: a candidate each, encrypted and proven; the board verifies */
	ballot_proof_t *bp = ballot_proof_new();
	for (int k = 0; k < tau; k++) {
		unsigned char r;
		ring_init(&votes[k]);
		bgv_ct_init(&ballots[k]);
		bgv_ct_init(&out[k]);
		fastrandombytes(&r, 1);
		nmod_poly_set_coeff_ui(&votes[k], r % ncand, 1);
		bgv_rand_sample(&e, NULL);
		t0 = now();
		bgv_encrypt(&ballots[k], &pk, &votes[k], &e);
		ok &= ballot_prove(bp, &ballots[k], &pk, &votes[k], &e);
		t_bp += now() - t0;
		t0 = now();
		ok &= ballot_verify(bp, &ballots[k], &pk);
		t_bv += now() - t0;
	}
	ballot_proof_free(bp);
	printf("voters: %d ballots, %s; per ballot: encrypt and prove %.3f s, "
			"verify %.3f s; ciphertext %zu bytes, proof %zu bytes\n", tau,
			ok ? "all proofs verify" : "A BALLOT PROOF FAILED", t_bp / tau,
			t_bv / tau, io_ct_bytes_packed(), ballot_proof_size());
	path(p, sizeof(p), "votes.bin");
	ok &= io_write_polys(p, votes, tau);
	path(p, sizeof(p), "ballots.bin");
	ok &= io_write_cts(p, ballots, tau);

	/* mix servers, each verified before the next */
	shuffle_proof_t *pf = shuffle_proof_new(tau);
	shuffle_size_t sz = { 0 };
	for (int s = 0; s < XI1; s++) {
		t0 = now();
		ok &= shuffle_prove(out, pf, ballots, tau, &pk);
		double tp = now() - t0;
		t0 = now();
		int v = shuffle_verify(out, pf, ballots, tau, &pk);
		double tv = now() - t0;
		ok &= v;
		t_sp += tp;
		t_sv += tv;
		shuffle_proof_size(&sz, pf);
		printf("mix server %d: shuffle and prove %.2f s, verify %.2f s, %s; "
				"proof %zu bytes (%.0f per ballot)\n", s + 1, tp, tv,
				v ? "verifies" : "PROOF REJECTED", sz.total,
				(double) sz.total / tau);
		bgv_ct_t *t = ballots;
		ballots = out;
		out = t;
	}
	shuffle_proof_free(pf);
	printf("mix-net: %d servers, per ballot and server: prove %.3f s, verify "
			"%.3f s, proof %.0f bytes plus the output ciphertext\n", XI1,
			t_sp / (XI1 * tau), t_sv / (XI1 * tau), (double) sz.total / tau);
	path(p, sizeof(p), "mixed.bin");
	ok &= io_write_cts(p, ballots, tau);

	for (int k = 0; k < tau; k++) {
		ring_clear(&votes[k]);
		bgv_ct_clear(&ballots[k]);
		bgv_ct_clear(&out[k]);
	}
	free(votes);
	free(ballots);
	free(out);
	bgv_rand_clear(&e);
	bgv_pk_clear(&pk);
	status = !ok;
	return NULL;
}

static int cmp_poly(const void *a, const void *b) {
	const nmod_poly_struct *x = a, *y = b;
	for (slong i = 0; i < RING_N; i++) {
		ulong u = nmod_poly_get_coeff_ui(x, i), v = nmod_poly_get_coeff_ui(y, i);
		if (u != v) {
			return u < v ? -1 : 1;
		}
	}
	return 0;
}

static int check(void) {
	char p[4096];
	nmod_poly_struct *votes, *tally;
	int nv, nt, ok;

	path(p, sizeof(p), "votes.bin");
	ok = io_read_polys(p, &votes, &nv);
	path(p, sizeof(p), tally_name);
	ok = ok && io_read_polys(p, &tally, &nt);
	if (!ok || nv != nt) {
		fprintf(stderr, "e2e: cannot read the votes and the tally, or their "
				"counts differ\n");
		return 1;
	}
	qsort(votes, nv, sizeof(nmod_poly_struct), cmp_poly);
	qsort(tally, nt, sizeof(nmod_poly_struct), cmp_poly);
	for (int k = 0; k < nv && ok; k++) {
		ok = cmp_poly(&votes[k], &tally[k]) == 0;
	}
	printf("tally:");
	for (int j = 0; j < RING_N; j++) {
		int c = 0;
		for (int k = 0; k < nt; k++) {
			c += nmod_poly_get_coeff_ui(&tally[k], j) == 1;
		}
		if (c) {
			printf(" candidate %d: %d;", j, c);
		}
	}
	printf(" %s\n", ok ? "the decrypted ballots are exactly the votes cast"
			: "THE DECRYPTED BALLOTS DIFFER FROM THE VOTES CAST");
	io_free_polys(votes, nv);
	io_free_polys(tally, nt);
	return !ok;
}

int main(int argc, char *argv[]) {
	if (argc >= 4 && strcmp(argv[1], "cast") == 0) {
		dir = argv[2];
		tau = atoi(argv[3]);
		if (argc >= 5) {
			ncand = atoi(argv[4]);
		}
		if (tau <= 0 || tau % SHUFFLE_W != 0 || ncand < 1 || ncand > RING_N) {
			fprintf(stderr, "e2e: tau must be a positive multiple of %d\n", SHUFFLE_W);
			return 1;
		}
		ring_setup();
		shuffle_run_big_stack(cast, NULL);
		ring_finish();
		return status;
	}
	if (argc >= 3 && strcmp(argv[1], "check") == 0) {
		dir = argv[2];
		if (argc >= 4) {
			tally_name = argv[3];
		}
		ring_setup();
		int r = check();
		ring_finish();
		return r;
	}
	fprintf(stderr, "usage: %s cast <dir> <tau> [candidates] | check <dir> [tally file]\n", argv[0]);
	return 1;
}
