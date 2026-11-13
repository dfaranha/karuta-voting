/**
 * @file
 *
 * The public side of an election, end to end (Phase 4), between the
 * trustees' key generation and decryption (src/mpc/trustee.cpp; driven by
 * scripts/e2e.sh):
 *
 *   e2e cast <dir> <tau> <election id> [candidates = 8]
 *       tau voters each pick a candidate j and cast Enc(pk, X^j) with a
 *       Pi_Ballot proof, which the bulletin board verifies; then XI1 mix
 *       servers in turn shuffle the batch with a Pi_Shuffle proof, each
 *       verified before the next server runs. Reads the public key the
 *       trustees agree on (<dir>/pk-P<i>.bin, see io_read_agreed_pk); writes
 *       the bulletin board: credentials.bin (each voter's credential, here
 *       a stand-in derived from the voter's index; a deployment would use the
 *       voter's identity or a pseudonymous credential), ballots.bin and
 *       ballot-proofs.bin (each proof bound to the election id, any text
 *       fixed beforehand, and the voter's credential, see ballot_context),
 *       then
 *       per server s = 1 .. XI1 its output mix-<s>.bin and proof
 *       shuffle-<s>.bin, and mixed.bin (the last output, for the trustees);
 *       and, as a test oracle only, <dir>/votes.bin (the votes in the order
 *       cast).
 *
 *   e2e verify <dir> <tau> <election id>
 *       Verifies the bulletin board from the files alone, as anyone (and
 *       every trustee, before decrypting) would: the public key the trustees
 *       agree on; that the credentials are the eligible voters', each once;
 *       every ballot proof, under the given election id (not one from the
 *       board) and its voter's credential; every
 *       shuffle proof in the chain from ballots.bin, and that mixed.bin is
 *       the last server's output.
 *
 *   e2e mix <dir> <tau>
 *       One mix server alone, for measuring it at scale: tau fresh
 *       encryptions of random votes (no ballot proofs), one shuffle with its
 *       proof streamed to shuffle-1.bin, and ballots.bin and mix-1.bin;
 *       KARUTA_MIX_VERIFY=1 also verifies the proof from the file.
 *
 *   e2e check <dir> [tally file = tally.bin] [decryption proofs]
 *             [candidates = 8]
 *       Checks that mixed.bin is the last mix server's output, verifies a
 *       trustee's decryption proofs (Pi_TShort, per batch of W_D, against
 *       mixed.bin and the plaintexts) if given, and prints the tally of the
 *       valid ballots (X^j, j < candidates) and the number of invalid ones;
 *       with the test oracle votes.bin present, also compares the
 *       plaintexts with the votes as multisets.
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
#include "tshort.h"
#include "io.h"
#include "fastrandombytes.h"
#include "sha.h"

static const char *dir, *tally_name = "tally.bin", *dproof_name = NULL, *election = NULL;
static int tau, ncand = 8, status = 0;

static double now(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + 1e-9 * ts.tv_nsec;
}

static void path(char *buf, size_t len, const char *name) {
	snprintf(buf, len, "%s/%s", dir, name);
}

/* The election's identifier and the voters' credentials, 32 bytes each, as
 * words on file (4 words each). */
#define ID_WORDS 4

/* A stand-in for voter k's credential. */
static void test_credential(uint8_t cred[32], int k) {
	SHA256Context sha;
	uint8_t kb[4] = { (uint8_t) k, (uint8_t) (k >> 8), (uint8_t) (k >> 16),
		(uint8_t) (k >> 24) };
	SHA256Reset(&sha);
	SHA256Input(&sha, (const uint8_t *) "karuta/test/voter", 17);
	SHA256Input(&sha, kb, 4);
	SHA256Result(&sha, cred);
}

/* Write (or read) n identifiers of 32 bytes to (from) <dir>/<name>. */
static int write_ids(const char *name, const uint8_t (*ids)[32], int n) {
	char p[4096];
	path(p, sizeof(p), name);
	FILE *f = io_create_words(p, (uint64_t) n * ID_WORDS);
	int ok = f != NULL;
	for (int k = 0; k < n && ok; k++) {
		int64_t w[ID_WORDS];
		memcpy(w, ids[k], 32);
		ok = io_put_words(f, w, ID_WORDS);
	}
	return io_close_words(f, ok);
}

static int read_ids(const char *name, uint8_t (*ids)[32], int n) {
	char p[4096];
	path(p, sizeof(p), name);
	FILE *f = io_open_words(p, (uint64_t) n * ID_WORDS);
	int ok = f != NULL;
	for (int k = 0; k < n && ok; k++) {
		int64_t w[ID_WORDS];
		ok = io_get_words(f, w, ID_WORDS);
		memcpy(ids[k], w, 32);
	}
	return io_end_words(f, ok);
}

static void *cast(void *arg) {
	char p[4096];
	bgv_pk_t pk;
	bgv_rand_t e;
	nmod_poly_struct *votes;
	bgv_ct_t *ballots, *out;
	double t_bp = 0, t_bv = 0, t_sp = 0, t_sv = 0, t0;
	char name[64];
	int ok = 1;

	ballot_setup();
	shuffle_setup();
	bgv_pk_init(&pk);
	if (!io_read_agreed_pk(dir, XI2, &pk)) {
		fprintf(stderr, "e2e: no public key agreed by enough trustees in %s\n", dir);
		status = 1;
		return NULL;
	}
	bgv_rand_init(&e);
	votes = malloc(sizeof(nmod_poly_struct) * tau);
	ballots = malloc(sizeof(bgv_ct_t) * tau);
	out = malloc(sizeof(bgv_ct_t) * tau);

	/* the voters' credentials, published with their ballots */
	uint8_t (*creds)[32] = malloc(sizeof(*creds) * tau), ctx[BALLOT_CTX_BYTES];
	for (int k = 0; k < tau; k++) {
		test_credential(creds[k], k);
	}
	ok &= write_ids("credentials.bin", (const uint8_t (*)[32]) creds, tau);

	/* voters: a candidate each, encrypted and proven under the election and
	 * their credential; the board verifies and publishes */
	ballot_proof_t *bp = ballot_proof_new();
	path(p, sizeof(p), "ballot-proofs.bin");
	FILE *fb = io_create_words(p, (uint64_t) tau * ballot_proof_words());
	ok &= fb != NULL;
	for (int k = 0; k < tau; k++) {
		unsigned char r;
		ring_init(&votes[k]);
		bgv_ct_init(&ballots[k]);
		bgv_ct_init(&out[k]);
		fastrandombytes(&r, 1);
		nmod_poly_set_coeff_ui(&votes[k], r % ncand, 1);
		bgv_rand_sample(&e, NULL);
		t0 = now();
		ballot_context(ctx, (const uint8_t *) election, strlen(election), creds[k], 32);
		bgv_encrypt(&ballots[k], &pk, &votes[k], &e);
		ok &= ballot_prove(bp, ctx, &ballots[k], &pk, &votes[k], &e);
		t_bp += now() - t0;
		t0 = now();
		ok &= ballot_verify(bp, ctx, &ballots[k], &pk);
		t_bv += now() - t0;
		ok = ok && fb && ballot_proof_write(fb, bp);
	}
	ok &= io_close_words(fb, ok);
	ballot_proof_free(bp);
	free(creds);
	printf("voters: %d ballots, %s; per ballot: encrypt and prove %.3f s, "
			"verify %.3f s; ciphertext %zu bytes, proof %zu bytes\n", tau,
			ok ? "all proofs verify" : "A BALLOT PROOF FAILED", t_bp / tau,
			t_bv / tau, io_ct_bytes_packed(), ballot_proof_size());
	path(p, sizeof(p), "votes.bin");
	ok &= io_write_polys(p, votes, tau);
	path(p, sizeof(p), "ballots.bin");
	ok &= io_write_cts(p, ballots, tau);

	/* mix servers, each verified before the next; the proofs are streamed
	 * to and from their files, so that memory holds only the commitments
	 * and the v_j, besides the ciphertexts */
	shuffle_size_t sz = { 0 };
	for (int s = 0; s < XI1; s++) {
		snprintf(name, sizeof(name), "shuffle-%d.bin", s + 1);
		path(p, sizeof(p), name);
		FILE *fs = io_create_words(p, shuffle_proof_words(tau));
		ok &= fs != NULL;
		shuffle_proof_t *pf = shuffle_proof_new_stream(tau, fs);
		t0 = now();
		ok &= fs && shuffle_prove(out, pf, ballots, tau, &pk);
		double tp = now() - t0;
		ok &= io_close_words(fs, 1);
		shuffle_proof_size(&sz, pf);
		shuffle_proof_free(pf);
		/* the board checks the proof as published */
		FILE *fv = io_open_words(p, shuffle_proof_words(tau));
		pf = shuffle_proof_new_stream(tau, fv);
		t0 = now();
		int v = fv && shuffle_proof_read(fv, pf) && shuffle_verify(out, pf, ballots, tau, &pk);
		double tv = now() - t0;
		v = io_end_words(fv, v);
		shuffle_proof_free(pf);
		ok &= v;
		t_sp += tp;
		t_sv += tv;
		/* the board publishes the output */
		snprintf(name, sizeof(name), "mix-%d.bin", s + 1);
		path(p, sizeof(p), name);
		ok &= io_write_cts(p, out, tau);
		printf("mix server %d: shuffle and prove %.2f s, verify %.2f s, %s; "
				"proof %zu bytes (%.0f per ballot)\n", s + 1, tp, tv,
				v ? "verifies" : "PROOF REJECTED", sz.total,
				(double) sz.total / tau);
		bgv_ct_t *t = ballots;
		ballots = out;
		out = t;
	}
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

/* One mix server alone, for measuring it at scale: tau fresh encryptions
 * of random votes (no ballot proofs, which the shuffle does not use), one
 * shuffle with its proof streamed to shuffle-1.bin, and the input and output
 * written to ballots.bin and mix-1.bin; with KARUTA_MIX_VERIFY=1 the proof
 * is also verified from the file. */
static void *mixonly(void *arg) {
	char p[4096];
	bgv_pk_t pk;
	bgv_rand_t e;
	nmod_poly_t m;
	int ok = 1;
	const int vf = getenv("KARUTA_MIX_VERIFY") && strcmp(getenv("KARUTA_MIX_VERIFY"), "1") == 0;

	shuffle_setup();
	bgv_pk_init(&pk);
	if (!io_read_agreed_pk(dir, XI2, &pk)) {
		fprintf(stderr, "e2e: no public key agreed by enough trustees in %s\n", dir);
		status = 1;
		return NULL;
	}
	bgv_rand_init(&e);
	ring_init(m);
	bgv_ct_t *in = malloc(sizeof(bgv_ct_t) * tau), *out = malloc(sizeof(bgv_ct_t) * tau);
	double t0 = now();
	for (int k = 0; k < tau; k++) {
		unsigned char r;
		bgv_ct_init(&in[k]);
		bgv_ct_init(&out[k]);
		fastrandombytes(&r, 1);
		nmod_poly_zero(m);
		nmod_poly_set_coeff_ui(m, r % ncand, 1);
		bgv_rand_sample(&e, NULL);
		bgv_encrypt(&in[k], &pk, m, &e);
	}
	const double te = now() - t0;
	fprintf(stderr, "mix: %d ballots encrypted in %.0f s\n", tau, te);
	path(p, sizeof(p), "ballots.bin");
	ok &= io_write_cts(p, in, tau);

	path(p, sizeof(p), "shuffle-1.bin");
	FILE *fs = io_create_words(p, shuffle_proof_words(tau));
	ok &= fs != NULL;
	shuffle_proof_t *pf = shuffle_proof_new_stream(tau, fs);
	shuffle_size_t sz = { 0 };
	t0 = now();
	ok &= fs && shuffle_prove(out, pf, in, tau, &pk);
	const double tp = now() - t0;
	ok &= io_close_words(fs, 1);
	shuffle_proof_size(&sz, pf);
	shuffle_proof_free(pf);
	printf("mix server: %d ballots, shuffle and prove %.0f s (%.3f s per ballot), "
			"proof %zu bytes (%.0f per ballot)%s\n", tau, tp, tp / tau, sz.total,
			(double) sz.total / tau, ok ? "" : ", A STEP FAILED");
	path(p, sizeof(p), "mix-1.bin");
	ok &= io_write_cts(p, out, tau);
	if (vf && ok) {
		path(p, sizeof(p), "shuffle-1.bin");
		FILE *fv = io_open_words(p, shuffle_proof_words(tau));
		pf = shuffle_proof_new_stream(tau, fv);
		t0 = now();
		int v = fv && shuffle_proof_read(fv, pf) && shuffle_verify(out, pf, in, tau, &pk);
		const double tv = now() - t0;
		v = io_end_words(fv, v);
		shuffle_proof_free(pf);
		printf("mix server: verify %.0f s (%.3f s per ballot), %s\n", tv, tv / tau,
				v ? "the proof verifies" : "PROOF REJECTED");
		ok &= v;
	}
	for (int k = 0; k < tau; k++) {
		bgv_ct_clear(&in[k]);
		bgv_ct_clear(&out[k]);
	}
	free(in);
	free(out);
	ring_clear(m);
	bgv_rand_clear(&e);
	bgv_pk_clear(&pk);
	status = !ok;
	return NULL;
}

/* One mix server's proof checked alone, from its files (as e2e mix wrote
 * them): ballots.bin, mix-1.bin and shuffle-1.bin, with each stage timed;
 * KARUTA_PROGRESS=1 also reports the batches. */
static void *mixverify(void *arg) {
	char p[4096];
	bgv_pk_t pk;
	bgv_ct_t *in = NULL, *out = NULL;
	int nin = 0, nout = 0;
	double t0 = now();

	shuffle_setup();
	bgv_pk_init(&pk);
	int ok = io_read_agreed_pk(dir, XI2, &pk) > 0;
	path(p, sizeof(p), "ballots.bin");
	ok = ok && io_read_cts(p, &in, &nin) && nin == tau;
	path(p, sizeof(p), "mix-1.bin");
	ok = ok && io_read_cts(p, &out, &nout) && nout == tau;
	printf("mixverify: key and ciphertexts %s (%.0f s)\n", ok ? "read" : "MISSING OR MALFORMED", now() - t0);
	if (ok) {
		path(p, sizeof(p), "shuffle-1.bin");
		FILE *f = io_open_words(p, shuffle_proof_words(tau));
		shuffle_proof_t *pf = shuffle_proof_new_stream(tau, f);
		t0 = now();
		const int rd = f && shuffle_proof_read(f, pf);
		printf("mixverify: proof file %s, commitments and v_j %s (%.0f s)\n",
				f ? "opened" : "NOT OPENED (size)", rd ? "read" : "MALFORMED", now() - t0);
		t0 = now();
		int v = rd && shuffle_verify(out, pf, in, tau, &pk);
		const double tv = now() - t0;
		v = io_end_words(f, v) && v;
		printf("mixverify: %d ballots, verify %.0f s (%.3f s per ballot), %s\n", tau, tv,
				tv / tau, v ? "the proof verifies" : "PROOF REJECTED");
		shuffle_proof_free(pf);
		ok = v;
	}
	if (in) io_free_cts(in, nin);
	if (out) io_free_cts(out, nout);
	bgv_pk_clear(&pk);
	status = !ok;
	return NULL;
}

static int cmp_id(const void *a, const void *b) {
	return memcmp(a, b, 32);
}

/* The n credentials are the n eligible ones, each once. */
static int eligible(const uint8_t (*creds)[32], int n) {
	uint8_t (*a)[32] = malloc(sizeof(*a) * n), (*e)[32] = malloc(sizeof(*e) * n);
	memcpy(a, creds, sizeof(*a) * n);
	for (int k = 0; k < n; k++) {
		test_credential(e[k], k);
	}
	qsort(a, n, 32, cmp_id);
	qsort(e, n, 32, cmp_id);
	const int ok = memcmp(a, e, sizeof(*a) * n) == 0;
	free(a);
	free(e);
	return ok;
}

/* The bulletin board, from the files alone. */
static void *verify(void *arg) {
	char p[4096], name[64];
	bgv_pk_t pk;
	bgv_ct_t *in = NULL, *out = NULL, *mixed = NULL;
	int nin = 0, nout = 0, nmixed = 0, ok, nbad = 0;
	double t0 = now();

	ballot_setup();
	shuffle_setup();
	bgv_pk_init(&pk);
	ok = io_read_agreed_pk(dir, XI2, &pk) > 0;
	printf("board: %s\n", ok ? "public key agreed by enough trustees"
			: "NO PUBLIC KEY AGREED BY ENOUGH TRUSTEES");
	path(p, sizeof(p), "ballots.bin");
	ok = ok && io_read_cts(p, &in, &nin) && nin == tau;
	if (!ok) {
		fprintf(stderr, "e2e: no agreed public key, or not %d ballots in ballots.bin\n", tau);
	}

	/* every ballot proof, under the election and its voter's credential */
	if (ok) {
		uint8_t (*creds)[32] = malloc(sizeof(*creds) * tau), ctx[BALLOT_CTX_BYTES];
		ballot_proof_t *bp = ballot_proof_new();
		ok = read_ids("credentials.bin", creds, tau);
		/* one ballot per eligible voter: the credentials must be exactly the
		 * eligible ones, each once (here the stand-ins; a deployment checks
		 * against its list of eligible credentials), or a ballot could be
		 * copied into another voter's slot under the copied credential */
		const int elig = ok && eligible(creds, tau);
		printf("board: credentials %s\n", !ok ? "MISSING OR MALFORMED" : elig
				? "are the eligible voters', each once" : "ARE NOT THE ELIGIBLE VOTERS', EACH ONCE");
		ok = ok && elig;
		path(p, sizeof(p), "ballot-proofs.bin");
		FILE *f = ok ? io_open_words(p, (uint64_t) tau * ballot_proof_words()) : NULL;
		ok = f != NULL;
		for (int k = 0; k < tau && ok; k++) {
			ok = ballot_proof_read(f, bp);
			ballot_context(ctx, (const uint8_t *) election, strlen(election), creds[k], 32);
			if (ok && !ballot_verify(bp, ctx, &in[k], &pk)) nbad++;
		}
		ok = io_end_words(f, ok);
		ballot_proof_free(bp);
		free(creds);
		printf("board: %d ballot proofs %s\n", tau, !elig ? "not checked"
				: !ok ? "MISSING OR MALFORMED" : nbad ? "WITH FAILURES" : "verify");
		ok = ok && !nbad;
	}

	/* the chain of shuffles */
	for (int s = 0; s < XI1 && ok; s++) {
		snprintf(name, sizeof(name), "mix-%d.bin", s + 1);
		path(p, sizeof(p), name);
		ok = io_read_cts(p, &out, &nout) && nout == tau;
		snprintf(name, sizeof(name), "shuffle-%d.bin", s + 1);
		path(p, sizeof(p), name);
		FILE *f = ok ? io_open_words(p, shuffle_proof_words(tau)) : NULL;
		/* streamed: the responses are read batch by batch while verifying */
		shuffle_proof_t *pf = shuffle_proof_new_stream(tau, f);
		const int rd = f && shuffle_proof_read(f, pf);
		int v = ok && rd && shuffle_verify(out, pf, in, tau, &pk);
		v = io_end_words(f, v) && v;
		printf("board: mix server %d: %s\n", s + 1, !ok || !rd
				? "OUTPUT OR PROOF MISSING OR MALFORMED" : v ? "shuffle proof verifies"
				: "SHUFFLE PROOF REJECTED");
		ok = v;
		shuffle_proof_free(pf);
		io_free_cts(in, nin);
		in = out;
		nin = nout;
		out = NULL;
		nout = 0;
	}

	/* the trustees' input is the last output */
	if (ok) {
		path(p, sizeof(p), "mixed.bin");
		ok = io_read_cts(p, &mixed, &nmixed) && nmixed == tau;
		for (int k = 0; k < tau && ok; k++) {
			for (int j = 0; j < BGV_K && ok; j++) ok = nmod_poly_equal(mixed[k].c1[j], in[k].c1[j]);
			ok = ok && nmod_poly_equal(mixed[k].c2, in[k].c2);
		}
		printf("board: mixed.bin %s\n", ok ? "is the last server's output"
				: "IS NOT THE LAST SERVER'S OUTPUT");
	}
	printf("board: %s (%.1f s)\n", ok ? "verified" : "VERIFICATION FAILED", now() - t0);
	if (in) io_free_cts(in, nin);
	if (out) io_free_cts(out, nout);
	if (mixed) io_free_cts(mixed, nmixed);
	bgv_pk_clear(&pk);
	status = !ok;
	return NULL;
}

/* A trustee's decryption proofs, per batch of W_D, against mixed.bin and its
 * plaintexts. */
static int verify_decryption(const nmod_poly_struct *tally, int nt) {
	char p[4096];
	bgv_pk_t pk;
	bgv_ct_t *cts = NULL;
	int ncts = 0, ok, nbad = 0;
	tshort_proof_t pf;

	tshort_setup();
	bgv_pk_init(&pk);
	ok = io_read_agreed_pk(dir, XI2, &pk) > 0;
	path(p, sizeof(p), "mixed.bin");
	ok = ok && io_read_cts(p, &cts, &ncts) && ncts == nt && nt > 0;
	uint64_t words = 0;
	for (int k = 0; k < nt; k += TS_WD) {
		words += tshort_proof_words(nt - k < TS_WD ? nt - k : TS_WD);
	}
	path(p, sizeof(p), dproof_name);
	FILE *f = ok ? io_open_words(p, words) : NULL;
	ok = f != NULL;
	tshort_proof_init(&pf);
	for (int k = 0; k < nt && ok; k += TS_WD) {
		const int nb = nt - k < TS_WD ? nt - k : TS_WD;
		ok = tshort_proof_read(f, &pf, nb);
		if (ok && !tshort_verify(&pf, &pk, &cts[k], &tally[k], nb)) nbad++;
	}
	ok = io_end_words(f, ok);
	tshort_proof_clear(&pf);
	printf("decryption proofs: %s; ", !ok ? "MISSING OR MALFORMED"
			: nbad ? "SOME REJECTED" : "all verify");
	if (cts) io_free_cts(cts, ncts);
	bgv_pk_clear(&pk);
	return ok && !nbad;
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

/* A valid ballot: X^j for a candidate j < ncand. Pi_Ballot proves only that
 * a plaintext is ternary, so anything else (several candidates, -1 entries,
 * a blank) can be cast and is set aside here, in public, after decryption. */
static int valid_vote(const nmod_poly_t m, int *j) {
	int ones = 0;
	for (slong i = 0; i < RING_N; i++) {
		ulong c = nmod_poly_get_coeff_ui(m, i);
		if (c == 1 && i < ncand) {
			ones++;
			*j = (int) i;
		} else if (c != 0) {
			return 0;
		}
	}
	return ones == 1;
}

/* mixed.bin is the last mix server's output, as e2e verify checked */
static int mixed_is_last(void) {
	char p[4096], name[64];
	bgv_ct_t *a = NULL, *b = NULL;
	int na = 0, nb = 0, ok;
	path(p, sizeof(p), "mixed.bin");
	ok = io_read_cts(p, &a, &na);
	snprintf(name, sizeof(name), "mix-%d.bin", XI1);
	path(p, sizeof(p), name);
	ok = ok && io_read_cts(p, &b, &nb) && na == nb;
	for (int k = 0; k < na && ok; k++) {
		for (int j = 0; j < BGV_K && ok; j++) ok = nmod_poly_equal(a[k].c1[j], b[k].c1[j]);
		ok = ok && nmod_poly_equal(a[k].c2, b[k].c2);
	}
	if (a) io_free_cts(a, na);
	if (b) io_free_cts(b, nb);
	return ok;
}

static int check(void) {
	char p[4096];
	nmod_poly_struct *votes = NULL, *tally;
	int nv = 0, nt, ok = 1, oracle;

	path(p, sizeof(p), tally_name);
	if (!io_read_polys(p, &tally, &nt)) {
		fprintf(stderr, "e2e: cannot read %s\n", p);
		return 1;
	}
	const int mok = mixed_is_last();
	if (!mok) printf("MIXED.BIN IS NOT THE LAST SERVER'S OUTPUT; ");
	const int dok = mok && (dproof_name == NULL || verify_decryption(tally, nt));
	/* the tally, of valid ballots only */
	int *count = calloc(ncand, sizeof(int)), invalid = 0, j;
	for (int k = 0; k < nt; k++) {
		if (valid_vote(&tally[k], &j)) count[j]++;
		else invalid++;
	}
	printf("tally:");
	for (j = 0; j < ncand; j++) {
		if (count[j]) printf(" candidate %d: %d;", j, count[j]);
	}
	printf(" invalid ballots: %d", invalid);
	free(count);
	/* the test oracle, if present: the votes cast */
	path(p, sizeof(p), "votes.bin");
	oracle = io_read_polys(p, &votes, &nv);
	if (oracle) {
		ok = nv == nt;
		qsort(votes, nv, sizeof(nmod_poly_struct), cmp_poly);
		qsort(tally, nt, sizeof(nmod_poly_struct), cmp_poly);
		for (int k = 0; k < nv && ok; k++) {
			ok = cmp_poly(&votes[k], &tally[k]) == 0;
		}
		printf("; %s", ok ? "the decrypted ballots are exactly the votes cast"
				: "THE DECRYPTED BALLOTS DIFFER FROM THE VOTES CAST");
		io_free_polys(votes, nv);
	}
	printf("\n");
	io_free_polys(tally, nt);
	return !ok || !dok;
}

int main(int argc, char *argv[]) {
	if (argc >= 5 && strcmp(argv[1], "cast") == 0) {
		dir = argv[2];
		tau = atoi(argv[3]);
		election = argv[4];
		if (argc >= 6) {
			ncand = atoi(argv[5]);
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
	if (argc >= 4 && strcmp(argv[1], "mix") == 0) {
		dir = argv[2];
		tau = atoi(argv[3]);
		if (tau <= 0 || tau % SHUFFLE_W != 0) {
			fprintf(stderr, "e2e: tau must be a positive multiple of %d\n", SHUFFLE_W);
			return 1;
		}
		ring_setup();
		shuffle_run_big_stack(mixonly, NULL);
		ring_finish();
		return status;
	}
	if (argc >= 4 && strcmp(argv[1], "mixverify") == 0) {
		dir = argv[2];
		tau = atoi(argv[3]);
		if (tau <= 0 || tau % SHUFFLE_W != 0) {
			fprintf(stderr, "e2e: tau must be a positive multiple of %d\n", SHUFFLE_W);
			return 1;
		}
		ring_setup();
		shuffle_run_big_stack(mixverify, NULL);
		ring_finish();
		return status;
	}
	if (argc >= 5 && strcmp(argv[1], "verify") == 0) {
		dir = argv[2];
		tau = atoi(argv[3]);
		election = argv[4];
		if (tau <= 0 || tau % SHUFFLE_W != 0) {
			fprintf(stderr, "e2e: tau must be a positive multiple of %d\n", SHUFFLE_W);
			return 1;
		}
		ring_setup();
		shuffle_run_big_stack(verify, NULL);
		ring_finish();
		return status;
	}
	if (argc >= 3 && strcmp(argv[1], "check") == 0) {
		dir = argv[2];
		if (argc >= 4) {
			tally_name = argv[3];
		}
		if (argc >= 5) {
			dproof_name = argv[4];
		}
		if (argc >= 6) {
			ncand = atoi(argv[5]);
		}
		if (ncand < 1 || ncand > RING_N) {
			fprintf(stderr, "e2e: candidates must be in [1, %d]\n", RING_N);
			return 1;
		}
		ring_setup();
		int r = check();
		ring_finish();
		return r;
	}
	fprintf(stderr, "usage: %s cast <dir> <tau> <election id> [candidates] | "
			"verify <dir> <tau> <election id> | mix <dir> <tau> | mixverify <dir> <tau> | "
			"check <dir> [tally file] [decryption proofs] [candidates]\n", argv[0]);
	return 1;
}
