/**
 * @file
 *
 * Input and output of the MP-SPDZ baseline (baseline/karuta_decrypt.mpc), on
 * an election directory made by scripts/e2e.sh:
 *
 *   baseline-io prepare <dir> <work>
 *       <work>/Programs/Public-Input/karuta_decrypt: the parameters, the
 *       public key, Pi_TShort's commitment key and the mixed ciphertexts;
 *       <work>/Player-Data/Input-P0-0: the secret key (s, eps), rebuilt
 *       from the trustees' shares of parties 0 and 1, as party 0's input.
 *
 *   baseline-io check <dir> <output of party 0>
 *       Parses the plaintexts and proofs the program printed, checks every
 *       proof (z and r in range, t = Com(M z - c nu; r) for the printed t
 *       and c; the challenge comes from opened randomness, not the
 *       Fiat-Shamir hash) and compares the plaintexts with the votes cast
 *       and, if present, with the trustees' (tally-P0.bin).
 *
 * The Fiat-Shamir baseline (scripts/baseline-fs.sh, baseline/karuta_fs_*.mpc)
 * splits each proof at the hash, which baseline-io computes in between:
 *
 *   baseline-io fs-prep <dir> <work>         karuta_fs_decrypt's inputs
 *   baseline-io fs-commit <dir> <work> <b>   karuta_fs_commit's, batch b
 *   baseline-io fs-challenge <dir> <work> <b> <decrypt out> <commit out>
 *       c = H(pk, ciphertexts, plaintexts, t) of batch b as tshort_challenge
 *       computes it: printed as a C line, and written as karuta_fs_respond's
 *       input
 *   baseline-io fs-check <dir> <decrypt out> <proofs>
 *       as check, but every proof is checked in full with tshort_verify
 *       (the challenge must be the hash), from the C, T, Z and R lines
 *
 * Proofs are per batch b of W_D = TS_WD ciphertexts, W_D b .. W_D b + W_D - 1
 * (the number of ciphertexts must be a multiple of W_D); the lines of batch
 * b's proof are C b and T, Z, R PB b + i.
 */

#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "params.h"
#include "ring.h"
#include "bgv.h"
#include "tshort.h"

#define PB 	64	/* proof line index stride per batch; PB in karuta_common.py too */
_Static_assert(PB >= TS_T && PB >= TS_LK + TS_WD && PB >= TS_M0, "PB below a proof part");
#include "io.h"

static void put_poly(FILE *f, const nmod_poly_t a) {
	for (slong i = 0; i < RING_N; i++) {
		fprintf(f, "%lu ", nmod_poly_get_coeff_ui(a, i));
	}
	fprintf(f, "\n");
}

typedef struct {
	bgv_pk_t pk;
	bgv_ct_t *cts;
	int ncts;
} election_t;

static int load(election_t *e, const char *dir) {
	char p[4096];
	bgv_pk_init(&e->pk);
	if (!io_read_agreed_pk(dir, XI2, &e->pk))
		return fprintf(stderr, "no public key agreed by enough trustees in %s\n", dir), 0;
	snprintf(p, sizeof(p), "%s/mixed.bin", dir);
	if (!io_read_cts(p, &e->cts, &e->ncts)) return fprintf(stderr, "cannot read %s\n", p), 0;
	return 1;
}

static FILE *public_input(const char *work, const char *prog) {
	char p[4096];
	snprintf(p, sizeof(p), "%s/Programs/Public-Input/%s", work, prog);
	FILE *f = fopen(p, "w");
	if (!f) fprintf(stderr, "cannot write %s\n", p);
	return f;
}

static void put_key(FILE *f) {
	nmod_poly_t ka[TS_BIND][TS_KA], kA[TS_ROWS][TS_KY];
	for (int j = 0; j < TS_BIND; j++)
		for (int k = 0; k < TS_KA; k++) ring_init(ka[j][k]);
	for (int i = 0; i < TS_ROWS; i++)
		for (int k = 0; k < TS_KY; k++) ring_init(kA[i][k]);
	tshort_key(ka, kA);
	for (int j = 0; j < TS_BIND; j++)
		for (int k = 0; k < TS_KA; k++) put_poly(f, ka[j][k]);
	for (int i = 0; i < TS_ROWS; i++)
		for (int k = 0; k < TS_KY; k++) put_poly(f, kA[i][k]);
	for (int j = 0; j < TS_BIND; j++)
		for (int k = 0; k < TS_KA; k++) ring_clear(ka[j][k]);
	for (int i = 0; i < TS_ROWS; i++)
		for (int k = 0; k < TS_KY; k++) ring_clear(kA[i][k]);
}

/* party 0's input: (s, eps) = 2 share_1 - share_2, centred */
static int put_secret(const char *dir, const char *work) {
	char p[4096];
	nmod_poly_struct *sh0, *sh1;
	int n0, n1;
	snprintf(p, sizeof(p), "%s/share-P0.bin", dir);
	if (!io_read_polys(p, &sh0, &n0) || n0 != 2 * BGV_K)
		return fprintf(stderr, "cannot read %d key shares from %s\n", 2 * BGV_K, p), 0;
	snprintf(p, sizeof(p), "%s/share-P1.bin", dir);
	if (!io_read_polys(p, &sh1, &n1) || n1 != 2 * BGV_K) {
		io_free_secret_polys(sh0, n0);
		return fprintf(stderr, "cannot read %d key shares from %s\n", 2 * BGV_K, p), 0;
	}
	/* the key itself, as party 0's input: readable by the owner only */
	snprintf(p, sizeof(p), "%s/Player-Data/Input-P0-0", work);
	int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	FILE *f = fd >= 0 && fchmod(fd, 0600) == 0 ? fdopen(fd, "w") : NULL;
	if (!f) {
		if (fd >= 0) close(fd);
		io_free_secret_polys(sh0, n0);
		io_free_secret_polys(sh1, n1);
		return fprintf(stderr, "cannot write %s\n", p), 0;
	}
	for (int i = 0; i < 2 * BGV_K; i++) {
		for (slong c = 0; c < RING_N; c++) {
			uint64_t a = nmod_poly_get_coeff_ui(&sh0[i], c);
			uint64_t b = nmod_poly_get_coeff_ui(&sh1[i], c);
			uint64_t v = (2 * a % RING_Q + RING_Q - b) % RING_Q;
			fprintf(f, "%lld ", (long long) ring_centre(v));
		}
		fprintf(f, "\n");
	}
	io_free_secret_polys(sh0, n0);
	io_free_secret_polys(sh1, n1);
	return fclose(f) == 0;
}

static int prepare(const char *dir, const char *work) {
	election_t e;
	if (!load(&e, dir)) return 1;
	if (e.ncts % TS_WD != 0) return fprintf(stderr, "%d ciphertexts: not a multiple of W_D = %d\n", e.ncts, TS_WD), 1;
	/* public input: parameters, pk, commitment key, ciphertexts */
	FILE *f = public_input(work, "karuta_decrypt");
	if (!f) return 1;
	bgv_bounds_t bnd;
	bgv_bounds(&bnd, XI1);
	fprintf(f, "%d %lu %lu %lu\n", e.ncts, (unsigned long) bnd.bdec,
			(unsigned long) tshort_bk(), (unsigned long) tshort_bc());
	for (int i = 0; i < BGV_K; i++)
		for (int j = 0; j < BGV_K; j++) put_poly(f, e.pk.A[i][j]);
	for (int i = 0; i < BGV_K; i++) put_poly(f, e.pk.b[i]);
	put_key(f);
	for (int c = 0; c < e.ncts; c++) {
		for (int j = 0; j < BGV_K; j++) put_poly(f, e.cts[c].c1[j]);
		put_poly(f, e.cts[c].c2);
	}
	fclose(f);
	if (!put_secret(dir, work)) return 1;
	printf("prepared %d ciphertexts\n", e.ncts);
	return 0;
}

static int fs_prep(const char *dir, const char *work) {
	election_t e;
	if (!load(&e, dir)) return 1;
	if (e.ncts % TS_WD != 0) return fprintf(stderr, "%d ciphertexts: not a multiple of W_D = %d\n", e.ncts, TS_WD), 1;
	FILE *f = public_input(work, "karuta_fs_decrypt");
	if (!f) return 1;
	bgv_bounds_t bnd;
	bgv_bounds(&bnd, XI1);
	fprintf(f, "%d %lu\n", e.ncts, (unsigned long) bnd.bdec);
	for (int c = 0; c < e.ncts; c++) {
		for (int j = 0; j < BGV_K; j++) put_poly(f, e.cts[c].c1[j]);
		put_poly(f, e.cts[c].c2);
	}
	fclose(f);
	if (!put_secret(dir, work)) return 1;
	printf("%d %d\n", e.ncts, TS_WD);	/* for scripts/baseline-fs.sh */
	return 0;
}

static int fs_commit(const char *dir, const char *work, int bb) {
	election_t e;
	if (!load(&e, dir)) return 1;
	if (e.ncts % TS_WD != 0) return fprintf(stderr, "%d ciphertexts: not a multiple of %d\n", e.ncts, TS_WD), 1;
	if (bb < 0 || bb >= e.ncts / TS_WD) return fprintf(stderr, "no batch %d\n", bb), 1;
	FILE *f = public_input(work, "karuta_fs_commit");
	if (!f) return 1;
	fprintf(f, "%d %d\n", bb, e.ncts);
	for (int i = 0; i < BGV_K; i++)
		for (int j = 0; j < BGV_K; j++) put_poly(f, e.pk.A[i][j]);
	put_key(f);
	for (int b = 0; b < TS_WD; b++)
		for (int j = 0; j < BGV_K; j++) put_poly(f, e.cts[bb * TS_WD + b].c1[j]);
	fclose(f);
	return 0;
}

/* the next line starting with tag, as RING_N coefficients mod q */
static int read_poly(FILE *f, const char *tag, int idx, nmod_poly_t a) {
	static char line[1 << 20];
	char want[64];
	snprintf(want, sizeof(want), "%s %d ", tag, idx);
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, want, strlen(want)) != 0) continue;
		char *s = line + strlen(want);
		nmod_poly_zero(a);
		for (slong i = 0; i < RING_N; i++) {
			while (*s == ' ' || *s == '[' || *s == ',') s++;
			char *e;
			long long v = strtoll(s, &e, 10);
			if (e == s) return 0;
			s = e;
			nmod_poly_set_coeff_ui(a, i, ring_from_signed(v % (long long) RING_Q));
		}
		return 1;
	}
	return 0;
}

/* All n polynomials "tag i" (0 <= i < n) of a file, in one pass. Returns 1
 * iff every one was found. */
static int read_all(const char *path, const char *tag, int n, nmod_poly_struct *a) {
	static char line[1 << 20];
	char want[64];
	int found = 0;
	char *seen = calloc(n, 1);
	FILE *f = fopen(path, "r");
	if (!f) return free(seen), 0;
	snprintf(want, sizeof(want), "%s ", tag);
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, want, strlen(want)) != 0) continue;
		char *s = line + strlen(want), *e;
		long idx = strtol(s, &e, 10);
		if (e == s || idx < 0 || idx >= n || seen[idx]) continue;
		s = e;
		nmod_poly_zero(&a[idx]);
		int ok = 1;
		for (slong i = 0; i < RING_N && ok; i++) {
			while (*s == ' ' || *s == '[' || *s == ',') s++;
			long long v = strtoll(s, &e, 10);
			ok = e != s;
			s = e;
			nmod_poly_set_coeff_ui(&a[idx], i, ring_from_signed(v % (long long) RING_Q));
		}
		if (ok) seen[idx] = 1, found++;
	}
	fclose(f);
	free(seen);
	return found == n;
}

static int cmp_poly(const void *x, const void *y) {
	const nmod_poly_struct *a = x, *b = y;
	for (slong i = 0; i < RING_N; i++) {
		ulong u = nmod_poly_get_coeff_ui(a, i), v = nmod_poly_get_coeff_ui(b, i);
		if (u != v) return u < v ? -1 : 1;
	}
	return 0;
}

static int fs_challenge(const char *dir, const char *work, int bb,
		const char *dout, const char *cout) {
	election_t e;
	if (!load(&e, dir)) return 1;
	if (e.ncts % TS_WD != 0 || bb < 0 || bb >= e.ncts / TS_WD)
		return fprintf(stderr, "no batch %d\n", bb), 1;
	nmod_poly_struct xps[TS_WD];
	nmod_poly_t c, t[TS_T];
	ring_init(c);
	for (int b = 0; b < TS_WD; b++) ring_init(&xps[b]);
	for (int i = 0; i < TS_T; i++) ring_init(t[i]);
	nmod_poly_struct *all = malloc(sizeof(nmod_poly_struct) * e.ncts);
	for (int k = 0; k < e.ncts; k++) ring_init(&all[k]);
	int ok = read_all(dout, "XP", e.ncts, all);
	for (int b = 0; b < TS_WD && ok; b++) nmod_poly_set(&xps[b], &all[bb * TS_WD + b]);
	for (int k = 0; k < e.ncts; k++) ring_clear(&all[k]);
	free(all);
	FILE *f = fopen(cout, "r");
	for (int i = 0; i < TS_T && ok; i++) ok = f && read_poly(f, "T", bb * PB + i, t[i]);
	if (f) fclose(f);
	if (!ok) return fprintf(stderr, "fs-challenge: x_p or t of batch %d missing\n", bb), 1;
	tshort_challenge(c, &e.pk, &e.cts[bb * TS_WD], xps, TS_WD, t);
	f = public_input(work, "karuta_fs_respond");
	if (!f) return 1;
	fprintf(f, "%d %d %lu %lu\n", bb, e.ncts, (unsigned long) tshort_bk(),
			(unsigned long) tshort_bc());
	put_poly(f, c);
	fclose(f);
	printf("C %d ", bb);
	put_poly(stdout, c);
	return 0;
}

/* fs: the proofs must verify in full (tshort_verify, the Fiat-Shamir hash);
 * otherwise against the printed t */
static int check(const char *dir, const char *dout, const char *out, int fs) {
	char p[4096];
	bgv_pk_t pk;
	bgv_ct_t *cts;
	int ncts, bad = 0;

	bgv_pk_init(&pk);
	if (!io_read_agreed_pk(dir, XI2, &pk))
		return fprintf(stderr, "no public key agreed by enough trustees in %s\n", dir), 1;
	snprintf(p, sizeof(p), "%s/mixed.bin", dir);
	if (!io_read_cts(p, &cts, &ncts)) return fprintf(stderr, "cannot read %s\n", p), 1;
	if (ncts % TS_WD != 0) return fprintf(stderr, "%d ciphertexts: not a multiple of %d\n", ncts, TS_WD), 1;
	nmod_poly_struct *xps = malloc(sizeof(nmod_poly_struct) * ncts);
	for (int k = 0; k < ncts; k++) ring_init(&xps[k]);
	if (!read_all(dout, "XP", ncts, xps)) bad++, fprintf(stderr, "PLAINTEXTS MISSING\n");
	/* each batch's C, T, Z and R lines come in this order, batch after
	 * batch, so the file is read once */
	FILE *f = fopen(out, "r");
	if (!f) return fprintf(stderr, "cannot read %s\n", out), 1;
	for (int bb = 0; bb < ncts / TS_WD; bb++) {
		tshort_proof_t pf;
		nmod_poly_t t[TS_T];
		tshort_proof_init(&pf);
		pf.nb = TS_WD;
		for (int i = 0; i < TS_T; i++) ring_init(t[i]);
		int ok = read_poly(f, "C", bb, pf.c);
		for (int i = 0; i < TS_T && ok; i++) ok = read_poly(f, "T", bb * PB + i, t[i]);
		for (int i = 0; i < TS_LK + TS_WD && ok; i++) ok = read_poly(f, "Z", bb * PB + i, pf.z[i]);
		for (int i = 0; i < TS_M0 && ok; i++) ok = read_poly(f, "R", bb * PB + i, pf.r[i]);
		const bgv_ct_t *bc = &cts[bb * TS_WD];
		const nmod_poly_struct *bx = &xps[bb * TS_WD];
		const int v = ok && (fs ? tshort_verify(&pf, &pk, bc, bx, TS_WD)
				: tshort_check_with_t(&pf, &pk, bc, bx, TS_WD, t));
		if (!v) {
			bad++;
			fprintf(stderr, "batch %d: %s\n", bb, ok ? "PROOF REJECTED" : "OUTPUT MISSING");
		}
		tshort_proof_clear(&pf);
		for (int i = 0; i < TS_T; i++) ring_clear(t[i]);
	}
	fclose(f);
	printf("baseline: %d proofs for %d ciphertexts (%s) %s\n", ncts / TS_WD, ncts, fs
			? "verified in full, the challenge being the Fiat-Shamir hash"
			: "ranges and t = Com(M z - c nu; r)", bad ? "WITH FAILURES" : "all hold");

	/* the plaintexts: against the votes, and against the trustees' */
	int same_votes = 0, same_trustees = 0, nv;
	nmod_poly_struct *votes;
	snprintf(p, sizeof(p), "%s/votes.bin", dir);
	if (io_read_polys(p, &votes, &nv) && nv == ncts) {
		nmod_poly_struct *sx = malloc(sizeof(nmod_poly_struct) * ncts);
		memcpy(sx, xps, sizeof(nmod_poly_struct) * ncts);
		qsort(sx, ncts, sizeof(nmod_poly_struct), cmp_poly);
		qsort(votes, nv, sizeof(nmod_poly_struct), cmp_poly);
		same_votes = 1;
		for (int k = 0; k < ncts; k++) same_votes &= cmp_poly(&sx[k], &votes[k]) == 0;
		free(sx);
	}
	nmod_poly_struct *tally;
	int nt = -1;
	snprintf(p, sizeof(p), "%s/tally-P0.bin", dir);
	if (io_read_polys(p, &tally, &nt) && nt == ncts) {
		same_trustees = 1;
		for (int k = 0; k < ncts; k++) same_trustees &= nmod_poly_equal(&tally[k], &xps[k]);
	}
	printf("baseline: plaintexts %s the votes cast; %s\n",
			same_votes ? "are exactly" : "DIFFER FROM",
			nt != ncts ? "THE TRUSTEES' TALLY IS MISSING OR MALFORMED" : same_trustees
			? "identical to the trustees' tally, ciphertext by ciphertext"
			: "DIFFERENT FROM THE TRUSTEES' TALLY");
	return bad || !same_votes || !same_trustees;
}

int main(int argc, char *argv[]) {
	ring_setup();
	tshort_setup();
	int r = 1;
	if (argc == 4 && strcmp(argv[1], "prepare") == 0) r = prepare(argv[2], argv[3]);
	else if (argc == 4 && strcmp(argv[1], "check") == 0) r = check(argv[2], argv[3], argv[3], 0);
	else if (argc == 4 && strcmp(argv[1], "fs-prep") == 0) r = fs_prep(argv[2], argv[3]);
	else if (argc == 5 && strcmp(argv[1], "fs-commit") == 0) r = fs_commit(argv[2], argv[3], atoi(argv[4]));
	else if (argc == 7 && strcmp(argv[1], "fs-challenge") == 0)
		r = fs_challenge(argv[2], argv[3], atoi(argv[4]), argv[5], argv[6]);
	else if (argc == 5 && strcmp(argv[1], "fs-check") == 0) r = check(argv[2], argv[3], argv[4], 1);
	else fprintf(stderr, "usage: %s prepare <dir> <work> | check <dir> <output> | fs-prep <dir> <work>\n"
			"  | fs-commit <dir> <work> <k> | fs-challenge <dir> <work> <k> <decrypt out> <commit out>\n"
			"  | fs-check <dir> <decrypt out> <proofs>\n", argv[0]);
	tshort_finish();
	ring_finish();
	return r;
}
