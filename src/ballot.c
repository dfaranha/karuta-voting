/**
 * @file
 *
 * The ballot well-formedness proof Pi_Ballot, on LaZer's LNP toolbox.
 *
 * Witness, in the Ajtai part only, as proof-ring elements: s1 = (m+ (KISO),
 * m- (KISO), u_1 .. u_K, e1_1 .. e1_K, e2 (KISO each)), then LaZer's slack
 * polynomial for the norm bound. Statement:
 *
 *   c1_j = sum_i A[i][j] u_i + p e1_j   (j < K)    linear, KISO eqs each
 *   c2   = sum_i b_i u_i + p e2 + m+ - m-          linear, KISO eqs
 *   ||(u, e1, e2)|| <= B_e                         exact l2
 *   m+, m- binary                                  binary
 *   ct(sum_k sigma(m+_k) m-_k) = <m+, m-> = 0      one evaluation equation
 *
 * The inner product is exact over Z: both are binary and N < q.
 *
 * Like Pi_Shuffle it drives lnp_tbox_prove directly: LaZer's high-level
 * lnp_prover_* API is untested in LaZer itself and its statement setter
 * indexes the caller's arrays from QUADEQ_INPUT_OFF. The transcript hash binds
 * the context (election id and voter credential, see ballot_context), pk, the
 * ciphertext and t_A1 before the proof's own Fiat-Shamir.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <flint/nmod.h>

#include "lazer.h"
/* Another parameter set can be selected with -DBALLOT_PARAMS_H=...
 * -DPARAMS=... (for experiments). */
#ifndef BALLOT_PARAMS_H
#include "../params/ballot-n256.h"
#else
#include BALLOT_PARAMS_H
#endif

#include "ballot.h"
#include "shuffle.h"
#include "lnp_iso.h"
#include "randombytes.h"
#include "io.h"

#ifndef PARAMS
#define PARAMS 	ballot_n256_params
#endif
/* s1 slots, in proof-ring elements */
#define S_MP 	0
#define S_MM 	KISO
#define S_E 	(2 * KISO)
#define S_LEN 	(S_E + (2 * BGV_K + 1) * KISO)
#define NEQ 	((BGV_K + 1) * KISO)

struct ballot_proof_s {
	polyvec_t tA1, tB, h, z1, z21, hint, z3, z4;
	poly_t c;
};

static polymat_t A1, A2prime, Bprime;

static polyring_srcptr ring_p(void) {
	return PARAMS->tbox->ring;
}

typedef struct {
	spolymat_ptr R2[NEQ];
	spolyvec_t r1v[NEQ];
	spolyvec_ptr r1[NEQ];
	poly_t r0v[NEQ];
	poly_ptr r0[NEQ];
	/* the evaluation equation <m+, m-> = 0 */
	spolymat_t R2pv;
	spolymat_ptr R2p[1];
	spolyvec_ptr r1p[1];
	poly_ptr r0p[1];
	polymat_t Ps, Esv;
	polymat_ptr Es[1], Em[1];
	polyvec_ptr v[1];
} ballot_stmt_t;

/* Build the statement for ciphertext c under pk. */
static void stmt_init(ballot_stmt_t *st, const bgv_ct_t *c, const bgv_pk_t *pk) {
	polyring_srcptr Rq = ring_p();
	const abdlop_params_struct *tbox = PARAMS->tbox;
	const unsigned m1 = tbox->m1 - PARAMS->Z;
	const unsigned n = 2 * (tbox->m1 + PARAMS->quad_eval->quad_many->l);
	const unsigned np = 2 * (tbox->m1 + PARAMS->quad_eval->quad_eval->l);
	int64_t (*acc)[DEG] = calloc((size_t) KISO * S_LEN, sizeof(*acc));
	int64_t comp[DEG];
	nmod_poly_t a;

	ring_init(a);
	for (int e = 0; e < NEQ; e++) {
		st->R2[e] = NULL;
		spolyvec_alloc(st->r1v[e], Rq, n, n);
		st->r1[e] = st->r1v[e];
		poly_alloc(st->r0v[e], Rq);
		st->r0[e] = st->r0v[e];
	}
	/* Rows: j < K for c1_j, j = K for c2. */
	for (int j = 0; j <= BGV_K; j++) {
		dense_t dn = { acc, S_LEN };
		const nmod_poly_struct *rhs;

		memset(acc, 0, (size_t) KISO * S_LEN * sizeof(*acc));
		for (int i = 0; i < BGV_K; i++) {
			/* u_i: A[i][j] in c1_j, b_i in c2 */
			add_block(&dn, S_E + KISO * i, j < BGV_K ? pk->A[i][j] : pk->b[i]);
		}
		nmod_poly_one(a);
		nmod_poly_scalar_mul_nmod(a, a, BGV_P);
		if (j < BGV_K) {
			add_block(&dn, S_E + KISO * (BGV_K + j), a);	/* p e1_j */
			rhs = c->c1[j];
		} else {
			add_block(&dn, S_E + KISO * 2 * BGV_K, a);	/* p e2 */
			nmod_poly_one(a);
			add_block(&dn, S_MP, a);	/* + m+ */
			nmod_poly_neg(a, a);
			add_block(&dn, S_MM, a);	/* - m- */
			rhs = c->c2;
		}
		for (int t = 0; t < KISO; t++) {
			int e = j * KISO + t;
			spolyvec_set_empty(st->r1[e]);
			for (int sl = 0; sl < S_LEN; sl++) {
				poly_set_coeffvec_i64(spolyvec_insert_elem(st->r1[e], 2 * sl),
						acc[t * S_LEN + sl]);
			}
			st->r1[e]->sorted = 1;
			comp_get(comp, rhs, t);
			for (int k = 0; k < DEG; k++) {
				comp[k] = -comp[k];
			}
			poly_set_coeffvec_i64(st->r0[e], comp);
		}
	}
	/* ct(sum_k sigma(m+_k) m-_k) = 0: s holds (s1_i, sigma(s1_i)) at
	 * (2i, 2i + 1), so the entry is at (2 (S_MP + k) + 1, 2 (S_MM + k)). */
	spolymat_alloc(st->R2pv, Rq, np, np, KISO);
	spolymat_set_empty(st->R2pv);
	for (int k = 0; k < KISO; k++) {
		poly_set_one(spolymat_insert_elem(st->R2pv, 2 * (S_MP + k) + 1,
				2 * (S_MM + k)));
	}
	st->R2pv->sorted = 1;
	st->R2p[0] = st->R2pv;
	st->r1p[0] = NULL;
	st->r0p[0] = NULL;
	/* bin(m+, m-) and ||e|| <= B_e, as selections from s1 */
	polymat_alloc(st->Ps, Rq, PARAMS->nbin, m1);
	polymat_set_zero(st->Ps);
	for (unsigned r = 0; r < PARAMS->nbin; r++) {
		poly_set_one(polymat_get_elem(st->Ps, r, S_MP + r));
	}
	polymat_alloc(st->Esv, Rq, PARAMS->n[0], m1);
	polymat_set_zero(st->Esv);
	for (unsigned r = 0; r < PARAMS->n[0]; r++) {
		poly_set_one(polymat_get_elem(st->Esv, r, S_E + r));
	}
	st->Es[0] = st->Esv;
	st->Em[0] = NULL;
	st->v[0] = NULL;
	ring_clear(a);
	free(acc);
}

static void stmt_clear(ballot_stmt_t *st) {
	for (int e = 0; e < NEQ; e++) {
		spolyvec_free(st->r1v[e]);
		poly_free(st->r0v[e]);
	}
	spolymat_free(st->R2pv);
	polymat_free(st->Ps);
	polymat_free(st->Esv);
}

static void hash_ballot(uint8_t H[32], const uint8_t ctx[BALLOT_CTX_BYTES],
		const bgv_pk_t *pk, const bgv_ct_t *c, polyvec_t tA1) {
	SHA256Context sha;

	SHA256Reset(&sha);
	SHA256Input(&sha, (const uint8_t *) "karuta/ballot", 13);
	SHA256Input(&sha, ctx, BALLOT_CTX_BYTES);
	hash_pk(&sha, pk);
	hash_ct(&sha, c);
	hash_lazer(&sha, tA1, PARAMS->tbox->kmsis);
	SHA256Result(&sha, H);
}

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

static void hash_field(SHA256Context *sha, const uint8_t *x, size_t len) {
	uint8_t l[8];
	for (int i = 0; i < 8; i++) {
		l[i] = (uint8_t) ((uint64_t) len >> (8 * i));
	}
	SHA256Input(sha, l, 8);
	if (len) {
		SHA256Input(sha, x, len);
	}
}

void ballot_context(uint8_t ctx[BALLOT_CTX_BYTES], const uint8_t *election,
		size_t election_len, const uint8_t *cred, size_t cred_len) {
	SHA256Context sha;

	SHA256Reset(&sha);
	SHA256Input(&sha, (const uint8_t *) "karuta/ballot/ctx", 17);
	hash_field(&sha, election, election_len);
	hash_field(&sha, cred, cred_len);
	SHA256Result(&sha, ctx);
}

/* The ballot proof runs under the election's one ABDLOP key, the shuffle
 * proof's (shuffle_key), using only its Ajtai part for the witness: the
 * first m1 columns of A1, all of A2' (so the ballot's s2 has the shuffle's
 * length, m2 = 36 in params/ballot-n256.sage) and, for the proof's own
 * extension commitments, the shuffle's lext extension rows of B'. The two
 * parameter sets share q, the ring and kappa_MSIS. */
void ballot_setup(void) {
	const abdlop_params_struct *tbox = PARAMS->tbox;
	void *a1, *a2, *b;
	unsigned ls;

	shuffle_setup();
	shuffle_key(&a1, &a2, &b, &ls);
	polymat_ptr A1s = a1, A2s = a2, Bs = b;
	if (polymat_get_nrows(A1s) != tbox->kmsis || polymat_get_ncols(A1s) < tbox->m1
			|| polymat_get_ncols(A2s) != tbox->m2 - tbox->kmsis || tbox->l != 0
			|| polymat_get_nrows(Bs) < ls + tbox->lext) {
		fprintf(stderr, "ballot: the parameters do not fit the shuffle's commitment key\n");
		abort();
	}
	polymat_get_submat(A1, A1s, 0, 0, tbox->kmsis, tbox->m1, 1, 1);
	polymat_get_submat(A2prime, A2s, 0, 0, tbox->kmsis, tbox->m2 - tbox->kmsis, 1, 1);
	polymat_get_submat(Bprime, Bs, ls, 0, tbox->lext, tbox->m2 - tbox->kmsis, 1, 1);
}

ballot_proof_t *ballot_proof_new(void) {
	const abdlop_params_struct *tbox = PARAMS->tbox;
	polyring_srcptr Rq = ring_p();
	ballot_proof_t *pf = calloc(1, sizeof(*pf));

	polyvec_alloc(pf->tA1, Rq, tbox->kmsis);
	polyvec_alloc(pf->tB, Rq, tbox->l + tbox->lext);
	polyvec_alloc(pf->h, Rq, PARAMS->quad_eval->lambda / 2);
	polyvec_alloc(pf->z1, Rq, tbox->m1);
	polyvec_alloc(pf->z21, Rq, tbox->m2 - tbox->kmsis);
	polyvec_alloc(pf->hint, Rq, tbox->kmsis);
	polyvec_alloc(pf->z3, Rq, 256 / DEG);
	polyvec_alloc(pf->z4, Rq, 256 / DEG);
	poly_alloc(pf->c, Rq);
	return pf;
}

void ballot_proof_free(ballot_proof_t *pf) {
	polyvec_free(pf->tA1);
	polyvec_free(pf->tB);
	polyvec_free(pf->h);
	polyvec_free(pf->z1);
	polyvec_free(pf->z21);
	polyvec_free(pf->hint);
	polyvec_free(pf->z3);
	polyvec_free(pf->z4);
	poly_free(pf->c);
	free(pf);
}

int ballot_prove_raw(ballot_proof_t *pf, const uint8_t ctx[BALLOT_CTX_BYTES],
		const bgv_ct_t *c, const bgv_pk_t *pk, const nmod_poly_t mp,
		const nmod_poly_t mn, const bgv_rand_t *e) {
	const abdlop_params_struct *tbox = PARAMS->tbox;
	polyring_srcptr Rq = ring_p();
	const unsigned m1 = tbox->m1 - PARAMS->Z;
	polyvec_t s1, s2, mm, tA2, ev;
	uint8_t H[32], seed[32];
	ballot_stmt_t st;
	int ok = 1;
	INT_T(lo, Rq->q->nlimbs);
	INT_T(hi, Rq->q->nlimbs);
	INT_T(l2sqr, 2 * Rq->q->nlimbs);
	INT_T(slack, 2 * Rq->q->nlimbs);

	polyvec_alloc(s1, Rq, tbox->m1);
	polyvec_alloc(s2, Rq, tbox->m2);
	polyvec_alloc(mm, Rq, tbox->l + tbox->lext);
	polyvec_alloc(tA2, Rq, tbox->kmsis);
	polyvec_set_zero(s1);
	polyvec_set_zero(mm);
	to_comps(s1, S_MP, mp);
	to_comps(s1, S_MM, mn);
	for (int i = 0; i < BGV_K; i++) {
		to_comps(s1, S_E + KISO * i, e->u[i]);
		to_comps(s1, S_E + KISO * (BGV_K + i), e->e1[i]);
	}
	to_comps(s1, S_E + KISO * 2 * BGV_K, e->e2);
	/* slack: binary expansion of B_e^2 - ||e||^2, which must be >= 0 */
	polyvec_get_subvec(ev, s1, S_E, PARAMS->n[0], 1);
	polyvec_l2sqr(l2sqr, ev);
	int_set(slack, PARAMS->l2Bsqr[0]);
	int_sub(slack, slack, l2sqr);
	ok = ok && int_sgn(slack) >= 0;
	if (ok) {
		int_binexp(polyvec_get_elem(s1, m1), NULL, slack);

		int_set_i64(lo, -tbox->nu);
		int_set_i64(hi, tbox->nu);
		randombytes(seed, sizeof(seed));
		polyvec_urandom_bnd(s2, lo, hi, seed, 0);
		abdlop_commit(pf->tA1, tA2, pf->tB, s1, mm, s2, A1, A2prime, Bprime, tbox);

		stmt_init(&st, c, pk);
		hash_ballot(H, ctx, pk, c, pf->tA1);
		randombytes(seed, sizeof(seed));
		lnp_tbox_prove(H, pf->tB, pf->h, pf->c, pf->z1, pf->z21, pf->hint,
				pf->z3, pf->z4, s1, mm, s2, tA2, A1, A2prime, Bprime, st.R2,
				st.r1, NEQ, st.R2p, st.r1p, st.r0p, 1, st.Es, st.Em, st.v,
				st.Ps, NULL, NULL, NULL, NULL, NULL, seed, PARAMS);
		stmt_clear(&st);
	}
	polyvec_free(s1);
	polyvec_free(s2);
	polyvec_free(mm);
	polyvec_free(tA2);
	return ok;
}

int ballot_prove(ballot_proof_t *pf, const uint8_t ctx[BALLOT_CTX_BYTES],
		const bgv_ct_t *c, const bgv_pk_t *pk, const nmod_poly_t m,
		const bgv_rand_t *e) {
	nmod_poly_t mp, mn;
	int ok = 1;

	/* m = m+ - m- with disjoint binary m+, m- */
	ring_init(mp);
	ring_init(mn);
	for (slong i = 0; i < RING_N && ok; i++) {
		int64_t v = ring_centre(nmod_poly_get_coeff_ui(m, i));
		ok = (v >= -1 && v <= 1);
		nmod_poly_set_coeff_ui(mp, i, v == 1);
		nmod_poly_set_coeff_ui(mn, i, v == -1);
	}
	ok = ok && ballot_prove_raw(pf, ctx, c, pk, mp, mn, e);
	ring_clear(mp);
	ring_clear(mn);
	return ok;
}

int ballot_verify(ballot_proof_t *pf, const uint8_t ctx[BALLOT_CTX_BYTES],
		const bgv_ct_t *c, const bgv_pk_t *pk) {
	ballot_stmt_t st;
	uint8_t H[32];
	int ok;

	stmt_init(&st, c, pk);
	hash_ballot(H, ctx, pk, c, pf->tA1);
	ok = lnp_tbox_verify(H, pf->h, pf->c, pf->z1, pf->z21, pf->hint, pf->z3,
			pf->z4, pf->tA1, pf->tB, A1, A2prime, Bprime, st.R2, st.r1, st.r0,
			NEQ, st.R2p, st.r1p, st.r0p, 1, st.Es, st.Em, st.v, st.Ps, NULL,
			NULL, NULL, NULL, NULL, PARAMS);
	stmt_clear(&st);
	return ok;
}

void ballot_proof_tamper(ballot_proof_t *pf) {
	int_ptr x = poly_get_coeff(polyvec_get_elem(pf->z1, 0), 0);
	int_set_i64(x, int_get_i64(x) + 1);
}

/* The proof as words: every element of tA1, tB, h, z1, z21, hint, z3, z4,
 * then c, DEG coefficients each, centred mod q. */
static void ballot_parts(ballot_proof_t *pf, polyvec_ptr v[8]) {
	v[0] = pf->tA1; v[1] = pf->tB; v[2] = pf->h; v[3] = pf->z1;
	v[4] = pf->z21; v[5] = pf->hint; v[6] = pf->z3; v[7] = pf->z4;
}

uint64_t ballot_proof_words(void) {
	const abdlop_params_struct *tbox = PARAMS->tbox;
	return (uint64_t) (2 * tbox->kmsis + tbox->l + tbox->lext
			+ PARAMS->quad_eval->lambda / 2 + tbox->m1 + tbox->m2 - tbox->kmsis
			+ 2 * (256 / DEG) + 1) * DEG;
}

/* On file: a 4-byte length, then the proof's parts (as ballot_parts, then
 * c), each centred mod q and Rice-coded (io_put_ints); the length lets a
 * board find each voter's proof. ballot_proof_words bounds the size. */
int ballot_proof_write(FILE *f, ballot_proof_t *pf) {
	const int64_t h = (int64_t) (RING_Q / 2);
	polyvec_ptr v[8];
	char *mem = NULL;
	size_t mlen = 0;
	FILE *m = open_memstream(&mem, &mlen);
	int ok = m != NULL;

	ballot_parts(pf, v);
	for (int k = 0; k <= 8 && ok; k++) {
		const unsigned len = k < 8 ? polyvec_get_nelems(v[k]) : 1;
		int64_t *buf = malloc((size_t) len * DEG * sizeof(int64_t));
		ok = buf != NULL;
		for (unsigned e = 0; e < len && ok; e++) {
			int64_t *b = buf + (size_t) e * DEG;
			poly_get_coeffvec_i64(b, k < 8 ? polyvec_get_elem(v[k], e) : pf->c);
			for (int j = 0; j < DEG; j++) {
				int64_t x = b[j] % (int64_t) RING_Q;
				b[j] = x + (x > h ? -(int64_t) RING_Q : x < -h ? (int64_t) RING_Q : 0);
			}
		}
		ok = ok && io_put_ints(m, buf, (size_t) len * DEG);
		free(buf);
	}
	if (m) {
		ok = (fclose(m) == 0) && ok;
	}
	uint32_t l = (uint32_t) mlen;
	ok = ok && fwrite(&l, 4, 1, f) == 1 && fwrite(mem, 1, mlen, f) == mlen;
	free(mem);
	return ok;
}

int ballot_proof_read(FILE *f, ballot_proof_t *pf) {
	const int64_t h = (int64_t) (RING_Q / 2);
	polyvec_ptr v[8];
	uint32_t l;
	int ok = fread(&l, 4, 1, f) == 1 && l > 0 && l <= ballot_proof_words() * 8;
	char *mem = ok ? malloc(l) : NULL;
	ok = ok && mem != NULL && fread(mem, 1, l, f) == l;
	FILE *m = ok ? fmemopen(mem, l, "rb") : NULL;
	ok = ok && m != NULL;

	ballot_parts(pf, v);
	for (int k = 0; k <= 8 && ok; k++) {
		const unsigned len = k < 8 ? polyvec_get_nelems(v[k]) : 1;
		int64_t *buf = malloc((size_t) len * DEG * sizeof(int64_t));
		ok = buf != NULL && io_get_ints(m, buf, (size_t) len * DEG);
		for (size_t j = 0; j < (size_t) len * DEG && ok; j++) {
			ok = buf[j] >= -h && buf[j] <= h;
		}
		for (unsigned e = 0; e < len && ok; e++) {
			poly_set_coeffvec_i64(k < 8 ? polyvec_get_elem(v[k], e) : pf->c,
					buf + (size_t) e * DEG);
		}
		free(buf);
	}
	/* the length must be exactly the proof's */
	ok = ok && getc(m) == EOF;
	if (m) {
		fclose(m);
	}
	free(mem);
	return ok;
}

size_t ballot_proof_size(void) {
	return PARAMS->prooflen;
}
