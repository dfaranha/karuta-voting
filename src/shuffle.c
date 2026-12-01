/**
 * @file
 *
 * The proof of shuffle Pi_Shuffle, on LaZer's LNP toolbox.
 *
 * LaZer's high-level prover commits to the witness only once the statement is
 * known, but here the Ajtai part t_A must be fixed before (rho1, rho2, h) and
 * the BDLOP part t_B before beta. This drives the toolbox directly: it commits
 * with abdlop_commit early, once with m = 0 for t_A and again with m = (D_i)
 * for t_B (t_A does not depend on m), and then runs lnp_tbox_prove on those
 * commitments with an initial hash that binds the whole shuffle transcript.
 *
 * Statements over R_q (degree N) are mapped into the proof ring R_q' (degree
 * d = 128) through X = Y^(1/KISO), KISO = N/d = 2: an element a is (a_0, a_1)
 * with a = sum_k X^k a_k(X^2), LaZer's poly_toisoring convention, and a
 * product by a public c is a KISO x KISO matrix over R_q' with entries
 * c_(t-j), times Y when the index wraps.
 */

#include <string.h>
#include <time.h>
#include <stdlib.h>
#include <pthread.h>
#include <flint/nmod.h>

#include "lazer.h"
/* The generated parameters: params/shuffle-n256-w2.sage, Table 3 of the paper
 * (N = 256, W_S = 2, q = 2^41 - 1035). They need the LaZer submodule's fixes
 * (third_party/PATCHES-lazer.md) for proofs without an approximate
 * infinity-norm part. Another set can be selected with
 * -DSHUFFLE_PARAMS_H=... -DPARAMS=... -DDEG=... -DSHUFFLE_W=...; the other
 * files in params/ were generated for earlier drafts' rings and moduli. */
#ifndef SHUFFLE_PARAMS_H
#include "../params/shuffle-n256-w2.h"
#else
#include SHUFFLE_PARAMS_H
#endif

#include "shuffle.h"
#include "lnp_iso.h"
#include "ring.h"
#include "io.h"
#include "sha.h"
#include "randombytes.h"

/*============================================================================*/
/* Private definitions                                                        */
/*============================================================================*/

#ifndef PARAMS
#define PARAMS 	shuffle_n256_w2_params
#endif
/* Degree of the proof ring and the number of its elements per element of R_q. */
/* Number of linear equations per proof; SHUFFLE_NEQ=0 drops them (debug). */
#ifndef SHUFFLE_NEQ
#define SHUFFLE_NEQ 	(KISO * SHUFFLE_W)
#endif
/* R_q elements of the encryption randomness e = (u, e1, e2). */
#define NRAND 	(2 * BGV_K + 1)
/* Proof-ring elements per message in s1: g~_i (KISO) and e_i (NRAND KISO). */
#define S1_MSG 	((1 + NRAND) * KISO)

/* Stage timings (cycles), with -DSHUFFLE_TIMING; see shuffle_timing_print. */
#ifdef SHUFFLE_TIMING
#include <stdio.h>
#include "cpucycles.h"
enum { T_REENC, T_COMMIT_A, T_CHAL, T_MHAT, T_D, T_COMMIT_B, T_V, T_STMT,
	T_LNP_PROVE, T_V_CHAL, T_V_STMT, T_LNP_VERIFY, T_N };
static const char *t_name[T_N] = { "re-encrypt + permute", "commit t_A",
	"challenges + M_i units", "M^_i", "D_i", "commit t_B",
	"beta + v_j (inversions)", "statement build (prove)", "lnp_tbox_prove",
	"challenges (verify)", "statement build (verify)", "lnp_tbox_verify" };
static long long t_acc[T_N];
#define T_START() long long _t0 = cpucycles()
#define T_LAP(k) do { long long _t1 = cpucycles(); t_acc[k] += _t1 - _t0; _t0 = _t1; } while (0)
void shuffle_timing_print(void) {
	for (int k = 0; k < T_N; k++) {
		printf("  %-28s %8.3f Gcycles\n", t_name[k], t_acc[k] / 1e9);
		t_acc[k] = 0;
	}
}
#else
#define T_START() do { } while (0)
#define T_LAP(k) do { } while (0)
void shuffle_timing_print(void) { }
#endif

/* Proof-ring elements per batch in each part of the commitment and the LNP
 * proof. */
#define N_TA 	(PARAMS->tbox->kmsis)
#define N_TB 	(PARAMS->tbox->l + PARAMS->tbox->lext)
#define N_H 	(PARAMS->quad_eval->lambda / 2)
#define N_Z1 	(PARAMS->tbox->m1)
#define N_Z21 	(PARAMS->tbox->m2 - PARAMS->tbox->kmsis)
#define N_Z34 	(256 / DEG)

/* The commitments and proofs of all batches are kept as plain coefficient
 * vectors (DEG int64 per proof-ring element) rather than as LaZer
 * polynomials, which take about four times the space, and each batch is
 * turned into LaZer polynomials only while it is proven or verified. */
struct shuffle_proof_s {
	int tau, nb;
	/* Per batch b, the elements of part X start at X + b N_X DEG. */
	int64_t *tA1, *tB, *h, *z1, *z21, *hint, *z3, *z4, *c;
	/* Streamed (shuffle_proof_new_stream): the responses h .. c of one batch
	 * at a time, written to or read from rf by the prover and verifier. */
	FILE *rf;
	/* v_0 .. v_tau; v_1 .. v_(tau-1) are published, the ends are +-beta. */
	nmod_poly_t *v;
};

/* Part x of batch b, of n elements per batch. */
static int64_t *blk(int64_t *x, int b, unsigned n) {
	return x + (size_t) b * n * DEG;
}

static void pack(int64_t *dst, polyvec_t v, unsigned n) {
	for (unsigned e = 0; e < n; e++) {
		poly_get_coeffvec_i64(dst + (size_t) e * DEG, polyvec_get_elem(v, e));
	}
}

static void unpack(polyvec_t v, const int64_t *src, unsigned n) {
	for (unsigned e = 0; e < n; e++) {
		poly_set_coeffvec_i64(polyvec_get_elem(v, e), src + (size_t) e * DEG);
	}
}

/* One batch as LaZer polynomials: the witness, the commitment and the LNP
 * proof, allocated for the time it is worked on. */
typedef struct {
	polyvec_t s1, s2, m, tA1, tA2, tB, h, z1, z21, hint, z3, z4;
	poly_t c;
} lnp_batch_t;

/* Public parameters of the commitment, from a fixed seed. */
static polymat_t A1, A2prime, Bprime;

static polyring_srcptr ring_p(void) {
	return PARAMS->tbox->ring;
}

static void batch_alloc(lnp_batch_t *lb) {
	const abdlop_params_struct *tbox = PARAMS->tbox;
	polyring_srcptr Rq = ring_p();

	polyvec_alloc(lb->s1, Rq, tbox->m1);
	polyvec_alloc(lb->s2, Rq, tbox->m2);
	polyvec_alloc(lb->m, Rq, N_TB);
	polyvec_alloc(lb->tA1, Rq, N_TA);
	polyvec_alloc(lb->tA2, Rq, N_TA);
	polyvec_alloc(lb->tB, Rq, N_TB);
	polyvec_alloc(lb->h, Rq, N_H);
	polyvec_alloc(lb->z1, Rq, N_Z1);
	polyvec_alloc(lb->z21, Rq, N_Z21);
	polyvec_alloc(lb->hint, Rq, N_TA);
	polyvec_alloc(lb->z3, Rq, N_Z34);
	polyvec_alloc(lb->z4, Rq, N_Z34);
	poly_alloc(lb->c, Rq);
}

static void batch_free(lnp_batch_t *lb) {
	polyvec_free(lb->s1);
	polyvec_free(lb->s2);
	polyvec_free(lb->m);
	polyvec_free(lb->tA1);
	polyvec_free(lb->tA2);
	polyvec_free(lb->tB);
	polyvec_free(lb->h);
	polyvec_free(lb->z1);
	polyvec_free(lb->z21);
	polyvec_free(lb->hint);
	polyvec_free(lb->z3);
	polyvec_free(lb->z4);
	poly_free(lb->c);
}

/* Batch b of a proof into LaZer polynomials (for verification), and the
 * LNP proof of batch b, with its final t_B, out of them (after proving). */
static void batch_get(lnp_batch_t *lb, const shuffle_proof_t *pf, int b) {
	const int r = pf->rf ? 0 : b;	/* the responses' block */
	unpack(lb->tA1, blk(pf->tA1, b, N_TA), N_TA);
	unpack(lb->tB, blk(pf->tB, b, N_TB), N_TB);
	unpack(lb->h, blk(pf->h, r, N_H), N_H);
	unpack(lb->z1, blk(pf->z1, r, N_Z1), N_Z1);
	unpack(lb->z21, blk(pf->z21, r, N_Z21), N_Z21);
	unpack(lb->hint, blk(pf->hint, r, N_TA), N_TA);
	unpack(lb->z3, blk(pf->z3, r, N_Z34), N_Z34);
	unpack(lb->z4, blk(pf->z4, r, N_Z34), N_Z34);
	poly_set_coeffvec_i64(lb->c, blk(pf->c, r, 1));
}

static void batch_put(shuffle_proof_t *pf, int b, lnp_batch_t *lb) {
	const int r = pf->rf ? 0 : b;
	pack(blk(pf->tB, b, N_TB), lb->tB, N_TB);
	pack(blk(pf->h, r, N_H), lb->h, N_H);
	pack(blk(pf->z1, r, N_Z1), lb->z1, N_Z1);
	pack(blk(pf->z21, r, N_Z21), lb->z21, N_Z21);
	pack(blk(pf->hint, r, N_TA), lb->hint, N_TA);
	pack(blk(pf->z3, r, N_Z34), lb->z3, N_Z34);
	pack(blk(pf->z4, r, N_Z34), lb->z4, N_Z34);
	poly_get_coeffvec_i64(blk(pf->c, r, 1), lb->c);
}

/*----------------------------------------------------------------------------*/
/* The shuffle algebra                                                        */
/*----------------------------------------------------------------------------*/

/* g(i): the binary polynomial whose coefficients are the bits of i >= 1. */
static void index_poly(nmod_poly_t g, int i) {
	nmod_poly_zero(g);
	for (int b = 0; i >> b; b++) {
		if ((i >> b) & 1) {
			nmod_poly_set_coeff_ui(g, b, 1);
		}
	}
}

/* The elements of e = (u, e1, e2), as an array. */
static nmod_poly_struct *rand_elem(const bgv_rand_t *e, int k) {
	if (k < BGV_K) {
		return (nmod_poly_struct *) e->u[k];
	}
	if (k < 2 * BGV_K) {
		return (nmod_poly_struct *) e->e1[k - BGV_K];
	}
	return (nmod_poly_struct *) e->e2;
}

/* The coefficients gamma_k with <h, Enc(pk, 0; e)> = sum_k gamma_k e_k:
 * gamma_(u_r) = sum_j h_j A[r][j] + h_3 b_r, gamma_(e1_j) = p h_j,
 * gamma_(e2) = p h_3. */
static void collapse_coeffs(nmod_poly_t gam[NRAND], nmod_poly_t h[BGV_K + 1],
		const bgv_pk_t *pk) {
	for (int r = 0; r < BGV_K; r++) {
		ring_mul(gam[r], h[BGV_K], pk->b[r]);
		for (int j = 0; j < BGV_K; j++) {
			ring_addmul(gam[r], h[j], pk->A[r][j]);
		}
	}
	for (int j = 0; j < BGV_K; j++) {
		nmod_poly_scalar_mul_nmod(gam[BGV_K + j], h[j], BGV_P);
	}
	nmod_poly_scalar_mul_nmod(gam[2 * BGV_K], h[BGV_K], BGV_P);
}

/* <h, c> for a ciphertext c in R_q^(K+1). */
static void collapse(nmod_poly_t out, nmod_poly_t h[BGV_K + 1],
		const bgv_ct_t *c) {
	ring_mul(out, h[BGV_K], c->c2);
	for (int j = 0; j < BGV_K; j++) {
		ring_addmul(out, h[j], c->c1[j]);
	}
}

/* The challenges (rho1, rho2, h) from the transcript hash H0, resampled with
 * a counter until every M_i is a unit; M_i are output. */
static void derive_challenges(nmod_poly_t rho1, nmod_poly_t rho2,
		nmod_poly_t h[BGV_K + 1], nmod_poly_t *M, const uint8_t H0[32],
		const bgv_ct_t *in, int tau) {
	nmod_poly_t g;
	ring_init(g);

	for (uint32_t ctr = 0;; ctr++) {
		SHA256Context sha;
		uint8_t seed[32], c4[4] = { (uint8_t) ctr, (uint8_t) (ctr >> 8),
			(uint8_t) (ctr >> 16), (uint8_t) (ctr >> 24) };
		prg_t prg;
		int ok = 1;

		SHA256Reset(&sha);
		SHA256Input(&sha, (const uint8_t *) "karuta/shuffle/rho", 18);
		SHA256Input(&sha, H0, 32);
		SHA256Input(&sha, c4, 4);
		SHA256Result(&sha, seed);
		prg_setseed(&prg, seed);
		ring_sample_uniform(rho1, &prg);
		ring_sample_uniform(rho2, &prg);
		for (int j = 0; j <= BGV_K; j++) {
			ring_sample_uniform(h[j], &prg);
		}
		for (int i = 0; i < tau && ok; i++) {
			collapse(M[i], h, &in[i]);
			index_poly(g, i + 1);
			ring_addmul(M[i], g, rho1);
			nmod_poly_sub(M[i], M[i], rho2);
			ok = ring_is_unit(M[i]);
		}
		if (ok) {
			break;
		}
	}
	ring_clear(g);
}

/* beta from H1. */
static void derive_beta(nmod_poly_t beta, const uint8_t H1[32]) {
	SHA256Context sha;
	uint8_t seed[32];
	prg_t prg;

	SHA256Reset(&sha);
	SHA256Input(&sha, (const uint8_t *) "karuta/shuffle/beta", 19);
	SHA256Input(&sha, H1, 32);
	SHA256Result(&sha, seed);
	prg_setseed(&prg, seed);
	ring_sample_uniform(beta, &prg);
}

/*----------------------------------------------------------------------------*/
/* The LNP statement of one batch                                             */
/*----------------------------------------------------------------------------*/

typedef struct {
	spolymat_ptr R2[KISO * SHUFFLE_W];
	spolyvec_t r1v[KISO * SHUFFLE_W];
	spolyvec_ptr r1[KISO * SHUFFLE_W];
	poly_t r0v[KISO * SHUFFLE_W];
	poly_ptr r0[KISO * SHUFFLE_W];
	polymat_t Ps;
	polymat_t Esv[SHUFFLE_W];
	polymat_ptr Es[SHUFFLE_W], Em[SHUFFLE_W];
	/* No affine shift on the norm-bounded parts. An array of NULLs, not NULL:
	 * LaZer's verifier indexes it unconditionally. */
	polyvec_ptr v[SHUFFLE_W];
	/* Optional approximate infinity-norm proof (only if the parameters ask
	 * for one, nprime > 0): it covers the first nprime g~ components, which
	 * are binary, so any bound >= 1 holds. */
	polymat_t Dsv;
	polymat_ptr Ds;
} batch_stmt_t;

static void stmt_init(batch_stmt_t *st) {
	polyring_srcptr Rq = ring_p();
	const abdlop_params_struct *tbox = PARAMS->tbox;
	const abdlop_params_struct *quad = PARAMS->quad_eval->quad_many;
	const unsigned m1 = tbox->m1 - PARAMS->Z;
	const unsigned n = 2 * (tbox->m1 + quad->l);

	for (int e = 0; e < KISO * SHUFFLE_W; e++) {
		st->R2[e] = NULL;
		spolyvec_alloc(st->r1v[e], Rq, n, n);
		st->r1[e] = st->r1v[e];
		poly_alloc(st->r0v[e], Rq);
		st->r0[e] = st->r0v[e];
	}
	/* bin(g~_i): rows select the g~ components of s1. */
	polymat_alloc(st->Ps, Rq, PARAMS->nbin, m1);
	polymat_set_zero(st->Ps);
	for (int w = 0; w < SHUFFLE_W; w++) {
		for (int j = 0; j < KISO; j++) {
			poly_set_one(polymat_get_elem(st->Ps, w * KISO + j, w * S1_MSG + j));
		}
	}
	/* ||e_i|| <= B_e: rows select the e components of message w. */
	for (int w = 0; w < SHUFFLE_W; w++) {
		polymat_alloc(st->Esv[w], Rq, PARAMS->n[w], m1);
		polymat_set_zero(st->Esv[w]);
		for (unsigned r = 0; r < PARAMS->n[w]; r++) {
			poly_set_one(polymat_get_elem(st->Esv[w], r, w * S1_MSG + KISO + r));
		}
		st->Es[w] = st->Esv[w];
		st->Em[w] = NULL;
		st->v[w] = NULL;
	}
	st->Ds = NULL;
	if (PARAMS->nprime > 0) {
		polymat_alloc(st->Dsv, Rq, PARAMS->nprime, m1);
		polymat_set_zero(st->Dsv);
		for (unsigned r = 0; r < PARAMS->nprime; r++) {
			poly_set_one(polymat_get_elem(st->Dsv, r, r));
		}
		st->Ds = st->Dsv;
	}
}

static void stmt_clear(batch_stmt_t *st) {
	for (int e = 0; e < KISO * SHUFFLE_W; e++) {
		spolyvec_free(st->r1v[e]);
		poly_free(st->r0v[e]);
	}
	polymat_free(st->Ps);
	for (int w = 0; w < SHUFFLE_W; w++) {
		polymat_free(st->Esv[w]);
	}
	if (st->Ds != NULL) {
		polymat_free(st->Dsv);
	}
}

/* Build the linear equations (1_i) of the batch b:
 *   D_i + sum_k v_(i-1) gamma_k e_(i,k) - v_(i-1) rho1 g~_i
 *       - [v_(i-1) (<h, c^_i> - rho2) + v_i M_i] = 0,
 * as KISO equations over R_q' each. Witness slots (proof-ring elements):
 * s1 slot w S1_MSG for g~, + KISO + KISO k for e_k; m slot w KISO for D. */
static void stmt_build(batch_stmt_t *st, int b, nmod_poly_t *v, nmod_poly_t *M,
		nmod_poly_t gam[NRAND], const nmod_poly_t rho1, const nmod_poly_t rho2,
		nmod_poly_t h[BGV_K + 1], const bgv_ct_t *out) {
	const abdlop_params_struct *tbox = PARAMS->tbox;
	const unsigned m1 = tbox->m1 - PARAMS->Z;
	const unsigned Z = PARAMS->Z;
	/* Dense coefficient slots per equation: g~ (KISO), e (NRAND KISO), D
	 * (KISO). */
	const int nslots = S1_MSG + KISO;
	int64_t (*acc)[DEG] = calloc((size_t) KISO * nslots, sizeof(*acc));
	nmod_poly_t a, rhs, t;
	int64_t comp[DEG];

	ring_init(a);
	ring_init(rhs);
	ring_init(t);
	for (int w = 0; w < SHUFFLE_W; w++) {
		int i = b * SHUFFLE_W + w + 1;	/* 1-based message index */
		dense_t dn = { acc, nslots };

		memset(acc, 0, (size_t) KISO * nslots * sizeof(*acc));
		/* g~_i: -v_(i-1) rho1 */
		ring_mul(a, v[i - 1], rho1);
		nmod_poly_neg(a, a);
		add_block(&dn, 0, a);
		/* e_(i,k): v_(i-1) gamma_k */
		for (int k = 0; k < NRAND; k++) {
			ring_mul(a, v[i - 1], gam[k]);
			add_block(&dn, KISO + KISO * k, a);
		}
		/* D_i: 1 */
		nmod_poly_one(a);
		add_block(&dn, S1_MSG, a);
		/* rhs = v_(i-1) (<h, c^_i> - rho2) + v_i M_i */
		collapse(t, h, &out[i - 1]);
		nmod_poly_sub(t, t, rho2);
		ring_mul(rhs, v[i - 1], t);
		ring_addmul(rhs, v[i], M[i - 1]);

		for (int tt = 0; tt < KISO; tt++) {
			int e = w * KISO + tt;
			spolyvec_ptr r1 = st->r1[e];

			spolyvec_set_empty(r1);
			for (int s = 0; s < nslots; s++) {
				unsigned pos;
				if (s < S1_MSG) {
					pos = 2 * (w * S1_MSG + s);
				} else {
					/* m positions follow s1 and its Z slack elements */
					pos = 2 * (m1 + w * KISO + (s - S1_MSG)) + 2 * Z;
				}
				poly_set_coeffvec_i64(spolyvec_insert_elem(r1, pos),
						acc[tt * nslots + s]);
			}
			r1->sorted = 1;
			comp_get(comp, rhs, tt);
			for (int c = 0; c < DEG; c++) {
				comp[c] = -comp[c];
			}
			poly_set_coeffvec_i64(st->r0[e], comp);
		}
	}
	ring_clear(a);
	ring_clear(rhs);
	ring_clear(t);
	free(acc);
}

/*============================================================================*/
/* Public definitions                                                         */
/*============================================================================*/

/* The election's ABDLOP commitment key, at the shuffle's dimensions; the
 * ballot proof runs under it too (ballot_setup). Made once. */
static int ready;

void shuffle_setup(void) {
	const abdlop_params_struct *tbox = PARAMS->tbox;
	polyring_srcptr Rq = ring_p();
	uint8_t ppseed[32];
	SHA256Context sha;

	if (ready) {
		return;
	}
	lazer_init();
	SHA256Reset(&sha);
	SHA256Input(&sha, (const uint8_t *) "karuta/shuffle/pp", 17);
	SHA256Result(&sha, ppseed);
	polymat_alloc(A1, Rq, tbox->kmsis, tbox->m1);
	polymat_alloc(A2prime, Rq, tbox->kmsis, tbox->m2 - tbox->kmsis);
	polymat_alloc(Bprime, Rq, tbox->l + tbox->lext, tbox->m2 - tbox->kmsis);
	abdlop_keygen(A1, A2prime, Bprime, ppseed, tbox);
	ready = 1;
}

void shuffle_key(void **a1, void **a2prime, void **bprime, unsigned *l) {
	*a1 = A1;
	*a2prime = A2prime;
	*bprime = Bprime;
	*l = PARAMS->tbox->l;
}

void shuffle_run_big_stack(void *(*f)(void *), void *arg) {
	pthread_attr_t at;
	pthread_t th;

	pthread_attr_init(&at);
	pthread_attr_setstacksize(&at, (size_t) 1 << 30);
	if (pthread_create(&th, &at, f, arg) != 0) {
		f(arg);
	} else {
		pthread_join(th, NULL);
	}
	pthread_attr_destroy(&at);
}

static shuffle_proof_t *proof_new(int tau, FILE *rf) {
	shuffle_proof_t *pf = calloc(1, sizeof(*pf));
	const size_t nb = (size_t) (tau / SHUFFLE_W), e = sizeof(int64_t) * DEG;
	const size_t nr = rf ? 1 : nb;	/* batches of responses held */

	pf->tau = tau;
	pf->nb = (int) nb;
	pf->rf = rf;
	pf->tA1 = calloc(nb * N_TA, e);
	pf->tB = calloc(nb * N_TB, e);
	pf->h = calloc(nr * N_H, e);
	pf->z1 = calloc(nr * N_Z1, e);
	pf->z21 = calloc(nr * N_Z21, e);
	pf->hint = calloc(nr * N_TA, e);
	pf->z3 = calloc(nr * N_Z34, e);
	pf->z4 = calloc(nr * N_Z34, e);
	pf->c = calloc(nr, e);
	pf->v = malloc((tau + 1) * sizeof(nmod_poly_t));
	for (int j = 0; j <= tau; j++) {
		ring_init(pf->v[j]);
	}
	return pf;
}

shuffle_proof_t *shuffle_proof_new(int tau) {
	return proof_new(tau, NULL);
}

shuffle_proof_t *shuffle_proof_new_stream(int tau, FILE *f) {
	return proof_new(tau, f);
}

void shuffle_proof_free(shuffle_proof_t *pf) {
	free(pf->tA1);
	free(pf->tB);
	free(pf->h);
	free(pf->z1);
	free(pf->z21);
	free(pf->hint);
	free(pf->z3);
	free(pf->z4);
	free(pf->c);
	for (int j = 0; j <= pf->tau; j++) {
		ring_clear(pf->v[j]);
	}
	free(pf->v);
	free(pf);
}

/* The proof as words: t_A1 and the first l rows of t_B (those holding D) of
 * every batch, then v_1 .. v_(tau-1) (N coefficients each, in [0, q)), then
 * per batch the rest of t_B (the rows LaZer's prover adds) and its
 * responses h, z_1, z_21, hint, z_3, z_4 and c; LNP elements as DEG
 * coefficients each, centred mod q, each part Rice-coded (put_centred). The
 * file's word count is a bound on its size. What the challenges hash comes first,
 * so that the rest can be written and read one batch at a time. */
#define N_TBL 	(PARAMS->tbox->l)
#define N_LNP 	(2 * N_TA + N_TB + N_H + N_Z1 + N_Z21 + 2 * N_Z34 + 1)

/* Batch b's part after the v_j: the rest of its t_B, then its responses,
 * held at block r. */
#define N_RESP 	8
static void resp_parts(const shuffle_proof_t *pf, int b, int r,
		int64_t *p[N_RESP], unsigned n[N_RESP]) {
	const unsigned m[N_RESP] = { N_TB - N_TBL, N_H, N_Z1, N_Z21, N_TA, N_Z34,
		N_Z34, 1 };
	p[0] = blk(pf->tB, b, N_TB) + (size_t) N_TBL * DEG;
	p[1] = blk(pf->h, r, N_H); p[2] = blk(pf->z1, r, N_Z1);
	p[3] = blk(pf->z21, r, N_Z21); p[4] = blk(pf->hint, r, N_TA);
	p[5] = blk(pf->z3, r, N_Z34); p[6] = blk(pf->z4, r, N_Z34);
	p[7] = blk(pf->c, r, 1);
	memcpy(n, m, sizeof(m));
}

uint64_t shuffle_proof_words(int tau) {
	return (uint64_t) (tau / SHUFFLE_W) * N_LNP * DEG + (uint64_t) (tau - 1) * RING_N;
}

/* len coefficients of p, centred mod q and Rice-coded (io_put_ints): the
 * short parts take about log2 of their size, the uniform ones about
 * log2 q + 2 bits */
static int put_centred(FILE *f, const int64_t *p, size_t len) {
	const int64_t h = (int64_t) (RING_Q / 2);
	int64_t *buf = malloc(len * sizeof(int64_t));
	int ok = buf != NULL;

	for (size_t i = 0; i < len && ok; i++) {
		int64_t x = p[i] % (int64_t) RING_Q;
		x += x > h ? -(int64_t) RING_Q : x < -h ? (int64_t) RING_Q : 0;
		buf[i] = x;
	}
	ok = ok && io_put_ints(f, buf, len);
	free(buf);
	return ok;
}

/* len coefficients into p, each centred mod q */
static int get_centred(FILE *f, int64_t *p, size_t len) {
	const int64_t h = (int64_t) (RING_Q / 2);
	int ok = io_get_ints(f, p, len);

	for (size_t i = 0; i < len && ok; i++) {
		ok = p[i] >= -h && p[i] <= h;
	}
	return ok;
}

static int put_resp(FILE *f, const shuffle_proof_t *pf, int b, int r) {
	int64_t *p[N_RESP];
	unsigned n[N_RESP];
	int ok = 1;

	resp_parts(pf, b, r, p, n);
	for (int k = 0; k < N_RESP && ok; k++) {
		ok = put_centred(f, p[k], (size_t) n[k] * DEG);
	}
	return ok;
}

static int get_resp(FILE *f, shuffle_proof_t *pf, int b, int r) {
	int64_t *p[N_RESP];
	unsigned n[N_RESP];
	int ok = 1;

	resp_parts(pf, b, r, p, n);
	for (int k = 0; k < N_RESP && ok; k++) {
		ok = get_centred(f, p[k], (size_t) n[k] * DEG);
	}
	return ok;
}

/* The commitments, as hashed, and the v_j. */
static int put_head(FILE *f, const shuffle_proof_t *pf) {
	uint64_t buf[RING_N];
	int ok = put_centred(f, pf->tA1, (size_t) pf->nb * N_TA * DEG);

	for (int b = 0; b < pf->nb && ok; b++) {
		ok = put_centred(f, blk(pf->tB, b, N_TB), (size_t) N_TBL * DEG);
	}
	for (int j = 1; j < pf->tau && ok; j++) {
		for (slong i = 0; i < RING_N; i++) {
			buf[i] = nmod_poly_get_coeff_ui(pf->v[j], i);
		}
		ok = io_put_modq(f, buf, RING_N);
	}
	return ok;
}

static int get_head(FILE *f, shuffle_proof_t *pf) {
	uint64_t buf[RING_N];
	int ok = get_centred(f, pf->tA1, (size_t) pf->nb * N_TA * DEG);

	for (int b = 0; b < pf->nb && ok; b++) {
		ok = get_centred(f, blk(pf->tB, b, N_TB), (size_t) N_TBL * DEG);
	}
	for (int j = 1; j < pf->tau && ok; j++) {
		ok = io_get_modq(f, buf, RING_N);
		nmod_poly_zero(pf->v[j]);
		for (slong i = 0; i < RING_N && ok; i++) {
			nmod_poly_set_coeff_ui(pf->v[j], i, buf[i]);
		}
	}
	return ok;
}

int shuffle_proof_write(FILE *f, const shuffle_proof_t *pf) {
	int ok = !pf->rf && put_head(f, pf);

	for (int b = 0; b < pf->nb && ok; b++) {
		ok = put_resp(f, pf, b, b);
	}
	return ok;
}

int shuffle_proof_read(FILE *f, shuffle_proof_t *pf) {
	int ok = get_head(f, pf);

	/* streamed: the verifier reads the responses batch by batch */
	for (int b = 0; b < pf->nb && ok && !pf->rf; b++) {
		ok = get_resp(f, pf, b, b);
	}
	return ok;
}

/* The transcript hashes. H0 binds pk, the inputs, the outputs and every t_A1;
 * H1 adds every t_B (its first l rows, the ones holding D); H2 adds v. */
static void hash_H0(uint8_t H0[32], const bgv_pk_t *pk, const bgv_ct_t *in,
		const bgv_ct_t *out, int tau, const shuffle_proof_t *pf) {
	SHA256Context sha;

	SHA256Reset(&sha);
	SHA256Input(&sha, (const uint8_t *) "karuta/shuffle/H0", 17);
	hash_pk(&sha, pk);
	for (int i = 0; i < tau; i++) {
		hash_ct(&sha, &in[i]);
	}
	for (int i = 0; i < tau; i++) {
		hash_ct(&sha, &out[i]);
	}
	for (int b = 0; b < pf->nb; b++) {
		hash_coeffs(&sha, blk(pf->tA1, b, N_TA), N_TA);
	}
	SHA256Result(&sha, H0);
}

static void hash_H1(uint8_t H1[32], const uint8_t H0[32],
		const shuffle_proof_t *pf) {
	SHA256Context sha;

	SHA256Reset(&sha);
	SHA256Input(&sha, (const uint8_t *) "karuta/shuffle/H1", 17);
	SHA256Input(&sha, H0, 32);
	for (int b = 0; b < pf->nb; b++) {
		hash_coeffs(&sha, blk(pf->tB, b, N_TB), PARAMS->tbox->l);
	}
	SHA256Result(&sha, H1);
}

/* H2 binds H1 and v_1 .. v_(tau-1), once; each batch's seed is H(H2, b),
 * so the transcript is hashed in linear time. */
static void hash_H2(uint8_t H2[32], const uint8_t H1[32],
		const shuffle_proof_t *pf) {
	SHA256Context sha;

	SHA256Reset(&sha);
	SHA256Input(&sha, (const uint8_t *) "karuta/shuffle/H2", 17);
	SHA256Input(&sha, H1, 32);
	for (int j = 1; j < pf->tau; j++) {
		hash_nmod(&sha, pf->v[j]);
	}
	SHA256Result(&sha, H2);
}

static void hash_batch(uint8_t Hb[32], const uint8_t H2[32], int b) {
	SHA256Context sha;
	uint8_t bb[4] = { (uint8_t) b, (uint8_t) (b >> 8), (uint8_t) (b >> 16),
		(uint8_t) (b >> 24) };

	SHA256Reset(&sha);
	SHA256Input(&sha, (const uint8_t *) "karuta/shuffle/Hb", 17);
	SHA256Input(&sha, H2, 32);
	SHA256Input(&sha, bb, 4);
	SHA256Result(&sha, Hb);
}

/* Shared state of the challenges, for prover and verifier. */
typedef struct {
	nmod_poly_t rho1, rho2, beta;
	nmod_poly_t h[BGV_K + 1];
	nmod_poly_t gam[NRAND];
	nmod_poly_t *M;
} chal_t;

static void chal_init(chal_t *ch, int tau) {
	ring_init(ch->rho1);
	ring_init(ch->rho2);
	ring_init(ch->beta);
	for (int j = 0; j <= BGV_K; j++) {
		ring_init(ch->h[j]);
	}
	for (int k = 0; k < NRAND; k++) {
		ring_init(ch->gam[k]);
	}
	ch->M = malloc(tau * sizeof(nmod_poly_t));
	for (int i = 0; i < tau; i++) {
		ring_init(ch->M[i]);
	}
}

static void chal_clear(chal_t *ch, int tau) {
	ring_clear(ch->rho1);
	ring_clear(ch->rho2);
	ring_clear(ch->beta);
	for (int j = 0; j <= BGV_K; j++) {
		ring_clear(ch->h[j]);
	}
	for (int k = 0; k < NRAND; k++) {
		ring_clear(ch->gam[k]);
	}
	for (int i = 0; i < tau; i++) {
		ring_clear(ch->M[i]);
	}
	free(ch->M);
}

/* The witness of batch b, rebuilt each time it is needed rather than kept for
 * every batch: s1 = (g~_i || e_i) for its messages and the slack, s2 from its
 * seed, and m = (D_i) of the batch, or 0 if D is NULL. */
/* The re-encryption randomness e_i, from its seed: the prover keeps 32
 * bytes per ciphertext instead of e_i itself, which is (2k + 1) elements of
 * R_q, and regenerates it where needed. */
static void rand_from_seed(bgv_rand_t *e, const uint8_t seed[32]) {
	prg_t prg;
	prg_setseed(&prg, seed);
	bgv_rand_sample(e, &prg);
	explicit_bzero(&prg, sizeof(prg));
}

static void batch_witness(lnp_batch_t *lb, int b, const int *perm,
		const uint8_t (*eseed)[32], const uint8_t seed[32], nmod_poly_t *D) {
	const abdlop_params_struct *tbox = PARAMS->tbox;
	polyring_srcptr Rq = ring_p();
	const unsigned m1 = tbox->m1 - PARAMS->Z;
	INT_T(lo, Rq->q->nlimbs);
	INT_T(hi, Rq->q->nlimbs);
	nmod_poly_t g;

	bgv_rand_t e;

	ring_init(g);
	bgv_rand_init(&e);
	polyvec_set_zero(lb->s1);
	polyvec_set_zero(lb->m);
	for (int w = 0; w < SHUFFLE_W; w++) {
		int i = b * SHUFFLE_W + w;
		index_poly(g, perm[i] + 1);
		to_comps(lb->s1, w * S1_MSG, g);
		rand_from_seed(&e, eseed[i]);
		for (int k = 0; k < NRAND; k++) {
			to_comps(lb->s1, w * S1_MSG + KISO + KISO * k, rand_elem(&e, k));
		}
		if (D != NULL) {
			to_comps(lb->m, w * KISO, D[i]);
		}
	}
	bgv_rand_clear(&e);
	/* slack: the binary expansion of B_e^2 - ||e_i||^2 */
	for (unsigned z = 0; z < PARAMS->Z; z++) {
		INT_T(l2sqr, 2 * Rq->q->nlimbs);
		INT_T(slack, 2 * Rq->q->nlimbs);
		polyvec_t ez;
		polyvec_get_subvec(ez, lb->s1, z * S1_MSG + KISO, PARAMS->n[z], 1);
		polyvec_l2sqr(l2sqr, ez);
		int_set(slack, PARAMS->l2Bsqr[z]);
		int_sub(slack, slack, l2sqr);
		int_binexp(polyvec_get_elem(lb->s1, m1 + z), NULL, slack);
	}
	int_set_i64(lo, -tbox->nu);
	int_set_i64(hi, tbox->nu);
	polyvec_urandom_bnd(lb->s2, lo, hi, seed, 0);
	ring_clear(g);
}

/* KARUTA_DEBUG_HASH=1 (diagnostics): fingerprints of the challenges and of
 * what they hash, so that a prover's and a verifier's can be compared */
static void debug_hashes(const char *who, const uint8_t H0[32], const uint8_t H1[32],
		const uint8_t H2[32], const bgv_ct_t *in, const bgv_ct_t *out, int tau,
		const shuffle_proof_t *pf) {
	if (!getenv("KARUTA_DEBUG_HASH")) return;
	SHA256Context a, b, c, d, e;
	uint8_t ha[32], hb[32], hc[32], hd[32], he[32];
	SHA256Reset(&a); SHA256Reset(&b); SHA256Reset(&c); SHA256Reset(&d); SHA256Reset(&e);
	for (int i = 0; i < pf->nb; i++) {
		hash_coeffs(&a, blk(pf->tA1, i, N_TA), N_TA);
		hash_coeffs(&b, blk(pf->tB, i, N_TB), PARAMS->tbox->l);
	}
	for (int j = 1; j < tau; j++) hash_nmod(&c, pf->v[j]);
	for (int i = 0; i < tau; i++) { hash_ct(&d, &in[i]); hash_ct(&e, &out[i]); }
	SHA256Result(&a, ha); SHA256Result(&b, hb); SHA256Result(&c, hc);
	SHA256Result(&d, hd); SHA256Result(&e, he);
	const uint8_t *hs[8] = { H0, H1, H2, ha, hb, hc, hd, he };
	const char *nm[8] = { "H0", "H1", "H2", "tA1", "tB", "v", "in", "out" };
	fprintf(stderr, "hashes (%s):", who);
	for (int k = 0; k < 8; k++) {
		fprintf(stderr, " %s=", nm[k]);
		for (int j = 0; j < 6; j++) fprintf(stderr, "%02x", hs[k][j]);
	}
	fprintf(stderr, "\n");
}

/* KARUTA_PROGRESS=1: a line on stderr per 1% of each pass over the
 * batches, for following long runs. */
static void progress(const char *pass, int b, int nb) {
	static int on = -1;
	if (on < 0) on = getenv("KARUTA_PROGRESS") && strcmp(getenv("KARUTA_PROGRESS"), "1") == 0;
	const int step = nb >= 100 ? nb / 100 : 1;
	if (on && ((b + 1) % step == 0 || b + 1 == nb)) {
		char ts[32];
		const time_t now = time(NULL);
		strftime(ts, sizeof(ts), "%F %T", localtime(&now));
		fprintf(stderr, "shuffle: %s, batch %d/%d (%s)\n", pass, b + 1, nb, ts);
	}
}

int shuffle_prove(bgv_ct_t *out, shuffle_proof_t *pf, const bgv_ct_t *in,
		int tau, const bgv_pk_t *pk) {
	const abdlop_params_struct *tbox = PARAMS->tbox;
	const int nb = tau / SHUFFLE_W;
	int *perm = malloc(tau * sizeof(int));
	/* e_i is kept as its seed (rand_from_seed) */
	uint8_t (*eseed)[32] = malloc(tau * sizeof(*eseed));
	bgv_rand_t e;
	int ok = 1;
	/* per batch: the seed of s2, and t_A2 between commitment and proof */
	uint8_t (*s2seed)[32] = malloc(nb * sizeof(*s2seed));
	int64_t *tA2 = malloc((size_t) nb * N_TA * DEG * sizeof(int64_t));
	lnp_batch_t lb;
	nmod_poly_t *Mhat = malloc(tau * sizeof(nmod_poly_t));
	nmod_poly_t *theta = malloc((tau + 1) * sizeof(nmod_poly_t));
	nmod_poly_t *D = malloc(tau * sizeof(nmod_poly_t));
	nmod_poly_t g, t, prod, inv;
	uint8_t H0[32], H1[32], H2[32], seed[32];
	chal_t ch;

	ring_init(g);
	ring_init(t);
	ring_init(prod);
	ring_init(inv);
	chal_init(&ch, tau);

	T_START();
	/* A uniform permutation (Fisher-Yates); output i takes input perm[i]. */
	for (int i = 0; i < tau; i++) {
		perm[i] = i;
	}
	for (int i = tau - 1; i > 0; i--) {
		uint32_t r;
		int j;
		do {
			randombytes((unsigned char *) &r, sizeof(r));
			j = (int) (r % (uint32_t) (i + 1));
		} while (r >= UINT32_MAX - (UINT32_MAX % (uint32_t) (i + 1)));
		int x = perm[i]; perm[i] = perm[j]; perm[j] = x;
	}
	/* Re-encrypt and permute. */
	bgv_rand_init(&e);
	for (int i = 0; i < tau; i++) {
		randombytes(eseed[i], sizeof(eseed[i]));
		rand_from_seed(&e, eseed[i]);
		bgv_reencrypt(&out[i], &in[perm[i]], pk, &e);
	}

	T_LAP(T_REENC);
	/* Commit to s1 = (g~_i || e_i) per batch: t_A now, with m = 0. */
	for (int b = 0; b < nb; b++) {
		batch_alloc(&lb);
		randombytes(s2seed[b], sizeof(s2seed[b]));
		batch_witness(&lb, b, perm, (const uint8_t (*)[32]) eseed, s2seed[b], NULL);
		abdlop_commit(lb.tA1, lb.tA2, lb.tB, lb.s1, lb.m, lb.s2, A1,
				A2prime, Bprime, tbox);
		pack(blk(pf->tA1, b, N_TA), lb.tA1, N_TA);
		batch_free(&lb);
		progress("commit t_A", b, nb);
	}

	T_LAP(T_COMMIT_A);
	/* (rho1, rho2, h), and M_i, M^_i. */
	hash_H0(H0, pk, in, out, tau, pf);
	derive_challenges(ch.rho1, ch.rho2, ch.h, ch.M, H0, in, tau);
	collapse_coeffs(ch.gam, ch.h, pk);
	T_LAP(T_CHAL);
	for (int i = 0; i < tau; i++) {
		ring_init(Mhat[i]);
		/* M^_i = <h, c^_i - Enc(0; e_i)> + g~_i rho1 - rho2 = M_perm(i) */
		collapse(Mhat[i], ch.h, &out[i]);
		rand_from_seed(&e, eseed[i]);
		for (int k = 0; k < NRAND; k++) {
			ring_mul(t, ch.gam[k], rand_elem(&e, k));
			nmod_poly_sub(Mhat[i], Mhat[i], t);
		}
		index_poly(g, perm[i] + 1);
		ring_addmul(Mhat[i], g, ch.rho1);
		nmod_poly_sub(Mhat[i], Mhat[i], ch.rho2);
	}

	T_LAP(T_MHAT);
	/* theta_1..theta_(tau-1) and D_i = theta_(i-1) M^_i + theta_i M_i, with
	 * theta_0 = theta_tau = 0. */
	for (int j = 0; j <= tau; j++) {
		ring_init(theta[j]);
		if (j > 0 && j < tau) {
			ring_sample_uniform(theta[j], NULL);
		}
	}
	for (int i = 1; i <= tau; i++) {
		ring_init(D[i - 1]);
		ring_mul(D[i - 1], theta[i - 1], Mhat[i - 1]);
		ring_addmul(D[i - 1], theta[i], ch.M[i - 1]);
	}

	T_LAP(T_D);
	/* t_B: recommit with m = (D_i) of the batch; t_A is unchanged. */
	for (int b = 0; b < nb; b++) {
		batch_alloc(&lb);
		batch_witness(&lb, b, perm, (const uint8_t (*)[32]) eseed, s2seed[b], D);
		abdlop_commit(lb.tA1, lb.tA2, lb.tB, lb.s1, lb.m, lb.s2, A1,
				A2prime, Bprime, tbox);
		pack(blk(pf->tB, b, N_TB), lb.tB, N_TB);
		pack(blk(tA2, b, N_TA), lb.tA2, N_TA);
		batch_free(&lb);
		progress("commit t_B", b, nb);
	}

	T_LAP(T_COMMIT_B);
	/* beta, and v_j = (-1)^j beta prod_(i<=j) M^_i / M_i + theta_j. */
	hash_H1(H1, H0, pf);
	derive_beta(ch.beta, H1);
	nmod_poly_set(pf->v[0], ch.beta);
	nmod_poly_one(prod);
	for (int j = 1; j < tau; j++) {
		ring_inv(inv, ch.M[j - 1]);
		ring_mul(prod, prod, Mhat[j - 1]);
		ring_mul(prod, prod, inv);
		ring_mul(pf->v[j], ch.beta, prod);
		if (j & 1) {
			nmod_poly_neg(pf->v[j], pf->v[j]);
		}
		nmod_poly_add(pf->v[j], pf->v[j], theta[j]);
	}
	nmod_poly_set(pf->v[tau], ch.beta);
	if (tau & 1) {
		nmod_poly_neg(pf->v[tau], pf->v[tau]);
	}

	T_LAP(T_V);
	hash_H2(H2, H1, pf);
	debug_hashes("prover", H0, H1, H2, in, out, tau, pf);
	/* streamed: the commitments and the v_j are final, so they go out first */
	if (pf->rf) ok = put_head(pf->rf, pf);
	/* KARUTA_PROVE_HEAD_ONLY=1 (diagnostics): no LNP proofs, the proof file
	 * holds only its head (the outputs are still written) */
	const int nb_prove = getenv("KARUTA_PROVE_HEAD_ONLY") ? 0 : nb;
	/* One LNP proof per batch. */
	for (int b = 0; b < nb_prove && ok; b++) {
		batch_stmt_t st;
		uint8_t Hb[32];

		stmt_init(&st);
		stmt_build(&st, b, pf->v, ch.M, ch.gam, ch.rho1, ch.rho2, ch.h, out);
		batch_alloc(&lb);
		batch_witness(&lb, b, perm, (const uint8_t (*)[32]) eseed, s2seed[b], D);
		unpack(lb.tA2, blk(tA2, b, N_TA), N_TA);
		unpack(lb.tB, blk(pf->tB, b, N_TB), N_TB);
		T_LAP(T_STMT);
		hash_batch(Hb, H2, b);
		randombytes(seed, sizeof(seed));
		lnp_tbox_prove(Hb, lb.tB, lb.h, lb.c, lb.z1, lb.z21, lb.hint, lb.z3,
				lb.z4, lb.s1, lb.m, lb.s2, lb.tA2, A1, A2prime, Bprime,
				st.R2, st.r1, SHUFFLE_NEQ, NULL, NULL, NULL, 0, st.Es, st.Em,
				st.v, st.Ps, NULL, NULL, st.Ds, NULL, NULL, seed, PARAMS);
		T_LAP(T_LNP_PROVE);
		batch_put(pf, b, &lb);
		if (pf->rf) ok = put_resp(pf->rf, pf, b, 0);
		batch_free(&lb);
		stmt_clear(&st);
		progress("LNP proofs", b, nb);
	}

	bgv_rand_clear(&e);
	explicit_bzero(eseed, tau * sizeof(*eseed));
	for (int i = 0; i < tau; i++) {
		ring_clear(Mhat[i]);
		ring_clear(D[i]);
	}
	for (int j = 0; j <= tau; j++) {
		ring_clear(theta[j]);
	}
	ring_clear(g);
	ring_clear(t);
	ring_clear(prod);
	ring_clear(inv);
	chal_clear(&ch, tau);
	free(perm);
	free(eseed);
	free(s2seed);
	free(tA2);
	free(Mhat);
	free(theta);
	free(D);
	return ok;
}

int shuffle_verify(const bgv_ct_t *out, const shuffle_proof_t *pf,
		const bgv_ct_t *in, int tau, const bgv_pk_t *pk) {
	uint8_t H0[32], H1[32], H2[32];
	chal_t ch;
	/* the sizes are the verifier's: a proof with fewer batches would leave
	 * outputs unchecked, one with more would read past the statement */
	int ok = (pf->tau == tau && tau % SHUFFLE_W == 0 && pf->nb == tau / SHUFFLE_W);

	if (!ok) {
		return 0;
	}
	chal_init(&ch, tau);
	T_START();
	hash_H0(H0, pk, in, out, tau, pf);
	derive_challenges(ch.rho1, ch.rho2, ch.h, ch.M, H0, in, tau);
	collapse_coeffs(ch.gam, ch.h, pk);
	hash_H1(H1, H0, pf);
	derive_beta(ch.beta, H1);
	/* The chain's ends are fixed by beta, whatever the proof says. */
	nmod_poly_set(pf->v[0], ch.beta);
	nmod_poly_set(pf->v[tau], ch.beta);
	if (tau & 1) {
		nmod_poly_neg(pf->v[tau], pf->v[tau]);
	}
	hash_H2(H2, H1, pf);
	debug_hashes("verifier", H0, H1, H2, in, out, tau, pf);
	T_LAP(T_V_CHAL);
	/* diagnostics: KARUTA_VERIFY_SAMPLE=k checks the LNP proof of every k-th
	 * batch only (all are still read) and goes on after a rejection,
	 * reporting the rejected batches; the result is then not a verdict */
	const int sample = getenv("KARUTA_VERIFY_SAMPLE") ? atoi(getenv("KARUTA_VERIFY_SAMPLE")) : 0;
	int nrej = 0, nchk = 0, all_ok = 1;
	for (int b = 0; b < pf->nb && (ok || sample > 0); b++) {
		if (sample > 0) ok = 1;
		batch_stmt_t st;
		lnp_batch_t lb;
		uint8_t Hb[32];

		stmt_init(&st);
		stmt_build(&st, b, pf->v, ch.M, ch.gam, ch.rho1, ch.rho2, ch.h, out);
		/* streamed: this batch's responses, from the file */
		if (pf->rf && !get_resp(pf->rf, (shuffle_proof_t *) pf, b, 0)) {
			if (getenv("KARUTA_PROGRESS")) {
				fprintf(stderr, "shuffle: verify: the responses of batch %d/%d are malformed\n", b, pf->nb);
			}
			ok = 0;
			stmt_clear(&st);
			break;
		}
		if (sample > 0 && b % sample != 0) {
			stmt_clear(&st);
			continue;
		}
		batch_alloc(&lb);
		batch_get(&lb, pf, b);
		T_LAP(T_V_STMT);
		hash_batch(Hb, H2, b);
		ok = lnp_tbox_verify(Hb, lb.h, lb.c, lb.z1, lb.z21, lb.hint, lb.z3,
				lb.z4, lb.tA1, lb.tB, A1, A2prime, Bprime, st.R2, st.r1,
				st.r0, SHUFFLE_NEQ, NULL, NULL, NULL, 0, st.Es, st.Em, st.v,
				st.Ps, NULL, NULL, st.Ds, NULL, NULL, PARAMS);
		T_LAP(T_LNP_VERIFY);
		if (!ok && getenv("KARUTA_PROGRESS")) {
			fprintf(stderr, "shuffle: verify: the LNP proof of batch %d/%d is rejected\n", b, pf->nb);
		}
		nchk++;
		if (!ok) { nrej++; all_ok = 0; }
		progress("verify", b, pf->nb);
		batch_free(&lb);
		stmt_clear(&st);
	}
	chal_clear(&ch, tau);
	if (sample > 0) {
		fprintf(stderr, "shuffle: verify (sampled every %d): %d of %d LNP proofs rejected\n", sample, nrej, nchk);
		return all_ok && ok;
	}
	return ok;
}

void shuffle_proof_tamper_v(shuffle_proof_t *pf, int j) {
	ring_sample_uniform(pf->v[j], NULL);
}

void shuffle_proof_tamper_z1(shuffle_proof_t *pf, int b) {
	blk(pf->z1, b, N_Z1)[0] += 1;
}

void shuffle_proof_tamper_nb(shuffle_proof_t *pf, int nb) {
	pf->nb = nb;
}

void shuffle_proof_size(shuffle_size_t *sz, const shuffle_proof_t *pf) {
	const size_t qbits = Q_BITS;

	/* v_1 .. v_(tau-1), full elements of R_q */
	sz->v = (size_t) (pf->tau - 1) * RING_N * qbits / 8;
	/* t_A1 at log q - D bits, t_B at log q bits per coefficient */
	sz->tA = (size_t) pf->nb * PARAMS->tbox->kmsis * DEG
			* (qbits - PARAMS->tbox->dcompress->D) / 8;
	sz->tB = (size_t) pf->nb * (PARAMS->tbox->l + PARAMS->tbox->lext) * DEG
			* qbits / 8;
	/* LaZer's estimate of a whole proof includes t_A1 and t_B */
	sz->lnp = (size_t) pf->nb * PARAMS->prooflen;
	sz->total = sz->v + sz->lnp;
}
