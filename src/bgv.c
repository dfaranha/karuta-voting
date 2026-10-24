/**
 * @file
 *
 * Rank-K BGV encryption over R_q.
 */

#include <math.h>

#include "bgv.h"
#include "ring.h"

void bgv_pk_init(bgv_pk_t *pk) {
	for (int i = 0; i < BGV_K; i++) {
		for (int j = 0; j < BGV_K; j++) {
			ring_init(pk->A[i][j]);
		}
		ring_init(pk->b[i]);
	}
}

void bgv_pk_clear(bgv_pk_t *pk) {
	for (int i = 0; i < BGV_K; i++) {
		for (int j = 0; j < BGV_K; j++) {
			ring_clear(pk->A[i][j]);
		}
		ring_clear(pk->b[i]);
	}
}

void bgv_sk_init(bgv_sk_t *sk) {
	for (int i = 0; i < BGV_K; i++) {
		ring_init(sk->s[i]);
		ring_init(sk->eps[i]);
	}
}

void bgv_sk_clear(bgv_sk_t *sk) {
	for (int i = 0; i < BGV_K; i++) {
		ring_clear(sk->s[i]);
		ring_clear(sk->eps[i]);
	}
}

void bgv_ct_init(bgv_ct_t *c) {
	for (int i = 0; i < BGV_K; i++) {
		ring_init(c->c1[i]);
	}
	ring_init(c->c2);
}

void bgv_ct_clear(bgv_ct_t *c) {
	for (int i = 0; i < BGV_K; i++) {
		ring_clear(c->c1[i]);
	}
	ring_clear(c->c2);
}

void bgv_rand_init(bgv_rand_t *e) {
	for (int i = 0; i < BGV_K; i++) {
		ring_init(e->u[i]);
		ring_init(e->e1[i]);
	}
	ring_init(e->e2);
}

void bgv_rand_clear(bgv_rand_t *e) {
	for (int i = 0; i < BGV_K; i++) {
		ring_clear(e->u[i]);
		ring_clear(e->e1[i]);
	}
	ring_clear(e->e2);
}

void bgv_keygen(bgv_pk_t *pk, bgv_sk_t *sk, const unsigned char seed_A[32]) {
	prg_t prg;

	prg_setseed(&prg, seed_A);
	for (int i = 0; i < BGV_K; i++) {
		for (int j = 0; j < BGV_K; j++) {
			ring_sample_uniform(pk->A[i][j], &prg);
		}
	}
	for (int i = 0; i < BGV_K; i++) {
		ring_sample_cbd1(sk->s[i], NULL);
		ring_sample_cbd1(sk->eps[i], NULL);
	}
	/* b_i = sum_j A[i][j] s_j + p eps_i */
	for (int i = 0; i < BGV_K; i++) {
		nmod_poly_scalar_mul_nmod(pk->b[i], sk->eps[i], BGV_P);
		for (int j = 0; j < BGV_K; j++) {
			ring_addmul(pk->b[i], pk->A[i][j], sk->s[j]);
		}
	}
}

void bgv_rand_sample(bgv_rand_t *e, prg_t *prg) {
	for (int i = 0; i < BGV_K; i++) {
		ring_sample_cbd1(e->u[i], prg);
		ring_sample_cbd1(e->e1[i], prg);
	}
	ring_sample_cbd1(e->e2, prg);
}

/* Enc(pk, 0; e) added onto (c1, c2), which already hold the message part. */
static void add_zero_encryption(bgv_ct_t *c, const bgv_pk_t *pk,
		const bgv_rand_t *e) {
	nmod_poly_t t;

	ring_init(t);
	/* c1_j += sum_i A[i][j] u_i + p e1_j */
	for (int j = 0; j < BGV_K; j++) {
		for (int i = 0; i < BGV_K; i++) {
			ring_addmul(c->c1[j], pk->A[i][j], e->u[i]);
		}
		nmod_poly_scalar_mul_nmod(t, e->e1[j], BGV_P);
		nmod_poly_add(c->c1[j], c->c1[j], t);
	}
	/* c2 += <b, u> + p e2 */
	for (int i = 0; i < BGV_K; i++) {
		ring_addmul(c->c2, pk->b[i], e->u[i]);
	}
	nmod_poly_scalar_mul_nmod(t, e->e2, BGV_P);
	nmod_poly_add(c->c2, c->c2, t);
	ring_clear(t);
}

void bgv_encrypt(bgv_ct_t *c, const bgv_pk_t *pk, const nmod_poly_t m,
		const bgv_rand_t *e) {
	for (int j = 0; j < BGV_K; j++) {
		nmod_poly_zero(c->c1[j]);
	}
	nmod_poly_set(c->c2, m);
	add_zero_encryption(c, pk, e);
}

void bgv_reencrypt(bgv_ct_t *out, const bgv_ct_t *in, const bgv_pk_t *pk,
		const bgv_rand_t *e) {
	if (out != in) {
		for (int j = 0; j < BGV_K; j++) {
			nmod_poly_set(out->c1[j], in->c1[j]);
		}
		nmod_poly_set(out->c2, in->c2);
	}
	add_zero_encryption(out, pk, e);
}

void bgv_add(bgv_ct_t *out, const bgv_ct_t *a, const bgv_ct_t *b) {
	for (int j = 0; j < BGV_K; j++) {
		nmod_poly_add(out->c1[j], a->c1[j], b->c1[j]);
	}
	nmod_poly_add(out->c2, a->c2, b->c2);
}

void bgv_partial(nmod_poly_t x, const bgv_sk_t *sk, const bgv_ct_t *c) {
	nmod_poly_t t;

	ring_init(t);
	nmod_poly_set(x, c->c2);
	for (int j = 0; j < BGV_K; j++) {
		ring_mul(t, sk->s[j], c->c1[j]);
		nmod_poly_sub(x, x, t);
	}
	ring_clear(t);
}

void bgv_round(nmod_poly_t m, const nmod_poly_t x) {
	int64_t v[RING_N];

	for (slong i = 0; i < RING_N; i++) {
		int64_t c = ring_centre(i < x->length ? x->coeffs[i] : 0);
		int64_t r = c % BGV_P;
		/* centre into (-p/2, p/2] */
		if (r > BGV_P / 2) {
			r -= BGV_P;
		} else if (r < -(BGV_P / 2)) {
			r += BGV_P;
		}
		v[i] = r;
	}
	ring_set_signed(m, v);
}

void bgv_decrypt(nmod_poly_t m, const bgv_sk_t *sk, const bgv_ct_t *c) {
	nmod_poly_t x;

	ring_init(x);
	bgv_partial(x, sk, c);
	bgv_round(m, x);
	ring_clear(x);
}

void bgv_quotient(nmod_poly_t E, const bgv_sk_t *sk, const bgv_rand_t *e) {
	nmod_poly_set(E, e->e2);
	for (int i = 0; i < BGV_K; i++) {
		ring_addmul(E, sk->eps[i], e->u[i]);
	}
	for (int i = 0; i < BGV_K; i++) {
		nmod_poly_t t;
		ring_init(t);
		ring_mul(t, sk->s[i], e->e1[i]);
		nmod_poly_sub(E, E, t);
		ring_clear(t);
	}
}

/* B_e = (N (2 B_key^2 + 3 B_err^2))^(1/2) bounds e = (u, e1, e2), K = 2 copies
 * of u and e1 and one e2; B_k = (2K N + 1)^(1/2) bounds k = (eps, -s, 1) with
 * ternary entries. Each of the reencs + 1 encryptions adds at most B_k B_e to
 * ||E||_oo by Cauchy-Schwarz. */
void bgv_bounds(bgv_bounds_t *b, int reencs) {
	b->be = sqrt((double) RING_N * (BGV_K * B_KEY * B_KEY + (BGV_K + 1) * B_ERR * B_ERR));
	b->bk = sqrt((double) 2 * BGV_K * RING_N + 1);
	b->bE = (uint64_t) ceil((reencs + 1) * b->bk * b->be);
	b->bdec = BGV_P * b->bE + BGV_P / 2;
}
