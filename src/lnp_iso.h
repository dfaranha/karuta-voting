/**
 * @file
 *
 * Helpers shared by the LNP proofs (shuffle, ballot): moving elements and
 * statements of R_q (FLINT, degree N) into the proof ring R_q' (LaZer, degree
 * DEG) through X = Y^(1/KISO), an element a being (a_0, ..., a_(KISO-1)) with
 * a = sum_k X^k a_k(X^KISO), LaZer's poly_toisoring convention; and hashing
 * both kinds of element into a transcript. Include once per translation unit,
 * after lazer.h, with DEG defined.
 */

#ifndef LNP_ISO_H
#define LNP_ISO_H

#include <stdint.h>
#include <flint/nmod_poly.h>

#include "lazer.h"
#include "params.h"
#include "bgv.h"
#include "ring.h"
#include "sha.h"

#ifndef DEG
#define DEG 	128
#endif
#define KISO 	(RING_N / DEG)


/* Component k of a: the coefficients a[KISO j + k], centred. */
static void comp_get(int64_t out[DEG], const nmod_poly_t a, int k) {
	for (int j = 0; j < DEG; j++) {
		slong idx = KISO * j + k;
		out[j] = ring_centre(idx < a->length ? a->coeffs[idx] : 0);
	}
}

/* out = Y in R_q' times in: a negacyclic shift by one. */
static void comp_mul_y(int64_t out[DEG], const int64_t in[DEG]) {
	out[0] = -in[DEG - 1];
	for (int j = 1; j < DEG; j++) {
		out[j] = in[j - 1];
	}
}

/* Write the KISO components of a into vec[off .. off + KISO - 1]. */
static void to_comps(polyvec_t vec, unsigned off, const nmod_poly_t a) {
	int64_t c[DEG];

	for (int k = 0; k < KISO; k++) {
		comp_get(c, a, k);
		poly_set_coeffvec_i64(polyvec_get_elem(vec, off + k), c);
	}
}

/* Hash the coefficients of a FLINT element, 6 bytes each (q < 2^41). */
static void hash_nmod(SHA256Context *sha, const nmod_poly_t a) {
	uint8_t buf[6 * RING_N];

	for (slong i = 0; i < RING_N; i++) {
		uint64_t x = (i < a->length) ? a->coeffs[i] : 0;
		for (int b = 0; b < 6; b++) {
			buf[6 * i + b] = (uint8_t) (x >> (8 * b));
		}
	}
	SHA256Input(sha, buf, sizeof(buf));
}

/* Hash n proof-ring elements given by their coefficients (n DEG-vectors),
 * reduced into [0, q), 6 bytes each. */
static void hash_coeffs(SHA256Context *sha, const int64_t *c, unsigned n) {
	uint8_t buf[6 * DEG];

	for (unsigned e = 0; e < n; e++, c += DEG) {
		for (int j = 0; j < DEG; j++) {
			uint64_t x = ring_from_signed(c[j]);
			for (int b = 0; b < 6; b++) {
				buf[6 * j + b] = (uint8_t) (x >> (8 * b));
			}
		}
		SHA256Input(sha, buf, sizeof(buf));
	}
}

/* Hash the first n elements of a LaZer vector, as hash_coeffs. */
static void hash_lazer(SHA256Context *sha, polyvec_t vec, unsigned n) {
	int64_t c[DEG];

	for (unsigned e = 0; e < n; e++) {
		poly_get_coeffvec_i64(c, polyvec_get_elem(vec, e));
		hash_coeffs(sha, c, 1);
	}
}

static void hash_ct(SHA256Context *sha, const bgv_ct_t *c) {
	for (int j = 0; j < BGV_K; j++) {
		hash_nmod(sha, c->c1[j]);
	}
	hash_nmod(sha, c->c2);
}

static void hash_pk(SHA256Context *sha, const bgv_pk_t *pk) {
	for (int i = 0; i < BGV_K; i++) {
		for (int j = 0; j < BGV_K; j++) {
			hash_nmod(sha, pk->A[i][j]);
		}
		hash_nmod(sha, pk->b[i]);
	}
}

/* Dense accumulation of KISO equations over R_q' from R_q blocks: acc[t *
 * nslots + slot] is the coefficient vector of slot (a proof-ring witness
 * element) in equation t. */
/* Add the block of a public R_q coefficient a, acting on the R_q witness
 * element whose components start at s-position pos (in units of proof-ring
 * elements), to the KISO equations eqs[0..KISO-1] of coefficient vectors
 * acc[t][pos'] (dense scratch). */
typedef struct {
	int64_t (*acc)[DEG];   /* acc[t * nslots + slot][coeff] */
	int nslots;
} dense_t;

static void add_block(dense_t *dn, int slot0, const nmod_poly_t a) {
	int64_t ak[KISO][DEG], ya[DEG];

	for (int k = 0; k < KISO; k++) {
		comp_get(ak[k], a, k);
	}
	for (int t = 0; t < KISO; t++) {
		for (int j = 0; j < KISO; j++) {
			int64_t *dst = dn->acc[t * dn->nslots + slot0 + j];
			const int64_t *src;
			if (t >= j) {
				src = ak[t - j];
			} else {
				comp_mul_y(ya, ak[t - j + KISO]);
				src = ya;
			}
			for (int c = 0; c < DEG; c++) {
				dst[c] = ring_centre(ring_from_signed(dst[c] + src[c]));
			}
		}
	}
}

#endif /* LNP_ISO_H */
