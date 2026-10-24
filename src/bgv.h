/**
 * @file
 *
 * Rank-K BGV encryption over R_q, as in Section 2.3 of the paper:
 *
 *   KGen:  A <- R_q^{KxK}, s, eps <- CBD_1^K,  pk = (A, b = A s + p eps)
 *   Enc:   u, e1 <- CBD_1^K, e2 <- CBD_1,
 *          c1 = A^T u + p e1,  c2 = <b, u> + p e2 + m
 *   Dec:   m = (c2 - <s, c1> mod q) mod p, both reductions centred.
 *
 * Over Z, c2 - <s, c1> = p E + m with E = <k, e>, k = (eps, -s, 1) and
 * e = (u, e1, e2); a re-encryption with randomness e' adds <k, e'> to E.
 */

#ifndef BGV_H
#define BGV_H

#include <flint/nmod_poly.h>

#include "params.h"
#include "fastrandombytes.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
	nmod_poly_t A[BGV_K][BGV_K];
	nmod_poly_t b[BGV_K];
} bgv_pk_t;

/* The key noise eps is kept: the MPC key generation outputs a sharing of it,
 * and the decryption proof uses it as part of its witness. */
typedef struct {
	nmod_poly_t s[BGV_K];
	nmod_poly_t eps[BGV_K];
} bgv_sk_t;

typedef struct {
	nmod_poly_t c1[BGV_K];
	nmod_poly_t c2;
} bgv_ct_t;

/* Encryption randomness e = (u, e1, e2) in R_q^(2K+1). */
typedef struct {
	nmod_poly_t u[BGV_K];
	nmod_poly_t e1[BGV_K];
	nmod_poly_t e2;
} bgv_rand_t;

void bgv_pk_init(bgv_pk_t *pk);
void bgv_pk_clear(bgv_pk_t *pk);
void bgv_sk_init(bgv_sk_t *sk);
void bgv_sk_clear(bgv_sk_t *sk);
void bgv_ct_init(bgv_ct_t *c);
void bgv_ct_clear(bgv_ct_t *c);
void bgv_rand_init(bgv_rand_t *e);
void bgv_rand_clear(bgv_rand_t *e);

/* Key generation from a seed for A (public) and the global stream for the
 * secrets. */
void bgv_keygen(bgv_pk_t *pk, bgv_sk_t *sk, const unsigned char seed_A[32]);

/* Sample CBD_1 encryption randomness. */
void bgv_rand_sample(bgv_rand_t *e, prg_t *prg);

/* c = Enc(pk, m; e). m holds centred plaintext coefficients reduced into Z_q. */
void bgv_encrypt(bgv_ct_t *c, const bgv_pk_t *pk, const nmod_poly_t m,
		const bgv_rand_t *e);

/* out = in + Enc(pk, 0; e). out may alias in. */
void bgv_reencrypt(bgv_ct_t *out, const bgv_ct_t *in, const bgv_pk_t *pk,
		const bgv_rand_t *e);

/* out = a + b. */
void bgv_add(bgv_ct_t *out, const bgv_ct_t *a, const bgv_ct_t *b);

/* x = c2 - <s, c1> in R_q: the partial decryption, linear in s. */
void bgv_partial(nmod_poly_t x, const bgv_sk_t *sk, const bgv_ct_t *c);

/* m = x mod p for x in R_q, both reductions centred: the modulus conversion
 * that the trustees perform in MPC. */
void bgv_round(nmod_poly_t m, const nmod_poly_t x);

/* m = Dec(sk, c). */
void bgv_decrypt(nmod_poly_t m, const bgv_sk_t *sk, const bgv_ct_t *c);

/* E = <k, e> = <eps, u> - <s, e1> + e2 for known randomness: the quotient of
 * a fresh encryption, for tests. */
void bgv_quotient(nmod_poly_t E, const bgv_sk_t *sk, const bgv_rand_t *e);

/* Noise bounds of (4), for an encryption followed by `reencs`
 * re-encryptions: B_e, B_k, B_E (rounded up) and B_Dec = p B_E + floor(p/2). */
typedef struct {
	double be, bk;
	uint64_t bE, bdec;
} bgv_bounds_t;

void bgv_bounds(bgv_bounds_t *b, int reencs);

#ifdef __cplusplus
}
#endif

#endif /* BGV_H */
