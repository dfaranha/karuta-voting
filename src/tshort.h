/**
 * @file
 *
 * The threshold proof of short preimage Pi_TShort (Section 6.2, Figure 6):
 * its public side. The trustees prove, for a decrypted ciphertext c with
 * published plaintext x_p, that M w = nu for a short w, where
 *
 *   M = [ A    p I_2  0 ]      w = (s, eps, E),   nu = (b, c2 - x_p)
 *       [ c1^T 0^T    p ]
 *
 * with the key block w_K = (s, eps) (ell_K = 4) and the quotient block
 * w_C = E (ell_C = 1). The first message W = M y is committed as
 * t = Com(W; r) with a BDLOP key of 1 binding row and 3 message rows and
 * ternary randomness r in R_q^m0; the challenge is c = H(pk, c, x_p, t) in
 * C_D; the proof is (c, z, r), z = y + c w.
 *
 * Everything here is linear in y, w and r, so the trustees apply the same
 * functions to their shares.
 */

#ifndef TSHORT_H
#define TSHORT_H

#include <stdint.h>
#include <flint/nmod_poly.h>

#include "params.h"
#include "bgv.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Table 1: omega, B'_K = 2^18, B'_C = 2^31, m0 = 7, kappa_W = 3. */
#define TS_OMEGA 	21
#define TS_LOG_BK 	18
#define TS_LOG_BC 	31
#define TS_M0 		7
#define TS_ROWS 	3
#define TS_LK 		(2 * BGV_K)
#define TS_LC 		1
#define TS_LW 		(TS_LK + TS_LC)

/* Acceptance bounds: z_K in [-B_K, B_K) with B_K = B'_K - T_K, T_K = 2 omega
 * B_Key; z_C in [-B_C, B_C) with B_C = B'_C - T_C, T_C = 2 omega B_E. */
uint64_t tshort_bk(void);
uint64_t tshort_bc(void);

/* The commitment key, from a fixed public seed. */
void tshort_setup(void);
void tshort_finish(void);

/* W = M y, for y = (y_s (K), y_eps (K), y_E). */
void tshort_apply_M(nmod_poly_t W[TS_ROWS], const bgv_pk_t *pk,
		const bgv_ct_t *ct, nmod_poly_t y[TS_LW]);

/* t = Com(W; r) in R_q^(1 + TS_ROWS). */
void tshort_commit(nmod_poly_t t[1 + TS_ROWS], nmod_poly_t W[TS_ROWS],
		nmod_poly_t r[TS_M0]);

/* c = H(pk, ct, x_p, t), a sigma_{-1}-stable ternary polynomial with exactly
 * TS_OMEGA pairs (c_i, c_(N-i)) = (s, -s), 1 <= i < N/2. */
void tshort_challenge(nmod_poly_t c, const bgv_pk_t *pk, const bgv_ct_t *ct,
		const nmod_poly_t xp, nmod_poly_t t[1 + TS_ROWS]);

typedef struct {
	nmod_poly_t c;
	nmod_poly_t z[TS_LW];
	nmod_poly_t r[TS_M0];
} tshort_proof_t;

void tshort_proof_init(tshort_proof_t *pf);
void tshort_proof_clear(tshort_proof_t *pf);

/* Verify that x_p is the decryption of ct under pk: recompute
 * W = M z - c nu and t = Com(W; r), check c = H(pk, ct, x_p, t), z in range
 * and r ternary. Returns 1 iff it verifies. */
int tshort_verify(const tshort_proof_t *pf, const bgv_pk_t *pk,
		const bgv_ct_t *ct, const nmod_poly_t xp);

/* For the MP-SPDZ baseline (baseline/): the commitment key, and the check
 * of a proof against a given first message t instead of the Fiat-Shamir
 * hash: z and r in range and t = Com(M z - c nu; r). Returns 1 iff it holds. */
void tshort_key(nmod_poly_t a[TS_M0 - 1], nmod_poly_t A2p[TS_ROWS][TS_M0 - 1 - TS_ROWS]);
int tshort_check_with_t(const tshort_proof_t *pf, const bgv_pk_t *pk,
		const bgv_ct_t *ct, const nmod_poly_t xp, nmod_poly_t t[1 + TS_ROWS]);

/* Size in bytes of (c, z, r) at ceil(log2 2B') bits per z coefficient, 2 bits
 * per r coefficient and the challenge as positions and signs. */
size_t tshort_proof_bytes(void);

#ifdef __cplusplus
}
#endif

#endif /* TSHORT_H */
