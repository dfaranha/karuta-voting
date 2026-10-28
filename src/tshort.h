/**
 * @file
 *
 * The threshold proof of short preimage Pi_TShort (Section 6.2, Figure 6):
 * its public side. The trustees prove, for a batch of nb <= W_D decrypted
 * ciphertexts c^(i) with published plaintexts x_p^(i), that M w = nu for a
 * short w, where
 *
 *   M = [ A    p I_k  0      ]      w = (s, eps, E),   nu = (b, c2 - x_p)
 *       [ C1^T 0      p I_nb ]
 *
 * with C1 = (c1^(i))_i, E = (E^(i))_i, c2 - x_p = (c2^(i) - x_p^(i))_i. The
 * key block w_K = (s, eps) (ell_K = 2k = 16) is shared by the batch, and the
 * quotient block w_C = E has one element per ciphertext (ell_C = nb). The
 * first message Y = M y is committed as t = Com(Y; r) with a BDLOP key of
 * rho = 3 binding rows and n_Y = k + W_D message rows and ternary randomness
 * r in R_q^m0; a batch of nb < W_D ciphertexts leaves its last W_D - nb rows
 * at 0. The challenge is c = H(pk, ciphertexts, plaintexts, t) in C_D; the proof
 * is (c, z, r), z = y + c w.
 *
 * Everything here is linear in y, w and r, so the trustees apply the same
 * functions to their shares.
 */

#ifndef TSHORT_H
#define TSHORT_H

#include <stdio.h>
#include <stdint.h>
#include <flint/nmod_poly.h>

#include "params.h"
#include "bgv.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Table 2: W_D = 32, omega = 37, B'_K = 2^21, B'_C = 2^36, m0 = 51, n_Y =
 * k + W_D = 40 message rows and rho = 3 binding rows (kappa_Y = m0 - rho -
 * n_Y = 8). */
#define TS_WD 		32
#define TS_OMEGA 	37
#define TS_LOG_BK 	21
#define TS_LOG_BC 	36
#define TS_M0 		51
#define TS_LK 		(2 * BGV_K)
#define TS_ROWS 	(BGV_K + TS_WD)
/* Binding rows: two would not do, since Lemma 14 needs m0 log2 5 < rho
 * log2 q (118.4 < 123 at rho = 3, but 116.1 > 82 at rho = 2 and m0 = 50). */
#define TS_BIND 	3
/* Elements of t, columns of a in A1 = [I_2 a], and of A2' in
 * A2 = [0 I_(n_Y) A2'] (kappa_Y). */
#define TS_T 		(TS_BIND + TS_ROWS)
#define TS_KA 		(TS_M0 - TS_BIND)
#define TS_KY 		(TS_M0 - TS_BIND - TS_ROWS)
/* The longest witness, for a full batch. */
#define TS_LW 		(TS_LK + TS_WD)

/* Acceptance bounds: z_K in [-B_K, B_K) with B_K = B'_K - T_K, T_K = 2 omega
 * B_Key; z_C in [-B_C, B_C) with B_C = B'_C - T_C, T_C = 2 omega B_E. */
uint64_t tshort_bk(void);
uint64_t tshort_bc(void);

/* The expected number of attempts for a batch of nb ciphertexts,
 * M_rej = (B'_K / B_K)^(ell_K N) (B'_C / B_C)^(nb N): 1.39 for nb = W_D. */
double tshort_mrej(int nb);

/* The commitment key, from a fixed public seed. */
void tshort_setup(void);
void tshort_finish(void);

/* Y = M y for a batch of nb ciphertexts, y = (y_s (K), y_eps (K), y_E (nb));
 * rows 2 + nb .. TS_ROWS - 1 of Y are 0. */
void tshort_apply_M(nmod_poly_t Y[TS_ROWS], const bgv_pk_t *pk,
		const bgv_ct_t *cts, int nb, nmod_poly_t y[TS_LW]);

/* t = Com(Y; r) in R_q^(TS_BIND + TS_ROWS), (11). */
void tshort_commit(nmod_poly_t t[TS_T], nmod_poly_t Y[TS_ROWS],
		nmod_poly_t r[TS_M0]);

/* c = H(pk, ciphertexts, plaintexts, t) for a batch of nb, a
 * sigma_{-1}-stable ternary polynomial with exactly TS_OMEGA pairs
 * (c_i, c_(N-i)) = (s, -s), 1 <= i < N/2. */
void tshort_challenge(nmod_poly_t c, const bgv_pk_t *pk, const bgv_ct_t *cts,
		const nmod_poly_struct *xps, int nb, nmod_poly_t t[TS_T]);

typedef struct {
	int nb;				/* ciphertexts in the batch, 1 .. TS_WD */
	nmod_poly_t c;
	nmod_poly_t z[TS_LW];		/* the first TS_LK + nb are used */
	nmod_poly_t r[TS_M0];
} tshort_proof_t;

void tshort_proof_init(tshort_proof_t *pf);
void tshort_proof_clear(tshort_proof_t *pf);

/* Verify that xps[i] is the decryption of cts[i] under pk for the nb
 * ciphertexts of the batch: the proof must be for exactly nb (pf->nb ==
 * nb); recompute Y = M z - c nu and t = Com(Y; r), check c = H(pk, cts,
 * xps, t), z in range, r ternary and every xps[i] in R_p (the relation
 * fixes x_p only mod p). The batch size is the verifier's, so a
 * proof cannot cover only some of the ciphertexts it is checked against.
 * Returns 1 iff it verifies. */
int tshort_verify(const tshort_proof_t *pf, const bgv_pk_t *pk,
		const bgv_ct_t *cts, const nmod_poly_struct *xps, int nb);

/* For the MP-SPDZ baseline (baseline/): the commitment key, and the check
 * of a proof against a given first message t instead of the Fiat-Shamir
 * hash: z and r in range and t = Com(M z - c nu; r). Returns 1 iff it holds. */
void tshort_key(nmod_poly_t a[TS_BIND][TS_KA], nmod_poly_t A2p[TS_ROWS][TS_KY]);
int tshort_check_with_t(const tshort_proof_t *pf, const bgv_pk_t *pk,
		const bgv_ct_t *cts, const nmod_poly_struct *xps, int nb,
		nmod_poly_t t[TS_T]);

/* The proof on file (io_create_words / io_open_words with
 * tshort_proof_words(nb) words per batch of nb). tshort_proof_read takes nb
 * from the verifier and rejects coefficients out of [0, q). Return 1 on
 * success. */
uint64_t tshort_proof_words(int nb);
int tshort_proof_write(FILE *f, const tshort_proof_t *pf);
int tshort_proof_read(FILE *f, tshort_proof_t *pf, int nb);

/* Size in bytes of a proof (c, z, r) for a batch of nb, at
 * ceil(log2 2B') bits per z coefficient, 2 bits per r coefficient and the
 * challenge as positions and signs. */
size_t tshort_proof_bytes(int nb);

#ifdef __cplusplus
}
#endif

#endif /* TSHORT_H */
