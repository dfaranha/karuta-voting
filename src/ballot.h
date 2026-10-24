/**
 * @file
 *
 * The ballot well-formedness proof Pi_Ballot of Section 4: one LNP proof that
 *
 *   c = Enc(pk, m+ - m-; e),  ||e|| <= B_e,  m+, m- binary,  <m+, m-> = 0,
 *
 * so the plaintext m = m+ - m- is ternary exactly. The witness sits in the
 * Ajtai part only; parameters are params/ballot.sage.
 */

#ifndef BALLOT_H
#define BALLOT_H

#include <stdio.h>
#include <stdint.h>

#include "params.h"
#include "bgv.h"

typedef struct ballot_proof_s ballot_proof_t;

/* Initialise the LaZer side (public parameters); call once, from a thread
 * with a large stack (see shuffle_run_big_stack). */
void ballot_setup(void);

ballot_proof_t *ballot_proof_new(void);
void ballot_proof_free(ballot_proof_t *pf);

/* Prove that c = Enc(pk, m; e) for the ternary m and the randomness e used.
 * Returns 0 if the witness is not one (m not ternary, ||e|| > B_e). */
int ballot_prove(ballot_proof_t *pf, const bgv_ct_t *c, const bgv_pk_t *pk,
		const nmod_poly_t m, const bgv_rand_t *e);

/* Verify a ballot proof for c under pk. Returns 1 iff it verifies. (Not
 * const: LaZer's verifier normalises the proof's vectors in place.) */
int ballot_verify(ballot_proof_t *pf, const bgv_ct_t *c, const bgv_pk_t *pk);

/* The proof on file (io_create_words / io_open_words with
 * ballot_proof_words() words per proof); ballot_proof_read rejects
 * coefficients out of range. Return 1 on success. */
uint64_t ballot_proof_words(void);
int ballot_proof_write(FILE *f, ballot_proof_t *pf);
int ballot_proof_read(FILE *f, ballot_proof_t *pf);

/* For tests: prove from an explicit split m = mp - mn, with no check that mp
 * and mn are binary or disjoint, so a false statement can be attempted. */
int ballot_prove_raw(ballot_proof_t *pf, const bgv_ct_t *c,
		const bgv_pk_t *pk, const nmod_poly_t mp, const nmod_poly_t mn,
		const bgv_rand_t *e);

/* For tests: perturb one coefficient of the proof's response z1. */
void ballot_proof_tamper(ballot_proof_t *pf);

/* LaZer's estimate of the proof size in bytes (commitment included). */
size_t ballot_proof_size(void);

#endif /* BALLOT_H */
