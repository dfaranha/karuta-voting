/**
 * @file
 *
 * The proof of shuffle Pi_Shuffle of Section 5 (Figure 3), with W_S = 2
 * messages per ABDLOP commitment and LNP proof.
 *
 * A mix server re-encrypts and permutes tau BGV ciphertexts and proves the
 * relation
 *
 *   c^_i = c_pi(i) + Enc(pk, 0; e_i),  ||e_i|| <= B_e,
 *
 * through the two-challenge Neff product of Lemma 4. Each ciphertext is
 * collapsed to a ring element by a random h in R_q^(k+1); with g(i) the binary
 * polynomial of the bits of i and g~_i = g(pi(i)),
 *
 *   M_i  = <h, c_i> + g(i) rho1 - rho2,
 *   M^_i = <h, c^_i - Enc(pk, 0; e_i)> + g~_i rho1 - rho2,
 *
 * and the chain D_i = theta_{i-1} M^_i + theta_i M_i, v_j reduces
 * prod M_i = prod M^_i to the linear equations
 *
 *   (1_i) D_i = v_{i-1} M^_i + v_i M_i,  v_0 = beta, v_tau = (-1)^tau beta,
 *
 * proven with (2_i) ||e_i|| <= B_e and (3_i) bin(g~_i) in one LNP proof per
 * batch, using LaZer's toolbox prover.
 *
 * The transcript is non-interactive: (rho1, rho2, h) are hashed from the
 * inputs, outputs and the Ajtai commitments t_A, beta from those and the
 * BDLOP commitments t_B, and each LNP proof from all of that and the v_j.
 */

#ifndef SHUFFLE_H
#define SHUFFLE_H

#include <stdio.h>
#include <stdint.h>

#include "params.h"
#include "bgv.h"

/* Messages per commitment and proof. */
#ifndef SHUFFLE_W
#define SHUFFLE_W 	2
#endif

/* Opaque: the LaZer commitments and proofs of a shuffle. */
typedef struct shuffle_proof_s shuffle_proof_t;

/* Initialise the LaZer side; call once, from a thread with a large stack
 * (LaZer's prover recurses deeply; see shuffle_run_big_stack). */
void shuffle_setup(void);

/* The election's ABDLOP commitment key, made by shuffle_setup from a public
 * seed at the shuffle's dimensions: A1, A2' and B' (LaZer polymat_ptr), and
 * the number l of B' rows that hold the shuffle's message (the rest are
 * the proof's extension rows). The ballot proof runs under the same key
 * (ballot_setup). */
void shuffle_key(void **A1, void **A2prime, void **Bprime, unsigned *l);

/* Run f(arg) on a thread with a 1 GiB stack and wait for it. */
void shuffle_run_big_stack(void *(*f)(void *), void *arg);

/* Allocate and free a proof for tau ciphertexts, tau a multiple of W. */
shuffle_proof_t *shuffle_proof_new(int tau);
/* The same, streamed through f, so that memory holds only the commitments,
 * the v_j and one batch's responses: shuffle_prove writes the whole proof to
 * f (created with io_create_words and shuffle_proof_words(tau) words) as it
 * goes; for verifying, shuffle_proof_read(f, pf) reads the commitments and
 * the v_j and shuffle_verify reads each batch's responses from f in turn
 * (opened with io_open_words). shuffle_proof_write does not apply. */
shuffle_proof_t *shuffle_proof_new_stream(int tau, FILE *f);
void shuffle_proof_free(shuffle_proof_t *pf);

/* Shuffle in[0..tau-1] into out[0..tau-1] under pk, with a fresh random
 * permutation and re-encryption randomness, and prove it. Returns 1, or 0
 * if writing a streamed proof failed. */
int shuffle_prove(bgv_ct_t *out, shuffle_proof_t *pf, const bgv_ct_t *in,
		int tau, const bgv_pk_t *pk);

/* Verify that out is a shuffle of in. Returns 1 iff the proof verifies. */
int shuffle_verify(const bgv_ct_t *out, const shuffle_proof_t *pf,
		const bgv_ct_t *in, int tau, const bgv_pk_t *pk);

/* The proof on file (io_create_words / io_open_words with
 * shuffle_proof_words(tau) words). shuffle_proof_read fills a proof from
 * shuffle_proof_new(tau), the verifier's tau, and rejects coefficients out
 * of range. Return 1 on success. */
uint64_t shuffle_proof_words(int tau);
int shuffle_proof_write(FILE *f, const shuffle_proof_t *pf);
int shuffle_proof_read(FILE *f, shuffle_proof_t *pf);

/* For tests: replace v_j (1 <= j < tau) by a random element. */
void shuffle_proof_tamper_v(shuffle_proof_t *pf, int j);

/* For tests: add 1 to the first coefficient of z_1 in the LNP proof of
 * batch b. */
void shuffle_proof_tamper_z1(shuffle_proof_t *pf, int b);

/* For tests: claim nb LNP batches (at most the number allocated). */
void shuffle_proof_tamper_nb(shuffle_proof_t *pf, int nb);

/* Size in bytes of the published proof, by component, using the encodings
 * of the paper: v_j and t_B at ceil(log2 q) bits per coefficient, t_A1 at
 * ceil(log2 q) - D, and LaZer's estimate for the rest of each LNP proof. */
typedef struct {
	size_t v, tA, tB, lnp, total;
} shuffle_size_t;

void shuffle_proof_size(shuffle_size_t *sz, const shuffle_proof_t *pf);

/* Print and reset the stage timings (only with -DSHUFFLE_TIMING). */
void shuffle_timing_print(void);

#endif /* SHUFFLE_H */
