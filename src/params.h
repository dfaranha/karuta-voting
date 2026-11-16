/**
 * @file
 *
 * Parameters of the mix-net, as fixed in Section 7.1, Appendix E and Table 2
 * of the paper (draft of 2026-10-28).
 */

#ifndef PARAMS_H
#define PARAMS_H

#include <stdint.h>

/* FLINT 3.2 renamed these, deprecating the old spellings. */
#include <flint/flint.h>
#if !defined(__FLINT_RELEASE) || __FLINT_RELEASE < 30200
#define flint_rand_init 	flint_randinit
#define flint_rand_clear 	flint_randclear
#define flint_rand_set_seed 	flint_randseed
#endif

/* The modulus q = 2^41 - 1035, prime and 5 mod 8, with an even divisor GAMMA
 * of q - 1 in the window LNP compression needs: 41 bits for the extraction
 * condition (9) of the decryption proof at W_D = 32 (Appendix E). Being
 * 5 mod 8, X^N + 1 splits into exactly two irreducible factors X^(N/2) -+ r
 * with r^2 = -1, so R_q is a product of two fields and there is no NTT
 * modulo q. */
#define RING_Q 		2199023254517ULL
/* Bits of q, the width of a uniform coefficient. */
#define Q_BITS 	41
/* Degree of R_q: the smallest power of two whose challenge set C_D reaches
 * 2^143 (Appendix C). */
#ifndef RING_N
#define RING_N 		256
#endif
/* Degree of each CRT factor. */
#define HALF 	(RING_N / 2)
/* The divisor of q - 1 used by the LNP proof compression (Table 2). */
#define GAMMA 	886556

/* BGV: module rank k, plaintext modulus p, CBD_1 secrets and noise. k N =
 * 2048 keeps MLWE_(8,9) at 2^131.5 (Table 2). */
#define BGV_K 		8
#define BGV_P 		3
#define B_KEY 	1
#define B_ERR 	1

/* Number of mix servers and of trustees (the example values of the paper).
 * The elections benchmarked against each other share the knobs MSGS, NCAND,
 * MIXERS and PARTIES, as make CONFIG="-D..."; here the voters and candidates
 * are arguments of scripts/e2e.sh, MIXERS sets XI1 and PARTIES must match the
 * 4 trustees that script runs. The trustees' bounds follow XI1 (bgv_bounds),
 * but the code is built and tested for at most the paper's 4 servers. */
#if defined(MIXERS) && !defined(XI1)
#define XI1 	MIXERS
#endif
#ifndef XI1
#define XI1 	4
#endif
#if XI1 < 1 || XI1 > 4
#error "karuta-voting: MIXERS (XI1) can be 1 to 4, the servers the code is built and tested for"
#endif
#if defined(PARTIES) && PARTIES != 4
#error "karuta-voting: scripts/e2e.sh runs 4 trustees, so PARTIES can only be 4"
#endif
#define XI2 	4

#endif /* PARAMS_H */
