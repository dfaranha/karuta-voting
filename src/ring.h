/**
 * @file
 *
 * Arithmetic in R_q = Z_q[X]/(X^N + 1) for q = 5 mod 8.
 *
 * Elements are FLINT nmod_poly_t of degree below N, coefficients in [0, q).
 * X^N + 1 = (X^HALF - r)(X^HALF + r) with r^2 = -1, both factors irreducible,
 * so an element is invertible exactly when it is non-zero modulo both, and
 * sigma_{-1} : X -> X^{-1} exchanges the two components.
 *
 * Adapted from the ring code of lattice-voting-ctrsa21 (commit.c), moved to a
 * single modulus. Like that code, it is not reentrant.
 */

#ifndef RING_H
#define RING_H

#include <stdint.h>
#include <flint/nmod_poly.h>

#include "params.h"
#include "fastrandombytes.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Initialise and release the ring constants. */
void ring_setup(void);
void ring_finish(void);

/* The modulus as a FLINT nmod_t, and the square root r of -1 that defines the
 * CRT factors X^HALF - r (component 0) and X^HALF + r (component 1). */
nmod_t ring_mod(void);
uint64_t ring_sqrt_m1(void);

/* Initialise and clear an element (zero). */
void ring_init(nmod_poly_t a);
void ring_clear(nmod_poly_t a);

/* c = a * b in R_q. c may alias a or b. */
void ring_mul(nmod_poly_t c, const nmod_poly_t a, const nmod_poly_t b);
/* c = c + a * b in R_q. */
void ring_addmul(nmod_poly_t c, const nmod_poly_t a, const nmod_poly_t b);
/* Reduce a polynomial of any degree into R_q. */
void ring_reduce(nmod_poly_t c, const nmod_poly_t a);

/* The two CRT components of a, each of degree below HALF, and back. */
void ring_crt(nmod_poly_t c[2], const nmod_poly_t a);
void ring_uncrt(nmod_poly_t c, nmod_poly_t a[2]);

/* Whether a is a unit of R_q, i.e. non-zero modulo both CRT factors. */
int ring_is_unit(const nmod_poly_t a);
/* c = a^-1 in R_q. Returns 0, leaving c unspecified, if a is not a unit. */
int ring_inv(nmod_poly_t c, const nmod_poly_t a);

/* c = sigma_{-1}(a), i.e. a(X^-1). c must not alias a. */
void ring_auto(nmod_poly_t c, const nmod_poly_t a);

/* Centred representative of a coefficient, in (-q/2, q/2]. */
int64_t ring_centre(uint64_t x);
/* Coefficient from a signed integer. */
uint64_t ring_from_signed(int64_t x);
/* Set a from signed coefficients v[0..N-1]. */
void ring_set_signed(nmod_poly_t a, const int64_t v[RING_N]);

/* Infinity norm of the centred coefficients. */
uint64_t ring_norm_inf(const nmod_poly_t a);
/* Squared l2 norm of the centred coefficients; exact for any input. */
unsigned __int128 ring_norm2_sqr(const nmod_poly_t a);

/* Uniform element. With prg == NULL, the global fastrandombytes stream. */
void ring_sample_uniform(nmod_poly_t a, prg_t *prg);
/* CBD_1 element: each coefficient b1 - b2 for independent uniform bits. */
void ring_sample_cbd1(nmod_poly_t a, prg_t *prg);

#ifdef __cplusplus
}
#endif

#endif /* RING_H */
