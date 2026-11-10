/**
 * @file
 *
 * Files exchanged between the stages of an election (scripts/e2e.sh): the
 * public key, batches of ciphertexts, lists of polynomials (plaintexts, a
 * trustee's key shares) and proofs. A file is an 8-byte magic, a 4-byte kind
 * and a 4-byte count, then polynomials of N coefficients in [0, q) at
 * ceil(log2 q) bits each, little-endian bit order (io_put_modq); a proof file
 * has kind 4, count 0 and a 64-bit bound on its size in words, then the
 * proof as its module codes it with io_put_modq and io_put_ints. A reader
 * checks the file's size before allocating.
 */

#ifndef IO_H
#define IO_H

#include <stdio.h>
#include <stdint.h>
#include <flint/nmod_poly.h>

#include "params.h"
#include "bgv.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Return 1 on success, 0 on an I/O error or a malformed file. */
int io_write_pk(const char *path, const bgv_pk_t *pk);
int io_read_pk(const char *path, bgv_pk_t *pk);	/* pk initialised */

/* The election's public key, as the trustees attest it: after key
 * generation each of the n trustees writes the key it saw opened to
 * <dir>/pk-P<i>.bin. io_read_agreed_pk accepts a key only if at least
 * n - t of those files (t = (n - 1) / 3, the robust backend's threshold)
 * hold exactly it: the honest trustees, at least n - t, all hold the same
 * key, and a corrupt trustee, or a file replaced, can neither make another
 * key agreed nor keep theirs from it. Returns the number of trustees
 * agreeing, or 0 (pk initialised). */
int io_read_agreed_pk(const char *dir, int n, bgv_pk_t *pk);

int io_write_cts(const char *path, const bgv_ct_t *c, int n);
/* Allocates and initialises *c; free with io_free_cts. */
int io_read_cts(const char *path, bgv_ct_t **c, int *n);
void io_free_cts(bgv_ct_t *c, int n);
/* The same file, one ciphertext at a time (for batches too large to hold):
 * io_open_cts checks the size and gives the count, io_get_ct reads the
 * next ciphertext into an initialised c; close with io_close_words. */
FILE *io_open_cts(const char *path, int *n);
int io_get_ct(FILE *f, bgv_ct_t *c);

int io_write_polys(const char *path, const nmod_poly_struct *a, int n);
/* Allocates and initialises *a; free with io_free_polys. */
int io_read_polys(const char *path, nmod_poly_struct **a, int *n);
void io_free_polys(nmod_poly_struct *a, int n);
/* Written one at a time: n polynomials must follow; close with
 * io_close_words. */
FILE *io_create_polys(const char *path, int n);
int io_put_poly(FILE *f, const nmod_poly_t a);

/* A trustee's key shares: written readable by its owner only (mode 0600,
 * also when the file existed), and wiped from memory when freed. */
int io_write_secret_polys(const char *path, const nmod_poly_struct *a, int n);
void io_free_secret_polys(nmod_poly_struct *a, int n);

/* Proofs: a file of at most n 64-bit words' worth after the header,
 * written and read by the proof's own module (shuffle.c, ballot.c,
 * tshort.c). io_open_words checks the bound n, the reader's; a writer
 * closes with io_close_words, which reports whether all went well, a
 * reader with io_end_words, which also requires that nothing is left. */
FILE *io_create_words(const char *path, uint64_t n);
FILE *io_open_words(const char *path, uint64_t n);
int io_close_words(FILE *f, int ok);
int io_end_words(FILE *f, int ok);
int io_put_words(FILE *f, const int64_t *w, size_t n);
int io_get_words(FILE *f, int64_t *w, size_t n);

/* Compact coding, each call byte-aligned. io_put_modq: n values in [0, q)
 * at ceil(log2 q) bits each. io_put_ints: n signed integers, Rice-coded
 * with a parameter chosen from them (about log2 of their size plus 2 bits
 * each; any value is representable). The readers accept only the encoding
 * the writer produces (values below q, zero padding, the writer's
 * parameter), so that a changed bit cannot go unnoticed as a mere
 * re-encoding. Return 1 on success. */
int io_put_modq(FILE *f, const uint64_t *x, size_t n);
int io_get_modq(FILE *f, uint64_t *x, size_t n);
int io_put_ints(FILE *f, const int64_t *x, size_t n);
int io_get_ints(FILE *f, int64_t *x, size_t n);

/* Bytes of one ciphertext, on file as published: k + 1 polynomials at
 * ceil(log2 q) bits per coefficient. */
size_t io_ct_bytes_packed(void);

#ifdef __cplusplus
}
#endif

#endif /* IO_H */
