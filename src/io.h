/**
 * @file
 *
 * Files exchanged between the stages of an election (scripts/e2e.sh): the
 * public key, batches of ciphertexts and lists of polynomials (plaintexts, a
 * trustee's key shares). A file is an 8-byte magic, a 4-byte kind and a
 * 4-byte count, then polynomials of N little-endian 64-bit coefficients in
 * [0, q).
 */

#ifndef IO_H
#define IO_H

#include <flint/nmod_poly.h>

#include "params.h"
#include "bgv.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Return 1 on success, 0 on an I/O error or a malformed file. */
int io_write_pk(const char *path, const bgv_pk_t *pk);
int io_read_pk(const char *path, bgv_pk_t *pk);	/* pk initialised */

int io_write_cts(const char *path, const bgv_ct_t *c, int n);
/* Allocates and initialises *c; free with io_free_cts. */
int io_read_cts(const char *path, bgv_ct_t **c, int *n);
void io_free_cts(bgv_ct_t *c, int n);

int io_write_polys(const char *path, const nmod_poly_struct *a, int n);
/* Allocates and initialises *a; free with io_free_polys. */
int io_read_polys(const char *path, nmod_poly_struct **a, int *n);
void io_free_polys(nmod_poly_struct *a, int n);

/* Bytes of one ciphertext on disk (2 + 1 polynomials at 8 bytes per
 * coefficient), and as published at ceil(log2 q) bits per coefficient. */
size_t io_ct_bytes_packed(void);

#ifdef __cplusplus
}
#endif

#endif /* IO_H */
