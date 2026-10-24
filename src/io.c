/**
 * @file
 *
 * Files exchanged between the stages of an election.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "io.h"
#include "ring.h"

#define IO_MAGIC 	"KARUTAE1"
#define IO_PK 		1
#define IO_CTS 		2
#define IO_POLYS 	3

static FILE *open_write(const char *path, uint32_t kind, uint32_t count) {
	FILE *f = fopen(path, "wb");
	if (f == NULL) {
		return NULL;
	}
	if (fwrite(IO_MAGIC, 1, 8, f) != 8 || fwrite(&kind, 4, 1, f) != 1
			|| fwrite(&count, 4, 1, f) != 1) {
		fclose(f);
		return NULL;
	}
	return f;
}

static FILE *open_read(const char *path, uint32_t kind, uint32_t *count) {
	char magic[8];
	uint32_t k;
	FILE *f = fopen(path, "rb");
	if (f == NULL) {
		return NULL;
	}
	if (fread(magic, 1, 8, f) != 8 || memcmp(magic, IO_MAGIC, 8) != 0
			|| fread(&k, 4, 1, f) != 1 || k != kind
			|| fread(count, 4, 1, f) != 1) {
		fclose(f);
		return NULL;
	}
	return f;
}

static int put_poly(FILE *f, const nmod_poly_t a) {
	uint64_t buf[RING_N];
	for (slong i = 0; i < RING_N; i++) {
		buf[i] = nmod_poly_get_coeff_ui(a, i);
	}
	return fwrite(buf, sizeof(buf), 1, f) == 1;
}

static int get_poly(FILE *f, nmod_poly_t a) {
	uint64_t buf[RING_N];
	if (fread(buf, sizeof(buf), 1, f) != 1) {
		return 0;
	}
	nmod_poly_zero(a);
	for (slong i = 0; i < RING_N; i++) {
		if (buf[i] >= RING_Q) {
			return 0;
		}
		nmod_poly_set_coeff_ui(a, i, buf[i]);
	}
	return 1;
}

int io_write_pk(const char *path, const bgv_pk_t *pk) {
	FILE *f = open_write(path, IO_PK, 1);
	int ok = f != NULL;
	for (int i = 0; i < BGV_K && ok; i++) {
		for (int j = 0; j < BGV_K && ok; j++) {
			ok = put_poly(f, pk->A[i][j]);
		}
	}
	for (int i = 0; i < BGV_K && ok; i++) {
		ok = put_poly(f, pk->b[i]);
	}
	if (f) {
		ok = (fclose(f) == 0) && ok;
	}
	return ok;
}

int io_read_pk(const char *path, bgv_pk_t *pk) {
	uint32_t n;
	FILE *f = open_read(path, IO_PK, &n);
	int ok = f != NULL && n == 1;
	for (int i = 0; i < BGV_K && ok; i++) {
		for (int j = 0; j < BGV_K && ok; j++) {
			ok = get_poly(f, pk->A[i][j]);
		}
	}
	for (int i = 0; i < BGV_K && ok; i++) {
		ok = get_poly(f, pk->b[i]);
	}
	if (f) {
		fclose(f);
	}
	return ok;
}

int io_write_cts(const char *path, const bgv_ct_t *c, int n) {
	FILE *f = open_write(path, IO_CTS, (uint32_t) n);
	int ok = f != NULL;
	for (int k = 0; k < n && ok; k++) {
		for (int j = 0; j < BGV_K && ok; j++) {
			ok = put_poly(f, c[k].c1[j]);
		}
		ok = ok && put_poly(f, c[k].c2);
	}
	if (f) {
		ok = (fclose(f) == 0) && ok;
	}
	return ok;
}

int io_read_cts(const char *path, bgv_ct_t **c, int *n) {
	uint32_t m;
	FILE *f = open_read(path, IO_CTS, &m);
	int ok = f != NULL;
	*c = NULL;
	*n = 0;
	if (ok) {
		*c = malloc(sizeof(bgv_ct_t) * (m ? m : 1));
		ok = *c != NULL;
	}
	if (ok) {
		for (uint32_t k = 0; k < m; k++) {
			bgv_ct_init(&(*c)[k]);
		}
		*n = (int) m;
	}
	for (uint32_t k = 0; ok && k < m; k++) {
		for (int j = 0; j < BGV_K && ok; j++) {
			ok = get_poly(f, (*c)[k].c1[j]);
		}
		ok = ok && get_poly(f, (*c)[k].c2);
	}
	if (f) {
		fclose(f);
	}
	return ok;
}

void io_free_cts(bgv_ct_t *c, int n) {
	for (int k = 0; k < n; k++) {
		bgv_ct_clear(&c[k]);
	}
	free(c);
}

int io_write_polys(const char *path, const nmod_poly_struct *a, int n) {
	FILE *f = open_write(path, IO_POLYS, (uint32_t) n);
	int ok = f != NULL;
	for (int k = 0; k < n && ok; k++) {
		ok = put_poly(f, &a[k]);
	}
	if (f) {
		ok = (fclose(f) == 0) && ok;
	}
	return ok;
}

int io_read_polys(const char *path, nmod_poly_struct **a, int *n) {
	uint32_t m;
	FILE *f = open_read(path, IO_POLYS, &m);
	int ok = f != NULL;
	*a = NULL;
	*n = 0;
	if (ok) {
		*a = malloc(sizeof(nmod_poly_struct) * (m ? m : 1));
		ok = *a != NULL;
	}
	if (ok) {
		for (uint32_t k = 0; k < m; k++) {
			ring_init(&(*a)[k]);
		}
		*n = (int) m;
	}
	for (uint32_t k = 0; ok && k < m; k++) {
		ok = get_poly(f, &(*a)[k]);
	}
	if (f) {
		fclose(f);
	}
	return ok;
}

void io_free_polys(nmod_poly_struct *a, int n) {
	for (int k = 0; k < n; k++) {
		ring_clear(&a[k]);
	}
	free(a);
}

size_t io_ct_bytes_packed(void) {
	return ((size_t) (BGV_K + 1) * RING_N * Q_BITS + 7) / 8;
}
