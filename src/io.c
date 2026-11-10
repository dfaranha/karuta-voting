/**
 * @file
 *
 * Files exchanged between the stages of an election.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

#include "io.h"
#include "ring.h"

#define IO_MAGIC 	"KARUTAE1"
#define IO_PK 		1
#define IO_CTS 		2
#define IO_POLYS 	3
#define IO_WORDS 	4

static FILE *open_write_mode(const char *path, uint32_t kind, uint32_t count,
		int secret) {
	FILE *f;
	if (secret) {
		int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (fd < 0 || fchmod(fd, 0600) != 0 || (f = fdopen(fd, "wb")) == NULL) {
			if (fd >= 0) {
				close(fd);
			}
			return NULL;
		}
	} else {
		f = fopen(path, "wb");
	}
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

static FILE *open_write(const char *path, uint32_t kind, uint32_t count) {
	return open_write_mode(path, kind, count, 0);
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

/* The bytes left in f, or -1. */
static long long remaining(FILE *f) {
	long here = ftell(f);
	if (here < 0 || fseek(f, 0, SEEK_END) != 0) {
		return -1;
	}
	long end = ftell(f);
	if (end < 0 || fseek(f, here, SEEK_SET) != 0) {
		return -1;
	}
	return (long long) end - here;
}

/* open_read, and the file holds exactly count items of unit bytes */
static FILE *open_read_sized(const char *path, uint32_t kind, uint32_t *count,
		uint64_t unit) {
	FILE *f = open_read(path, kind, count);
	if (f != NULL && (uint64_t) remaining(f) != *count * unit) {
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
	FILE *f = open_read_sized(path, IO_PK, &n, (uint64_t) BGV_K * (BGV_K + 1)
			* RING_N * 8);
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

static int pk_equal(const bgv_pk_t *a, const bgv_pk_t *b) {
	for (int i = 0; i < BGV_K; i++) {
		for (int j = 0; j < BGV_K; j++) {
			if (!nmod_poly_equal(a->A[i][j], b->A[i][j])) {
				return 0;
			}
		}
		if (!nmod_poly_equal(a->b[i], b->b[i])) {
			return 0;
		}
	}
	return 1;
}

int io_read_agreed_pk(const char *dir, int n, bgv_pk_t *pk) {
	char p[4096];
	const int need = n - (n - 1) / 3;
	bgv_pk_t *keys = malloc(sizeof(bgv_pk_t) * n);
	char *have = calloc(n, 1);
	int best = 0;

	if (keys == NULL || have == NULL) {
		free(keys);
		free(have);
		return 0;
	}
	for (int i = 0; i < n; i++) {
		bgv_pk_init(&keys[i]);
		snprintf(p, sizeof(p), "%s/pk-P%d.bin", dir, i);
		have[i] = io_read_pk(p, &keys[i]);
	}
	for (int i = 0; i < n && best < need; i++) {
		int agree = 0;
		for (int j = 0; j < n && have[i]; j++) {
			agree += have[j] && pk_equal(&keys[i], &keys[j]);
		}
		if (agree >= need) {
			best = agree;
			for (int r = 0; r < BGV_K; r++) {
				for (int c = 0; c < BGV_K; c++) {
					nmod_poly_set(pk->A[r][c], keys[i].A[r][c]);
				}
				nmod_poly_set(pk->b[r], keys[i].b[r]);
			}
		}
	}
	for (int i = 0; i < n; i++) {
		bgv_pk_clear(&keys[i]);
	}
	free(keys);
	free(have);
	return best;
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
	FILE *f = open_read_sized(path, IO_CTS, &m, (uint64_t) (BGV_K + 1) * RING_N * 8);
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

FILE *io_open_cts(const char *path, int *n) {
	uint32_t m;
	FILE *f = open_read_sized(path, IO_CTS, &m, (uint64_t) (BGV_K + 1) * RING_N * 8);
	*n = f != NULL ? (int) m : 0;
	return f;
}

int io_get_ct(FILE *f, bgv_ct_t *c) {
	int ok = 1;
	for (int j = 0; j < BGV_K && ok; j++) {
		ok = get_poly(f, c->c1[j]);
	}
	return ok && get_poly(f, c->c2);
}

void io_free_cts(bgv_ct_t *c, int n) {
	for (int k = 0; k < n; k++) {
		bgv_ct_clear(&c[k]);
	}
	free(c);
}

static int write_polys(const char *path, const nmod_poly_struct *a, int n,
		int secret) {
	FILE *f = open_write_mode(path, IO_POLYS, (uint32_t) n, secret);
	int ok = f != NULL;
	for (int k = 0; k < n && ok; k++) {
		ok = put_poly(f, &a[k]);
	}
	if (f) {
		ok = (fclose(f) == 0) && ok;
	}
	return ok;
}

int io_write_polys(const char *path, const nmod_poly_struct *a, int n) {
	return write_polys(path, a, n, 0);
}

FILE *io_create_polys(const char *path, int n) {
	return open_write(path, IO_POLYS, (uint32_t) n);
}

int io_put_poly(FILE *f, const nmod_poly_t a) {
	return put_poly(f, a);
}

int io_write_secret_polys(const char *path, const nmod_poly_struct *a, int n) {
	return write_polys(path, a, n, 1);
}

int io_read_polys(const char *path, nmod_poly_struct **a, int *n) {
	uint32_t m;
	FILE *f = open_read_sized(path, IO_POLYS, &m, (uint64_t) RING_N * 8);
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

FILE *io_create_words(const char *path, uint64_t n) {
	FILE *f = open_write(path, IO_WORDS, 0);
	if (f != NULL && fwrite(&n, 8, 1, f) != 1) {
		fclose(f);
		return NULL;
	}
	return f;
}

FILE *io_open_words(const char *path, uint64_t n) {
	uint32_t c;
	uint64_t m;
	FILE *f = open_read(path, IO_WORDS, &c);
	if (f == NULL) {
		return NULL;
	}
	if (c != 0 || fread(&m, 8, 1, f) != 1 || m != n
			|| (uint64_t) remaining(f) != n * 8) {
		fclose(f);
		return NULL;
	}
	return f;
}

int io_close_words(FILE *f, int ok) {
	if (f == NULL) {
		return 0;
	}
	return (fclose(f) == 0) && ok;
}

int io_put_words(FILE *f, const int64_t *w, size_t n) {
	return fwrite(w, 8, n, f) == n;
}

int io_get_words(FILE *f, int64_t *w, size_t n) {
	return fread(w, 8, n, f) == n;
}

void io_free_secret_polys(nmod_poly_struct *a, int n) {
	for (int k = 0; k < n; k++) {
		if (a[k].alloc) {
			explicit_bzero(a[k].coeffs, sizeof(*a[k].coeffs) * a[k].alloc);
		}
	}
	io_free_polys(a, n);
}

size_t io_ct_bytes_packed(void) {
	return ((size_t) (BGV_K + 1) * RING_N * Q_BITS + 7) / 8;
}
