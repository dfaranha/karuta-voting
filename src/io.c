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

/* E2: polynomials at Q_BITS bits per coefficient, proofs coded compactly */
#define IO_MAGIC 	"KARUTAE2"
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

/*----------------------------------------------------------------------------*/
/* Bit-level coding, byte-aligned per call                                    */
/*----------------------------------------------------------------------------*/

typedef struct {
	uint8_t *buf;
	size_t len;
	uint64_t acc;	/* pending bits, least significant first */
	int n;
} bitw_t;

static void bw_put(bitw_t *w, uint64_t v, int bits) {
	while (bits > 0) {
		const int take = bits < 32 ? bits : 32;
		w->acc |= (v & ((1ULL << take) - 1)) << w->n;
		w->n += take;
		v = take < 64 ? v >> take : 0;
		bits -= take;
		while (w->n >= 8) {
			w->buf[w->len++] = (uint8_t) w->acc;
			w->acc >>= 8;
			w->n -= 8;
		}
	}
}

/* pad with zero bits to a byte and write out */
static int bw_flush(bitw_t *w, FILE *f) {
	if (w->n > 0) {
		w->buf[w->len++] = (uint8_t) w->acc;
	}
	return fwrite(w->buf, 1, w->len, f) == w->len;
}

typedef struct {
	FILE *f;
	uint64_t acc;
	int n, ok;
} bitr_t;

static uint64_t br_get(bitr_t *r, int bits) {
	uint64_t v = 0;
	int got = 0;
	while (got < bits && r->ok) {
		if (r->n == 0) {
			const int c = getc_unlocked(r->f);
			if (c == EOF) {
				r->ok = 0;
				break;
			}
			r->acc = (uint64_t) c;
			r->n = 8;
		}
		const int take = bits - got < r->n ? bits - got : r->n;
		v |= (r->acc & ((1ULL << take) - 1)) << got;
		r->acc >>= take;
		r->n -= take;
		got += take;
	}
	return v;
}

/* the padding up to the byte must be zero, so that each value has one
 * encoding */
static int br_end(bitr_t *r) {
	return r->ok && r->acc == 0;
}

int io_put_modq(FILE *f, const uint64_t *x, size_t n) {
	bitw_t w = { malloc(n * Q_BITS / 8 + 16), 0, 0, 0 };
	int ok = w.buf != NULL;
	for (size_t i = 0; i < n && ok; i++) {
		bw_put(&w, x[i], Q_BITS);
	}
	ok = ok && bw_flush(&w, f);
	free(w.buf);
	return ok;
}

int io_get_modq(FILE *f, uint64_t *x, size_t n) {
	bitr_t r = { f, 0, 0, 1 };
	for (size_t i = 0; i < n && r.ok; i++) {
		x[i] = br_get(&r, Q_BITS);
		r.ok = x[i] < RING_Q;
	}
	return br_end(&r);
}

/* Signed integers by Rice coding of their zigzag form u: u >> k in unary
 * (ones, then a zero) and the low k bits, with an escape (RICE_ESC ones,
 * then u in 64 bits) for large quotients. One byte gives k, which is chosen
 * from the values by a fixed rule, so that the reader can check it: with
 * the zero padding, every list of values has a single encoding. */
#define RICE_ESC 	32

static uint64_t zigzag(int64_t x) {
	return ((uint64_t) x << 1) ^ (uint64_t) (x >> 63);
}

static int64_t unzigzag(uint64_t u) {
	return (int64_t) (u >> 1) ^ -(int64_t) (u & 1);
}

static uint64_t rice_cost(const int64_t *x, size_t n, int k) {
	uint64_t c = 0;
	for (size_t i = 0; i < n; i++) {
		const uint64_t q = zigzag(x[i]) >> k;
		c += q >= RICE_ESC ? RICE_ESC + 64 : q + 1 + (uint64_t) k;
	}
	return c;
}

/* the cheapest k near log2 of the mean, the smallest on ties */
static int rice_k(const int64_t *x, size_t n) {
	long double m = 0;
	for (size_t i = 0; i < n; i++) {
		m += (long double) zigzag(x[i]);
	}
	m = n ? m / n : 0;
	int k0 = 0;
	while (k0 < 62 && (long double) (1ULL << (k0 + 1)) <= m + 1) {
		k0++;
	}
	int best = -1;
	uint64_t bc = 0;
	for (int k = k0 > 2 ? k0 - 2 : 0; k <= k0 + 2 && k <= 62; k++) {
		const uint64_t c = rice_cost(x, n, k);
		if (best < 0 || c < bc) {
			best = k;
			bc = c;
		}
	}
	return best;
}

int io_put_ints(FILE *f, const int64_t *x, size_t n) {
	const int k = rice_k(x, n);
	bitw_t w = { malloc((rice_cost(x, n, k) + 7) / 8 + 16), 0, 0, 0 };
	int ok = w.buf != NULL;
	if (ok) {
		bw_put(&w, (uint64_t) k, 8);
		for (size_t i = 0; i < n; i++) {
			const uint64_t u = zigzag(x[i]), q = u >> k;
			if (q >= RICE_ESC) {
				bw_put(&w, (1ULL << RICE_ESC) - 1, RICE_ESC);
				bw_put(&w, u, 64);
			} else {
				bw_put(&w, (1ULL << q) - 1, (int) q + 1);	/* q ones, a zero */
				bw_put(&w, u, k);
			}
		}
		ok = bw_flush(&w, f);
	}
	free(w.buf);
	return ok;
}

int io_get_ints(FILE *f, int64_t *x, size_t n) {
	bitr_t r = { f, 0, 0, 1 };
	const int k = (int) br_get(&r, 8);
	r.ok = r.ok && k <= 62;
	for (size_t i = 0; i < n && r.ok; i++) {
		uint64_t q = 0, u;
		while (q < RICE_ESC && br_get(&r, 1) == 1 && r.ok) {
			q++;
		}
		if (q == RICE_ESC) {
			u = br_get(&r, 64);
			r.ok = r.ok && (u >> k) >= RICE_ESC;	/* the escape only when needed */
		} else {
			u = (q << k) | br_get(&r, k);
		}
		x[i] = unzigzag(u);
	}
	return br_end(&r) && rice_k(x, n) == k;
}

static int put_poly(FILE *f, const nmod_poly_t a) {
	uint64_t buf[RING_N];
	for (slong i = 0; i < RING_N; i++) {
		buf[i] = nmod_poly_get_coeff_ui(a, i);
	}
	return io_put_modq(f, buf, RING_N);
}

static int get_poly(FILE *f, nmod_poly_t a) {
	uint64_t buf[RING_N];
	if (!io_get_modq(f, buf, RING_N)) {
		return 0;
	}
	nmod_poly_zero(a);
	for (slong i = 0; i < RING_N; i++) {
		nmod_poly_set_coeff_ui(a, i, buf[i]);
	}
	return 1;
}

/* bytes of a polynomial on file */
#define POLY_BYTES 	(((uint64_t) RING_N * Q_BITS + 7) / 8)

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
			* POLY_BYTES);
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
	FILE *f = open_read_sized(path, IO_CTS, &m, (uint64_t) (BGV_K + 1) * POLY_BYTES);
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
	FILE *f = open_read_sized(path, IO_CTS, &m, (uint64_t) (BGV_K + 1) * POLY_BYTES);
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
	FILE *f = open_read_sized(path, IO_POLYS, &m, POLY_BYTES);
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
			|| (uint64_t) remaining(f) > n * 8) {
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

int io_end_words(FILE *f, int ok) {
	if (f == NULL) {
		return 0;
	}
	ok = ok && getc(f) == EOF;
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
