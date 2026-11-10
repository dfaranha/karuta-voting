/**
 * @file
 *
 * The threshold proof of short preimage Pi_TShort: public side.
 */

#include <string.h>
#include <math.h>

#include "tshort.h"
#include "ring.h"
#include "sha.h"
#include "fastrandombytes.h"
#include "io.h"

/* Bits of a challenge position 1 <= i < N/2. */
#define CHAL_POS_BITS 	(__builtin_ctz(RING_N / 2))

/* Commitment key: A1 = [I_rho a] (rho x m0), A2 = [0 I_(n_Y) A2'] (n_Y x m0). */
static nmod_poly_t key_a[TS_BIND][TS_KA];
static nmod_poly_t key_A2p[TS_ROWS][TS_KY];

uint64_t tshort_bk(void) {
	return ((uint64_t) 1 << TS_LOG_BK) - 2 * TS_OMEGA * B_KEY;
}

uint64_t tshort_bc(void) {
	bgv_bounds_t b;
	bgv_bounds(&b, XI1);
	return ((uint64_t) 1 << TS_LOG_BC) - 2 * TS_OMEGA * b.bE;
}

double tshort_mrej(int nb) {
	const double bk = (double) ((uint64_t) 1 << TS_LOG_BK), bc = (double) ((uint64_t) 1 << TS_LOG_BC);
	return pow(bk / (double) tshort_bk(), (double) TS_LK * RING_N)
			* pow(bc / (double) tshort_bc(), (double) nb * RING_N);
}

void tshort_setup(void) {
	unsigned char seed[32];
	SHA256Context sha;
	prg_t prg;

	SHA256Reset(&sha);
	SHA256Input(&sha, (const uint8_t *) "karuta/tshort/key", 17);
	SHA256Result(&sha, seed);
	prg_setseed(&prg, seed);
	for (int j = 0; j < TS_BIND; j++) {
		for (int k = 0; k < TS_KA; k++) {
			ring_init(key_a[j][k]);
			ring_sample_uniform(key_a[j][k], &prg);
		}
	}
	for (int i = 0; i < TS_ROWS; i++) {
		for (int k = 0; k < TS_KY; k++) {
			ring_init(key_A2p[i][k]);
			ring_sample_uniform(key_A2p[i][k], &prg);
		}
	}
}

void tshort_finish(void) {
	for (int j = 0; j < TS_BIND; j++) {
		for (int k = 0; k < TS_KA; k++) {
			ring_clear(key_a[j][k]);
		}
	}
	for (int i = 0; i < TS_ROWS; i++) {
		for (int k = 0; k < TS_KY; k++) {
			ring_clear(key_A2p[i][k]);
		}
	}
}

/* Y_i = sum_j A[i][j] y_s_j + p y_eps_i (i < K); Y_(K+b) = <c1^(b), y_s> +
 * p y_E^(b) for b < nb; the rest 0. */
void tshort_apply_M(nmod_poly_t Y[TS_ROWS], const bgv_pk_t *pk,
		const bgv_ct_t *cts, int nb, nmod_poly_t y[TS_LW]) {
	for (int i = 0; i < BGV_K; i++) {
		nmod_poly_scalar_mul_nmod(Y[i], y[BGV_K + i], BGV_P);
		for (int j = 0; j < BGV_K; j++) {
			ring_addmul(Y[i], pk->A[i][j], y[j]);
		}
	}
	for (int b = 0; b < TS_WD; b++) {
		if (b >= nb) {
			nmod_poly_zero(Y[BGV_K + b]);
			continue;
		}
		nmod_poly_scalar_mul_nmod(Y[BGV_K + b], y[TS_LK + b], BGV_P);
		for (int j = 0; j < BGV_K; j++) {
			ring_addmul(Y[BGV_K + b], cts[b].c1[j], y[j]);
		}
	}
}

/* t_j = r_j + sum_k a[j][k] r_(rho+k) (j < rho); t_(rho+i) = r_(rho+i) +
 * sum_k A2'[i][k] r_(rho+n_Y+k) + Y_i. */
void tshort_commit(nmod_poly_t t[TS_T], nmod_poly_t Y[TS_ROWS],
		nmod_poly_t r[TS_M0]) {
	for (int j = 0; j < TS_BIND; j++) {
		nmod_poly_set(t[j], r[j]);
		for (int k = 0; k < TS_KA; k++) {
			ring_addmul(t[j], key_a[j][k], r[TS_BIND + k]);
		}
	}
	for (int i = 0; i < TS_ROWS; i++) {
		nmod_poly_add(t[TS_BIND + i], r[TS_BIND + i], Y[i]);
		for (int k = 0; k < TS_KY; k++) {
			ring_addmul(t[TS_BIND + i], key_A2p[i][k], r[TS_BIND + TS_ROWS + k]);
		}
	}
}

/* Coefficients in [0, q), q < 2^41, at 6 bytes each. */
static void hash_poly(SHA256Context *sha, const nmod_poly_t a) {
	uint8_t buf[6 * RING_N];

	for (slong i = 0; i < RING_N; i++) {
		uint64_t x = (i < a->length) ? a->coeffs[i] : 0;
		for (int b = 0; b < 6; b++) {
			buf[6 * i + b] = (uint8_t) (x >> (8 * b));
		}
	}
	SHA256Input(sha, buf, sizeof(buf));
}

void tshort_challenge(nmod_poly_t c, const bgv_pk_t *pk, const bgv_ct_t *cts,
		const nmod_poly_struct *xps, int nb, nmod_poly_t t[TS_T]) {
	SHA256Context sha;
	unsigned char seed[32];
	prg_t prg;
	int used[RING_N / 2] = { 0 };

	SHA256Reset(&sha);
	SHA256Input(&sha, (const uint8_t *) "karuta/tshort/c", 15);
	for (int i = 0; i < BGV_K; i++) {
		for (int j = 0; j < BGV_K; j++) {
			hash_poly(&sha, pk->A[i][j]);
		}
		hash_poly(&sha, pk->b[i]);
	}
	{
		const uint8_t nbb = (uint8_t) nb;
		SHA256Input(&sha, &nbb, 1);
	}
	for (int b = 0; b < nb; b++) {
		for (int j = 0; j < BGV_K; j++) {
			hash_poly(&sha, cts[b].c1[j]);
		}
		hash_poly(&sha, cts[b].c2);
		hash_poly(&sha, &xps[b]);
	}
	for (int i = 0; i < TS_T; i++) {
		hash_poly(&sha, t[i]);
	}
	SHA256Result(&sha, seed);
	prg_setseed(&prg, seed);

	nmod_poly_zero(c);
	for (int n = 0; n < TS_OMEGA;) {
		uint16_t v;
		prg_bytes(&prg, (unsigned char *) &v, sizeof(v));
		/* position 1 <= i < N/2 by rejection on log2(N/2) bits, sign from
		 * bit 15 */
		int i = v & (RING_N / 2 - 1);
		if (i == 0 || used[i]) {
			continue;
		}
		used[i] = 1;
		int64_t s = (v >> 15) ? -1 : 1;
		nmod_poly_set_coeff_ui(c, i, ring_from_signed(s));
		nmod_poly_set_coeff_ui(c, RING_N - i, ring_from_signed(-s));
		n++;
	}
}

void tshort_proof_init(tshort_proof_t *pf) {
	pf->nb = 0;
	ring_init(pf->c);
	for (int i = 0; i < TS_LW; i++) {
		ring_init(pf->z[i]);
	}
	for (int i = 0; i < TS_M0; i++) {
		ring_init(pf->r[i]);
	}
}

void tshort_proof_clear(tshort_proof_t *pf) {
	ring_clear(pf->c);
	for (int i = 0; i < TS_LW; i++) {
		ring_clear(pf->z[i]);
	}
	for (int i = 0; i < TS_M0; i++) {
		ring_clear(pf->r[i]);
	}
}

/* All centred coefficients of a in [-B, B). */
static int in_range(const nmod_poly_t a, uint64_t B) {
	for (slong i = 0; i < RING_N; i++) {
		int64_t v = ring_centre(nmod_poly_get_coeff_ui(a, i));
		if (v < -(int64_t) B || v >= (int64_t) B) {
			return 0;
		}
	}
	return 1;
}

/* The ranges of z and r, and u = Com(M z - c nu; r) for the batch, with
 * nu = (b, c2^(i) - x_p^(i)). Returns 0 if a range fails (u is then not
 * computed). */
static int recompute_t(nmod_poly_t u[TS_T], const tshort_proof_t *pf,
		const bgv_pk_t *pk, const bgv_ct_t *cts, const nmod_poly_struct *xps,
		int nb) {
	nmod_poly_t Y[TS_ROWS], nu, tmp;
	int ok = nb >= 1 && nb <= TS_WD && pf->nb == nb;

	for (int i = 0; i < TS_LK && ok; i++) {
		ok = in_range(pf->z[i], tshort_bk());
	}
	for (int b = 0; b < nb && ok; b++) {
		ok = in_range(pf->z[TS_LK + b], tshort_bc());
	}
	for (int i = 0; i < TS_M0 && ok; i++) {
		ok = ring_norm_inf(pf->r[i]) <= 1;
	}
	/* the relation fixes x_p only mod p: x_p + p d with E - d also satisfies
	 * it, so x_p must be in R_p */
	for (int b = 0; b < nb && ok; b++) {
		ok = ring_norm_inf(&xps[b]) <= BGV_P / 2;
	}
	if (!ok) {
		return 0;
	}
	for (int i = 0; i < TS_ROWS; i++) {
		ring_init(Y[i]);
	}
	ring_init(nu);
	ring_init(tmp);
	/* Y = M z - c nu */
	tshort_apply_M(Y, pk, cts, nb, (nmod_poly_struct (*)[1]) pf->z);
	for (int i = 0; i < BGV_K + nb; i++) {
		if (i < BGV_K) {
			nmod_poly_set(nu, pk->b[i]);
		} else {
			nmod_poly_sub(nu, cts[i - BGV_K].c2, &xps[i - BGV_K]);
		}
		ring_mul(tmp, pf->c, nu);
		nmod_poly_sub(Y[i], Y[i], tmp);
	}
	tshort_commit(u, Y, (nmod_poly_struct (*)[1]) pf->r);
	for (int i = 0; i < TS_ROWS; i++) {
		ring_clear(Y[i]);
	}
	ring_clear(nu);
	ring_clear(tmp);
	return 1;
}

int tshort_verify(const tshort_proof_t *pf, const bgv_pk_t *pk,
		const bgv_ct_t *cts, const nmod_poly_struct *xps, int nb) {
	nmod_poly_t t[TS_T], cc;
	int ok;

	for (int i = 0; i < TS_T; i++) {
		ring_init(t[i]);
	}
	ring_init(cc);
	ok = recompute_t(t, pf, pk, cts, xps, nb);
	if (ok) {
		tshort_challenge(cc, pk, cts, xps, nb, t);
		ok = nmod_poly_equal(cc, pf->c);
	}
	for (int i = 0; i < TS_T; i++) {
		ring_clear(t[i]);
	}
	ring_clear(cc);
	return ok;
}

void tshort_key(nmod_poly_t a[TS_BIND][TS_KA], nmod_poly_t A2p[TS_ROWS][TS_KY]) {
	for (int j = 0; j < TS_BIND; j++)
		for (int k = 0; k < TS_KA; k++) nmod_poly_set(a[j][k], key_a[j][k]);
	for (int i = 0; i < TS_ROWS; i++)
		for (int k = 0; k < TS_KY; k++) nmod_poly_set(A2p[i][k], key_A2p[i][k]);
}

int tshort_check_with_t(const tshort_proof_t *pf, const bgv_pk_t *pk,
		const bgv_ct_t *cts, const nmod_poly_struct *xps, int nb,
		nmod_poly_t t[TS_T]) {
	nmod_poly_t u[TS_T];
	int ok;

	for (int i = 0; i < TS_T; i++) ring_init(u[i]);
	ok = recompute_t(u, pf, pk, cts, xps, nb);
	for (int i = 0; i < TS_T && ok; i++) ok = nmod_poly_equal(u[i], t[i]);
	for (int i = 0; i < TS_T; i++) ring_clear(u[i]);
	return ok;
}

/* On file: c, z (TS_LK + nb), r (TS_M0), N coefficients each, centred mod q
 * and Rice-coded per element; tshort_proof_words bounds the size. */
uint64_t tshort_proof_words(int nb) {
	return (uint64_t) (1 + TS_LK + nb + TS_M0) * RING_N;
}

static int put_ring(FILE *f, const nmod_poly_t a) {
	int64_t buf[RING_N];
	for (slong i = 0; i < RING_N; i++) {
		buf[i] = ring_centre(nmod_poly_get_coeff_ui(a, i));
	}
	return io_put_ints(f, buf, RING_N);
}

static int get_ring(FILE *f, nmod_poly_t a) {
	const int64_t h = (int64_t) (RING_Q / 2);
	int64_t buf[RING_N];
	if (!io_get_ints(f, buf, RING_N)) {
		return 0;
	}
	for (slong i = 0; i < RING_N; i++) {
		if (buf[i] < -h || buf[i] > h) {
			return 0;
		}
	}
	ring_set_signed(a, buf);
	return 1;
}

int tshort_proof_write(FILE *f, const tshort_proof_t *pf) {
	int ok = put_ring(f, pf->c);
	for (int i = 0; i < TS_LK + pf->nb && ok; i++) ok = put_ring(f, pf->z[i]);
	for (int i = 0; i < TS_M0 && ok; i++) ok = put_ring(f, pf->r[i]);
	return ok;
}

int tshort_proof_read(FILE *f, tshort_proof_t *pf, int nb) {
	int ok = nb >= 1 && nb <= TS_WD && get_ring(f, pf->c);
	pf->nb = nb;
	for (int i = 0; i < TS_LK + nb && ok; i++) ok = get_ring(f, pf->z[i]);
	for (int i = 0; i < TS_M0 && ok; i++) ok = get_ring(f, pf->r[i]);
	return ok;
}

size_t tshort_proof_bytes(int nb) {
	size_t bits = (size_t) TS_LK * RING_N * (TS_LOG_BK + 1)
			+ (size_t) nb * RING_N * (TS_LOG_BC + 1)
			+ (size_t) TS_M0 * RING_N * 2
			+ (size_t) TS_OMEGA * (CHAL_POS_BITS + 1);
	return (bits + 7) / 8;
}
