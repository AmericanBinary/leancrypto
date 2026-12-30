/*
 * Copyright (C) 2026, American Binary
 *
 * License: see LICENSE file in root directory
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ALL OF
 * WHICH ARE HEREBY DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
 * OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
 * USE OF THIS SOFTWARE, EVEN IF NOT ADVISED OF THE POSSIBILITY OF SUCH
 * DAMAGE.
 */
/*
 * Equivalence tests for the whole-buffer AES-GCM path, the key
 * schedule reuse (lc_aes_gcm_set_iv, IV construction without a new key
 * schedule) and the ring form of the deterministic IV anti-reuse window.
 *
 * 1. Every result is compared with a plain reference GCM written from
 *    SP 800-38D in this file: AES single blocks from the C implementation
 *    (lc_aes_c) and a bit-serial GF(2^128) multiplication. Random keys,
 *    IVs (96 bits and other lengths), AAD and lengths from 0 to 1100
 *    bytes, multiples of 16 and not.
 * 2. One-shot (fresh context, lc_aead_setkey with key and IV), streaming
 *    in random chunk sizes, decryption with a reused context through
 *    lc_aes_gcm_set_iv, and encryption with a reused context through the
 *    deterministic IV construction all give the reference bytes.
 * 3. Runs of blocks across the 32-bit counter wrap (reachable with IVs
 *    that are not 96 bits) give the reference bytes.
 * 4. The ring window accepts and rejects exactly the invocation fields
 *    that the previous shifting bitmap accepted and rejected.
 *
 * Argument 'c' disables the CPU acceleration (C AES and table GHASH);
 * argument 'q' runs a reduced number of cases (for valgrind and timecop);
 * argument 't' uses 96-bit IVs only. With other IV lengths J0 is
 * GHASH_H(IV), so its counter bits derive from the secret H, and both the
 * counter increment and the AES-CTR implementations branch on them (as the
 * block-wise code did): the timecop runs use 't'. The module uses 96-bit
 * IVs only, where J0 is the public IV.
 */

#include "aes_c.h"
#include "alignment.h"
#include "bitshift_be.h"
#include "bitshift_le.h"
#include "compare.h"
#include "cpufeatures.h"
#include "lc_aes_gcm.h"
#include "lc_sym.h"
#include "test_helper_common.h"
#include "timecop.h"
#include "visibility.h"

#define MAXLEN 1100
#define MAXAAD 80
#define MAXIV 64

/* xorshift64*: deterministic test data */
static uint64_t rng_state = UINT64_C(0x9e3779b97f4a7c15);

static uint64_t rnd64(void)
{
	rng_state ^= rng_state >> 12;
	rng_state ^= rng_state << 25;
	rng_state ^= rng_state >> 27;
	return rng_state * UINT64_C(0x2545f4914f6cdd1d);
}

static void rnd_bytes(uint8_t *p, size_t len)
{
	while (len--)
		*p++ = (uint8_t)rnd64();
}

static size_t rnd_len(size_t max)
{
	/* Favor the edges: 0, 1, 15, 16, 17, 63, 64, 65 and multiples */
	static const size_t edges[] = { 0, 1, 15, 16, 17, 31, 32, 33,
					63, 64, 65, 127, 128, 129 };
	uint64_t r = rnd64();

	if ((r & 3) == 0) {
		size_t e = edges[(r >> 2) % (sizeof(edges) / sizeof(edges[0]))];

		return e <= max ? e : max;
	}
	return (size_t)((r >> 8) % (max + 1));
}

/******************************* reference ********************************/

struct ref_gcm {
	uint8_t h[16];
	struct lc_sym_ctx *aes;
};

static void ref_aes(struct ref_gcm *r, const uint8_t in[16], uint8_t out[16])
{
	lc_sym_encrypt(r->aes, in, out, 16);
	/*
	 * Timecop: the reference is not constant time and is not under
	 * test; its AES output is declared public so that only the library
	 * calls are checked.
	 */
	unpoison(out, 16);
}

/* SP 800-38D algorithm 1 */
static void ref_mul(const uint8_t x[16], const uint8_t y[16], uint8_t z[16])
{
	uint64_t zh = 0, zl = 0, vh = ptr_to_be64(y), vl = ptr_to_be64(y + 8);
	unsigned int i;

	for (i = 0; i < 128; i++) {
		if ((x[i / 8] >> (7 - (i % 8))) & 1) {
			zh ^= vh;
			zl ^= vl;
		}
		if (vl & 1) {
			vl = (vl >> 1) | (vh << 63);
			vh = (vh >> 1) ^ UINT64_C(0xe100000000000000);
		} else {
			vl = (vl >> 1) | (vh << 63);
			vh >>= 1;
		}
	}
	be64_to_ptr(z, zh);
	be64_to_ptr(z + 8, zl);
}

static void ref_ghash_update(const struct ref_gcm *r, uint8_t y[16],
			     const uint8_t *in, size_t len)
{
	while (len) {
		size_t n = len < 16 ? len : 16, i;

		for (i = 0; i < n; i++)
			y[i] ^= in[i];
		ref_mul(y, r->h, y);
		in += n;
		len -= n;
	}
}

static void ref_inc32(uint8_t cb[16])
{
	be32_to_ptr(cb + 12, ptr_to_be32(cb + 12) + 1);
}

static void ref_j0(struct ref_gcm *r, const uint8_t *iv, size_t ivlen,
		   uint8_t j0[16])
{
	uint8_t lenblk[16] = { 0 };

	memset(j0, 0, 16);
	if (ivlen == 12) {
		memcpy(j0, iv, 12);
		j0[15] = 1;
		return;
	}
	ref_ghash_update(r, j0, iv, ivlen);
	be64_to_ptr(lenblk + 8, (uint64_t)ivlen * 8);
	ref_ghash_update(r, j0, lenblk, 16);
}

/* GCM-AE with a given J0 */
static void ref_encrypt_j0(struct ref_gcm *r, const uint8_t j0[16],
			   const uint8_t *pt, uint8_t *ct, size_t len,
			   const uint8_t *aad, size_t aadlen, uint8_t tag[16])
{
	uint8_t cb[16], ks[16], s[16] = { 0 }, lenblk[16], ej0[16];
	size_t i, off;

	memcpy(cb, j0, 16);
	for (off = 0; off < len; off += 16) {
		size_t n = len - off < 16 ? len - off : 16;

		ref_inc32(cb);
		ref_aes(r, cb, ks);
		for (i = 0; i < n; i++)
			ct[off + i] = pt[off + i] ^ ks[i];
	}

	ref_ghash_update(r, s, aad, aadlen);
	ref_ghash_update(r, s, ct, len);
	be64_to_ptr(lenblk, (uint64_t)aadlen * 8);
	be64_to_ptr(lenblk + 8, (uint64_t)len * 8);
	ref_ghash_update(r, s, lenblk, 16);

	ref_aes(r, j0, ej0);
	for (i = 0; i < 16; i++)
		tag[i] = s[i] ^ ej0[i];
}

/********************************* tests **********************************/

static int fips_refuses_external_iv;
static int iv96_only;

static int check(int cond, const char *what, size_t len, size_t aadlen,
		 size_t ivlen)
{
	if (cond)
		return 0;
	printf("AES GCM bulk: %s (len %zu, aad %zu, iv %zu)\n", what, len,
	       aadlen, ivlen);
	return 1;
}

/*
 * One random case: compare every API path with the reference.
 * ctx_reused carries the same key for all cases of one key.
 */
static int one_case(struct ref_gcm *r, const uint8_t *key,
		    struct lc_aead_ctx *ctx_reused, uint64_t *det_counter)
{
	uint8_t iv[MAXIV], aad[MAXAAD], pt[MAXLEN], exp_ct[MAXLEN],
		act[MAXLEN], j0[16], exp_tag[16], act_tag[16], det_iv[12];
	size_t len = rnd_len(MAXLEN), aadlen = rnd_len(MAXAAD), ivlen, off;
	int ret = 0, rc;
	LC_AES_GCM_CTX_ON_STACK(oneshot);

	ivlen = (iv96_only || (rnd64() % 4)) ? 12 :
					4 + (size_t)(rnd64() % (MAXIV - 3));
	rnd_bytes(iv, ivlen);
	rnd_bytes(aad, aadlen);
	rnd_bytes(pt, len);

	ref_j0(r, iv, ivlen, j0);
	ref_encrypt_j0(r, j0, pt, exp_ct, len, aad, aadlen, exp_tag);

	/* One-shot encryption on a fresh context with an external IV */
	if (lc_aead_setkey(oneshot, key, 32, iv, ivlen))
		return check(0, "setkey", len, aadlen, ivlen);
	/* Timecop: the plaintext is secret inside the library calls */
	poison(pt, len);
	rc = lc_aead_encrypt(oneshot, pt, act, len, aad, aadlen, act_tag, 16);
	unpoison(pt, len);
	if (rc == -EINVAL && fips_refuses_external_iv) {
		/* FIPS mode: no encryption with an external IV */
	} else {
		ret += check(!rc, "one-shot encrypt", len, aadlen, ivlen);
		ret += check(!memcmp(act, exp_ct, len),
			     "one-shot ciphertext", len, aadlen, ivlen);
		ret += check(!memcmp(act_tag, exp_tag, 16), "one-shot tag",
			     len, aadlen, ivlen);
	}

	/* One-shot decryption on a fresh context, in place */
	lc_aead_zero(oneshot);
	if (lc_aead_setkey(oneshot, key, 32, iv, ivlen))
		return check(0, "setkey", len, aadlen, ivlen);
	memcpy(act, exp_ct, len);
	rc = lc_aead_decrypt(oneshot, act, act, len, aad, aadlen, exp_tag, 16);
	ret += check(!rc, "one-shot decrypt", len, aadlen, ivlen);
	ret += check(!memcmp(act, pt, len), "one-shot plaintext", len, aadlen,
		     ivlen);

	/* Streaming decryption in random chunks */
	lc_aead_zero(oneshot);
	if (lc_aead_setkey(oneshot, key, 32, iv, ivlen))
		return check(0, "setkey", len, aadlen, ivlen);
	off = 0;
	{
		size_t aoff = 0;

		while (aoff < aadlen) {
			size_t n = 1 + (size_t)(rnd64() % 40);

			if (n > aadlen - aoff)
				n = aadlen - aoff;
			lc_aead_dec_init(oneshot, aad + aoff, n);
			aoff += n;
		}
		if (!aadlen)
			lc_aead_dec_init(oneshot, aad, 0);
	}
	while (off < len) {
		size_t n = (rnd64() & 1) ? 16 * (1 + (size_t)(rnd64() % 8)) :
					   1 + (size_t)(rnd64() % 50);

		if (n > len - off)
			n = len - off;
		/* Only the last update may end on a partial block */
		if (off + n < len)
			n = (n + 15) & ~(size_t)15;
		if (n > len - off)
			n = len - off;
		lc_aead_dec_update(oneshot, exp_ct + off, act + off, n);
		off += n;
	}
	/*
	 * The update step completes a partial AAD block, so call it also
	 * when there is no data (as lc_aead_decrypt does): dec_final alone
	 * does not complete it.
	 */
	if (!len)
		lc_aead_dec_update(oneshot, exp_ct, act, 0);
	rc = lc_aead_dec_final(oneshot, exp_tag, 16);
	ret += check(!rc, "streaming decrypt", len, aadlen, ivlen);
	ret += check(!memcmp(act, pt, len), "streaming plaintext", len, aadlen,
		     ivlen);
	lc_aead_zero(oneshot);

	/* Reused context: IV only, no key setup */
	rc = lc_aes_gcm_set_iv(ctx_reused, iv, ivlen);
	ret += check(!rc, "set_iv", len, aadlen, ivlen);
	memcpy(act, exp_ct, len);
	rc = lc_aead_decrypt(ctx_reused, act, act, len, aad, aadlen, exp_tag,
			     16);
	ret += check(!rc, "reused decrypt", len, aadlen, ivlen);
	ret += check(!memcmp(act, pt, len), "reused plaintext", len, aadlen,
		     ivlen);

	/* Reused context: a wrong tag is refused */
	if (len || aadlen) {
		uint8_t bad_tag[16];

		memcpy(bad_tag, exp_tag, 16);
		bad_tag[rnd64() % 16] ^= (uint8_t)(1 + rnd64() % 255);
		lc_aes_gcm_set_iv(ctx_reused, iv, ivlen);
		memcpy(act, exp_ct, len);
		rc = lc_aead_decrypt(ctx_reused, act, act, len, aad, aadlen,
				     bad_tag, 16);
		ret += check(rc == -EBADMSG, "reused bad tag accepted", len,
			     aadlen, ivlen);
	}

	/* Reused context: deterministic IV construction, no key setup */
	*det_counter += 1 + rnd64() % 3;
	memset(det_iv, 0, 4);
	le64_to_ptr(det_iv + 4, *det_counter);
	rc = lc_aes_gcm_generate_iv(ctx_reused, det_iv, 12, det_iv, 12,
				    lc_aes_gcm_iv_deterministic);
	ret += check(!rc, "deterministic IV", len, aadlen, 12);
	poison(pt, len);
	rc = lc_aead_encrypt(ctx_reused, pt, act, len, aad, aadlen, act_tag,
			     16);
	unpoison(pt, len);
	ret += check(!rc, "reused encrypt", len, aadlen, 12);
	ref_j0(r, det_iv, 12, j0);
	ref_encrypt_j0(r, j0, pt, exp_ct, len, aad, aadlen, exp_tag);
	ret += check(!memcmp(act, exp_ct, len), "reused ciphertext", len,
		     aadlen, 12);
	ret += check(!memcmp(act_tag, exp_tag, 16), "reused tag", len, aadlen,
		     12);

	return ret;
}

/*
 * Runs of blocks across the wrap of the 32-bit counter: start the
 * context at a chosen J0 whose low 32 bits are close to 0xffffffff.
 */
static int wrap_case(struct ref_gcm *r, const uint8_t *key)
{
	uint8_t j0[16], pt[MAXLEN], exp_ct[MAXLEN], act[MAXLEN], exp_tag[16],
		act_tag[16], iv[16];
	size_t len = 16 * (1 + (size_t)(rnd64() % 64)) + (size_t)(rnd64() % 16);
	struct lc_aes_gcm_cryptor *c;
	int ret = 0, rc;
	LC_AES_GCM_CTX_ON_STACK(ctx);

	if (len > MAXLEN)
		len = MAXLEN;
	rnd_bytes(j0, 12);
	be32_to_ptr(j0 + 12, 0xffffffff - (uint32_t)(rnd64() % 40));
	rnd_bytes(pt, len);
	ref_encrypt_j0(r, j0, pt, exp_ct, len, NULL, 0, exp_tag);

	/* Any 96-bit IV, then replace J0 (y) and E(J0) (base_ectr) */
	rnd_bytes(iv, sizeof(iv));
	if (lc_aead_setkey(ctx, key, 32, iv, 12))
		return 1;
	c = ctx->aead_state;
	memcpy(c->gcm_ctx.y, j0, 16);
	ref_aes(r, j0, c->gcm_ctx.base_ectr);

	memcpy(act, exp_ct, len);
	rc = lc_aead_decrypt(ctx, act, act, len, NULL, 0, exp_tag, 16);
	ret += check(!rc, "wrap decrypt", len, 0, 0);
	ret += check(!memcmp(act, pt, len), "wrap plaintext", len, 0, 0);

	if (!fips_refuses_external_iv) {
		if (lc_aead_setkey(ctx, key, 32, iv, 12))
			return 1;
		memcpy(c->gcm_ctx.y, j0, 16);
		ref_aes(r, j0, c->gcm_ctx.base_ectr);
		poison(pt, len);
		rc = lc_aead_encrypt(ctx, pt, act, len, NULL, 0, act_tag, 16);
		unpoison(pt, len);
		ret += check(!rc, "wrap encrypt", len, 0, 0);
		ret += check(!memcmp(act, exp_ct, len), "wrap ciphertext", len,
			     0, 0);
		ret += check(!memcmp(act_tag, exp_tag, 16), "wrap tag", len, 0,
			     0);
	}
	lc_aead_zero(ctx);

	return ret;
}

/*
 * The previous anti-reuse window: a bitmap shifted on every advance,
 * bit d records counter (highest - d). Copied from gcm.c as the model.
 */
struct shift_window {
	uint64_t w[LC_AES_GCM_DET_IV_WINDOW_WORDS];
	uint64_t highest;
	int used;
};

static int shift_window_accept(struct shift_window *s, uint64_t counter)
{
	uint64_t diff;

	if (!s->used) {
		s->used = 1;
		s->highest = counter;
		memset(s->w, 0, sizeof(s->w));
		s->w[0] = 1;
		return 1;
	}
	if (counter > s->highest) {
		diff = counter - s->highest;
		if (diff >= LC_AES_GCM_DET_IV_WINDOW_WORDS * 64) {
			memset(s->w, 0, sizeof(s->w));
		} else {
			uint64_t words = diff >> 6, bits = diff & 63;
			int i;

			for (i = LC_AES_GCM_DET_IV_WINDOW_WORDS - 1; i >= 0;
			     i--) {
				uint64_t v = 0;
				int src = i - (int)words;

				if (src >= 0)
					v = s->w[src] << bits;
				if (bits && src >= 1)
					v |= s->w[src - 1] >> (64 - bits);
				s->w[i] = v;
			}
		}
		s->w[0] |= 1;
		s->highest = counter;
		return 1;
	}
	diff = s->highest - counter;
	if (diff >= LC_AES_GCM_DET_IV_WINDOW_WORDS * 64)
		return 0;
	if (s->w[diff >> 6] & (UINT64_C(1) << (diff & 63)))
		return 0;
	s->w[diff >> 6] |= UINT64_C(1) << (diff & 63);
	return 1;
}

static int window_sequence(const uint8_t *key, uint64_t stride,
			   uint64_t offset, unsigned int steps)
{
	static struct shift_window model;
	const uint64_t span = LC_AES_GCM_DET_IV_WINDOW_WORDS * 64;
	uint64_t idx = rnd64() % 1000;
	uint8_t iv[12];
	unsigned int i;
	int ret = 0;
	LC_AES_GCM_CTX_ON_STACK(ctx);

	memset(&model, 0, sizeof(model));
	if (lc_aead_setkey(ctx, key, 32, NULL, 0))
		return 1;
	if (stride > 1 && lc_aes_gcm_det_iv_stride(ctx, stride, offset))
		return 1;

	for (i = 0; i < steps; i++) {
		uint64_t r = rnd64(), cand, counter;
		int lib_ok, model_ok;

		switch (r % 8) {
		case 0: /* far ahead */
			cand = idx + span + (r >> 8) % span;
			break;
		case 1: /* behind, near the edge of the window */
			cand = idx - span + 3 - (r >> 8) % 6;
			break;
		case 2: /* behind, inside */
			cand = idx - (r >> 8) % span;
			break;
		case 3: /* repeat of the highest */
			cand = idx;
			break;
		default: /* a few ahead */
			cand = idx + 1 + (r >> 8) % 70;
			break;
		}
		if (cand > (UINT64_C(1) << 40))
			cand = idx + 1;
		if (cand > idx)
			idx = cand;

		counter = cand * stride + offset;
		memset(iv, 0, 4);
		le64_to_ptr(iv + 4, counter);
		lib_ok = !lc_aes_gcm_generate_iv(ctx, iv, 12, iv, 12,
						 lc_aes_gcm_iv_deterministic);
		model_ok = shift_window_accept(&model, cand);
		if (lib_ok != model_ok) {
			printf("AES GCM bulk: window step %u index %llu: library %s, model %s\n",
			       i, (unsigned long long)cand,
			       lib_ok ? "accepted" : "rejected",
			       model_ok ? "accepted" : "rejected");
			ret = 1;
			break;
		}
	}
	lc_aead_zero(ctx);

	return ret;
}

static int lc_aes_gcm_bulk_test(int quick)
{
	unsigned int keys = quick ? 3 : 24, cases = quick ? 30 : 150,
		     wraps = quick ? 8 : 40, steps = quick ? 20000 : 200000;
	uint8_t key[32];
	unsigned int k, i;
	int ret = 0;
	LC_SYM_CTX_ON_STACK(ref_aes_ctx, lc_aes_c);
	LC_AES_GCM_CTX_ON_STACK(reused);
	struct ref_gcm r;

	/* Does this build refuse encryption with an external IV? */
	{
		uint8_t z[16] = { 0 }, t[16];
		LC_AES_GCM_CTX_ON_STACK(probe);

		lc_aead_setkey(probe, z, sizeof(z), z, 12);
		fips_refuses_external_iv =
			lc_aead_encrypt(probe, z, t, 16, NULL, 0, t, 16) != 0;
		lc_aead_zero(probe);
	}

	for (k = 0; k < keys; k++) {
		uint64_t det_counter = rnd64() % 1000;
		uint8_t zero[16] = { 0 };

		rnd_bytes(key, sizeof(key));
		lc_sym_init(ref_aes_ctx);
		lc_sym_setkey(ref_aes_ctx, key, sizeof(key));
		r.aes = ref_aes_ctx;
		ref_aes(&r, zero, r.h);

		if (lc_aead_setkey(reused, key, sizeof(key), NULL, 0))
			return 1;
		if (!k) {
			const struct lc_aes_gcm_cryptor *c = reused->aead_state;

			/* Record which GHASH path these results cover */
			printf("AES GCM bulk: GHASH %s, %s\n",
			       c->gcm_ctx.gcm_gmult_accel ? "accelerated" :
							    "C table",
			       c->gcm_ctx.gcm_ghash_accel ? "multi-block" :
							    "block by block");
		}

		for (i = 0; i < cases; i++)
			ret += one_case(&r, key, reused, &det_counter);
		for (i = 0; i < wraps; i++)
			ret += wrap_case(&r, key);

		lc_aead_zero(reused);
		if (ret)
			break;
	}
	lc_sym_zero(ref_aes_ctx);

	/* A context without a key refuses lc_aes_gcm_set_iv */
	{
		uint8_t iv[12] = { 0 };

		if (lc_aes_gcm_set_iv(reused, iv, sizeof(iv)) != -ENOKEY) {
			printf("AES GCM bulk: set_iv without a key accepted\n");
			ret++;
		}
	}

	rnd_bytes(key, sizeof(key));
	ret += window_sequence(key, 1, 0, steps);
	ret += window_sequence(key, 16, 5, steps / 4);

	return ret;
}

LC_TEST_FUNC(int, main, int argc, char *argv[])
{
	int ret, i, quick = 0;

	for (i = 1; i < argc; i++) {
		if (*argv[i] == 'c')
			lc_cpu_feature_disable();
		if (*argv[i] == 'q')
			quick = 1;
		if (*argv[i] == 't')
			iv96_only = 1;
	}

	ret = lc_aes_gcm_bulk_test(quick);

	lc_cpu_feature_enable();

	return ret;
}
