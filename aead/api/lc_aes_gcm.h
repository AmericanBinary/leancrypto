/*
 * Copyright (C) 2022 - 2026, Stephan Mueller <smueller@chronox.de>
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

#ifndef LC_AES_GCM_H
#define LC_AES_GCM_H

#include "lc_aead.h"
#include "lc_aes.h"
#include "lc_sym.h"

#ifdef __cplusplus
extern "C" {
#endif

/// \cond DO_NOT_DOCUMENT
/*
 * Size of the deterministic-IV anti-reuse window in 64-bit words. The
 * window tolerates encryption invocations arriving up to
 * (LC_AES_GCM_DET_IV_WINDOW_WORDS * 64 - 1) counter values behind the
 * highest value seen, each accepted exactly once. 256 words = 16384
 * bits (2 KiB per context), sized so that an encryption worker
 * stalled by scheduling or garbage collection while its peers
 * continue at packet rate still lands inside the window.
 */
#define LC_AES_GCM_DET_IV_WINDOW_WORDS 256

struct lc_gcm_ctx {
	uint64_t len; // cipher data length processed so far
	uint64_t aad_len; // total add data length
	uint64_t HL[16]; // precalculated lo-half HTable
	uint64_t HH[16]; // precalculated hi-half HTable

	/*
	 * Htable has 32 uint64_t variables at its disposal. The caller
	 * uses the HL[0] as start point and the function below can consume
	 * HL[] and HH[] from the variable definitions above.
	 */
	void (*gcm_gmult_accel)(uint64_t Xi[2], const uint64_t *Htable);
	/*
	 * Optional: GHASH over len bytes (a multiple of 16) with the same
	 * Htable, Xi = (Xi ^ block) * H for every block, several blocks per
	 * reduction. Set only together with gcm_gmult_accel.
	 */
	void (*gcm_ghash_accel)(uint64_t Xi[2], const uint64_t *Htable,
				const uint8_t *in, size_t len);

	/* y and buf must be aligned to 64 bits due to accel */
	uint8_t y[16]; // the current cipher-input IV|Counter value
	uint8_t buf[16]; // buf working value

	uint8_t base_ectr[16]; // first counter-mode cipher output for tag
	uint8_t ectr[16]; // CTR ciphertext

	uint8_t rem_aad_inserted : 1; // Was remaining AAD inserted?
	uint8_t external_iv : 1; // Was an external IV provided?

	uint64_t det_iv_stride; // invocation field stride (0 acts as 1)
	uint64_t det_iv_offset; // invocation field residue for this context
	uint64_t det_iv_counter; // highest invocation index (counter/stride)
	// anti-reuse bitmap over the last (WORDS * 64) invocation indices,
	// kept as a ring: index v is recorded at bit (v mod (WORDS * 64)),
	// that is word (v / 64) mod WORDS, bit v % 64. Only the indices
	// in (det_iv_counter - WORDS * 64, det_iv_counter] are tracked;
	// sized for encryption pipelines that seal far out of counter order
	uint64_t det_iv_window[LC_AES_GCM_DET_IV_WINDOW_WORDS];
	uint8_t det_iv_fixed[4]; // fixed field bound to this context
	uint8_t det_iv_used : 1; // deterministic IV construction in use
	// The AES key schedule and the GHASH key in this state were derived
	// from the key stored in the struct lc_aead_ctx (lc_aead_setkey with
	// a key and no IV, or an IV construction or lc_aes_gcm_set_iv that
	// derived them). Set, the IV operations reuse them instead of
	// deriving them again for every message.
	uint8_t key_from_stored : 1;
};

struct lc_aes_gcm_cryptor {
	struct lc_gcm_ctx gcm_ctx;
	struct lc_sym_ctx sym_ctx;
};

#define LC_AES_GCM_CTX_COMMON_SIZE                                             \
	(sizeof(struct lc_aead_ctx) + sizeof(struct lc_aes_gcm_cryptor))

#define LC_AES_GCM_STATE_SIZE                                                  \
	(LC_AES_GCM_CTX_SIZE_LEN(LC_AES_AESNI_MAX_BLOCK_SIZE))
#define LC_AES_GCM_CTX_SIZE (LC_AES_GCM_CTX_COMMON_SIZE + LC_AES_GCM_STATE_SIZE)

#define LC_AES_GCM_STATE_SIZE_LEN(len) (LC_SYM_STATE_SIZE_LEN(len))
#define LC_AES_GCM_CTX_SIZE_LEN(len)                                           \
	(LC_AES_GCM_CTX_COMMON_SIZE + LC_AES_GCM_STATE_SIZE_LEN(len))

/* AES-GCM AEAD-algorithm */
extern const struct lc_aead *lc_aes_gcm_aead;

#define _LC_AES_GCM_SET_CTX(name)                                              \
	_LC_SYM_SET_CTX((&name->sym_ctx), lc_aes_ctr, name,                    \
			(sizeof(struct lc_aes_gcm_cryptor)))

#define LC_AES_GCM_SET_CTX(name)                                               \
	LC_AEAD_CTX(name, lc_aes_gcm_aead);                                    \
	_LC_AES_GCM_SET_CTX(((struct lc_aes_gcm_cryptor *)name->aead_state))
/// \endcond

/**
 * @brief Allocate AES GCM cryptor context on heap
 *
 * @param [out] ctx Allocated AES GCM cryptor context
 *
 * @return 0 on success, < 0 on error
 */
int lc_aes_gcm_alloc(struct lc_aead_ctx **ctx);

enum lc_aes_gcm_iv_type {
	lc_aes_gcm_iv_generate_new,
	lc_aes_gcm_iv_deterministic,
};

/**
 * @brief Generate IV, set the IV to the GCM state and return it to the caller
 *
 * The operation copies the fixed_field data into the IV.
 *
 * \note If fixed_field and iv are the same pointer, the fixed field data is not
 * copied to the iv buffer.
 *
 * \note If this API is used then the lc_aead_setkey should be invoked with NULL
 * as IV.
 *
 * \note If this API is to be used, it *must* be invoked after the API call of
 * lc_aead_setkey.
 *
 * IV generation types:
 *
 * * lc_aes_gcm_iv_generate_new: RBG-based construction as defined by
 *   SP 800-38D section 8.2.2 - the random field is generated with the
 *   internal fully seeded DRNG. In FIPS mode, the entire IV is generated
 *   by the DRNG, i.e. no fixed field is permissible.
 *
 * * lc_aes_gcm_iv_deterministic: Deterministic construction as defined by
 *   SP 800-38D section 8.2.1 - the caller provides the complete IV via the
 *   fixed_field parameter with fixed_field_len == ivlen. The leading
 *   (ivlen - 8) bytes form the fixed field and the trailing 8 bytes form
 *   the invocation field interpreted as a little-endian counter. The
 *   context enforces the IV uniqueness requirement of SP 800-38D section
 *   8.3 for a given key: the fixed field is bound to the context on first
 *   use, and the invocation field is tracked with an anti-reuse window
 *   (compare RFC 6479) - values above the highest seen counter are
 *   accepted, values within the trailing anti-reuse window
 *   (LC_AES_GCM_DET_IV_WINDOW_WORDS * 64 values) are accepted
 *   exactly once, and older or repeated values are rejected. This
 *   supports encryption pipelines that process messages out of order
 *   while never permitting an invocation field to repeat. A violation
 *   marks the IV state unusable for encryption and returns -EINVAL. The
 *   IV construction must be performed within the same cryptographic
 *   module boundary that encompasses this library.
 *
 * @param [in] ctx GCM context to set IV with
 * @param [in] fixed_field Fixed field data
 * @param [in] fixed_field_len Length of fixed field
 * @param [out] iv buffer with the IV set to the GCM state
 * @param [in] ivlen of the IV to be generated - the minimum length is 12
 * @param [in] type IV generation type
 *
 * @return 0 on succes, < 0 on error
 */
int lc_aes_gcm_generate_iv(struct lc_aead_ctx *ctx, const uint8_t *fixed_field,
			   size_t fixed_field_len, uint8_t *iv, size_t ivlen,
			   enum lc_aes_gcm_iv_type type);

/**
 * @brief Restrict the deterministic IV construction of this context to
 * an arithmetic subsequence of invocation field values
 *
 * A caller that stripes one key's invocation counters across several
 * contexts (counter mod stride selects the context) declares the
 * stripe here: the context accepts only invocation fields congruent to
 * offset modulo stride and tracks them by their index in the
 * subsequence, so the anti-reuse window spans
 * (LC_AES_GCM_DET_IV_WINDOW_WORDS * 64) subsequence steps - stride
 * times as many counter values - with unchanged memory. Uniqueness
 * enforcement is unchanged: every accepted invocation field is
 * accepted exactly once for the lifetime of the context, and values
 * outside the declared subsequence are rejected.
 *
 * Must be invoked after lc_aead_setkey and before the first
 * deterministic IV construction on the context.
 *
 * @param [in] ctx GCM context
 * @param [in] stride Subsequence stride (>= 1)
 * @param [in] offset Subsequence residue (< stride)
 *
 * @return 0 on success, < 0 on error (-EBUSY once the deterministic
 * construction was used)
 */
int lc_aes_gcm_det_iv_stride(struct lc_aead_ctx *ctx, uint64_t stride,
			     uint64_t offset);

/**
 * @brief Set the IV of a keyed AES-GCM context for decryption
 *
 * The result is the same as lc_aead_setkey(ctx, NULL, 0, iv, ivlen): the
 * stored key with the given (transmitted) IV, marked as an external IV so
 * that encryption with it stays refused in FIPS mode. The AES key schedule
 * and the GHASH key derived from the stored key when it was set are reused
 * instead of being derived again, which makes the call suitable for every
 * received message of a session.
 *
 * @param [in] ctx GCM context keyed with lc_aead_setkey
 * @param [in] iv IV received with the message
 * @param [in] ivlen Length of the IV (at least 4 bytes, 12 recommended)
 *
 * @return 0 on success, -ENOKEY without a stored key, < 0 on other errors
 */
int lc_aes_gcm_set_iv(struct lc_aead_ctx *ctx, const uint8_t *iv,
		      size_t ivlen);

/**
 * @brief Allocate stack memory for the AES GCM cryptor context
 *
 * @param [in] name Name of the stack variable
 */
#define LC_AES_GCM_CTX_ON_STACK(name)                                          \
	_Pragma("GCC diagnostic push") _Pragma(                                \
		"GCC diagnostic ignored \"-Wdeclaration-after-statement\"")    \
		_Pragma("GCC diagnostic ignored \"-Wcast-align\"")             \
			LC_ALIGNED_BUFFER(name##_ctx_buf, LC_AES_GCM_CTX_SIZE, \
					  LC_MEM_COMMON_ALIGNMENT);            \
	struct lc_aead_ctx *name = (struct lc_aead_ctx *)name##_ctx_buf;       \
	LC_AES_GCM_SET_CTX(name);                                              \
	lc_aead_zero(name);                                                    \
	_Pragma("GCC diagnostic pop")

#ifdef __cplusplus
}
#endif

#endif /* LC_AES_GCM_H */
