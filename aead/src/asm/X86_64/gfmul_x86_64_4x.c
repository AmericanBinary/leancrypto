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
 * Multi-block GHASH with PCLMULQDQ.
 *
 * The multiplication is the one of gfmu_x8664_impl (gfmul_x86_64.S,
 * Figure 6 of the Intel white paper "Intel Carry-Less Multiplication
 * Instruction and its Usage for Computing the GCM Mode", rev. 2.02):
 * operands are the 16-byte GCM blocks byte-reversed into one 128-bit
 * register, the 256-bit carry-less product is shifted left by one bit
 * and reduced modulo x^128 + x^7 + x^2 + x + 1.
 *
 * Four blocks are aggregated per reduction (section "Aggregated
 * reduction" of the same white paper):
 *
 *	X' = (X ^ C1) * H^4 ^ C2 * H^3 ^ C3 * H^2 ^ C4 * H
 *
 * The shift and the reduction are linear, so the four unreduced
 * products are added before one shift and one reduction. The result
 * equals four consecutive single-block steps X = (X ^ Ci) * H.
 *
 * All operations are carry-less multiplications, shifts and XORs on
 * registers; there are no table lookups and no branches on data, so the
 * code runs in constant time with respect to H, X and the input.
 *
 * Compiled with -mpclmul -mssse3 only (no AVX), selected by gcm.c when
 * the CPU reports PCLMULQDQ; every such CPU implements SSSE3.
 */

#include "gfmul_x86_64.h"
#include "ext_headers_internal.h"
#include "ext_headers_x86.h"

static inline __m128i gf_rev(__m128i v)
{
	const __m128i rev = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
					 12, 13, 14, 15);

	return _mm_shuffle_epi8(v, rev);
}

/* Add the unreduced carry-less product a * b to (lo, mid, hi) */
static inline void gf_clmul_acc(__m128i a, __m128i b, __m128i *lo,
				__m128i *mid, __m128i *hi)
{
	*lo = _mm_xor_si128(*lo, _mm_clmulepi64_si128(a, b, 0x00));
	*hi = _mm_xor_si128(*hi, _mm_clmulepi64_si128(a, b, 0x11));
	*mid = _mm_xor_si128(*mid, _mm_clmulepi64_si128(a, b, 0x10));
	*mid = _mm_xor_si128(*mid, _mm_clmulepi64_si128(a, b, 0x01));
}

/*
 * Shift the 256-bit product left by one bit and reduce it; the same
 * instruction sequence as gfmu_x8664_impl after its multiplication.
 */
static inline __m128i gf_reduce(__m128i lo, __m128i mid, __m128i hi)
{
	__m128i x3, x6, x7, x8, x9, x2, x4, x5;

	/* <x6:x3> holds the 256-bit product */
	x3 = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
	x6 = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));

	/* shift <x6:x3> left by one bit */
	x7 = _mm_srli_epi32(x3, 31);
	x8 = _mm_srli_epi32(x6, 31);
	x3 = _mm_slli_epi32(x3, 1);
	x6 = _mm_slli_epi32(x6, 1);
	x9 = _mm_srli_si128(x7, 12);
	x8 = _mm_slli_si128(x8, 4);
	x7 = _mm_slli_si128(x7, 4);
	x3 = _mm_or_si128(x3, x7);
	x6 = _mm_or_si128(x6, x8);
	x6 = _mm_or_si128(x6, x9);

	/* first phase of the reduction */
	x7 = _mm_slli_epi32(x3, 31);
	x8 = _mm_slli_epi32(x3, 30);
	x9 = _mm_slli_epi32(x3, 25);
	x7 = _mm_xor_si128(x7, x8);
	x7 = _mm_xor_si128(x7, x9);
	x8 = _mm_srli_si128(x7, 4);
	x7 = _mm_slli_si128(x7, 12);
	x3 = _mm_xor_si128(x3, x7);

	/* second phase of the reduction */
	x2 = _mm_srli_epi32(x3, 1);
	x4 = _mm_srli_epi32(x3, 2);
	x5 = _mm_srli_epi32(x3, 7);
	x2 = _mm_xor_si128(x2, x4);
	x2 = _mm_xor_si128(x2, x5);
	x2 = _mm_xor_si128(x2, x8);
	x3 = _mm_xor_si128(x3, x2);

	return _mm_xor_si128(x6, x3);
}

static inline __m128i gf_mul(__m128i a, __m128i b)
{
	__m128i lo = _mm_setzero_si128(), mid = _mm_setzero_si128(),
		hi = _mm_setzero_si128();

	gf_clmul_acc(a, b, &lo, &mid, &hi);
	return gf_reduce(lo, mid, hi);
}

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcast-align"

void gfmu_x8664_4x_init(uint64_t *Htable)
{
	__m128i h1, h2, h3, h4;

	LC_FPU_ENABLE;

	/* Htable[0..1] holds H as written by gfmu_x8664_init */
	h1 = _mm_loadu_si128((const __m128i *)Htable);
	h2 = gf_mul(h1, h1);
	h3 = gf_mul(h2, h1);
	h4 = gf_mul(h3, h1);
	_mm_storeu_si128((__m128i *)(Htable + 2), h2);
	_mm_storeu_si128((__m128i *)(Htable + 4), h3);
	_mm_storeu_si128((__m128i *)(Htable + 6), h4);

	LC_FPU_DISABLE;
}

void gfmu_x8664_blocks(uint64_t Xi[2], const uint64_t *Htable,
		       const uint8_t *in, size_t len)
{
	__m128i x, h1, h2, h3, h4;

	LC_FPU_ENABLE;

	x = gf_rev(_mm_loadu_si128((const __m128i *)Xi));
	h1 = _mm_loadu_si128((const __m128i *)Htable);
	h2 = _mm_loadu_si128((const __m128i *)(Htable + 2));
	h3 = _mm_loadu_si128((const __m128i *)(Htable + 4));
	h4 = _mm_loadu_si128((const __m128i *)(Htable + 6));

	while (len >= 64) {
		__m128i lo = _mm_setzero_si128(), mid = _mm_setzero_si128(),
			hi = _mm_setzero_si128();
		__m128i c1 = gf_rev(_mm_loadu_si128((const __m128i *)in));
		__m128i c2 =
			gf_rev(_mm_loadu_si128((const __m128i *)(in + 16)));
		__m128i c3 =
			gf_rev(_mm_loadu_si128((const __m128i *)(in + 32)));
		__m128i c4 =
			gf_rev(_mm_loadu_si128((const __m128i *)(in + 48)));

		gf_clmul_acc(_mm_xor_si128(x, c1), h4, &lo, &mid, &hi);
		gf_clmul_acc(c2, h3, &lo, &mid, &hi);
		gf_clmul_acc(c3, h2, &lo, &mid, &hi);
		gf_clmul_acc(c4, h1, &lo, &mid, &hi);
		x = gf_reduce(lo, mid, hi);

		in += 64;
		len -= 64;
	}

	while (len >= 16) {
		__m128i c = gf_rev(_mm_loadu_si128((const __m128i *)in));

		x = gf_mul(_mm_xor_si128(x, c), h1);

		in += 16;
		len -= 16;
	}

	_mm_storeu_si128((__m128i *)Xi, gf_rev(x));

	LC_FPU_DISABLE;
}

#pragma GCC diagnostic pop
