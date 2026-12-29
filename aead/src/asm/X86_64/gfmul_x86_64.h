/*
 * Copyright (C) 2025 - 2026, Stephan Mueller <smueller@chronox.de>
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

#ifndef GFMUL_X86_64_H
#define GFMUL_X86_64_H

#include "lc_aes_gcm.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifdef LC_HOST_X86_64

void gfmu_x8664(uint64_t a[2], const uint64_t *Htable);
void gfmu_x8664_init(uint64_t *Htable, const uint64_t H[2]);

#ifndef LINUX_KERNEL
/*
 * Multi-block GHASH (gfmul_x86_64_4x.c), user space only: the kernel
 * build has no PCLMULQDQ intrinsics header and keeps the block-wise
 * GHASH.
 */
#define LC_GCM_X86_64_BLOCKS 1
/* H^2, H^3, H^4 into Htable[2..7] after gfmu_x8664_init */
void gfmu_x8664_4x_init(uint64_t *Htable);
/* Xi = (Xi ^ in[i]) * H for every 16-byte block, len a multiple of 16 */
void gfmu_x8664_blocks(uint64_t Xi[2], const uint64_t *Htable,
		       const uint8_t *in, size_t len);
#endif

#else /* LC_HOST_X86_64 */

static inline void gfmu_x8664(uint64_t a[2], const uint64_t *Htable)
{
	(void)a;
	(void)Htable;
}

static inline void gfmu_x8664_init(uint64_t *Htable, const uint64_t H[2])
{
	(void)Htable;
	(void)H;
}

#endif /* LC_HOST_X86_64 */

#ifdef __cplusplus
}
#endif

#endif /* GFMUL_X86_64_H */
