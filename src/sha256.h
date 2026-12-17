/*
 * SHA-256 and HMAC-SHA-256 (FIPS 180-4, FIPS 198-1).
 *   SHA256_IMPL_UNROLLED - the scalar backend of the original repository with
 *                          the round loop unrolled by eight (variable roles
 *                          rotated instead of moved). Default.
 *   SHA256_IMPL_REF      - the scalar backend of the original, unchanged.
 *   SHA256_IMPL_CC310    - the HASH engine of the CryptoCell-310 (nRF52840)
 *                          computes the compression function; padding and
 *                          HMAC are done here, so that HMAC can start from
 *                          the precomputed ipad/opad states.
 *   SHA256_IMPL_H5       - the HASH peripheral of the STM32H553 in its HMAC
 *                          mode: the key is kept raw and written to the
 *                          peripheral twice per MAC (inner and outer key);
 *                          the peripheral pads, also bit strings (NBLW).
 * With the software and CryptoCell backends the ipad/opad states are
 * precomputed per key, as for HMAC-SHA3-256.
 *
 * Build options (memory measurements): SHA256_WITH_SW, SHA256_WITH_REF,
 * SHA256_WITH_CC310, SHA256_WITH_H5 (0 removes the backend).
 */
#pragma once
#include "common.h"

enum {
	SHA256_IMPL_UNROLLED = 0,
	SHA256_IMPL_REF = 1,
	SHA256_IMPL_CC310 = 2,
	SHA256_IMPL_H5 = 3
};

#ifndef SHA256_WITH_SW
#define SHA256_WITH_SW 1
#endif
#ifndef SHA256_WITH_REF
#define SHA256_WITH_REF 1
#endif
#if defined(CHIP_STM32H553)
#ifndef SHA256_WITH_CC310
#define SHA256_WITH_CC310 0
#endif
#ifndef SHA256_WITH_H5
#define SHA256_WITH_H5 1
#endif
#endif
#ifndef SHA256_WITH_CC310
#define SHA256_WITH_CC310 1
#endif
#ifndef SHA256_WITH_H5
#define SHA256_WITH_H5 0
#endif

#define SHA256_BLOCK 64

void sha256(const u8 *msg, size_t len, u8 out[32], int impl);

typedef struct {
	union {
		struct {
			u32 inner[8]; /* state after K0 ^ ipad */
			u32 outer[8]; /* state after K0 ^ opad */
		};
		u8 key[SHA256_BLOCK]; /* SHA256_IMPL_H5: the key K0 */
	};
#if SHA256_WITH_H5
	u32 key_len; /* SHA256_IMPL_H5 */
#endif
	int impl;
} hmac_sha256_key;

void hmac_sha256_setkey(hmac_sha256_key *k, const u8 *key, size_t key_len,
			int impl);
void hmac_sha256(const hmac_sha256_key *k, const u8 *a, size_t a_len,
		 const u8 *b, size_t b_len, u8 out[32]);
/* MAC over the bit string a || b, where a is whole bytes and b (1..64 bytes)
 * ends with b_lastbits valid bits (1..8) in its last byte, FIPS 180-4 bit
 * order (most significant bit first). Used for the hash inputs of Animagus,
 * whose two-bit role code leaves the tweak and the message end unaligned. */
void hmac_sha256_bits(const hmac_sha256_key *k, const u8 *a, size_t a_len,
		      const u8 *b, size_t b_len, unsigned b_lastbits, u8 out[32]);
