/*
 * Animagus (IACR ePrint 2026/229, revision 2026-10-23): a tweakable wide-block
 * mode, portable 32-bit C for Cortex-M (nRF52840, STM32H553). Algorithms 1 and
 * 2 of the paper, n = 128, P = P1 || P2 || Pbar with |P| >= 32 bytes:
 *
 *   A1 || A2 = H(Pbar || 10 || T)
 *   F  = E_head1(P1 ^ A2),  B = E_head2(P2 ^ A1)
 *   J  = E_seed(F ^ B),     F* = F ^ J,  B* = B ^ J
 *   Cbar = Pbar ^ CTR_ctr(J), block i = E_ctr(J ^ <i>_128), i = 0, 1, ...
 *   A3 || A4 = H(Cbar || 01 || T)
 *   C1 = E_head1(F*) ^ A4,  C2 = E_head2(B*) ^ A3
 *
 * Decryption inverts the two head layers with the inverse cipher
 * (D_head1, D_head2) and uses E_seed and E_ctr forward.
 *
 * Working keys (NIST SP 800-108r1, counter mode, PRF = the profile's HMAC):
 *   K_u = MSB_k( HMAC(K_M, <1>_32 || "animagus/u" || 0x00 || <k>_32) ),
 *   u in {head1, head2, seed, ctr, hash}.
 *
 * Profiles (H and the bit order of the hash inputs; see python/animagus_ref.py):
 *   ANIM_HMAC_SHA3_256    Animagus-AES-v2, the paper's instantiation. The role
 *                         codes are two bits (FIPS 202 order), so the tweak and
 *                         the end of each hash input are not byte aligned.
 *   ANIM_HMAC_SHA256      Animagus-AES-SHA256-v1, the alternative for n = 128:
 *                         HMAC-SHA-256, role codes in FIPS 180-4 bit order.
 *   ANIM_HMAC_SHA3_256_B8 NOT A SPECIFICATION: the first profile with the role
 *                         code padded to one byte (0x01 / 0x02). Only for
 *                         measuring what the two-bit code costs on SHA-3
 *                         hardware that accepts byte strings only (STM32H5).
 */
#pragma once
#include "aes.h"
#include "keccak.h"
#include "sha256.h"

#define ANIM_MIN_LEN 32
#define ANIM_TWEAK_LEN 16

enum anim_hash {
	ANIM_HMAC_SHA3_256 = 0,
	ANIM_HMAC_SHA256 = 1,
	ANIM_HMAC_SHA3_256_B8 = 2
};

/* Build options (code-size measurements): 0 removes a hash. */
#ifndef ANIM_WITH_SHA3
#define ANIM_WITH_SHA3 1
#endif
#ifndef ANIM_WITH_SHA256
#define ANIM_WITH_SHA256 1
#endif

typedef union {
#if ANIM_WITH_SHA3
	hmac_sha3_256_key s3;
#endif
#if ANIM_WITH_SHA256
	hmac_sha256_key s2;
#endif
} anim_hkey;

typedef struct {
	aes_key head1, head2, seed, ctr;
	aes_dec_key head1_d, head2_d;
	int hash;
	anim_hkey hk;
} anim_ctx;

/*
 * hash:         ANIM_HMAC_SHA3_256, ANIM_HMAC_SHA256 or ANIM_HMAC_SHA3_256_B8
 * hash_impl:    KECCAK_IMPL_* or SHA256_IMPL_* (sha256.h, keccak.h). With
 *               ANIM_HMAC_SHA3_256, KECCAK_IMPL_H5 puts the key derivation
 *               on the SHA-3 hardware and the core hash (not byte aligned)
 *               on KECCAK_IMPL_BI32.
 * aes_impl:     backend of the forward cipher (aes.h)
 * aes_dec_impl: backend of the inverse cipher (aes.h)
 * The key derivation uses the same HMAC as the core hash.
 */
void anim_setkey(anim_ctx *c, const u8 *master_key, size_t key_len, int hash,
		 int hash_impl, int aes_impl, int aes_dec_impl);
/* dst may equal src (in-place operation). len >= ANIM_MIN_LEN. */
void anim_encrypt(const anim_ctx *c, u8 *dst, const u8 *src, size_t len,
		  const u8 tweak[ANIM_TWEAK_LEN]);
void anim_decrypt(const anim_ctx *c, u8 *dst, const u8 *src, size_t len,
		  const u8 tweak[ANIM_TWEAK_LEN]);
void anim_wipe(anim_ctx *c);
