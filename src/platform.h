/*
 * Platform layer: everything that is specific to the board. Implemented by
 * board/platform_nrf52.c (nRF52840), board/stm32h553/platform_stm32h553.c
 * (STM32H553) and board/platform_host.c (host tests).
 */
#pragma once
#include "common.h"

void platform_init(void);
const char *platform_name(void);

/* Console output (blocking). */
void platform_write(const char *s, size_t n);

/* Free-running cycle counter (DWT->CYCCNT on Cortex-M4) and its frequency. */
u32 platform_cycles(void);
u32 platform_cycles_hz(void);

/* Hardware AES-128 (nRF52840 ECB peripheral). The bytes are in the order of
 * FIPS 197 (key[0] and in[0] first). platform_has_ecb() returns 0 when there
 * is no such peripheral; platform_ecb_encrypt() must then not be called. */
int platform_has_ecb(void);
void platform_ecb_encrypt(const u8 key[16], const u8 in[16], u8 out[16]);

/* CryptoCell-310 (nRF52840): AES-128 ECB encryption or decryption of len
 * bytes (a multiple of 16; out may equal in), and the SHA-256 compression
 * function applied to nblocks 64-byte blocks, starting from and updating
 * the chaining value st[0..7] (H0..H7). platform_has_cc310() returns 0 when
 * there is no CryptoCell; the other two must then not be called. */
int platform_has_cc310(void);
void platform_cc310_aes_ecb(const u8 key[16], int decrypt, const u8 *in, u8 *out,
			    size_t len);
void platform_cc310_sha256_blocks(u32 st[8], const u8 *in, size_t nblocks);

/* STM32H5 AES peripheral (RM0481, section 39): AES-128 and AES-256, ECB, both
 * directions, polled. platform_h5_aes_key() makes a key current: id names one
 * (key, direction) pair (aes.c gives every key schedule its own id), and the
 * driver writes the key registers, and for decryption runs the key
 * preparation, only when id differs from that of the current key.
 * platform_h5_aes_block() processes one block with the current key; the
 * words are the little-endian loads of the 16 bytes (FIPS 197 order), which
 * the peripheral's byte swapping (DATATYPE = 10) turns into its big-endian
 * block. platform_h5_aes_forget() overwrites the key registers. */
int platform_has_h5_aes(void);
void platform_h5_aes_key(u32 id, const u8 *key, size_t key_len, int decrypt);
void platform_h5_aes_block(const u32 in[4], u32 out[4]);
void platform_h5_aes_forget(void);

/* STM32H5 HASH peripheral (RM0481, section 40), polled. alg 0 = SHA2-256,
 * 1 = SHA3-256. platform_h5_hmac() runs the peripheral's HMAC mode (key,
 * message, key) on the message a || b, where b (0..64 bytes) ends with
 * b_lastbits valid bits (1..8; FIPS 180-4 bit order). SHA-2 accepts bit
 * strings; with SHA-3 the peripheral takes whole bytes only (RM0481: NBLW
 * bits 0 to 2 forced to zero), so b_lastbits must then be 8. The key must not
 * be longer than the block of the hash (64 / 136 bytes). */
int platform_has_h5_hash(void);
void platform_h5_hmac(int alg, const u8 *key, size_t key_len, const u8 *a, size_t a_len,
		      const u8 *b, size_t b_len, unsigned b_lastbits, u8 out[32]);
void platform_h5_hash(int alg, const u8 *msg, size_t len, u8 out[32]);

/* Status LEDs (no-op where there are none). */
void platform_led(int idx, int on);

/* End of the program; status 0 = success. Never returns. */
void platform_halt(int status) __attribute__((noreturn));
