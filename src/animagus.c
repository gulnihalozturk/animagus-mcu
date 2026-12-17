/* Animagus core; see animagus.h. */
#include "animagus.h"
#include "platform.h"

static const char *const roles[5] = {"head1", "head2", "seed", "ctr", "hash"};

static inline int is_sha3(int hash) { return hash != ANIM_HMAC_SHA256; }

/* The hash key of the profile, set from a raw key (KDF and working key). */
static void hkey_set(anim_hkey *h, int hash, const u8 *key, size_t key_len,
		     int hash_impl)
{
#if ANIM_WITH_SHA3
	if (is_sha3(hash) || !ANIM_WITH_SHA256) {
		hmac_sha3_256_setkey(&h->s3, key, key_len, hash_impl);
		return;
	}
#endif
#if ANIM_WITH_SHA256
	hmac_sha256_setkey(&h->s2, key, key_len, hash_impl);
#endif
	(void)hash;
}

static void hmac_bytes(const anim_hkey *h, int hash, const u8 *m, size_t len,
		       u8 out[32])
{
#if ANIM_WITH_SHA3
	if (is_sha3(hash) || !ANIM_WITH_SHA256) {
		hmac_sha3_256(&h->s3, m, len, NULL, 0, out);
		return;
	}
#endif
#if ANIM_WITH_SHA256
	hmac_sha256(&h->s2, m, len, NULL, 0, out);
#endif
	(void)hash;
}

void anim_setkey(anim_ctx *c, const u8 *mk, size_t key_len, int hash,
		 int hash_impl, int aes_impl, int aes_dec_impl)
{
	anim_hkey kdf;
	u8 fixed[4 + 15 + 1 + 4], wk[5][32];
	int u;
	/* KECCAK_IMPL_H5 = the SHA-3 hardware of the STM32H553 wherever the
	 * input is whole bytes. The key derivation hashes bytes in every
	 * profile; the core hash of Animagus-SHA3 does not (two-bit role code),
	 * so its key is set up for the bit-interleaved software Keccak. */
	const int core_impl =
		(hash == ANIM_HMAC_SHA3_256 && hash_impl == KECCAK_IMPL_H5) ? KECCAK_IMPL_BI32
									    : hash_impl;

	CHECK(key_len == 16 || key_len == 24 || key_len == 32);
	memset(c, 0, sizeof(*c));
	c->hash = hash;
	hkey_set(&kdf, hash, mk, key_len, hash_impl);
	for (u = 0; u < 5; u++) {
		const size_t rl = strlen(roles[u]);
		size_t n = 0;

		store_be32(fixed, 1);
		n = 4;
		memcpy(fixed + n, "animagus/", 9);
		n += 9;
		memcpy(fixed + n, roles[u], rl);
		n += rl;
		fixed[n++] = 0x00;
		store_be32(fixed + n, (u32)(8 * key_len));
		n += 4;
		hmac_bytes(&kdf, hash, fixed, n, wk[u]); /* MSB_k: first key_len bytes */
	}
	aes_setkey(&c->head1, wk[0], key_len, aes_impl);
	aes_setkey(&c->head2, wk[1], key_len, aes_impl);
	aes_setkey(&c->seed, wk[2], key_len, aes_impl);
	aes_setkey(&c->ctr, wk[3], key_len, aes_impl);
	aes_setkey_dec(&c->head1_d, wk[0], key_len, aes_dec_impl);
	aes_setkey_dec(&c->head2_d, wk[1], key_len, aes_dec_impl);
	hkey_set(&c->hk, hash, wk[4], key_len, core_impl);
	wipe(&kdf, sizeof(kdf));
	wipe(wk, sizeof(wk));
}

/*
 * H(tail || r || T) for r = 10 (plaintext side, ct = 0) or 01 (ciphertext
 * side, ct = 1). The 130-bit suffix r || T is built as 17 bytes whose last
 * byte holds two valid bits, in the bit order of the hash standard:
 *   FIPS 202 (SHA-3, least significant bit first): r = 0x01 / 0x02 in the
 *     low bits of byte 0, then T shifted up by two bits;
 *   FIPS 180-4 (SHA-256, most significant bit first): r = 0x80 / 0x40 in the
 *     high bits of byte 0, then T shifted down by two bits.
 * The measurement-only B8 profile uses the byte r (0x01 / 0x02) followed by
 * the 16 tweak bytes (17 whole bytes).
 */
static void core_hash(const anim_ctx *c, const u8 *tail, size_t tail_len,
		      int ct, const u8 T[16], u8 out[32])
{
	u8 b[17];
	int i;

#if ANIM_WITH_SHA3
	if (c->hash == ANIM_HMAC_SHA3_256_B8) {
		b[0] = ct ? 0x02 : 0x01;
		memcpy(b + 1, T, 16);
		hmac_sha3_256(&c->hk.s3, tail, tail_len, b, 17, out);
		return;
	}
	if (c->hash == ANIM_HMAC_SHA3_256 || !ANIM_WITH_SHA256) {
		b[0] = (u8)((ct ? 0x02 : 0x01) | (T[0] << 2));
		for (i = 1; i < 16; i++)
			b[i] = (u8)((T[i - 1] >> 6) | (T[i] << 2));
		b[16] = (u8)(T[15] >> 6);
		hmac_sha3_256_bits(&c->hk.s3, tail, tail_len, b, 17, 2, out);
		return;
	}
#endif
#if ANIM_WITH_SHA256
	b[0] = (u8)((ct ? 0x40 : 0x80) | (T[0] >> 2));
	for (i = 1; i < 16; i++)
		b[i] = (u8)((T[i - 1] << 6) | (T[i] >> 2));
	b[16] = (u8)(T[15] << 6);
	hmac_sha256_bits(&c->hk.s2, tail, tail_len, b, 17, 2, out);
#endif
	(void)i;
}

void anim_encrypt(const anim_ctx *c, u8 *dst, const u8 *src, size_t len,
		  const u8 tweak[ANIM_TWEAK_LEN])
{
	u8 x[32], f[16], b[16], j[16], c1[16], c2[16];
	const size_t tl = len - 32;

	CHECK(len >= ANIM_MIN_LEN);
	core_hash(c, src + 32, tl, 0, tweak, x); /* A1 = x[0..15], A2 = x[16..31] */
	xor_bytes(f, src, x + 16, 16);
	xor_bytes(b, src + 16, x, 16);
	aes_encrypt(&c->head1, f, f);
	aes_encrypt(&c->head2, b, b);
	xor_bytes(j, f, b, 16);
	aes_encrypt(&c->seed, j, j);
	xor_bytes(f, f, j, 16); /* F* */
	xor_bytes(b, b, j, 16); /* B* */
	/* The output head layer depends on J only, not on the tail: computed
	 * before CTR and the second hash (the order the latency analysis of the
	 * paper assumes; on a single core it changes nothing else). */
	aes_encrypt(&c->head1, c1, f);
	aes_encrypt(&c->head2, c2, b);
	if (tl)
		aes_ctr_be_xor(&c->ctr, j, src + 32, dst + 32, tl);
	core_hash(c, dst + 32, tl, 1, tweak, x); /* A3 = x[0..15], A4 = x[16..31] */
	xor_bytes(dst, c1, x + 16, 16);
	xor_bytes(dst + 16, c2, x, 16);
	wipe(f, 16);
	wipe(b, 16);
	wipe(j, 16);
	wipe(x, 32);
}

void anim_decrypt(const anim_ctx *c, u8 *dst, const u8 *src, size_t len,
		  const u8 tweak[ANIM_TWEAK_LEN])
{
	u8 x[32], f[16], b[16], j[16], p1[16], p2[16];
	const size_t tl = len - 32;

	CHECK(len >= ANIM_MIN_LEN);
	core_hash(c, src + 32, tl, 1, tweak, x); /* A3, A4 */
	xor_bytes(f, src, x + 16, 16);
	xor_bytes(b, src + 16, x, 16);
	aes_decrypt(&c->head1_d, f, f); /* F* */
	aes_decrypt(&c->head2_d, b, b); /* B* */
	xor_bytes(j, f, b, 16);
	aes_encrypt(&c->seed, j, j);
	xor_bytes(f, f, j, 16); /* F */
	xor_bytes(b, b, j, 16); /* B */
	aes_decrypt(&c->head1_d, p1, f);
	aes_decrypt(&c->head2_d, p2, b);
	if (tl)
		aes_ctr_be_xor(&c->ctr, j, src + 32, dst + 32, tl);
	core_hash(c, dst + 32, tl, 0, tweak, x); /* A1, A2 */
	xor_bytes(dst, p1, x + 16, 16);
	xor_bytes(dst + 16, p2, x, 16);
	wipe(f, 16);
	wipe(b, 16);
	wipe(j, 16);
	wipe(x, 32);
}

void anim_wipe(anim_ctx *c)
{
	if (c->ctr.impl == AES_IMPL_H5 || c->head1_d.impl == AES_IMPL_H5)
		platform_h5_aes_forget();
	wipe(c, sizeof(*c));
}
