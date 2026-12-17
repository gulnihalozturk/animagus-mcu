/*
 * Self-tests, run on the target before any benchmark. Every backend of the
 * chip is tested through the same functions as the benchmark uses:
 *   AES        - FIPS 197 Appendix C (AES-128/192/256, software); the
 *                hardware of the chip (nRF52840: ECB peripheral, CryptoCell;
 *                STM32H553: AES peripheral) against FIPS 197 and the
 *                software AES (single blocks, the counter of Animagus, XCTR);
 *                STM32H553: interleaved keys and directions (key reloads)
 *   AES^-1     - table, constant-time and hardware inverse ciphers:
 *                FIPS 197 and random round trips
 *   Keccak     - SHA3-256("abc"), SHA3-256(""), bit-interleaved permutation
 *                against the 64-bit reference on random states; STM32H553
 *                SHA-3 hardware against software, random lengths
 *   SHA-256    - SHA-256("abc"); hardware against software, random lengths
 *   hash, HMAC - 90 known answers from Python hashlib/hmac (kat_prims.h),
 *                at several message split points, every backend
 *   HMAC bits  - bit-granular HMACs against the byte-oriented ones; the
 *                STM32H553 HMAC-SHA-256 on bit strings (1..8 valid bits in
 *                the last byte) against software
 *   Animagus   - 321 known answers (src/kat_animagus.h): the repository's
 *                normative vectors and python/animagus_ref.py, 3 profiles;
 *                software AES and hashes for every key size, the reference
 *                hash backends and the constant-time inverse cipher, and
 *                the hardware configuration of the chip; out of place and
 *                in place
 *   POLYVAL, XCTR, HCTR2 - the official vectors of https://github.com/google/hctr2
 *                (96, 180 and 700): all four POLYVAL implementations, and
 *                the AES configurations of the two chips (encryption and
 *                decryption); the GHASH reduction tables against their
 *                bit-serial definition
 *   AES-XTS    - 14 known answers from Python `cryptography` (kat_prims.h)
 */
#include "selftest.h"
#include "platform.h"
#include "print.h"
#include "arena.h"
#include "hctr2.h"
#include "animagus.h"
#include "testvecs/hctr2_testvecs.h"
#include "testvecs/polyval_testvecs.h"
#include "testvecs/xctr_testvecs.h"
#include "xts.h"

#include "kat_prims.h"
#include "kat_animagus.h"

#ifndef SELFTEST_FULL_SPLITS
#define SELFTEST_FULL_SPLITS 0 /* 1: every split point, as on AArch64 */
#endif

static int failures, checks;

#define EXPECT(cond, ...)                                                      \
	do {                                                                   \
		checks++;                                                      \
		if (!(cond)) {                                                 \
			failures++;                                            \
			xprintf("  FAIL: " __VA_ARGS__);                       \
			xprintf("\n");                                         \
		}                                                              \
	} while (0)

static u32 rng_state = 0x2545f491u;

static u32 rnd32(void)
{
	u32 x = rng_state;

	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	return rng_state = x;
}

static void rnd_bytes(u8 *p, size_t n)
{
	while (n--)
		*p++ = (u8)rnd32();
}

static int hexval(char c)
{
	return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10;
}

static int hexeq(const u8 *a, const char *hex, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (a[i] != (u8)(16 * hexval(hex[2 * i]) + hexval(hex[2 * i + 1])))
			return 0;
	return 1;
}

static void report(const char *name, int f0, int c0)
{
	xprintf("  %-44s %s (%d checks)\n", name, failures == f0 ? "ok" : "FAILED",
		checks - c0);
}

static const struct {
	size_t klen;
	const char *ct;
} fips197[] = {{16, "69c4e0d86a7b0430d8cdb78070b4c55a"},
	       {24, "dda97ca4864cdfe06eaf70a0ec0d7191"},
	       {32, "8ea2b7ca516745bfeafc49904b496089"}};

static void unhex(u8 *out, const char *hex, size_t n)
{
	size_t j;

	for (j = 0; j < n; j++)
		out[j] = (u8)(16 * hexval(hex[2 * j]) + hexval(hex[2 * j + 1]));
}

static const char *aes_name(int impl)
{
	static const char *const n[] = {"software", "ECB", "CryptoCell", "constant-time",
					"STM32H5 AES"};

	return n[impl];
}

/* Whether the AES backend impl serves keys of klen bytes on this chip. */
static int aes_avail(int impl, size_t klen)
{
	switch (impl) {
	case AES_IMPL_SW:
	case AES_IMPL_CT:
		return 1;
	case AES_IMPL_ECB:
		return klen == 16 && platform_has_ecb();
	case AES_IMPL_CC310:
		return klen == 16 && platform_has_cc310();
	case AES_IMPL_H5:
		return klen != 24 && platform_has_h5_aes();
	}
	return 0;
}

static size_t rnd_klen(int impl)
{
	static const size_t kl[3] = {16, 24, 32};
	size_t k;

	do
		k = kl[rnd32() % 3];
	while (!aes_avail(impl, k));
	return k;
}

static void test_aes(void)
{
	u8 *in = arena_a, *o1 = arena_b, *o2 = arena_b + 2048;
	u8 key[32], pt[16], ct[16], back[16];
	size_t i, j;
	aes_key k, kh;
	aes_dec_key kd;
	int f0 = failures, c0 = checks, di, hw;
	static const int dec_impls[4] = {AES_IMPL_SW, AES_IMPL_CT, AES_IMPL_CC310,
					 AES_IMPL_H5};
	static const int fwd_hw[3] = {AES_IMPL_ECB, AES_IMPL_CC310, AES_IMPL_H5};

	for (j = 0; j < 32; j++)
		key[j] = (u8)j;
	for (j = 0; j < 16; j++)
		pt[j] = (u8)(0x11 * j);
	for (i = 0; i < 3; i++) {
		aes_setkey(&k, key, fips197[i].klen, AES_IMPL_SW);
		aes_encrypt(&k, ct, pt);
		EXPECT(hexeq(ct, fips197[i].ct, 16), "AES-%u (software), FIPS 197",
		       (unsigned)(8 * fips197[i].klen));
	}
	report("AES-128/192/256 software, FIPS 197 App. C", f0, c0);

	/* Inverse cipher: table, constant-time and CryptoCell backends */
	for (di = 0; di < 4; di++) {
		const int impl = dec_impls[di];
		char name[96];

		if (!aes_avail(impl, 16))
			continue;
		f0 = failures;
		c0 = checks;
		for (j = 0; j < 32; j++)
			key[j] = (u8)j;
		for (i = 0; i < 3; i++) {
			if (!aes_avail(impl, fips197[i].klen))
				continue;
			unhex(ct, fips197[i].ct, 16);
			EXPECT(aes_setkey_dec(&kd, key, fips197[i].klen, impl) == impl,
			       "AES^-1 backend %s selected", aes_name(impl));
			aes_decrypt(&kd, back, ct);
			EXPECT(!memcmp(back, pt, 16), "AES-%u inverse (%s), FIPS 197",
			       (unsigned)(8 * fips197[i].klen), aes_name(impl));
		}
		for (i = 0; i < 96; i++) {
			u8 r[32], x[16], y[16];
			const size_t kl = rnd_klen(impl);

			rnd_bytes(r, sizeof(r));
			rnd_bytes(x, 16);
			aes_setkey(&k, r, kl, AES_IMPL_SW);
			aes_setkey_dec(&kd, r, kl, impl);
			aes_encrypt(&k, y, x);
			aes_decrypt(&kd, back, y);
			EXPECT(!memcmp(back, x, 16), "AES^-1 (%s) round trip %u", aes_name(impl),
			       (unsigned)i);
		}
		memcpy(name, "AES^-1 ", 7);
		strcpy(name + 7, aes_name(impl));
		strcat(name, impl == AES_IMPL_CC310 ? ": FIPS 197, round trips"
			     : impl == AES_IMPL_H5  ? ", 128/256: FIPS 197, round trips"
						    : ", 128-256: FIPS 197, round trips");
		report(name, f0, c0);
	}

	/* Forward hardware backends against FIPS 197 and the software AES,
	 * single blocks, the counter of Animagus and XCTR */
	for (di = 0; di < 3; di++) {
		char name[96];

		hw = fwd_hw[di];
		if (!aes_avail(hw, 16)) {
			xprintf("  %-44s skipped (not on this chip)\n", aes_name(hw));
			continue;
		}
		f0 = failures;
		c0 = checks;
		for (j = 0; j < 32; j++)
			key[j] = (u8)j;
		for (j = 0; j < 16; j++)
			pt[j] = (u8)(0x11 * j);
		EXPECT(aes_setkey(&kh, key, 16, hw) == hw, "%s backend selected", aes_name(hw));
		aes_encrypt(&kh, ct, pt);
		EXPECT(hexeq(ct, fips197[0].ct, 16), "AES-128 (%s), FIPS 197", aes_name(hw));
		for (i = 1; i < 3; i++) {
			const size_t kl = fips197[i].klen;

			if (aes_avail(hw, kl)) {
				EXPECT(aes_setkey(&kh, key, kl, hw) == hw, "%s AES-%u selected",
				       aes_name(hw), (unsigned)(8 * kl));
				aes_encrypt(&kh, ct, pt);
				EXPECT(hexeq(ct, fips197[i].ct, 16), "AES-%u (%s), FIPS 197",
				       (unsigned)(8 * kl), aes_name(hw));
			} else {
				EXPECT(aes_setkey(&kh, key, kl, hw) == AES_IMPL_SW,
				       "AES-%u falls back to software (%s)", (unsigned)(8 * kl),
				       aes_name(hw));
			}
		}
		for (i = 0; i < 64; i++) {
			const size_t kl = rnd_klen(hw);

			rnd_bytes(key, kl);
			rnd_bytes(pt, 16);
			aes_setkey(&k, key, kl, AES_IMPL_SW);
			aes_setkey(&kh, key, kl, hw);
			aes_encrypt(&k, ct, pt);
			aes_encrypt(&kh, back, pt);
			EXPECT(!memcmp(ct, back, 16), "%s vs software, block %u", aes_name(hw),
			       (unsigned)i);
		}
		for (i = 0; i < 24; i++) {
			const size_t len = rnd32() % 1200, kl = rnd_klen(hw);

			rnd_bytes(key, kl);
			rnd_bytes(pt, 16);
			rnd_bytes(in, len);
			aes_setkey(&k, key, kl, AES_IMPL_SW);
			aes_setkey(&kh, key, kl, hw);
			if (i & 1) {
				aes_xctr_xor(&k, pt, in, o1, len);
				aes_xctr_xor(&kh, pt, in, o2, len);
			} else {
				aes_ctr_be_xor(&k, pt, in, o1, len);
				aes_ctr_be_xor(&kh, pt, in, o2, len);
			}
			EXPECT(!memcmp(o1, o2, len), "%s vs software, %s length %u",
			       aes_name(hw), (i & 1) ? "XCTR" : "CTR", (unsigned)len);
		}
		memcpy(name, "AES ", 4);
		strcpy(name + 4, aes_name(hw));
		strcat(name, ": FIPS 197, vs software");
		report(name, f0, c0);
	}

	/* STM32H553: the driver keeps one key in the peripheral and reloads it
	 * when the key or the direction changes; interleave three keys and both
	 * directions as Animagus does (E_h1, E_h2, E_seed, D_h1, ...). */
	if (aes_avail(AES_IMPL_H5, 16)) {
		aes_key sk[3], hk[3];
		aes_dec_key sd[3], hd[3];

		f0 = failures;
		c0 = checks;
		for (i = 0; i < 3; i++) {
			const size_t kl = i == 2 ? 32 : 16;

			rnd_bytes(key, kl);
			aes_setkey(&sk[i], key, kl, AES_IMPL_SW);
			aes_setkey(&hk[i], key, kl, AES_IMPL_H5);
			aes_setkey_dec(&sd[i], key, kl, AES_IMPL_SW);
			aes_setkey_dec(&hd[i], key, kl, AES_IMPL_H5);
		}
		for (i = 0; i < 200; i++) {
			const u32 r = rnd32();
			const int w = (int)(r % 3), dec = (int)((r >> 8) & 1);

			rnd_bytes(pt, 16);
			if (dec) {
				aes_decrypt(&sd[w], ct, pt);
				aes_decrypt(&hd[w], back, pt);
			} else {
				aes_encrypt(&sk[w], ct, pt);
				aes_encrypt(&hk[w], back, pt);
			}
			EXPECT(!memcmp(ct, back, 16), "STM32H5 AES, interleaved step %u",
			       (unsigned)i);
		}
		for (i = 0; i < 3; i++)
			aes_wipe(&hk[i]);
		report("STM32H5 AES: 3 keys x 2 directions, mixed", f0, c0);
	}
}

static void test_hashes(void)
{
	static const char abc3[] =
		"3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532";
	static const char empty3[] =
		"a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a";
	static const char abc2[] =
		"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
	u64 *a = (u64 *)(void *)arena_a, *b = (u64 *)(void *)(arena_a + 256);
	u32 *w = (u32 *)(void *)(arena_a + 512);
	u8 d[32];
	int i, t, f0 = failures, c0 = checks;

	sha3_256((const u8 *)"abc", 3, d, KECCAK_IMPL_BI32);
	EXPECT(hexeq(d, abc3, 32), "SHA3-256(abc), bit-interleaved");
	sha3_256((const u8 *)"abc", 3, d, KECCAK_IMPL_REF64);
	EXPECT(hexeq(d, abc3, 32), "SHA3-256(abc), 64-bit reference");
	sha3_256((const u8 *)"", 0, d, KECCAK_IMPL_BI32);
	EXPECT(hexeq(d, empty3, 32), "SHA3-256(), bit-interleaved");
	sha3_256((const u8 *)"", 0, d, KECCAK_IMPL_REF64);
	EXPECT(hexeq(d, empty3, 32), "SHA3-256(), 64-bit reference");
	for (t = 0; t < 16; t++) {
		for (i = 0; i < 25; i++)
			a[i] = ((u64)rnd32() << 32) | rnd32();
		keccak_to_bi32(w, a);
		keccak_from_bi32(b, w);
		EXPECT(!memcmp(a, b, 200), "bit interleaving round trip");
		keccak_f1600_ref64(a);
		keccak_f1600_bi32(w);
		keccak_from_bi32(b, w);
		EXPECT(!memcmp(a, b, 200), "Keccak-f bit-interleaved vs reference");
	}
	if (platform_has_h5_hash()) {
		sha3_256((const u8 *)"abc", 3, d, KECCAK_IMPL_H5);
		EXPECT(hexeq(d, abc3, 32), "SHA3-256(abc), STM32H5 HASH");
		sha3_256((const u8 *)"", 0, d, KECCAK_IMPL_H5);
		EXPECT(hexeq(d, empty3, 32), "SHA3-256(), STM32H5 HASH");
		for (t = 0; t < 24; t++) {
			const size_t len = rnd32() % 1500;
			u8 d2[32];

			rnd_bytes(arena_b, len);
			sha3_256(arena_b, len, d, KECCAK_IMPL_BI32);
			sha3_256(arena_b, len, d2, KECCAK_IMPL_H5);
			EXPECT(!memcmp(d, d2, 32), "SHA3-256 STM32H5 vs software, length %u",
			       (unsigned)len);
		}
	}
	report(platform_has_h5_hash() ? "SHA3-256 / Keccak-f[1600] (software x2, H5)"
				      : "SHA3-256 / Keccak-f[1600] (both backends)", f0, c0);

	f0 = failures;
	c0 = checks;
	sha256((const u8 *)"abc", 3, d, SHA256_IMPL_UNROLLED);
	EXPECT(hexeq(d, abc2, 32), "SHA-256(abc), unrolled");
	sha256((const u8 *)"abc", 3, d, SHA256_IMPL_REF);
	EXPECT(hexeq(d, abc2, 32), "SHA-256(abc), reference");
	if (platform_has_cc310() || platform_has_h5_hash()) {
		const int hw = platform_has_cc310() ? SHA256_IMPL_CC310 : SHA256_IMPL_H5;

		sha256((const u8 *)"abc", 3, d, hw);
		EXPECT(hexeq(d, abc2, 32), "SHA-256(abc), hardware");
		for (t = 0; t < 24; t++) {
			const size_t len = rnd32() % 1500;
			u8 d2[32];

			rnd_bytes(arena_b, len);
			sha256(arena_b, len, d, SHA256_IMPL_UNROLLED);
			sha256(arena_b, len, d2, hw);
			EXPECT(!memcmp(d, d2, 32), "SHA-256 hardware vs software, length %u",
			       (unsigned)len);
		}
	}
	report(platform_has_cc310()     ? "SHA-256 (software x2, CryptoCell)"
	       : platform_has_h5_hash() ? "SHA-256 (software x2, STM32H5 HASH)"
					: "SHA-256 (both software backends)", f0, c0);
}

static void hmac_one(const struct kat_mac *v, int impl, size_t split, u8 m[32])
{
	if (v->hash == 0) {
		hmac_sha3_256_key k;

		hmac_sha3_256_setkey(&k, v->key, v->key_len, impl);
		hmac_sha3_256(&k, v->msg, split, v->msg + split, v->len - split, m);
	} else {
		hmac_sha256_key k;

		hmac_sha256_setkey(&k, v->key, v->key_len, impl);
		hmac_sha256(&k, v->msg, split, v->msg + split, v->len - split, m);
	}
}

static void test_mac(void)
{
	size_t i, s;
	int impl, f0 = failures, c0 = checks;

	for (i = 0; i < KAT_MAC_COUNT; i++) {
		const struct kat_mac *v = &kat_mac[i];
		/* SHA3-256: bit-interleaved, reference, STM32H5; SHA-256:
		 * unrolled, reference, CryptoCell, STM32H5 */
		int impls[4], nimpl = 0, ii;
		/* hmac_*() takes the message as a || b with |b| <= 64. */
		const size_t lo = v->len > 64 ? v->len - 64 : 0;

		if (v->hash == 0) {
			impls[nimpl++] = KECCAK_IMPL_BI32;
			impls[nimpl++] = KECCAK_IMPL_REF64;
			if (platform_has_h5_hash())
				impls[nimpl++] = KECCAK_IMPL_H5;
		} else {
			impls[nimpl++] = SHA256_IMPL_UNROLLED;
			impls[nimpl++] = SHA256_IMPL_REF;
			if (platform_has_cc310())
				impls[nimpl++] = SHA256_IMPL_CC310;
			if (platform_has_h5_hash())
				impls[nimpl++] = SHA256_IMPL_H5;
		}
		for (ii = 0; ii < nimpl; ii++) {
			u8 d[32], m[32];

			impl = impls[ii];

			if (v->hash == 0)
				sha3_256(v->msg, v->len, d, impl);
			else
				sha256(v->msg, v->len, d, impl);
			EXPECT(!memcmp(d, v->digest, 32), "hash %d impl %d len %u", v->hash,
			       impl, (unsigned)v->len);
#if SELFTEST_FULL_SPLITS
			for (s = lo; s <= v->len; s++) {
				hmac_one(v, impl, s, m);
				EXPECT(!memcmp(m, v->mac, 32), "HMAC hash %d impl %d len %u split %u",
				       v->hash, impl, (unsigned)v->len, (unsigned)s);
			}
#else
			{
				/* lowest split, a 17-byte suffix (the length of the
				 * role code and tweak of Animagus), one byte, no suffix */
				const size_t sp[4] = {lo, v->len >= 17 ? v->len - 17 : lo,
						      v->len >= 1 ? v->len - 1 : lo, v->len};

				for (s = 0; s < 4; s++) {
					hmac_one(v, impl, sp[s], m);
					EXPECT(!memcmp(m, v->mac, 32),
					       "HMAC hash %d impl %d len %u split %u", v->hash,
					       impl, (unsigned)v->len, (unsigned)sp[s]);
				}
			}
#endif
		}
	}
	report(platform_has_cc310()     ? "Hashes, HMAC: 90 known answers (+CryptoCell)"
	       : platform_has_h5_hash() ? "Hashes, HMAC: 90 known answers (+H5 HASH)"
					: "SHA3-256, SHA-256, HMAC: 90 known answers", f0, c0);
}

/* One Animagus configuration on one known answer: out of place and in place. */
static void anim_check(const struct kat_anim *v, int hash_impl, int aes_impl,
		       int aes_dec_impl)
{
	anim_ctx *c = &arena_ctx.a;
	u8 *buf = arena_a, *out = arena_b;

	anim_setkey(c, v->key, v->key_len, v->profile, hash_impl, aes_impl,
		    aes_dec_impl);
	anim_encrypt(c, out, v->pt, v->len, v->tweak);
	EXPECT(!memcmp(out, v->ct, v->len),
	       "enc: profile %d, hash %d, aes %d/%d, key %u, len %u", v->profile,
	       hash_impl, aes_impl, aes_dec_impl, (unsigned)v->key_len,
	       (unsigned)v->len);
	anim_decrypt(c, buf, v->ct, v->len, v->tweak);
	EXPECT(!memcmp(buf, v->pt, v->len),
	       "dec: profile %d, hash %d, aes %d/%d, key %u, len %u", v->profile,
	       hash_impl, aes_impl, aes_dec_impl, (unsigned)v->key_len,
	       (unsigned)v->len);
	memcpy(buf, v->pt, v->len);
	anim_encrypt(c, buf, buf, v->len, v->tweak);
	EXPECT(!memcmp(buf, v->ct, v->len), "in-place enc, len %u", (unsigned)v->len);
	anim_decrypt(c, buf, buf, v->len, v->tweak);
	EXPECT(!memcmp(buf, v->pt, v->len), "in-place dec, len %u", (unsigned)v->len);
}

/* The bit-granular HMACs with whole bytes (8 valid bits in the last byte)
 * must equal the byte-oriented ones; the core known answers then check the
 * two-bit case. */
static void test_hmac_bits(void)
{
	int t, f0 = failures, c0 = checks;
	u8 k[32], m1[32], m2[32];

	for (t = 0; t < 40; t++) {
		const size_t alen = rnd32() % 300, blen = 1 + rnd32() % 64;
		hmac_sha3_256_key k3;
		hmac_sha256_key k2;

		rnd_bytes(k, sizeof(k));
		rnd_bytes(arena_a, alen + blen);
		hmac_sha3_256_setkey(&k3, k, 16 + 16 * (t & 1), KECCAK_IMPL_BI32);
		hmac_sha3_256(&k3, arena_a, alen, arena_a + alen, blen, m1);
		hmac_sha3_256_bits(&k3, arena_a, alen, arena_a + alen, blen, 8, m2);
		EXPECT(!memcmp(m1, m2, 32), "HMAC-SHA3-256 bits vs bytes, %u+%u",
		       (unsigned)alen, (unsigned)blen);
		hmac_sha256_setkey(&k2, k, 16 + 16 * (t & 1), SHA256_IMPL_UNROLLED);
		hmac_sha256(&k2, arena_a, alen, arena_a + alen, blen, m1);
		hmac_sha256_bits(&k2, arena_a, alen, arena_a + alen, blen, 8, m2);
		EXPECT(!memcmp(m1, m2, 32), "HMAC-SHA-256 bits vs bytes, %u+%u",
		       (unsigned)alen, (unsigned)blen);
	}
	report("HMAC on bit strings vs bytes (both hashes)", f0, c0);
	if (!platform_has_h5_hash())
		return;

	/* STM32H553: HMAC-SHA-256 on bit strings in the peripheral (NBLW), and
	 * HMAC-SHA3-256 on bytes, against software; lengths across the block
	 * boundaries of the FIFO feeding (16 / 34 words). */
	f0 = failures;
	c0 = checks;
	for (t = 0; t < 120; t++) {
		const size_t alen = t < 60 ? (size_t)t * 5 : rnd32() % 600;
		const size_t blen = 1 + rnd32() % 64;
		const unsigned lb = 1 + rnd32() % 8;
		hmac_sha3_256_key k3, h3;
		hmac_sha256_key k2, h2;

		rnd_bytes(k, sizeof(k));
		rnd_bytes(arena_a, alen + blen);
		hmac_sha256_setkey(&k2, k, 16 + 16 * (t & 1), SHA256_IMPL_UNROLLED);
		hmac_sha256_setkey(&h2, k, 16 + 16 * (t & 1), SHA256_IMPL_H5);
		hmac_sha256_bits(&k2, arena_a, alen, arena_a + alen, blen, lb, m1);
		hmac_sha256_bits(&h2, arena_a, alen, arena_a + alen, blen, lb, m2);
		EXPECT(!memcmp(m1, m2, 32), "HMAC-SHA-256 bits, H5 vs software, %u+%u/%u",
		       (unsigned)alen, (unsigned)blen, lb);
		hmac_sha3_256_setkey(&k3, k, 16 + 16 * (t & 1), KECCAK_IMPL_BI32);
		hmac_sha3_256_setkey(&h3, k, 16 + 16 * (t & 1), KECCAK_IMPL_H5);
		hmac_sha3_256(&k3, arena_a, alen, arena_a + alen, blen, m1);
		hmac_sha3_256(&h3, arena_a, alen, arena_a + alen, blen, m2);
		EXPECT(!memcmp(m1, m2, 32), "HMAC-SHA3-256, H5 vs software, %u+%u",
		       (unsigned)alen, (unsigned)blen);
	}
	report("STM32H5 HMAC: SHA-256 bit strings, SHA3-256", f0, c0);
}

static void test_animagus(void)
{
	size_t i;
	int f0 = failures, c0 = checks, n_hw = 0, n_ref = 0;

	for (i = 0; i < KAT_ANIM_COUNT; i++) {
		const struct kat_anim *v = &kat_anim[i];
		const int sha3 = v->profile != ANIM_HMAC_SHA256;
		const int sw_hash = sha3 ? KECCAK_IMPL_BI32 : SHA256_IMPL_UNROLLED;

		CHECK(v->len <= ARENA_LEN);
		/* software: AES table cipher (both directions), every key size */
		anim_check(v, sw_hash, AES_IMPL_SW, AES_IMPL_SW);
		/* every 4th answer: the reference hash backend and the
		 * constant-time inverse cipher */
		if ((i & 3) == 0) {
			anim_check(v, sha3 ? KECCAK_IMPL_REF64 : SHA256_IMPL_REF,
				   AES_IMPL_SW, AES_IMPL_CT);
			n_ref++;
		}
		/* nRF52840: AES (both directions) and SHA-256 on the CryptoCell,
		 * Keccak-f in software */
		if (aes_avail(AES_IMPL_CC310, v->key_len)) {
			anim_check(v, sha3 ? KECCAK_IMPL_BI32 : SHA256_IMPL_CC310,
				   AES_IMPL_CC310, AES_IMPL_CC310);
			n_hw++;
		}
		/* STM32H553: AES on the AES peripheral; HMAC-SHA-256 and the
		 * byte-aligned HMAC-SHA3-256 (key derivation; B8 core hash) on the
		 * HASH peripheral; the core hash of Animagus-SHA3 in software */
		if (aes_avail(AES_IMPL_H5, v->key_len) && platform_has_h5_hash()) {
			anim_check(v, sha3 ? KECCAK_IMPL_H5 : SHA256_IMPL_H5, AES_IMPL_H5,
				   AES_IMPL_H5);
			n_hw++;
		}
	}
	anim_wipe(&arena_ctx.a);
	report("Animagus: known answers, 3 profiles", f0, c0);
	xprintf("  %-44s %u answers, %d with ref. hash + ct AES^-1, %d on hardware\n", "",
		(unsigned)KAT_ANIM_COUNT, n_ref, n_hw);
}

static void test_polyval(void)
{
	size_t i;
	int impl, f0 = failures, c0 = checks;
	polyval_key *k = &arena_ctx.h.pv;

	/* reduction tables, bit-serial definition */
	for (i = 0; i < 256; i++) {
		u32 t[4] = {(u32)i, 0, 0, 0};
		int b;

		for (b = 0; b < 8; b++) {
			const u32 m = 0u - (t[0] & 1u);

			t[0] = (t[0] >> 1) | (t[1] << 31);
			t[1] = (t[1] >> 1) | (t[2] << 31);
			t[2] = (t[2] >> 1) | (t[3] << 31);
			t[3] = (t[3] >> 1) ^ (m & 0xE1000000u);
			if (b == 3 && i < 16)
				EXPECT((u32)polyval_r4[i] == (t[3] >> 16),
				       "GHASH 4-bit reduction %u", (unsigned)i);
		}
		EXPECT((u32)polyval_r8[i] == (t[3] >> 16), "GHASH 8-bit reduction %u",
		       (unsigned)i);
	}
	for (i = 0; i < polyval_tv_count; i++) {
		const struct polyval_testvec *v = &polyval_tv[i];

		CHECK(v->message.len % 16 == 0);
		for (impl = 0; impl < 4; impl++) {
			polyval_state st;
			u8 out[16];

			polyval_setkey(k, v->key.data, impl);
			polyval_init(&st);
			polyval_update(&st, k, v->message.data, v->message.len / 16);
			polyval_emit(&st, out);
			EXPECT(!memcmp(out, v->hash.data, 16), "POLYVAL vector %u (impl %d)",
			       (unsigned)i, impl);
		}
	}
	report("POLYVAL: 96 vectors (ct32, ct64, table4, table8)", f0, c0);
}

static void test_xctr_set(const struct xctr_testvec *tv, size_t n, size_t klen)
{
	u8 *out = arena_a;
	size_t i;
	int ai;

	for (i = 0; i < n; i++) {
		const struct xctr_testvec *v = &tv[i];

		CHECK(v->plaintext.len <= ARENA_LEN && v->key.len == klen);
		for (ai = 0; ai < AES_NUM_IMPLS; ai++) {
			aes_key k;

			if (ai == AES_IMPL_CT || !aes_avail(ai, klen))
				continue;
			aes_setkey(&k, v->key.data, klen, ai);
			aes_xctr_xor(&k, v->nonce.data, v->plaintext.data, out, v->plaintext.len);
			EXPECT(!memcmp(out, v->ciphertext.data, v->plaintext.len),
			       "XCTR-AES-%u vector %u (aes %s)", (unsigned)(8 * klen),
			       (unsigned)i, aes_name(ai));
		}
	}
}

struct hctr2_cfg {
	int pv, aes, dec;
};

static void test_hctr2_set(const struct hctr2_testvec *tv, size_t n, size_t klen)
{
	/* POLYVAL backends with software AES, then every configuration of the
	 * benchmark with the AES hardware of the two chips (forward / inverse) */
	static const struct hctr2_cfg cfg[] = {
		{POLYVAL_IMPL_CT32, AES_IMPL_SW, AES_IMPL_SW},
		{POLYVAL_IMPL_CT64, AES_IMPL_SW, AES_IMPL_SW},
		{POLYVAL_IMPL_TABLE4, AES_IMPL_SW, AES_IMPL_SW},
		{POLYVAL_IMPL_TABLE8, AES_IMPL_SW, AES_IMPL_SW},
		{POLYVAL_IMPL_CT32, AES_IMPL_SW, AES_IMPL_CT},
		{POLYVAL_IMPL_CT32, AES_IMPL_ECB, AES_IMPL_SW},
		{POLYVAL_IMPL_CT32, AES_IMPL_ECB, AES_IMPL_CT},
		{POLYVAL_IMPL_TABLE4, AES_IMPL_ECB, AES_IMPL_SW},
		{POLYVAL_IMPL_TABLE8, AES_IMPL_ECB, AES_IMPL_SW},
		{POLYVAL_IMPL_CT32, AES_IMPL_CC310, AES_IMPL_CC310},
		{POLYVAL_IMPL_TABLE4, AES_IMPL_CC310, AES_IMPL_CC310},
		{POLYVAL_IMPL_TABLE8, AES_IMPL_CC310, AES_IMPL_CC310},
		{POLYVAL_IMPL_CT32, AES_IMPL_H5, AES_IMPL_H5},
		{POLYVAL_IMPL_TABLE4, AES_IMPL_H5, AES_IMPL_H5},
		{POLYVAL_IMPL_TABLE8, AES_IMPL_H5, AES_IMPL_H5},
	};
	hctr2_ctx *c = &arena_ctx.h;
	u8 *ct = arena_a, *pt = arena_b;
	size_t i, j;

	for (i = 0; i < n; i++) {
		const struct hctr2_testvec *v = &tv[i];
		const size_t len = v->plaintext.len;

		CHECK(len <= ARENA_LEN && v->key.len == klen);
		for (j = 0; j < sizeof(cfg) / sizeof(cfg[0]); j++) {
			const struct hctr2_cfg *f = &cfg[j];

			if (!aes_avail(f->aes, klen) || !aes_avail(f->dec, klen))
				continue;
			hctr2_setkey(c, v->key.data, klen, f->pv, f->aes, f->dec);
			hctr2_crypt(c, ct, v->plaintext.data, len, v->tweak.data, v->tweak.len, 1);
			EXPECT(!memcmp(ct, v->ciphertext.data, len),
			       "HCTR2-AES-%u enc vector %u (cfg %u)", (unsigned)(8 * klen),
			       (unsigned)i, (unsigned)j);
			hctr2_crypt(c, pt, ct, len, v->tweak.data, v->tweak.len, 0);
			EXPECT(!memcmp(pt, v->plaintext.data, len),
			       "HCTR2-AES-%u dec vector %u (cfg %u)", (unsigned)(8 * klen),
			       (unsigned)i, (unsigned)j);
		}
	}
	hctr2_wipe(c);
}

static void test_hctr2(void)
{
	int f0 = failures, c0 = checks;

	test_xctr_set(xctr_aes128_tv, xctr_aes128_tv_count, 16);
	test_xctr_set(xctr_aes192_tv, xctr_aes192_tv_count, 24);
	test_xctr_set(xctr_aes256_tv, xctr_aes256_tv_count, 32);
	report("XCTR: 180 official vectors (all AES backends)", f0, c0);
	f0 = failures;
	c0 = checks;
	test_hctr2_set(hctr2_aes128_tv, hctr2_aes128_tv_count, 16);
	test_hctr2_set(hctr2_aes192_tv, hctr2_aes192_tv_count, 24);
	test_hctr2_set(hctr2_aes256_tv, hctr2_aes256_tv_count, 32);
	report("HCTR2: 700 official vectors (all backends)", f0, c0);
}

static void test_xts(void)
{
	xts_ctx *c = &arena_ctx.x;
	u8 *ct = arena_a, *pt = arena_b;
	size_t i;
	int ai, f0 = failures, c0 = checks;

	for (i = 0; i < KAT_XTS_COUNT; i++) {
		const struct kat_xts *v = &kat_xts[i];

		CHECK(v->len <= ARENA_LEN);
		for (ai = 0; ai < AES_NUM_IMPLS; ai++) {
			if (ai == AES_IMPL_CT || !aes_avail(ai, v->key_len / 2))
				continue;
			xts_setkey(c, v->key, v->key_len, ai);
			xts_crypt(c, ct, v->pt, v->len, v->iv, 1);
			EXPECT(!memcmp(ct, v->ct, v->len), "XTS enc vector %u (aes %s)",
			       (unsigned)i, aes_name(ai));
			xts_crypt(c, pt, ct, v->len, v->iv, 0);
			EXPECT(!memcmp(pt, v->pt, v->len), "XTS dec vector %u (aes %s)",
			       (unsigned)i, aes_name(ai));
		}
	}
	xts_wipe(c);
	report("AES-XTS: 14 known answers (all AES backends)", f0, c0);
}

int run_selftests(void)
{
	failures = checks = 0;
	xprintf("Self-tests%s:\n", SELFTEST_FULL_SPLITS ? " (all HMAC split points)" : "");
	test_aes();
	test_hashes();
	test_mac();
	test_hmac_bits();
	test_animagus();
	test_polyval();
	test_hctr2();
	test_xts();
	xprintf("Self-tests: %s (%d checks, %d failures)\n",
		failures ? "FAILED" : "all passed", checks, failures);
	return failures;
}
