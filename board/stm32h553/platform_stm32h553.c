/*
 * STM32H553 platform layer (bare metal, no SDK). TrustZone disabled (TZEN =
 * 0, factory setting): nonsecure register aliases, see h5_regs.h.
 *
 *   clock:   HSI (64 MHz, divided by 2 at reset: 32 MHz) -> PLL1: M = 16
 *            (2 MHz, range 2-4 MHz), N = 250 (VCO 500 MHz, wide range),
 *            P = 2 -> SYSCLK 250 MHz. Before that: voltage scaling VOS0 and
 *            5 flash wait states with WRHIGHFREQ = 10, prefetch on (RM0481
 *            Table 48: 210-250 MHz in VOS0). AHB and APB prescalers stay at
 *            1 (reset value).
 *   ICACHE:  enabled in its reset configuration (2-way, 8 KiB)
 *   console: USART3 TX on PD8 (AF7), 115200 8N1, kernel clock PCLK1 (reset
 *            selection); the ST-LINK virtual COM port of the Nucleo-144
 *            boards of the STM32H5 series. Another board may need another
 *            USART or pin.
 *   cycles:  DWT->CYCCNT (CPU clock, 250 MHz)
 *   AES:     AES peripheral (RM0481 section 39), ECB, polled; the driver
 *            keeps track of the key in the peripheral (platform.h)
 *   HASH:    HASH peripheral (RM0481 section 40), polled, HMAC mode
 *   LEDs:    not driven (board specific); platform_led() does nothing
 * No interrupts and no DMA are used.
 */
#include "h5_regs.h"
#include "platform.h"
#include "print.h"

#define SYSCLK_HZ 250000000u
#define BAUD 115200u

static int uart_ready;

static void wait_set(volatile uint32_t *reg, uint32_t mask)
{
	while (!(*reg & mask))
		;
}

void platform_init(void)
{
	/* Voltage scaling VOS0 (needed above 200 MHz), then wait until the
	 * regulator output reaches it (VOSRDY, used when scaling up). */
	PWR_VOSCR = 3u << PWR_VOSCR_VOS_Pos;
	wait_set(&PWR_VOSSR, PWR_VOSSR_VOSRDY);

	/* Flash: 5 wait states, WRHIGHFREQ = 10, prefetch; read back until the
	 * new latency is taken into account (RM0481 7.3.4). */
	FLASH_ACR = (5u << FLASH_ACR_LATENCY_Pos) | (2u << FLASH_ACR_WRHIGHFREQ_Pos) |
		    FLASH_ACR_PRFTEN;
	while ((FLASH_ACR & 0xFu) != 5u)
		;

	/* PLL1 from HSI / 2 = 32 MHz: /16 = 2 MHz, x250 = 500 MHz, /2 = 250 MHz */
	RCC_PLL1CFGR = RCC_PLL1CFGR_PLL1SRC_HSI | (1u << RCC_PLL1CFGR_PLL1RGE_Pos) |
		       (16u << RCC_PLL1CFGR_PLL1M_Pos) | RCC_PLL1CFGR_PLL1PEN;
	RCC_PLL1DIVR = ((250u - 1) << RCC_PLL1DIVR_PLL1N_Pos) |
		       ((2u - 1) << RCC_PLL1DIVR_PLL1P_Pos) |
		       ((2u - 1) << RCC_PLL1DIVR_PLL1Q_Pos) |
		       ((2u - 1) << RCC_PLL1DIVR_PLL1R_Pos);
	RCC_CR |= RCC_CR_PLL1ON;
	wait_set(&RCC_CR, RCC_CR_PLL1RDY);
	RCC_CFGR1 = (RCC_CFGR1 & ~3u) | (3u << RCC_CFGR1_SW_Pos);
	while (((RCC_CFGR1 >> RCC_CFGR1_SWS_Pos) & 3u) != 3u)
		;

	/* Instruction cache: wait for the end of the invalidation that follows
	 * reset (BUSYF), then enable. */
	while (ICACHE_SR & ICACHE_SR_BUSYF)
		;
	ICACHE_CR |= ICACHE_CR_EN;

	DEMCR |= DEMCR_TRCENA;
	DWT_CYCCNT = 0;
	DWT_CTRL |= DWT_CTRL_CYCCNTENA;

	/* Clocks of GPIOD, USART3, AES and HASH */
	RCC_AHB2ENR |= RCC_AHB2ENR_GPIODEN | RCC_AHB2ENR_AESEN | RCC_AHB2ENR_HASHEN;
	RCC_APB1LENR |= RCC_APB1LENR_USART3EN;
	(void)RCC_APB1LENR; /* read back: the clock is running before first use */

	/* PD8 = USART3_TX: alternate function 7 */
	GPIOD_AFRH = (GPIOD_AFRH & ~0xFu) | 7u;
	GPIOD_OSPEEDR = (GPIOD_OSPEEDR & ~(3u << 16)) | (1u << 16);
	GPIOD_MODER = (GPIOD_MODER & ~(3u << 16)) | (2u << 16);
	USART3_BRR = (SYSCLK_HZ + BAUD / 2) / BAUD;
	USART3_CR1 = USART_CR1_UE | USART_CR1_TE;
	uart_ready = 1;
}

const char *platform_name(void) { return "STM32H553, Cortex-M33 @ 250 MHz"; }

void platform_write(const char *s, size_t n)
{
	if (!uart_ready)
		return;
	while (n--) {
		wait_set(&USART3_ISR, USART_ISR_TXE);
		USART3_TDR = (u8)*s++;
	}
	wait_set(&USART3_ISR, USART_ISR_TC);
}

u32 platform_cycles(void) { return DWT_CYCCNT; }
u32 platform_cycles_hz(void) { return SYSCLK_HZ; }

/* ---------------- AES peripheral ---------------- */

static u32 aes_cur; /* id of the key in the peripheral, 0: none */

int platform_has_h5_aes(void) { return 1; }

/* ECB/CBC encryption and decryption processes of RM0481 section 39.4.9,
 * chaining mode ECB, normal key mode, byte swapping. */
void platform_h5_aes_key(u32 id, const u8 *key, size_t key_len, int decrypt)
{
	const u32 cfg = AES_CR_DATATYPE_BYTE | (key_len == 32 ? AES_CR_KEYSIZE : 0);
	const int nw = (int)key_len / 4;
	int i;

	if (id == aes_cur)
		return;
	aes_cur = 0;
	AES_CR &= ~AES_CR_EN;                                   /* 1. disable */
	AES_CR = cfg | ((decrypt ? 1u : 0u) << AES_CR_MODE_Pos); /* 2. key size first */
	/* 3. KEYR0 holds the least significant key word (key bytes 12..15 of
	 * AES-128), written in ascending order (RM0481 Table 391). */
	for (i = 0; i < nw; i++)
		AES_KEYR(i) = load_be32(key + 4 * (nw - 1 - i));
	wait_set(&AES_SR, AES_SR_KEYVALID);                     /* 4. */
	if (decrypt) {
		/* 5.-7. key preparation; the peripheral disables itself */
		AES_CR |= AES_CR_EN;
		wait_set(&AES_ISR, AES_ISR_CCF);
		AES_ICR = AES_ICR_CCF;
		AES_CR = cfg | (2u << AES_CR_MODE_Pos);         /* 8. decryption */
	}
	AES_CR |= AES_CR_EN;                                    /* enable */
	aes_cur = id;
}

/* Appending data using the CPU in polling mode (RM0481 section 39.4.5):
 * four words in, wait for CCF, four words out, clear CCF. in may equal out. */
void platform_h5_aes_block(const u32 in[4], u32 out[4])
{
	const u32 a = in[0], b = in[1], c = in[2], d = in[3];

	AES_DINR = a;
	AES_DINR = b;
	AES_DINR = c;
	AES_DINR = d;
	wait_set(&AES_ISR, AES_ISR_CCF);
	out[0] = AES_DOUTR;
	out[1] = AES_DOUTR;
	out[2] = AES_DOUTR;
	out[3] = AES_DOUTR;
	AES_ICR = AES_ICR_CCF;
}

/* Overwrites the key registers (they cannot be read, but keep the key). */
void platform_h5_aes_forget(void)
{
	int i;

	AES_CR &= ~AES_CR_EN;
	AES_CR = AES_CR_DATATYPE_BYTE | AES_CR_KEYSIZE;
	for (i = 0; i < 8; i++)
		AES_KEYR(i) = 0;
	wait_set(&AES_SR, AES_SR_KEYVALID);
	aes_cur = 0;
}

/* ---------------- HASH peripheral ---------------- */

int platform_has_h5_hash(void) { return 1; }

/* Feeding by software (RM0481 section 40.4.5): the word that follows a full
 * block in the FIFO starts the processing of that block; new data may be
 * written once DINIS is set again. Writes left before that happens: the
 * block size + 1 at the start of a phase, then the block size. */
struct hfeed {
	u32 left, blk;
};

static void hfeed_start(struct hfeed *f, u32 blk)
{
	f->blk = blk;
	f->left = blk + 1;
}

FORCEINLINE void hash_din(struct hfeed *f, u32 w)
{
	HASH_DIN = w;
	if (--f->left == 0) {
		wait_set(&HASH_SR, HASH_SR_DINIS);
		f->left = f->blk;
	}
}

/* The bytes a || b as 32-bit words in memory order (the byte swapping turns
 * them into the big-endian words of the peripheral). Whole words are loaded
 * straight from memory (unaligned loads are allowed on the Cortex-M33);
 * when a does not end on a word, the words of b are shifted into place. */
static void hash_bytes(struct hfeed *f, const u8 *a, size_t a_len, const u8 *b,
		       size_t b_len)
{
	u32 acc = 0;
	unsigned sh = 0; /* bits held in acc */
	size_t i;

	for (i = 0; i + 4 <= a_len; i += 4)
		hash_din(f, load_le32(a + i));
	for (; i < a_len; i++, sh += 8)
		acc |= (u32)a[i] << sh;
	i = 0;
	if (sh == 0) {
		for (; i + 4 <= b_len; i += 4)
			hash_din(f, load_le32(b + i));
	} else {
		for (; i + 4 <= b_len; i += 4) {
			const u32 w = load_le32(b + i);

			hash_din(f, acc | (w << sh));
			acc = w >> (32 - sh);
		}
	}
	for (; i < b_len; i++) {
		acc |= (u32)b[i] << sh;
		sh += 8;
		if (sh == 32) {
			hash_din(f, acc);
			acc = 0;
			sh = 0;
		}
	}
	if (sh)
		hash_din(f, acc);
}

/* Ends a phase: DCAL (never while BUSY; NBLW was written before). */
static void hash_dcal(void)
{
	while (HASH_SR & HASH_SR_BUSY)
		;
	HASH_STR = HASH_STR_DCAL;
}

static u32 hash_algo(int alg)
{
	return alg ? HASH_CR_ALGO_SHA3_256 : HASH_CR_ALGO_SHA2_256;
}

static void hash_digest(u8 out[32])
{
	int i;

	wait_set(&HASH_SR, HASH_SR_DCIS);
	for (i = 0; i < 8; i++)
		store_be32(out + 4 * i, HASH_HR(i));
}

void platform_h5_hmac(int alg, const u8 *key, size_t key_len, const u8 *a, size_t a_len,
		      const u8 *b, size_t b_len, unsigned b_lastbits, u8 out[32])
{
	const u32 blk = alg ? 34u : 16u; /* block size in words */
	const u32 key_nblw = (u32)(8 * key_len) % 32;
	const u64 mbits = 8 * (u64)(a_len + b_len) - (b_len ? 8 - b_lastbits : 0);
	struct hfeed f;

	CHECK(key_len >= 1 && key_len <= 4 * blk); /* short key: LKEY = 0 */
	CHECK(b_len <= 64 && b_lastbits >= 1 && b_lastbits <= 8);
	CHECK(!alg || !b_len || b_lastbits == 8); /* SHA-3: whole bytes */
	/* RM0481 section 40.4.7. 1: NBLW, then the configuration with INIT */
	HASH_STR = key_nblw;
	HASH_CR = hash_algo(alg) | HASH_CR_MODE_HMAC | HASH_CR_DATATYPE_BYTE | HASH_CR_INIT;
	/* 2: inner key */
	hfeed_start(&f, blk);
	hash_bytes(&f, key, key_len, NULL, 0);
	hash_dcal();
	wait_set(&HASH_SR, HASH_SR_DINIS);
	/* 3: message; NBLW = valid bits of its last word */
	HASH_STR = (u32)(mbits % 32);
	hfeed_start(&f, blk);
	hash_bytes(&f, a, a_len, b, b_len);
	hash_dcal();
	wait_set(&HASH_SR, HASH_SR_DINIS);
	/* 4: outer key, then the digest */
	HASH_STR = key_nblw;
	hfeed_start(&f, blk);
	hash_bytes(&f, key, key_len, NULL, 0);
	hash_dcal();
	hash_digest(out);
}

void platform_h5_hash(int alg, const u8 *msg, size_t len, u8 out[32])
{
	struct hfeed f;

	HASH_STR = (u32)(8 * len) % 32;
	HASH_CR = hash_algo(alg) | HASH_CR_DATATYPE_BYTE | HASH_CR_INIT;
	hfeed_start(&f, alg ? 34u : 16u);
	hash_bytes(&f, msg, len, NULL, 0);
	hash_dcal();
	hash_digest(out);
}

/* ---------------- not on this chip ---------------- */

int platform_has_ecb(void) { return 0; }
void platform_ecb_encrypt(const u8 key[16], const u8 in[16], u8 out[16])
{
	(void)key; (void)in; (void)out;
	platform_panic("no ECB peripheral on this chip", __FILE__, __LINE__);
}
int platform_has_cc310(void) { return 0; }
void platform_cc310_aes_ecb(const u8 key[16], int decrypt, const u8 *in, u8 *out,
			    size_t len)
{
	(void)key; (void)decrypt; (void)in; (void)out; (void)len;
	platform_panic("no CryptoCell on this chip", __FILE__, __LINE__);
}
void platform_cc310_sha256_blocks(u32 st[8], const u8 *in, size_t nblocks)
{
	(void)st; (void)in; (void)nblocks;
	platform_panic("no CryptoCell on this chip", __FILE__, __LINE__);
}

void platform_led(int idx, int on)
{
	(void)idx;
	(void)on;
}

void platform_halt(int status)
{
	(void)status;
	for (;;)
		__asm volatile("wfe");
}

void platform_panic(const char *what, const char *file, int line)
{
	xprintf("\nPANIC: check failed: %s (%s:%d)\n", what, file, line);
	platform_halt(2);
}

/* Called from the HardFault handler with the stacked exception frame. */
void platform_fault(const u32 *frame, u32 exc_return)
{
	xprintf("\nHARD FAULT: pc=%08x lr=%08x xpsr=%08x exc_return=%08x\n",
		(unsigned)frame[6], (unsigned)frame[5], (unsigned)frame[7],
		(unsigned)exc_return);
	platform_halt(3);
}
