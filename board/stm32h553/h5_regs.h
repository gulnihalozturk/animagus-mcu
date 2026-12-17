/*
 * STM32H553 registers used by this firmware (bare metal, no SDK). Addresses
 * are the nonsecure aliases (TrustZone disabled, TZEN = 0, the factory
 * setting). Offsets and bit positions: RM0481 Rev 6 (register maps of the
 * RCC, PWR, FLASH, ICACHE, GPIO, USART, AES and HASH chapters), checked
 * against ST's device header stm32h553xx.h (STM32CubeH5 cmsis-device-h5).
 */
#pragma once
#include <stdint.h>

#define REG32(a) (*(volatile uint32_t *)(uintptr_t)(a))

/* RCC (AHB3), section 11.8 */
#define RCC_BASE         0x44020C00u
#define RCC_CR           REG32(RCC_BASE + 0x000)
#define RCC_CFGR1        REG32(RCC_BASE + 0x01C)
#define RCC_CFGR2        REG32(RCC_BASE + 0x020)
#define RCC_PLL1CFGR     REG32(RCC_BASE + 0x028)
#define RCC_PLL1DIVR     REG32(RCC_BASE + 0x034)
#define RCC_AHB2ENR      REG32(RCC_BASE + 0x08C)
#define RCC_APB1LENR     REG32(RCC_BASE + 0x09C)
#define RCC_CR_HSION     (1u << 0)
#define RCC_CR_HSIRDY    (1u << 1)
#define RCC_CR_HSIDIV_Pos 3            /* 00 /1, 01 /2 (reset), 10 /4, 11 /8 */
#define RCC_CR_PLL1ON    (1u << 24)
#define RCC_CR_PLL1RDY   (1u << 25)
#define RCC_CFGR1_SW_Pos  0            /* 00 HSI, 01 CSI, 10 HSE, 11 PLL1 */
#define RCC_CFGR1_SWS_Pos 3
#define RCC_PLL1CFGR_PLL1SRC_HSI (1u << 0)
#define RCC_PLL1CFGR_PLL1RGE_Pos 2     /* 01: 2 to 4 MHz */
#define RCC_PLL1CFGR_PLL1VCOSEL  (1u << 5) /* 0: wide range, 128-560 MHz */
#define RCC_PLL1CFGR_PLL1M_Pos   8
#define RCC_PLL1CFGR_PLL1PEN     (1u << 16)
#define RCC_PLL1DIVR_PLL1N_Pos   0     /* N - 1 */
#define RCC_PLL1DIVR_PLL1P_Pos   9     /* P - 1 */
#define RCC_PLL1DIVR_PLL1Q_Pos   16
#define RCC_PLL1DIVR_PLL1R_Pos   24
#define RCC_AHB2ENR_GPIODEN (1u << 3)
#define RCC_AHB2ENR_AESEN   (1u << 16)
#define RCC_AHB2ENR_HASHEN  (1u << 17)
#define RCC_APB1LENR_USART3EN (1u << 18)

/* PWR (AHB3), section 10.11 */
#define PWR_BASE         0x44020800u
#define PWR_VOSCR        REG32(PWR_BASE + 0x010)
#define PWR_VOSSR        REG32(PWR_BASE + 0x014)
#define PWR_VOSCR_VOS_Pos 4           /* 11: VOS0, up to 250 MHz */
#define PWR_VOSSR_VOSRDY (1u << 3)

/* FLASH (AHB1), section 7.11 */
#define FLASH_ACR        REG32(0x40022000u)
#define FLASH_ACR_LATENCY_Pos    0
#define FLASH_ACR_WRHIGHFREQ_Pos 4
#define FLASH_ACR_PRFTEN         (1u << 8)

/* ICACHE (AHB1), section 8.7 */
#define ICACHE_CR        REG32(0x40030400u)
#define ICACHE_SR        REG32(0x40030404u)
#define ICACHE_CR_EN     (1u << 0)
#define ICACHE_SR_BUSYF  (1u << 0)

/* GPIOD (AHB2), section 13.4 */
#define GPIOD_BASE       0x42020C00u
#define GPIOD_MODER      REG32(GPIOD_BASE + 0x00)
#define GPIOD_OSPEEDR    REG32(GPIOD_BASE + 0x08)
#define GPIOD_AFRH       REG32(GPIOD_BASE + 0x24)

/* USART3 (APB1) */
#define USART3_BASE      0x40004800u
#define USART3_CR1       REG32(USART3_BASE + 0x00)
#define USART3_BRR       REG32(USART3_BASE + 0x0C)
#define USART3_ISR       REG32(USART3_BASE + 0x1C)
#define USART3_TDR       REG32(USART3_BASE + 0x28)
#define USART_CR1_UE     (1u << 0)
#define USART_CR1_TE     (1u << 3)
#define USART_ISR_TC     (1u << 6)
#define USART_ISR_TXE    (1u << 7)

/* AES (AHB2), section 39.8 */
#define AES_BASE         0x420C0000u
#define AES_CR           REG32(AES_BASE + 0x000)
#define AES_SR           REG32(AES_BASE + 0x004)
#define AES_DINR         REG32(AES_BASE + 0x008)
#define AES_DOUTR        REG32(AES_BASE + 0x00C)
#define AES_KEYR(i)      REG32(AES_BASE + ((i) < 4 ? 0x010 + 4 * (i) : 0x030 + 4 * ((i) - 4)))
#define AES_ISR          REG32(AES_BASE + 0x304)
#define AES_ICR          REG32(AES_BASE + 0x308)
#define AES_CR_EN        (1u << 0)
#define AES_CR_DATATYPE_BYTE (2u << 1)   /* byte swapping */
#define AES_CR_MODE_Pos  3               /* 0 encryption, 1 key derivation, 2 decryption */
#define AES_CR_MODE_Msk  (3u << 3)
#define AES_CR_KEYSIZE   (1u << 18)      /* 256-bit key */
#define AES_SR_KEYVALID  (1u << 7)
#define AES_ISR_CCF      (1u << 0)
#define AES_ICR_CCF      (1u << 0)

/* HASH (AHB2), section 40.6 */
#define HASH_BASE        0x420C0400u
#define HASH_CR          REG32(HASH_BASE + 0x000)
#define HASH_DIN         REG32(HASH_BASE + 0x004)
#define HASH_STR         REG32(HASH_BASE + 0x008)
#define HASH_SR          REG32(HASH_BASE + 0x024)
#define HASH_HR(i)       REG32(HASH_BASE + 0x310 + 4 * (i))
#define HASH_CR_INIT     (1u << 2)
#define HASH_CR_DATATYPE_BYTE (2u << 4)
#define HASH_CR_MODE_HMAC (1u << 6)
#define HASH_CR_ALGO_SHA2_256 (0x3u << 17)
#define HASH_CR_ALGO_SHA3_256 (0x5u << 17)
#define HASH_STR_DCAL    (1u << 8)
#define HASH_SR_DINIS    (1u << 0)
#define HASH_SR_DCIS     (1u << 1)
#define HASH_SR_BUSY     (1u << 3)

/* Cortex-M33 debug and system control */
#define DWT_CTRL         REG32(0xE0001000u)
#define DWT_CYCCNT       REG32(0xE0001004u)
#define DEMCR            REG32(0xE000EDFCu)
#define CPACR            REG32(0xE000ED88u)
#define DWT_CTRL_CYCCNTENA (1u << 0)
#define DEMCR_TRCENA     (1u << 24)
