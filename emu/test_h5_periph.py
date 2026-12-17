#!/usr/bin/env python3
"""Unit tests of the STM32H553 peripheral models (emu/h5_periph.py),
independent of the firmware: the register sequences of RM0481 give the
FIPS 197 / FIPS 180-4 / FIPS 202 / FIPS 198-1 results, the examples of the
manual are reproduced, and undocumented uses are reported.

    python3 emu/test_h5_periph.py
"""
import hashlib
import hmac
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import h5_periph as hp  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402

PROF = hp.PROFILES["central"]
n_ok = 0


def check(cond, what):
    global n_ok
    if not cond:
        print(f"FAIL: {what}")
        sys.exit(1)
    n_ok += 1


def le(b, i):
    return struct.unpack_from("<I", b, i)[0]


# ------------------------------------------------------------------ AES
def aes_new():
    lat = []
    return hp.H5Aes(lat.append, PROF), lat


def w(m, off, v):
    m.write(None, off, 4, v, None)


def r(m, off):
    return m.read(None, off, 4, None)


def aes_load(m, key, decrypt, order="asc"):
    nw = len(key) // 4
    cfg = (2 << 1) | ((1 << 18) if nw == 8 else 0)
    w(m, 0x00, r(m, 0x00) & ~1)
    w(m, 0x00, cfg | ((1 if decrypt else 0) << 3))
    idx = list(range(nw)) if order == "asc" else list(range(nw - 1, -1, -1))
    regs = [0x10, 0x14, 0x18, 0x1C, 0x30, 0x34, 0x38, 0x3C]
    for i in idx:
        w(m, regs[i], struct.unpack_from(">I", key, 4 * (nw - 1 - i))[0])
    check(r(m, 0x04) & 0x80, "KEYVALID after the key")
    if decrypt:
        w(m, 0x00, r(m, 0x00) | 1)
        check(r(m, 0x304) & 1, "CCF after key preparation")
        check(not r(m, 0x00) & 1, "AES disables itself after key preparation")
        w(m, 0x308, 1)
        w(m, 0x00, cfg | (2 << 3))
    w(m, 0x00, r(m, 0x00) | 1)


def aes_block(m, blk):
    for i in range(4):
        w(m, 0x08, le(blk, 4 * i))
    check(r(m, 0x304) & 1, "CCF after a block")
    out = b"".join(struct.pack("<I", r(m, 0x0C)) for _ in range(4))
    w(m, 0x308, 1)
    return out


def test_aes():
    pt = bytes(range(0, 0x100, 0x11))
    for kl, ct in ((16, "69c4e0d86a7b0430d8cdb78070b4c55a"),
                   (32, "8ea2b7ca516745bfeafc49904b496089")):
        key = bytes(range(kl))
        for order in ("asc", "desc"):
            m, lat = aes_new()
            aes_load(m, key, False, order)
            check(aes_block(m, pt).hex() == ct, f"FIPS 197 AES-{8 * kl} ({order} key order)")
            check(sum(lat) == (51 if kl == 16 else 75) + 3, "latency: block + 3 DINR waits")
            aes_load(m, key, True, order)
            check(aes_block(m, bytes.fromhex(ct)) == pt, f"FIPS 197 AES-{8 * kl} inverse")
            check(not m.errors, f"no model errors: {m.errors}")
            check(m.key_preps == 1 and m.key_loads == 2, "key loads and preparations counted")
    # random blocks, against cryptography
    m, _ = aes_new()
    for t in range(50):
        key = os.urandom(16 if t % 2 else 32)
        blk = os.urandom(16)
        ref = Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(blk)
        aes_load(m, key, False)
        check(aes_block(m, blk) == ref, "random AES block")
        aes_load(m, key, True)
        check(aes_block(m, ref) == blk, "random AES inverse block")
    check(not m.errors, "random blocks: no model errors")
    # Table 390 example: byte swapping of the data words
    check(hp.swap(0x20776F4E, 2) == 0x4E6F7720, "DATATYPE 10 (Table 390)")
    check(hp.swap(0x77204E6F, 1) == 0x4E6F7720, "DATATYPE 01 (Table 390)")
    check(hp.swap(0x04EEF672, 3) == 0x4E6F7720, "DATATYPE 11 (Table 390)")

    # undocumented uses are reported
    def expect_err(fn, what):
        m, _ = aes_new()
        fn(m)
        check(m.errors, f"model error expected: {what}")

    key = bytes(16)
    expect_err(lambda m: (w(m, 0, 4), w(m, 0x10, 0), w(m, 0x18, 0)), "key order")
    expect_err(lambda m: (w(m, 0, 4), w(m, 0, 5)), "EN without KEYVALID")
    expect_err(lambda m: (aes_load(m, key, False), w(m, 0x00, (2 << 1) | (2 << 3) | 1)),
               "CR changed while EN = 1")
    expect_err(lambda m: (w(m, 0, 4 | (2 << 3)), [w(m, 0x10 + 4 * i, 0) for i in range(4)],
                          w(m, 0, 4 | (2 << 3) | 1)), "decryption without key preparation")
    expect_err(lambda m: (aes_load(m, key, False), r(m, 0x0C)), "DOUTR read without output")
    expect_err(lambda m: (aes_load(m, key, False), [w(m, 8, 0) for _ in range(4)],
                          r(m, 0x0C)), "DOUTR read before polling CCF")
    expect_err(lambda m: (aes_load(m, key, False), [w(m, 8, 0) for _ in range(5)]),
               "DINR written in the output phase")
    expect_err(lambda m: (aes_load(m, key, False), w(m, 0x10, 0)), "key write with EN = 1")
    m, _ = aes_new()
    w(m, 0, 4 | (2 << 5))
    [w(m, 0x10 + 4 * i, 0) for i in range(4)]
    w(m, 0, 4 | (2 << 5) | 1)
    check(m.errors, "model error expected: CTR mode is not modelled")
    m = hp.H5Aes(lambda c: None, PROF, clock_ok=lambda: False)
    r(m, 0)
    check(m.errors, "model error expected: access with the AES clock disabled")


# ----------------------------------------------------------------- HASH
def hash_new():
    lat = []
    return hp.H5Hash(lat.append, PROF), lat


ALGO = {"sha256": 0x3 << 17, "sha3_256": 0x5 << 17}
BLK = {"sha256": 16, "sha3_256": 34}


def wait(m, bit):
    check(r(m, 0x24) & bit, f"status bit {bit} set")


def feed(m, words, blk):
    left = blk + 1
    for x in words:
        w(m, 0x04, x)
        left -= 1
        if left == 0:
            wait(m, 1)
            left = blk


def words_of(msg):
    msg = msg + b"\0" * (-len(msg) % 4)
    return [le(msg, i) for i in range(0, len(msg), 4)]


def hw_hash(alg, msg_bytes, nbits=None):
    m, lat = hash_new()
    nbits = 8 * len(msg_bytes) if nbits is None else nbits
    w(m, 0x08, nbits % 32)
    w(m, 0x00, ALGO[alg] | (2 << 4) | 4)
    feed(m, words_of(msg_bytes[:(nbits + 7) // 8]), BLK[alg])
    w(m, 0x08, 0x100)
    wait(m, 2)
    out = b"".join(struct.pack(">I", r(m, 0x310 + 4 * i)) for i in range(8))
    return out, m, lat


def hw_hmac(alg, key, msg, nbits=None):
    m, lat = hash_new()
    nbits = 8 * len(msg) if nbits is None else nbits
    w(m, 0x08, (8 * len(key)) % 32)
    w(m, 0x00, ALGO[alg] | (1 << 6) | (2 << 4) | 4)
    feed(m, words_of(key), BLK[alg])
    w(m, 0x08, 0x100)
    wait(m, 1)
    w(m, 0x08, nbits % 32)
    feed(m, words_of(msg[:(nbits + 7) // 8]), BLK[alg])
    w(m, 0x08, 0x100)
    wait(m, 1)
    w(m, 0x08, (8 * len(key)) % 32)
    feed(m, words_of(key), BLK[alg])
    w(m, 0x08, 0x100)
    wait(m, 2)
    out = b"".join(struct.pack(">I", r(m, 0x310 + 4 * i)) for i in range(8))
    return out, m, lat


def test_hash():
    # RM0481 hashing example (40.4.6): "abc", byte swapping, NBLW = 24, DCAL;
    # here with SHA2-256 (the manual's example uses SHA-1, not modelled)
    out, m, _ = hw_hash("sha256", b"abc")
    check(out == hashlib.sha256(b"abc").digest(), "SHA2-256(abc), manual's sequence")
    check(r(m, 0x0C) == struct.unpack(">I", out[:4])[0], "HRA0 alias")
    for alg, ref in (("sha256", hashlib.sha256), ("sha3_256", hashlib.sha3_256)):
        for n in list(range(0, 300)) + [543, 544, 545, 1000]:
            msg = os.urandom(n)
            out, m, _ = hw_hash(alg, msg)
            check(out == ref(msg).digest() and not m.errors, f"{alg} length {n}")
            key = os.urandom(16 + 16 * (n & 1))
            out, m, _ = hw_hmac(alg, key, msg)
            check(out == hmac.new(key, msg, ref).digest() and not m.errors,
                  f"HMAC-{alg} length {n}")
    # SHA-2: bit strings (NBLW 1..31), against the bit-oriented SHA-256
    for n in range(1, 700, 3):
        msg = os.urandom((n + 7) // 8)
        out, m, _ = hw_hash("sha256", msg, n)
        check(out == hp.sha256_bits(msg, n) and not m.errors, f"SHA2-256 {n} bits")
        key = os.urandom(16)
        out, m, _ = hw_hmac("sha256", key, msg, n)
        ipad = bytes(x ^ 0x36 for x in key.ljust(64, b"\0"))
        opad = bytes(x ^ 0x5C for x in key.ljust(64, b"\0"))
        ref = hashlib.sha256(opad + hp.sha256_bits(ipad + msg, 512 + n)).digest()
        check(out == ref, f"HMAC-SHA2-256 {n} bits")
    # SHA-3: NBLW bits 0..2 read as zero (byte strings only). This is why the
    # paper's two-bit role code cannot be hashed by the SHA-3 hardware.
    m, _ = hash_new()
    w(m, 0x00, ALGO["sha3_256"] | (2 << 4))
    w(m, 0x08, 26)
    check(r(m, 0x08) == 24, "SHA-3: NBLW = 26 written, 24 read back (bits 0..2 zero)")
    w(m, 0x00, ALGO["sha256"] | (2 << 4))
    w(m, 0x08, 26)
    check(r(m, 0x08) == 26, "SHA-2: NBLW = 26 kept")
    msg = os.urandom(7)
    out, m, _ = hw_hash("sha3_256", msg, 8 * 6 + 2)        # 50 bits requested
    check(out == hashlib.sha3_256(msg[:6]).digest(),
          "SHA-3 with 50 bits requested hashes 6 whole bytes (2 bits dropped)")

    # latency accounting (central): partial blocks, last block, HMAC phases
    _, m, lat = hw_hash("sha256", bytes(64 * 3 + 10))
    check(m.ops["partial"] == 3 and sum(lat) == 3 * 66 + 66, "SHA-256 3 blocks + last")
    _, m, lat = hw_hash("sha256", bytes(64 + 60))
    check(m.ops["partial"] == 1 and sum(lat) == 66 + 165, "SHA-256 last block + padding block")
    _, m, lat = hw_hmac("sha3_256", bytes(16), bytes(49))
    check(sum(lat) == 145 + 58 + 145 and m.ops["compressions"] == 4,
          "HMAC-SHA3-256 49 bytes: key in, last block, key out")

    # undocumented uses are reported
    m, _ = hash_new()
    w(m, 0x00, ALGO["sha256"] | (2 << 4) | 4)
    for _ in range(18):
        w(m, 0x04, 0)
    check(m.errors, "model error expected: DIN after a block without polling DINIS")
    m, _ = hash_new()
    w(m, 0x00, (0x0 << 17) | 4)
    check(m.errors, "model error expected: SHA-1 not modelled")
    m, _ = hash_new()
    w(m, 0x00, ALGO["sha256"] | (2 << 4) | 4)
    w(m, 0x04, 0)
    w(m, 0x08, 0x100)
    r(m, 0x310)
    check(m.errors, "model error expected: digest read before polling DCIS")
    m, _ = hash_new()
    w(m, 0x00, ALGO["sha256"] | (1 << 6) | (1 << 16) | 4)
    check(m.errors, "model error expected: HMAC long key not modelled")


# --------------------------------------------------------------- ICACHE
def test_icache():
    c = hp.ICache(6)
    check(c.access(0) == 6 and c.access(0) == 0, "disabled: flash read buffer of one line")
    c.write(None, 0, 4, 0x5, None)
    check(c.access(1) == 6 and c.access(1) == 0, "enabled: miss then hit")
    # two ways: lines 1, 1 + 256, 1 + 512 map to the same set
    c.access(1 + 256)
    check(c.access(1) == 0 and c.access(1 + 256) == 0, "2-way: both lines kept")
    c.access(1 + 512)                       # evicts the least recently used (1)
    check(c.access(1 + 256) == 0 and c.access(1) == 6, "LRU replacement")
    c.write(None, 0, 4, 0x7, None)          # CACHEINV
    check(c.access(1 + 256) == 6, "invalidation")
    c2 = hp.ICache(6)
    c2.write(None, 0, 4, 0x1, None)         # WAYSEL = 0: direct mapped, 512 lines
    c2.access(1)
    c2.access(1 + 512)
    check(c2.access(1) == 6, "direct mapped: conflict miss")


# ------------------------------------------------------------ RCC/FLASH
def test_sysctrl():
    sc = hp.SysCtrl()
    rcc = sc.write(sc.RCC)
    pwr = sc.write(sc.PWR)
    fl = sc.write(sc.FLASH)
    rd = sc.read(sc.RCC)
    pwr(None, 0x10, 4, 3 << 4, None)
    fl(None, 0, 4, 5 | (2 << 4) | (1 << 8), None)
    rcc(None, 0x28, 4, 1 | (1 << 2) | (16 << 8) | (1 << 16), None)
    rcc(None, 0x34, 4, 249 | (1 << 9) | (1 << 16) | (1 << 24), None)
    rcc(None, 0x00, 4, rd(None, 0, 4, None) | (1 << 24), None)
    check(rd(None, 0, 4, None) & (1 << 25), "PLL1RDY")
    rcc(None, 0x1C, 4, 3, None)
    check(sc.sysclk == 250e6 and not sc.errors, f"SYSCLK 250 MHz, no errors {sc.errors}")
    sc2 = hp.SysCtrl()
    rcc2 = sc2.write(sc2.RCC)
    sc2.write(sc2.PWR)(None, 0x10, 4, 3 << 4, None)
    rcc2(None, 0x28, 4, 1 | (1 << 2) | (16 << 8) | (1 << 16), None)
    rcc2(None, 0x34, 4, 249 | (1 << 9), None)
    rcc2(None, 0x00, 4, 0x2B | (1 << 24), None)
    rcc2(None, 0x1C, 4, 3, None)
    check(any("wait states" in e for e in sc2.errors),
          "model error expected: 250 MHz with the reset flash latency (3 WS)")


def main():
    test_aes()
    test_hash()
    test_icache()
    test_sysctrl()
    print(f"STM32H553 peripheral models: all {n_ok} checks passed")


if __name__ == "__main__":
    main()
