"""Models of the STM32H553 peripherals for stm32h553_emu.py: the AES and HASH
accelerators, the instruction cache, and the clock, power, flash, GPIO and
USART registers that the firmware touches.

Source: RM0481 Rev 6 (November 2026), the STM32H5 reference manual, and the
register map of ST's device header stm32h553xx.h. Errata sheet ES0683 Rev 1
lists nothing for AES, HASH, ICACHE or the flash interface.

Only documented behaviour is modelled. A use that the manual does not
describe, or that it forbids, is reported as a model error (the run then
fails) instead of being given a guessed result; features the firmware does
not use (DMA, interrupts, GCM/CCM, SAES key sharing, HASH context swapping,
SHA-1/SHA-384/SHA-512/SHAKE, ...) are errors as well, never silently
accepted. Accesses must be 32-bit.

AES (section 39): ECB encryption and decryption with 128- and 256-bit keys
in normal key mode, the four data swapping modes, key registers written in
ascending or descending order after KEYSIZE (KEYVALID, KEIF), EN settable
only with KEYVALID, key preparation (MODE 1) before decryption (MODE 2),
the polling sequence of 39.4.5 (write DINR four times, CCF, read DOUTR four
times, clear CCF), RDERR/WRERR on reads or writes in the wrong phase.
HASH (section 40): SHA2-256 and SHA3-256, hash and HMAC mode (short key),
the four data swapping modes, software feeding with partial digests started
by the word after a full block (NBWE), NBLW for the last word (SHA-3: bits
0..2 read as zero, byte strings only), DCAL, DINIS and DCIS, digest in
HASH_HRx (HRA aliases for SHA-2).

Results come from the `cryptography` package (AES), hashlib (SHA3-256) and a
SHA-256 on bit strings written here from FIPS 180-4 and checked against
hashlib and a NIST bit-oriented vector at import; nothing is shared with the
firmware.

Timing: the accelerators complete at once and report their latency to the
caller (add_latency), which adds it to the cycle counter. The values are the
processing times of the manual (AES Table 394: 51/75 cycles per block for
128/256-bit keys, 59/82 for the key preparation; HASH Table 401: 66 and 58
cycles per block for SHA2-256 and SHA3-256, of which 50 and 24 are
computation, last blocks and HMAC key phases 1 to 2.5 times longer). See
PROFILES for the three timing profiles, and the emulator for the cycle
model of the CPU. The CPU waits for every operation (polling), so the
latencies are not overlapped with CPU work: an upper bound.
"""
import hashlib
import hmac
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

AES_BASE, HASH_BASE = 0x420C0000, 0x420C0400

# Timing profiles (cycles). AES: per block, per key preparation, wait cycles
# per AES_DINR write after the first of a block ("up to three wait cycles
# are automatically inserted between two consecutive writes", 39.4.5).
# aes_keyload: latency of a key load (KEYVALID after the last key register);
# the manual gives none and the profiles use 0; a run with 1 counts the key
# loads of each message (Makefile, tools/make_tables.py).
# HASH, per algorithm: an intermediate block (Table 401), the last block when
# the padding fits in it (fin1) or needs one more block (fin2), the HMAC
# input-key phase (kin) and the output-key phase (kout, which ends with the
# outer hash). Manual: last block x1..2.5, HMAC input key ~x2.5, HMAC output
# key (short key) ~x2.5.
#   fast    computation only (FIFO load overlapped), one compression per
#           block with no extra cost: blk = fin1 = kin = C, fin2 = kout = 2C
#           (C = 50 / 24); no DINR wait cycles
#   central Table 401 totals (T = 66 / 58) and the middle of the factors:
#           blk = fin1 = T, fin2 = kin = kout = 2.5 T; 1 wait cycle per DINR
#           write
#   slow    the upper ends: blk = T, fin1 = fin2 = kin = kout = 2.5 T; 3 wait
#           cycles per DINR write
def _hash_prof(C, T, kind):
    if kind == "fast":
        return dict(blk=C, fin1=C, fin2=2 * C, kin=C, kout=2 * C)
    if kind == "central":
        return dict(blk=T, fin1=T, fin2=2.5 * T, kin=2.5 * T, kout=2.5 * T)
    return dict(blk=T, fin1=2.5 * T, fin2=2.5 * T, kin=2.5 * T, kout=2.5 * T)


PROFILES = {}
for _k, _w in (("fast", 0), ("central", 1), ("slow", 3)):
    PROFILES[_k] = dict(
        aes_blk128=51, aes_blk256=75, aes_prep128=59, aes_prep256=82, aes_din_wait=_w,
        sha256=_hash_prof(50, 66, _k), sha3_256=_hash_prof(24, 58, _k))


def swap(v, dt):
    """DATATYPE swapping (the same for input and output, an involution)."""
    if dt == 0:
        return v
    if dt == 1:
        return ((v & 0xFFFF) << 16) | (v >> 16)
    if dt == 2:
        return struct.unpack("<I", struct.pack(">I", v))[0]
    return int(f"{v:032b}"[::-1], 2)


# ---------------------------------------------------------------- SHA-256
_K = [int(x, 16) for x in """
428a2f98 71374491 b5c0fbcf e9b5dba5 3956c25b 59f111f1 923f82a4 ab1c5ed5
d807aa98 12835b01 243185be 550c7dc3 72be5d74 80deb1fe 9bdc06a7 c19bf174
e49b69c1 efbe4786 0fc19dc6 240ca1cc 2de92c6f 4a7484aa 5cb0a9dc 76f988da
983e5152 a831c66d b00327c8 bf597fc7 c6e00bf3 d5a79147 06ca6351 14292967
27b70a85 2e1b2138 4d2c6dfc 53380d13 650a7354 766a0abb 81c2c92e 92722c85
a2bfe8a1 a81a664b c24b8b70 c76c51a3 d192e819 d6990624 f40e3585 106aa070
19a4c116 1e376c08 2748774c 34b0bcb5 391c0cb3 4ed8aa4a 5b9cca4f 682e6ff3
748f82ee 78a5636f 84c87814 8cc70208 90befffa a4506ceb bef9a3f7 c67178f2""".split()]
_IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
       0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _compress(h, block):
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)
    a, b, c, d, e, f, g, hh = h
    for i in range(64):
        t1 = (hh + (_rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)) + ((e & f) ^ (~e & g))
              + _K[i] + w[i]) & 0xFFFFFFFF
        t2 = ((_rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) \
            & 0xFFFFFFFF
        a, b, c, d, e, f, g, hh = (t1 + t2) & 0xFFFFFFFF, a, b, c, (d + t1) & 0xFFFFFFFF, e, f, g
    return [(x + y) & 0xFFFFFFFF for x, y in zip(h, (a, b, c, d, e, f, g, hh))]


def sha256_bits(data, nbits):
    """SHA-256 of the first nbits bits of data (most significant bit first)."""
    n = (nbits + 7) // 8
    m = bytearray(data[:n])
    if nbits % 8:
        m[-1] &= (0xFF << (8 - nbits % 8)) & 0xFF
        m[-1] |= 0x80 >> (nbits % 8)
    else:
        m.append(0x80)
    while len(m) % 64 != 56:
        m.append(0)
    m += struct.pack(">Q", nbits)
    h = list(_IV)
    for i in range(0, len(m), 64):
        h = _compress(h, bytes(m[i:i + 64]))
    return b"".join(struct.pack(">I", x) for x in h)


def _selfcheck():
    for n in (0, 3, 55, 56, 63, 64, 119, 200):
        msg = bytes((7 * i + 1) & 0xFF for i in range(n))
        assert sha256_bits(msg, 8 * n) == hashlib.sha256(msg).digest()
    # NIST SHAVS bit-oriented SHA-256 (SHA256ShortMsg.rsp), Len = 1, Msg = 00
    assert sha256_bits(b"\x00", 1).hex() == \
        "bd4f9e98beb68c6ead3243b1b4c7fed75fa4feaab1f84795cbd8a98676a2a375"


_selfcheck()


def _bits_of_words(words, nblw):
    """Message of a phase: core words (first message bit = bit 31), the last
    word holding nblw valid bits (0 = 32). Returns (bytes, nbits)."""
    if not words:
        return b"", 0
    data = b"".join(struct.pack(">I", w) for w in words)
    nbits = 32 * len(words) - (32 - nblw if nblw else 0)
    return data, nbits


class _Base:
    def __init__(self, name, clock_ok):
        self.name = name
        self.errors = []
        self.clock_ok = clock_ok        # callable: peripheral clock enabled?

    def err(self, msg):
        if len(self.errors) < 50:
            self.errors.append(f"{self.name}: {msg}")

    def check_access(self, size, what):
        if size != 4:
            self.err(f"{size}-byte access to {what} (32-bit accesses only)")
        if not self.clock_ok():
            self.err(f"access to {what} with the peripheral clock disabled (RCC)")


# ===================================================================== AES
class H5Aes(_Base):
    CR, SR, DINR, DOUTR = 0x00, 0x04, 0x08, 0x0C
    KEYR = {0x10: 0, 0x14: 1, 0x18: 2, 0x1C: 3, 0x30: 4, 0x34: 5, 0x38: 6, 0x3C: 7}
    IVR = (0x20, 0x24, 0x28, 0x2C)
    IER, ISR, ICR = 0x300, 0x304, 0x308

    def __init__(self, add_latency, prof, clock_ok=lambda: True):
        super().__init__("AES", clock_ok)
        self.lat = add_latency
        self.p = prof
        self.cr = 0
        self.keyr = [0] * 8
        self.key_seq = []
        self.keyvalid = False
        self.core = None              # ('enc' | 'dec', key bytes): key in the core
        self.ccf = self.ccf_seen = False
        self.rderr = self.wrerr = self.keif = False
        self.inbuf, self.outbuf = [], []
        self.ivr = [0] * 4
        self.ier = 0
        self.ctx = {}
        self.blocks_enc = self.blocks_dec = self.key_loads = self.key_preps = 0
        self.cycles = 0

    def _lat(self, c):
        self.cycles += c
        self.lat(c)

    # bit fields of AES_CR
    @property
    def dt(self):
        return (self.cr >> 1) & 3

    @property
    def mode(self):
        return (self.cr >> 3) & 3

    @property
    def k256(self):
        return (self.cr >> 18) & 1

    def _cipher(self, key):
        c = self.ctx.get(key)
        if c is None:
            ciph = Cipher(algorithms.AES(key), modes.ECB())
            c = (ciph.encryptor(), ciph.decryptor())
            if len(self.ctx) > 64:
                self.ctx.clear()
            self.ctx[key] = c
        return c

    def read(self, uc, off, size, _):
        self.check_access(size, f"AES+{off:#x}")
        if off == self.CR:
            return self.cr
        if off == self.SR:
            return (self.rderr << 1) | (self.wrerr << 2) | (self.keyvalid << 7)
        if off == self.ISR:
            if self.ccf:
                self.ccf_seen = True
            return self.ccf | ((self.rderr or self.wrerr) << 1) | (self.keif << 2)
        if off == self.IER:
            return self.ier
        if off == self.DOUTR:
            return self._read_dout()
        if off in self.IVR:
            return self.ivr[self.IVR.index(off)]
        if off in self.KEYR:
            self.err("AES_KEYRx read (write-only registers)")
            return 0
        self.err(f"read of unmodelled register AES+{off:#x}")
        return 0

    def write(self, uc, off, size, value, _):
        self.check_access(size, f"AES+{off:#x}")
        if off == self.CR:
            self._write_cr(value)
        elif off in self.KEYR:
            self._write_key(self.KEYR[off], value)
        elif off == self.DINR:
            self._write_din(value)
        elif off == self.ICR:
            if value & 1:
                if self.outbuf:
                    self.err("CCF cleared before the output block was read "
                             "(39.4.5: read AES_DOUTR four times, then clear CCF)")
                self.ccf = self.ccf_seen = False
            if value & 2:
                self.rderr = self.wrerr = False
            if value & 4:
                self.keif = False
        elif off == self.IER:
            self.ier = value
            if value:
                self.err("AES interrupts enabled (not modelled; this firmware polls)")
        elif off in self.IVR:
            if self.cr & 1:
                self.err("AES_IVRx written while EN = 1 (ignored by the hardware)")
            else:
                self.ivr[self.IVR.index(off)] = value
        else:
            self.err(f"write to unmodelled register AES+{off:#x}")

    def _write_cr(self, v):
        old = self.cr
        if v & (1 << 31):
            self.err("IPRST (not modelled)")
        if (old & 1) and (v & ~1) != (old & ~1):
            self.err(f"AES_CR changed from {old:#x} to {v:#x} while EN = 1 (the manual "
                     "disables the peripheral first)")
        if (v ^ old) & (1 << 18):                   # KEYSIZE changed
            self.keyvalid, self.core, self.key_seq = False, None, []
        if (old & 1) and not (v & 1):               # disabled
            if self.inbuf or self.outbuf:
                self.err("AES disabled in the middle of a block")
            self.inbuf, self.outbuf = [], []
        if (v & 1) and not (old & 1):               # enabled
            chmod = ((v >> 5) & 3) | (((v >> 16) & 1) << 2)
            if chmod != 0 or (v >> 24) & 3 or (v >> 28) & 7 or v & (3 << 11) \
                    or (v >> 13) & 3 or (v >> 20) & 0xF:
                self.err(f"AES_CR = {v:#x}: only ECB, normal key mode, no DMA modelled")
            if not self.keyvalid:
                self.err("EN set while KEYVALID = 0 (ignored by the hardware)")
                v &= ~1
            else:
                mode = (v >> 3) & 3
                kind, key = self.core
                if mode == 1:                       # key preparation
                    if kind != "enc":
                        self.err("key preparation on a prepared key")
                    self.core = ("dec", key)
                    self.key_preps += 1
                    self._lat(self.p["aes_prep256" if len(key) == 32 else "aes_prep128"])
                    self.ccf, self.ccf_seen = True, False
                    v &= ~1                         # disables itself (39.4.9)
                elif mode == 0 and kind != "enc":
                    self.err("encryption enabled after key preparation without "
                             "writing the key again")
                elif mode == 2 and kind != "dec":
                    self.err("decryption enabled without key preparation (MODE 1) "
                             "since the key was written")
                elif mode == 3:
                    self.err("MODE = 3 (reserved)")
        self.cr = v & ~(1 << 31)

    def _write_key(self, idx, v):
        if self.cr & 1:
            self.err("key register written while EN = 1 (ignored by the hardware)")
            return
        n = 8 if self.k256 else 4
        if idx >= n:
            self.err(f"AES_KEYR{idx} written with KEYSIZE = 128 bits")
            return
        if not self.key_seq:
            self.keyvalid, self.core = False, None
        self.key_seq.append(idx)
        self.keyr[idx] = v
        seq, k = self.key_seq, len(self.key_seq)
        if seq != list(range(k)) and seq != list(range(n - 1, n - 1 - k, -1)):
            self.keif, self.keyvalid, self.key_seq = True, False, []
            self.err("key registers not written in ascending or descending order (KEIF)")
            return
        if k == n:
            key = b"".join(struct.pack(">I", self.keyr[i]) for i in range(n - 1, -1, -1))
            self.keyvalid, self.core, self.key_seq = True, ("enc", key), []
            self.key_loads += 1
            self._lat(self.p.get("aes_keyload", 0))   # not in the manual: 0, see PROFILES

    def _write_din(self, v):
        if not (self.cr & 1) or self.mode not in (0, 2):
            self.err("AES_DINR written while the peripheral is not enabled for "
                     "encryption or decryption")
            return
        if self.ccf or self.outbuf:
            self.wrerr = True
            self.err("AES_DINR written in the output phase (WRERR; 39.4.5: read the "
                     "output and clear CCF first)")
            return
        if self.inbuf:
            self._lat(self.p["aes_din_wait"])
        self.inbuf.append(swap(v, self.dt))
        if len(self.inbuf) < 4:
            return
        blk = b"".join(struct.pack(">I", w) for w in self.inbuf)
        self.inbuf = []
        kind, key = self.core
        enc, dec = self._cipher(key)
        if self.mode == 0:
            out = enc.update(blk)
            self.blocks_enc += 1
        else:
            out = dec.update(blk)
            self.blocks_dec += 1
        self._lat(self.p["aes_blk256" if len(key) == 32 else "aes_blk128"])
        self.outbuf = list(struct.unpack(">4I", out))
        self.ccf, self.ccf_seen = True, False

    def _read_dout(self):
        if not self.outbuf or not self.ccf:
            self.rderr = True
            self.err("AES_DOUTR read with no output block (RDERR, returns 0)")
            return 0
        if not self.ccf_seen:
            self.err("AES_DOUTR read before CCF was polled (39.4.5)")
        return swap(self.outbuf.pop(0), self.dt)


# ==================================================================== HASH
ALGOS = {0x3: ("sha256", 16, 64), 0x5: ("sha3_256", 34, 136)}   # ALGO: name, words, bytes


class H5Hash(_Base):
    CR, DIN, STR, IMR, SR = 0x00, 0x04, 0x08, 0x20, 0x24
    HRA = range(0x0C, 0x20, 4)
    HR0 = 0x310
    CSR0 = 0x0F8

    def __init__(self, add_latency, prof, clock_ok=lambda: True):
        super().__init__("HASH", clock_ok)
        self.lat = add_latency
        self.p = prof
        self.cr = 0
        self.nblw = 0
        self.imr = 0
        self.active = False         # between INIT and the digest
        self.algo = None
        self.hmac = False
        self.phase = 0              # HMAC: 0 inner key, 1 message, 2 outer key
        self.words = []
        self.ntrig = 0              # partial digests in this phase
        self.nbwe = 0
        self.dinis = self.dcis = False
        self.need = None            # status bit the firmware must poll next
        self.key = None
        self.inner_msg = None
        self.digest = None
        self.cfg_at_init = 0
        self.ops = dict(init=0, partial=0, final=0, kin=0, kout=0, compressions=0)
        self.cycles = 0

    def _lat(self, c):
        self.cycles += c
        self.lat(c)

    def _prof(self):
        return self.p[ALGOS[self.algo][0]]

    def read(self, uc, off, size, _):
        self.check_access(size, f"HASH+{off:#x}")
        if off == self.CR:
            return self.cr & ~(1 << 2)                 # INIT reads 0
        if off == self.SR:
            v = (self.dinis | (self.dcis << 1) | ((self.nbwe & 0x3F) << 16)
                 | (((len(self.words) - self.ntrig * self._bw()) & 0x3F) << 9 if self.active else 0)
                 | ((1 << 15) if self.active and self.words else 0))
            if self.need == "dinis" and self.dinis or self.need == "dcis" and self.dcis:
                self.need = None
            return v
        if off == self.STR:
            return self.nblw
        if off == self.IMR:
            return self.imr
        if self.HR0 <= off < self.HR0 + 4 * 42 or off in self.HRA:
            return self._read_hr(off)
        if self.CSR0 <= off < self.CSR0 + 4 * 103:
            self.err("context swap registers (not modelled)")
            return 0
        self.err(f"read of unmodelled register HASH+{off:#x}")
        return 0

    def _bw(self):
        return ALGOS[self.algo][1] if self.algo in ALGOS else 16

    def write(self, uc, off, size, value, _):
        self.check_access(size, f"HASH+{off:#x}")
        if off == self.CR:
            self._write_cr(value)
        elif off == self.DIN:
            self._write_din(value)
        elif off == self.STR:
            self._write_str(value)
        elif off == self.SR:                            # rc_w0
            if not value & 1:
                self.dinis = False
            if not value & 2:
                self.dcis = False
        elif off == self.IMR:
            self.imr = value
            if value:
                self.err("HASH interrupts enabled (not modelled; this firmware polls)")
        elif self.CSR0 <= off < self.CSR0 + 4 * 103:
            self.err("context swap registers (not modelled)")
        else:
            self.err(f"write to unmodelled register HASH+{off:#x}")

    def _write_cr(self, v):
        cfg = v & ~((1 << 2) | (1 << 12) | (0xF << 8))  # INIT, read-only fields
        if self.active and not (v & 4) and (cfg & 0x1F2078) != (self.cfg_at_init & 0x1F2078):
            self.err("HASH_CR configuration changed during a computation")
        self.cr = cfg
        if not v & 4:
            return
        algo = (v >> 17) & 0xF
        if algo not in ALGOS:
            self.err(f"ALGO = {algo:#x} (only SHA2-256 and SHA3-256 are modelled)")
            self.active = False
            return
        if v & (1 << 3) or v & (1 << 13):
            self.err("HASH DMA (not modelled)")
        if v & (1 << 6) and v & (1 << 16):
            self.err("HMAC with a long key, LKEY = 1 (not modelled)")
        self.cfg_at_init = cfg
        self.algo, self.hmac = algo, bool(v & (1 << 6))
        self.active, self.phase = True, (0 if self.hmac else 1)
        self._start_phase()
        self.dcis, self.digest, self.need = False, None, None
        self.ops["init"] += 1

    def _start_phase(self):
        self.words, self.ntrig = [], 0
        self.nbwe = self._bw() + 1
        self.dinis = True

    def _write_din(self, v):
        if not self.active:
            self.err("HASH_DIN written outside a computation (no INIT)")
            return
        if self.need:
            self.err("HASH_DIN written before polling DINIS after a block or a key/"
                     "message phase (40.4.5, 40.4.7)")
        self.words.append(swap(v, (self.cr >> 4) & 3))
        self.dinis = False
        self.nbwe -= 1
        if self.nbwe == 0:                     # the word after a full block
            self.ntrig += 1
            self.ops["partial"] += 1
            self.ops["compressions"] += 1
            self._lat(self._prof()["blk"])
            self.nbwe = self._bw()
            self.dinis, self.need = True, "dinis"

    def _write_str(self, v):
        if not v & (1 << 8):
            self.nblw = v & (0x18 if ((self.cr >> 17) & 0xF) in (4, 5, 6, 7, 8, 9) else 0x1F)
            if v & ~0x11F:
                self.err(f"HASH_STR = {v:#x}: reserved bits")
            return
        # DCAL: NBLW unchanged (40.6.3)
        if not self.active:
            self.err("DCAL outside a computation")
            return
        if self.need:
            self.err("DCAL without polling the status after a block was started "
                     "(do not set DCAL while BUSY)")
        name, bw, bb = ALGOS[self.algo]
        data, nbits = _bits_of_words(self.words, self.nblw)
        if name == "sha3_256":
            if nbits % 8:
                self.err("SHA-3 message not whole bytes")       # cannot happen
            data = data[:nbits // 8]
        rem = nbits - 32 * bw * self.ntrig                      # bits left at DCAL
        prof = self._prof()
        nfin = 1 if (rem + 65 <= 8 * bb if name == "sha256" else rem + 8 <= 8 * bb) else 2
        if not self.hmac:
            self.digest = self._hash(name, data, nbits)
            self._lat(prof["fin1" if nfin == 1 else "fin2"])
            self.ops["final"] += 1
            self.ops["compressions"] += nfin
            self._done()
            return
        if self.phase == 0:
            if nbits % 8:
                self.err("HMAC key not whole bytes")
            self.key = data[:nbits // 8]
            if len(self.key) > bb:
                self.err("HMAC key longer than the block with LKEY = 0")
            self._lat(prof["kin"])
            self.ops["kin"] += 1
            self.ops["compressions"] += 1
            self.phase = 1
            self._start_phase()
            self.need = "dinis"
        elif self.phase == 1:
            self.inner_msg = (data, nbits)
            self._lat(prof["fin1" if nfin == 1 else "fin2"])
            self.ops["final"] += 1
            self.ops["compressions"] += nfin
            self.phase = 2
            self._start_phase()
            self.need = "dinis"
        else:
            key2 = data[:nbits // 8]
            if key2 != self.key:
                self.err("HMAC outer key differs from the inner key")
            self.digest = self._hmac(name, self.key, key2, *self.inner_msg)
            self._lat(prof["kout"])
            self.ops["kout"] += 1
            self.ops["compressions"] += 2
            self._done()

    def _done(self):
        self.active = False
        self.dcis, self.dinis, self.need = True, True, "dcis"
        self.words = []

    @staticmethod
    def _hash(name, data, nbits):
        if name == "sha256":
            return sha256_bits(data, nbits)
        return hashlib.sha3_256(data).digest()

    def _hmac(self, name, k_in, k_out, data, nbits):
        bb = 64 if name == "sha256" else 136
        k0i = k_in.ljust(bb, b"\0")
        k0o = k_out.ljust(bb, b"\0")
        ipad = bytes(x ^ 0x36 for x in k0i)
        opad = bytes(x ^ 0x5C for x in k0o)
        if name == "sha256":
            inner = sha256_bits(ipad + data, 8 * bb + nbits)
            return hashlib.sha256(opad + inner).digest()
        inner = hashlib.sha3_256(ipad + data).digest()
        if k_in == k_out:     # cross-check against Python's hmac
            assert hmac.new(k_in, data, hashlib.sha3_256).digest() == \
                hashlib.sha3_256(opad + inner).digest()
        return hashlib.sha3_256(opad + inner).digest()

    def _read_hr(self, off):
        if off in self.HRA:
            i = (off - 0x0C) // 4
            if self.algo == 0x5:
                return 0            # HRAx not used with SHA-3 (Table 400 note)
        else:
            i = (off - self.HR0) // 4
        if not self.dcis or self.digest is None:
            self.err("digest register read with no digest (DCIS = 0: zeros)")
            return 0
        if self.need == "dcis":
            self.err("digest read before DCIS was polled")
        if 4 * i >= len(self.digest):
            return 0
        return struct.unpack_from(">I", self.digest, 4 * i)[0]


# ================================================================== ICACHE
class ICache(_Base):
    """8 KiB, 16-byte lines; 2-way set associative with pLRU-t replacement
    (LRU for two ways) at reset, or direct mapped (WAYSEL = 0). Caches the
    accesses of the C-AHB bus to flash (instruction fetches and data reads,
    e.g. literal pools). A miss stalls the CPU for `miss` cycles (the flash
    access: LATENCY + 1 = 6 cycles at 250 MHz); with the cache disabled,
    each 128-bit flash word that is not the one in the flash read buffer
    costs the same."""
    CR, SR = 0x00, 0x04

    def __init__(self, miss_penalty, timing=True):
        super().__init__("ICACHE", lambda: True)
        self.miss = miss_penalty
        self.timing = timing
        self.cr = 0x4                   # WAYSEL = 1 (2-way) at reset
        self.sr = 0x2                   # BSYENDF: invalidation after reset done
        self._reset_lines()
        self.hits = self.misses = 0
        self.buf_line = None

    def _reset_lines(self):
        ways = 2 if self.cr & 4 else 1
        self.nsets = 512 // ways
        self.ways = ways
        self.tags = [[None] * ways for _ in range(self.nsets)]

    def read(self, uc, off, size, _):
        if off == self.CR:
            return self.cr
        if off == self.SR:
            return self.sr
        self.err(f"read of unmodelled register ICACHE+{off:#x}")
        return 0

    def write(self, uc, off, size, value, _):
        if size != 4:
            self.err("ICACHE: 32-bit accesses only")
        if off == self.CR:
            if value & ~0x7:
                self.err(f"ICACHE_CR = {value:#x}: monitors (not modelled)")
            if (value ^ self.cr) & 4 and self.cr & 1:
                self.err("WAYSEL changed while the cache is enabled")
            old = self.cr
            self.cr = value & 0x5
            if value & 2 or (old & 1 and not value & 1) or (value ^ old) & 4:
                self._reset_lines()     # invalidation (instant; BSYENDF set)
                self.sr = 0x2
        elif off == self.SR:
            self.err("ICACHE_SR is read-only")
        else:
            self.err(f"write to unmodelled register ICACHE+{off:#x}")

    def access(self, line):
        """One access to a 16-byte flash line; returns the stall in cycles."""
        if not self.cr & 1:
            if line == self.buf_line:
                return 0
            self.buf_line = line
            return self.miss
        idx = line % self.nsets
        tag = line // self.nsets
        t = self.tags[idx]
        if t[0] == tag:
            self.hits += 1
            return 0
        if self.ways == 2 and t[1] == tag:
            t[0], t[1] = tag, t[0]
            self.hits += 1
            return 0
        self.misses += 1
        if self.ways == 2:
            t[1] = t[0]
        t[0] = tag
        return self.miss


# ========================================== RCC, PWR, FLASH, GPIO, USART3
VOS_MAX = {0: 100e6, 1: 150e6, 2: 200e6, 3: 250e6}      # VOS field: 0 = VOS3 .. 3 = VOS0
# RM0481 Table 48: highest frequency per wait state count, per VOS
FLASH_WS = {0: (20e6, 40e6, 60e6, 80e6, 100e6),
            1: (30e6, 60e6, 90e6, 120e6, 150e6),
            2: (34e6, 68e6, 102e6, 136e6, 170e6, 200e6),
            3: (42e6, 84e6, 126e6, 168e6, 210e6, 250e6)}


class SysCtrl(_Base):
    """RCC, PWR and FLASH_ACR: register values, ready flags that follow their
    enable bits, and the rules of the manual on clocks: PLL1 configuration
    only while it is off, input and VCO ranges, SYSCLK within the limit of
    the voltage scale, flash wait states (LATENCY, WRHIGHFREQ) sufficient for
    HCLK (Table 48); peripheral clock enables for the other models."""
    RCC, PWR, FLASH = 0x44020C00, 0x44020800, 0x40022000
    RESET = {RCC + 0x00: 0x0000002B, RCC + 0x1C: 0, RCC + 0x20: 0, RCC + 0x28: 0,
             RCC + 0x34: 0x01010280, RCC + 0x38: 0, RCC + 0x88: 0, RCC + 0x8C: 0,
             RCC + 0x9C: 0, RCC + 0xA0: 0, RCC + 0xA4: 0, RCC + 0xA8: 0,
             PWR + 0x10: 0, PWR + 0x14: 0x00002008, FLASH: 0x13}

    def __init__(self):
        super().__init__("RCC/PWR/FLASH", lambda: True)
        self.r = dict(self.RESET)
        self.sysclk = 32e6

    def hsi(self):
        return 64e6 / (1 << ((self.r[self.RCC] >> 3) & 3))

    def pll1_p(self):
        cfg, div = self.r[self.RCC + 0x28], self.r[self.RCC + 0x34]
        src, m = cfg & 3, (cfg >> 8) & 0x3F
        if src != 1 or m == 0:
            self.err("PLL1 source is not HSI or PLL1M = 0 (only HSI is modelled)")
            return None
        ref = self.hsi() / m
        rge = (cfg >> 2) & 3
        lo, hi = ((1e6, 2e6), (2e6, 4e6), (4e6, 8e6), (8e6, 16e6))[rge]
        if not lo <= ref <= hi:
            self.err(f"PLL1 input {ref / 1e6:g} MHz outside the PLL1RGE range")
        n = (div & 0x1FF) + 1
        if n < 4:
            self.err("PLL1N reserved value")
        vco = ref * n
        vlo, vhi = (150e6, 420e6) if cfg & (1 << 5) else (128e6, 560e6)
        if not vlo <= vco <= vhi:
            self.err(f"PLL1 VCO {vco / 1e6:g} MHz outside the selected range")
        p = ((div >> 9) & 0x7F) + 1
        if p == 1 or p % 2:
            self.err("PLL1P: odd division factor (not allowed)")
        if not cfg & (1 << 16):
            self.err("PLL1 P output disabled (PLL1PEN = 0)")
        return vco / p

    def hclk(self):
        hpre = self.r[self.RCC + 0x20] & 0xF
        return self.sysclk / (1 if hpre < 8 else 2 << (hpre - 8))

    def check_clock(self):
        vos = (self.r[self.PWR + 0x10] >> 4) & 3
        f = self.hclk()
        if self.sysclk > VOS_MAX[vos] + 1:
            self.err(f"SYSCLK {self.sysclk / 1e6:g} MHz above the limit of the voltage scale")
        acr = self.r[self.FLASH]
        ws, wrh = acr & 0xF, (acr >> 4) & 3
        need = next((i for i, fmax in enumerate(FLASH_WS[vos]) if f <= fmax + 1), None)
        if need is None or ws < need:
            self.err(f"{ws} flash wait states at {f / 1e6:g} MHz (Table 48 needs {need})")
        wneed = 0 if need is not None and need <= 1 else (1 if need is not None and need <= 3 else 2)
        if wrh < wneed:
            self.err(f"WRHIGHFREQ = {wrh} at {f / 1e6:g} MHz (Table 48: {wneed})")

    def enabled(self, reg_off, bit):
        return bool(self.r.get(self.RCC + reg_off, 0) >> bit & 1)

    def read(self, base):
        def rd(uc, off, size, _):
            a = base + off
            if a not in self.r:
                self.err(f"read of unmodelled register {a:#010x}")
                return 0
            return self.r[a]
        return rd

    def write(self, base):
        def wr(uc, off, size, value, _):
            a = base + off
            if a not in self.r:
                self.err(f"write to unmodelled register {a:#010x}")
                return
            r, R = self.r, self.RCC
            if a == R:
                v = value & ~((1 << 1) | (1 << 25) | (1 << 5))
                if v & 1:
                    v |= 1 << 1                       # HSIRDY
                elif self.sysclk_src() == 0:
                    self.err("HSI switched off while it is the system clock")
                v |= 1 << 5                           # HSIDIVF: divider applied
                if (value ^ r[R]) & (3 << 3) and r[R] & (1 << 24):
                    self.err("HSIDIV changed while PLL1 runs from HSI")
                if v & (1 << 24):
                    if not r[R] & (1 << 24):
                        self.pll1_p()                 # checks the configuration
                    v |= 1 << 25                      # PLL1RDY
                elif self.sysclk_src() == 3:
                    self.err("PLL1 switched off while it is the system clock")
                r[R] = v
                self._update_sysclk()
            elif a in (R + 0x28, R + 0x34):
                if r[R] & (3 << 24):
                    self.err("PLL1 configuration written while PLL1 is on (ignored)")
                    return
                r[a] = value
            elif a == R + 0x1C:
                sw = value & 3
                if sw == 3 and not r[R] & (1 << 25):
                    self.err("PLL1 selected as SYSCLK while not ready")
                if sw in (1, 2):
                    self.err("CSI/HSE as SYSCLK (not modelled)")
                r[a] = (value & ~(3 << 3)) | (sw << 3)
                self._update_sysclk()
            elif a == self.PWR + 0x10:
                vos = (value >> 4) & 3
                r[a] = value
                r[self.PWR + 0x14] = (vos << 14) | (1 << 13) | (1 << 3)
                self.check_clock()
            elif a == self.PWR + 0x14:
                self.err("PWR_VOSSR is read-only")
            elif a == self.FLASH:
                r[a] = value & 0x13F
                self.check_clock()
            else:
                r[a] = value
                if a == R + 0x20:
                    self.check_clock()
        return wr

    def sysclk_src(self):
        return (self.r[self.RCC + 0x1C] >> 3) & 3

    def _update_sysclk(self):
        src = self.sysclk_src()
        if src == 0:
            self.sysclk = self.hsi()
        elif src == 3:
            f = self.pll1_p()
            if f:
                self.sysclk = f
        self.check_clock()


class Gpio(_Base):
    """GPIOA..GPIOI: register file (MODER, OTYPER, OSPEEDR, PUPDR, IDR, ODR,
    BSRR, LCKR, AFRL, AFRH, BRR); port clocks from RCC_AHB2ENR."""
    BASE = 0x42020000

    def __init__(self, sysctrl):
        super().__init__("GPIO", lambda: True)
        self.sc = sysctrl
        self.r = {}
        for p in range(9):
            b = self.BASE + 0x400 * p
            moder = {0: 0xABFFFFFF, 1: 0xFFFFFEBF}.get(p, 0xFFFFFFFF)
            for off, v in ((0x00, moder), (0x04, 0), (0x08, 0x0C000000 if p == 0 else 0),
                           (0x0C, 0x64000000 if p == 0 else 0), (0x10, 0), (0x14, 0),
                           (0x1C, 0), (0x20, 0), (0x24, 0)):
                self.r[b + off] = v

    def _port_ok(self, a):
        p = (a - self.BASE) // 0x400
        if not self.sc.enabled(0x8C, p):
            self.err(f"GPIO{'ABCDEFGHI'[p]} accessed with its clock disabled")

    def read(self, uc, off, size, _):
        a = self.BASE + off
        self._port_ok(a)
        if a not in self.r:
            self.err(f"read of unmodelled register {a:#010x}")
            return 0
        return self.r[a]

    def write(self, uc, off, size, value, _):
        a = self.BASE + off
        self._port_ok(a)
        reg = (a - self.BASE) % 0x400
        base = a - reg
        if reg == 0x18:                                         # BSRR
            self.r[base + 0x14] = (self.r[base + 0x14] | (value & 0xFFFF)) & ~(value >> 16)
        elif reg == 0x28:                                       # BRR
            self.r[base + 0x14] &= ~(value & 0xFFFF)
        elif a in self.r and reg != 0x10:
            self.r[a] = value
        else:
            self.err(f"write to unmodelled register {a:#010x}")

    def pin_af(self, port, pin):
        b = self.BASE + 0x400 * port
        mode = (self.r[b] >> (2 * pin)) & 3
        af = (self.r[b + (0x20 if pin < 8 else 0x24)] >> (4 * (pin % 8))) & 0xF
        return mode, af


class Usart3(_Base):
    """USART3 transmitter: TDR to the console. Transmission completes at once
    (TXE and TC stay set). Requires the APB1 clock (RCC_APB1LENR), UE and TE,
    a baud rate (BRR >= 16) and PD8 in alternate function 7."""
    BASE = 0x40004800

    def __init__(self, sysctrl, gpio, sink):
        super().__init__("USART3", lambda: sysctrl.enabled(0x9C, 18))
        self.gpio = gpio
        self.sink = sink
        self.r = {0x00: 0, 0x04: 0, 0x08: 0, 0x0C: 0, 0x10: 0, 0x14: 0, 0x18: 0,
                  0x1C: 0x000000C0, 0x20: 0, 0x24: 0, 0x2C: 0}
        self.checked = False
        self.nbytes = 0

    def read(self, uc, off, size, _):
        self.check_access(size, f"USART3+{off:#x}")
        if off == 0x1C:
            cr1 = self.r[0]
            return 0xC0 | ((1 << 21) if cr1 & 1 and cr1 & 8 else 0)
        if off in self.r:
            return self.r[off]
        self.err(f"read of unmodelled register USART3+{off:#x}")
        return 0

    def write(self, uc, off, size, value, _):
        self.check_access(size, f"USART3+{off:#x}")
        if off == 0x28:
            cr1 = self.r[0]
            if not (cr1 & 1 and cr1 & 8):
                self.err("TDR written with UE or TE clear")
                return
            if not self.checked:
                self.checked = True
                if self.r[0x0C] < 16:
                    self.err("USART3 BRR not set")
                if self.gpio.pin_af(3, 8) != (2, 7):
                    self.err("PD8 is not in alternate function 7 (USART3_TX)")
            self.nbytes += 1
            self.sink(value & 0xFF)
        elif off == 0x00 and value & (1 << 29):
            self.err("USART FIFO mode (not modelled)")
            self.r[0] = value
        elif off in self.r and off != 0x1C:
            self.r[off] = value
        else:
            self.err(f"write to unmodelled register USART3+{off:#x}")
