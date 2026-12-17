"""Independent reference implementation of Animagus for the microcontroller
benchmark (written from the paper, IACR ePrint 2026/229, revision 2026-10-23,
Algorithms 1 and 2), for two profiles:

  sha3    Animagus-AES-v2, the paper's instantiation: H = HMAC-SHA3-256.
          Must reproduce the normative vectors of the Animagus repository
          (github.com/gulnihalozturk/animagus, test_vectors/ours/Animagus/).
  sha256  Animagus-AES-SHA256-v1, the alternative instantiation for n = 128
          agreed with the authors: H = HMAC-SHA-256, everything else unchanged.

Common to both profiles
  * Working keys (NIST SP 800-108r1, counter mode, PRF = the profile's HMAC,
    one iteration since k <= 256):
        K_u = MSB_k( HMAC(K_M, <1>_32 || "animagus/u" || 0x00 || <k>_32) ),
        u in (head1, head2, seed, ctr, hash).
  * Core hash inputs are the bit strings  tail || r || T  with the two-bit
    role code r = 10 (plaintext side) or 01 (ciphertext side) and the 128-bit
    tweak T. A1 || A2 = X1, A3 || A4 = X2 (first and last 16 bytes).
  * Counter block i (i = 0, 1, ...) is E_Kctr(J xor <i>_128), big-endian.

Bit order
  Each profile uses the bit-string convention of its hash standard, so that the
  hash input is the paper's bit string read the way that standard reads bits:
  * sha3:   FIPS 202 - bit j of the string is bit (j mod 8), least significant
            first, of byte (j div 8). The role codes 10 / 01 are the bytes
            0x01 / 0x02 with two valid bits (as in the repository).
  * sha256: FIPS 180-4 - bit j of the string is bit 7 - (j mod 8), most
            significant first, of byte (j div 8). The role codes 10 / 01 are
            the bytes 0x80 / 0x40 with two valid bits.
  In both cases the tweak follows the role code without byte alignment.

Nothing here is shared with the repository's Python or C code: SHA-256 and
Keccak are written from FIPS 180-4 and FIPS 202, AES comes from the
`cryptography` package. The anchors are the NIST CAVP bit-oriented SHA3-256
vectors, NIST's bit-oriented SHA-256 vector for a 1-bit message, hashlib for
byte-aligned messages, and the repository's normative Animagus vectors.
"""

import hashlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BLOCK = 16
TWEAK = 16
ROLES = ("head1", "head2", "seed", "ctr", "hash")
PROFILES = ("sha3", "sha256", "sha3-b8")
PROFILE_NAME = {"sha3": "Animagus-AES-v2", "sha256": "Animagus-AES-SHA256-v1",
                "sha3-b8": "Animagus-AES-v2-B8 (measurement only, not normative)"}
# sha3-b8 is NOT a specification of Animagus. It exists only to measure what
# the paper's two-bit role code costs on hash hardware that accepts byte
# strings only (the SHA-3 mode of the STM32H5 HASH, RM0481 Rev 6, 40.4.4):
# it is the sha3 profile with each role code padded by six zero bits to a
# full byte (10 -> 0x01, 01 -> 0x02, FIPS 202 bit order), so that the tweak
# that follows is byte aligned. Its outputs differ from Animagus-AES-v2.

# ---------------------------------------------------------------------------
# Bit strings: a list of 0/1 ints, in string order.


def bits_from_bytes(data: bytes, nbits: int, order: str) -> list:
    """The first nbits bits of data, read in the given bit order
    ('lsb' = FIPS 202, 'msb' = FIPS 180-4)."""
    out = []
    for j in range(nbits):
        byte = data[j // 8]
        out.append((byte >> (j % 8)) & 1 if order == "lsb"
                   else (byte >> (7 - j % 8)) & 1)
    return out


def bytes_from_bits(bits: list, order: str) -> bytes:
    """Inverse of bits_from_bytes (unused trailing bits are zero)."""
    out = bytearray((len(bits) + 7) // 8)
    for j, b in enumerate(bits):
        if b:
            out[j // 8] |= (1 << (j % 8)) if order == "lsb" else (0x80 >> (j % 8))
    return bytes(out)


# ---------------------------------------------------------------------------
# SHA-256 on bit strings (FIPS 180-4).

_K256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]
_H256 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
         0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
M32 = 0xFFFFFFFF


def _ror(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


def sha256_compress(state: list, block: bytes) -> list:
    w = [int.from_bytes(block[4 * i:4 * i + 4], "big") for i in range(16)]
    for i in range(16, 64):
        s0 = _ror(w[i - 15], 7) ^ _ror(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _ror(w[i - 2], 17) ^ _ror(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & M32)
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        t1 = (h + (_ror(e, 6) ^ _ror(e, 11) ^ _ror(e, 25))
              + ((e & f) ^ (~e & g)) + _K256[i] + w[i]) & M32
        t2 = ((_ror(a, 2) ^ _ror(a, 13) ^ _ror(a, 22))
              + ((a & b) ^ (a & c) ^ (b & c))) & M32
        a, b, c, d, e, f, g, h = (t1 + t2) & M32, a, b, c, (d + t1) & M32, e, f, g
    return [(x + y) & M32 for x, y in zip(state, [a, b, c, d, e, f, g, h])]


def sha256_bits(bits: list) -> bytes:
    """SHA-256 of a bit string (FIPS 180-4 padding: 1, zeros, 64-bit length)."""
    msg = list(bits) + [1]
    msg += [0] * ((448 - len(msg)) % 512)
    msg += [(len(bits) >> (63 - i)) & 1 for i in range(64)]
    data = bytes_from_bits(msg, "msb")
    st = list(_H256)
    for off in range(0, len(data), 64):
        st = sha256_compress(st, data[off:off + 64])
    return b"".join(x.to_bytes(4, "big") for x in st)


# ---------------------------------------------------------------------------
# SHA3-256 on bit strings (FIPS 202).

def _round_constants() -> list:
    """RC[i] from the LFSR rc(t) of FIPS 202, Algorithm 5 (x^8+x^6+x^5+x^4+1),
    bit j of the 7 output bits going to lane bit 2^j - 1."""
    out, r = [], 1
    for _ in range(24):
        rc = 0
        for j in range(7):
            if r & 1:
                rc |= 1 << ((1 << j) - 1)
            r = ((r << 1) ^ (0x71 if r & 0x80 else 0)) & 0xFF
        out.append(rc)
    return out


_RC = _round_constants()

M64 = (1 << 64) - 1


def _rol64(x, n):
    n %= 64
    return ((x << n) | (x >> (64 - n))) & M64 if n else x


def keccak_f1600(a: list) -> list:
    """a[x][y] lanes, FIPS 202 step mappings theta, rho, pi, chi, iota."""
    for ir in range(24):
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol64(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        # rho: offsets from the walk (x, y) -> (y, 2x + 3y), t = 0..23
        b = [[0] * 5 for _ in range(5)]
        b[0][0] = a[0][0]
        x, y = 1, 0
        for t in range(24):
            b[x][y] = _rol64(a[x][y], (t + 1) * (t + 2) // 2)
            x, y = y, (2 * x + 3 * y) % 5
        # pi: A'[x][y] = A[(x + 3y) mod 5][x]
        p = [[b[(x + 3 * y) % 5][x] for y in range(5)] for x in range(5)]
        a = [[p[x][y] ^ ((~p[(x + 1) % 5][y]) & p[(x + 2) % 5][y])
              for y in range(5)] for x in range(5)]
        a[0][0] ^= _RC[ir]
    return a


def sha3_256_bits(bits: list) -> bytes:
    """SHA3-256 = KECCAK[512](M || 01, 256) with pad10*1, rate 1088."""
    rate = 1088
    msg = list(bits) + [0, 1]
    msg += [1] + [0] * ((-len(msg) - 2) % rate) + [1]
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        blk = bytes_from_bits(msg[off:off + rate], "lsb")
        for i in range(rate // 64):
            x, y = i % 5, i // 5
            a[x][y] ^= int.from_bytes(blk[8 * i:8 * i + 8], "little")
        a = keccak_f1600(a)
    out = b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))
    return out


HASHES = {
    # profile: (hash on bit strings, block size in bytes, bit order)
    "sha3": (sha3_256_bits, 136, "lsb"),
    "sha256": (sha256_bits, 64, "msb"),
    "sha3-b8": (sha3_256_bits, 136, "lsb"),
}


def hmac_bits(profile: str, key: bytes, text_bits: list) -> bytes:
    """HMAC (FIPS 198-1) with a bit-string text; keys up to one block."""
    h, bsize, order = HASHES[profile]
    assert len(key) <= bsize
    k0 = key + bytes(bsize - len(key))
    inner = h(bits_from_bytes(bytes(b ^ 0x36 for b in k0), 8 * bsize, order)
              + text_bits)
    return h(bits_from_bytes(bytes(b ^ 0x5C for b in k0), 8 * bsize, order)
             + bits_from_bytes(inner, 256, order))


def hmac_bytes(profile: str, key: bytes, text: bytes) -> bytes:
    order = HASHES[profile][2]
    return hmac_bits(profile, key, bits_from_bytes(text, 8 * len(text), order))


# ---------------------------------------------------------------------------
# Animagus.


def _aes_enc(key: bytes, block: bytes) -> bytes:
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return e.update(block) + e.finalize()


def _aes_dec(key: bytes, block: bytes) -> bytes:
    d = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return d.update(block) + d.finalize()


def _xor(a: bytes, b: bytes) -> bytes:
    assert len(a) == len(b)
    return bytes(x ^ y for x, y in zip(a, b))


def derive_keys(profile: str, master: bytes) -> dict:
    assert len(master) in (16, 24, 32)
    k = 8 * len(master)
    out = {}
    for u in ROLES:
        fixed = ((1).to_bytes(4, "big") + b"animagus/" + u.encode()
                 + b"\x00" + k.to_bytes(4, "big"))
        out[u] = hmac_bytes(profile, master, fixed)[:len(master)]
    return out


def core_hash(profile: str, khash: bytes, tail: bytes, role: str,
              tweak: bytes) -> bytes:
    """H(tail || role || T) with role '10' or '01' (the paper's strings)."""
    order = HASHES[profile][2]
    role_bits = [int(c) for c in role]
    if profile == "sha3-b8":
        role_bits += [0] * 6  # measurement variant: role code padded to a byte
    bits = (bits_from_bytes(tail, 8 * len(tail), order)
            + role_bits
            + bits_from_bytes(tweak, 8 * TWEAK, order))
    return hmac_bits(profile, khash, bits)


def ctr(kctr: bytes, j: bytes, length: int) -> bytes:
    out = b""
    for i in range((length + BLOCK - 1) // BLOCK):
        out += _aes_enc(kctr, _xor(j, i.to_bytes(BLOCK, "big")))
    return out[:length]


def encrypt(profile: str, master: bytes, tweak: bytes, p: bytes,
            trace: dict = None) -> bytes:
    assert len(tweak) == TWEAK and len(p) >= 2 * BLOCK
    K = derive_keys(profile, master)
    p1, p2, pbar = p[:16], p[16:32], p[32:]
    x1 = core_hash(profile, K["hash"], pbar, "10", tweak)
    a1, a2 = x1[:16], x1[16:]
    f = _aes_enc(K["head1"], _xor(p1, a2))
    b = _aes_enc(K["head2"], _xor(p2, a1))
    j = _aes_enc(K["seed"], _xor(f, b))
    fs, bs = _xor(f, j), _xor(b, j)
    cbar = _xor(pbar, ctr(K["ctr"], j, len(pbar)))
    x2 = core_hash(profile, K["hash"], cbar, "01", tweak)
    a3, a4 = x2[:16], x2[16:]
    c1 = _xor(_aes_enc(K["head1"], fs), a4)
    c2 = _xor(_aes_enc(K["head2"], bs), a3)
    if trace is not None:
        trace.update(A1=a1, A2=a2, F=f, B=b, J=j, A3=a3, A4=a4)
    return c1 + c2 + cbar


def decrypt(profile: str, master: bytes, tweak: bytes, c: bytes) -> bytes:
    assert len(tweak) == TWEAK and len(c) >= 2 * BLOCK
    K = derive_keys(profile, master)
    c1, c2, cbar = c[:16], c[16:32], c[32:]
    x2 = core_hash(profile, K["hash"], cbar, "01", tweak)
    a3, a4 = x2[:16], x2[16:]
    fs = _aes_dec(K["head1"], _xor(c1, a4))
    bs = _aes_dec(K["head2"], _xor(c2, a3))
    j = _aes_enc(K["seed"], _xor(fs, bs))
    f, b = _xor(fs, j), _xor(bs, j)
    pbar = _xor(cbar, ctr(K["ctr"], j, len(cbar)))
    x1 = core_hash(profile, K["hash"], pbar, "10", tweak)
    a1, a2 = x1[:16], x1[16:]
    p1 = _xor(_aes_dec(K["head1"], f), a2)
    p2 = _xor(_aes_dec(K["head2"], b), a1)
    return p1 + p2 + pbar


# Silence an unused-import warning in environments that lint this file:
# hashlib is used by the self-tests (test_animagus_ref.py) via this module.
_ = hashlib
