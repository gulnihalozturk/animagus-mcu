"""Checks of python/animagus_ref.py against external anchors.

    python3 python/test_animagus_ref.py [path/to/animagus-repo]

1. SHA-256 on bit strings: hashlib for every byte length 0..300 (random
   messages), and NIST's bit-oriented vector for the 1-bit message 0
   (SHAVS, SHA256ShortMsg, Len = 1, Msg = 00).
2. SHA3-256 on bit strings: the 1089 NIST CAVP bit-oriented vectors
   (SHA3_256ShortMsg.rsp, lengths 0..1088 bits) shipped with the repository.
3. HMAC on byte strings for both hashes: Python's hmac module.
4. Animagus, profile sha3: every normative core vector of the repository
   (AES-128/192/256), both directions, and the intermediate values in its
   traces.
5. Animagus, both profiles: encryption/decryption round trips on random
   inputs, lengths 32..300, and the bit-order sanity check that the sha256
   profile's hash input differs from a byte-oriented framing.
"""

import hashlib
import hmac
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import animagus_ref as R  # noqa: E402

REPO = sys.argv[1] if len(sys.argv) > 1 else os.environ.get(
    "ANIMAGUS_REPO", "../animagus")
rng = random.Random(20261217)
fails = 0


def check(cond, what):
    global fails
    if not cond:
        fails += 1
        print("FAIL:", what)


# 1. SHA-256
for n in range(301):
    m = rng.randbytes(n)
    check(R.sha256_bits(R.bits_from_bytes(m, 8 * n, "msb"))
          == hashlib.sha256(m).digest(), f"sha256 len {n}")
check(R.sha256_bits([0]).hex() ==
      "bd4f9e98beb68c6ead3243b1b4c7fed75fa4feaab1f84795cbd8a98676a2a375",
      "sha256 NIST bit vector Len=1")
print("sha256: 301 byte lengths + NIST 1-bit vector checked")

# 2. SHA3-256 bit-oriented NIST vectors
path = os.path.join(REPO, "test_vectors/external/nist/SHA3_256ShortMsg.rsp")
nvec = 0
with open(path) as f:
    ln = msg = None
    for line in f:
        line = line.strip()
        if line.startswith("Len ="):
            ln = int(line.split("=")[1])
        elif line.startswith("Msg ="):
            msg = bytes.fromhex(line.split("=")[1].strip())
        elif line.startswith("MD ="):
            md = line.split("=")[1].strip()
            got = R.sha3_256_bits(R.bits_from_bytes(msg, ln, "lsb")).hex()
            check(got == md, f"sha3 NIST Len={ln}")
            nvec += 1
check(nvec == 1089, f"sha3 NIST vector count {nvec}")
print(f"sha3-256: {nvec} NIST bit-oriented vectors checked")

# 3. HMAC
for n in (0, 1, 31, 32, 33, 63, 64, 65, 135, 136, 137, 300):
    for klen in (16, 24, 32):
        key, m = rng.randbytes(klen), rng.randbytes(n)
        check(R.hmac_bytes("sha3", key, m)
              == hmac.new(key, m, hashlib.sha3_256).digest(), "hmac-sha3")
        check(R.hmac_bytes("sha256", key, m)
              == hmac.new(key, m, hashlib.sha256).digest(), "hmac-sha256")
print("hmac: both hashes checked against Python's hmac")

# 4. Normative Animagus vectors (sha3 profile)
ncase = 0
for kbits in (128, 192, 256):
    d = json.load(open(os.path.join(
        REPO, f"test_vectors/ours/Animagus/Animagus_AES{kbits}.json")))
    for c in d["cases"]:
        key, tw = bytes.fromhex(c["key"]), bytes.fromhex(c["tweak"])
        p, ct = bytes.fromhex(c["plaintext"]), bytes.fromhex(c["ciphertext"])
        tr = {}
        check(R.encrypt("sha3", key, tw, p, tr) == ct, f"enc AES{kbits}")
        check(R.decrypt("sha3", key, tw, ct) == p, f"dec AES{kbits}")
        trace = c.get("trace")
        if isinstance(trace, str):
            import ast
            trace = ast.literal_eval(trace)
        for name in ("A1", "A2", "A3", "A4", "F", "B", "J"):
            if trace and name in trace:
                check(tr[name].hex() == trace[name], f"trace {name}")
        ncase += 1
print(f"animagus sha3: {ncase} normative repository vectors checked")

# 5. Round trips, both profiles
for prof in R.PROFILES:
    for n in list(range(32, 70)) + [127, 128, 129, 255, 256, 300]:
        for klen in (16, 32):
            key, tw, p = rng.randbytes(klen), rng.randbytes(16), rng.randbytes(n)
            c = R.encrypt(prof, key, tw, p)
            check(len(c) == n and R.decrypt(prof, key, tw, c) == p,
                  f"roundtrip {prof} {n}")
            tw2 = bytes([tw[0] ^ 1]) + tw[1:]
            check(R.encrypt(prof, key, tw2, p) != c, f"tweak sensitivity {prof}")
print("round trips: both profiles")

# The sha256 profile must hash the bit string, not a byte framing: compare
# with H(tail || 0x80 || T) (role code as a full byte), which must differ.
key, tail, tw = rng.randbytes(16), rng.randbytes(16), rng.randbytes(16)
k = R.derive_keys("sha256", key)["hash"]
bitwise = R.core_hash("sha256", k, tail, "10", tw)
bytewise = hmac.new(k, tail + b"\x80" + tw, hashlib.sha256).digest()
check(bitwise != bytewise, "sha256 bit framing differs from byte framing")
# ... and equal to an explicit construction of the 258-bit string in bytes:
# tail || (0x80 | T >> 2) ... with the last byte holding 2 valid bits.
tbits = int.from_bytes(tw, "big")
suffix = ((0b10 << 128) | tbits).to_bytes(17, "big")  # 130 bits, right-aligned
suffix_bits = R.bits_from_bytes(suffix, 136, "msb")[6:]  # drop 6 leading zeros
check(R.hmac_bits("sha256", k, R.bits_from_bytes(tail, 128, "msb") + suffix_bits)
      == bitwise, "sha256 framing construction")

# The measurement-only sha3-b8 profile is the byte framing tail || 0x01 || T
# (0x02 on the ciphertext side), so hashlib's HMAC must give the same value;
# and it must differ from the paper's (sha3) bit framing.
k3 = R.derive_keys("sha3", key)["hash"]
check(R.derive_keys("sha3-b8", key)["hash"] == k3, "sha3-b8 uses the sha3 KDF")
for role, byte in (("10", b"\x01"), ("01", b"\x02")):
    b8 = R.core_hash("sha3-b8", k3, tail, role, tw)
    check(b8 == hmac.new(k3, tail + byte + tw, hashlib.sha3_256).digest(),
          f"sha3-b8 byte framing {role}")
    check(b8 != R.core_hash("sha3", k3, tail, role, tw),
          f"sha3-b8 differs from the paper's framing {role}")

print("RESULT:", "PASS" if fails == 0 else f"{fails} FAILURES")
sys.exit(1 if fails else 0)
