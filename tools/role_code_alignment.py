#!/usr/bin/env python3
"""Which core hash inputs the STM32H553 HASH peripheral can process, as a
function of the tail length (the paper accepts any bit length from 2n).

The core hash input is tail || role || T with |T| = 128. The peripheral takes
the message as 32-bit words and the number of valid bits of the last word in
NBLW; with SHA-3 selected, bits 0..2 of NBLW read as zero (RM0481 Rev 6,
40.4.6), so a SHA-3 message must be a whole number of bytes. With SHA-2 every
bit length is accepted. Hence, with SHA-3:
    paper encoding (2-bit role code):  |tail| + 130 = 0 mod 8  <=>  |tail| = 6 mod 8
    B8 (role code padded to a byte):   |tail| + 136 = 0 mod 8  <=>  |tail| = 0 mod 8
Fields need not be byte aligned inside the input: the peripheral sees only the
packed byte string, so only the total length matters.

The script prints the table and checks it against the peripheral model of the
emulator (emu/h5_periph.py) and the bit-level reference (python/animagus_ref.py):
for each tail length 128..135 bits, the bit string tail || 10 || T is packed in
the bit order of the hash and fed to the HMAC mode of the model; the digest must
equal the reference HMAC on the bit string exactly when the table says that the
input is accepted.

    python3 tools/role_code_alignment.py > results/role_code_alignment.txt
"""
import os
import random
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(ROOT, "emu"))
sys.path.insert(0, os.path.join(ROOT, "python"))
import animagus_ref as ref  # noqa: E402
from test_h5_periph import hw_hmac  # noqa: E402


def main():
    rnd = random.Random(2026)
    key = bytes(rnd.randrange(256) for _ in range(16))
    tweak = bytes(rnd.randrange(256) for _ in range(16))
    print("tail bits mod 8 | input bits mod 8 (paper / B8) | SHA-3 hardware (paper / B8) | "
          "SHA-2 hardware")
    for r in range(8):
        p, b = (r + 130) % 8, (r + 136) % 8
        print(f"       {r}        |        {p} / {b}                  |   "
              f"{'yes' if p == 0 else 'no ':3s} / {'yes' if b == 0 else 'no ':3s}             "
              f"| yes")
    print()
    print("Check against the HASH model (HMAC mode), tail lengths 128..135 bits:")
    ok = True
    for t in range(128, 136):
        tail = bytes(rnd.randrange(256) for _ in range(17))
        for profile, alg, role_pad in (("sha3", "sha3_256", 0), ("sha3-b8", "sha3_256", 6),
                                       ("sha256", "sha256", 0)):
            order = ref.HASHES[profile if profile != "sha3-b8" else "sha3"][2]
            bits = (ref.bits_from_bytes(tail, t, order) + [1, 0] + [0] * role_pad
                    + ref.bits_from_bytes(tweak, 128, order))
            want = ref.hmac_bits("sha3" if alg == "sha3_256" else "sha256", key, bits)
            packed = ref.bytes_from_bits(bits, order)
            got, model, _ = hw_hmac(alg, key, packed, len(bits))
            accepted = alg == "sha256" or len(bits) % 8 == 0
            match = got == want
            ok &= match == accepted and not model.errors
            print(f"  tail {t:3d} bits, {profile:7s}: input {len(bits)} bits, "
                  f"{'whole bytes' if len(bits) % 8 == 0 else 'not whole bytes'}; "
                  f"model digest {'=' if match else '!='} reference")
    print("all consistent with the table" if ok else "INCONSISTENT")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
