#!/usr/bin/env python3
# Generate random AES-128/256 ECB vectors with an independent reference
# (pyca/cryptography). Line format for $readmemh (129 hex digits = 516 bits):
#   {keylen[3:0], key[255:0], plaintext[127:0], ciphertext[127:0]}
# keylen = 0 -> AES-128 (key in the upper 128 bits, lower 128 bits zero)
# keylen = 1 -> AES-256
import os, random, sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def ecb_encrypt(key: bytes, pt: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(pt) + enc.finalize()

def main(n, path, seed):
    rng = random.Random(seed)
    with open(path, "w") as f:
        for i in range(n):
            # Bias towards AES-256, which is the configuration under study.
            keylen = 1 if rng.random() < 0.7 else 0
            if keylen:
                key = rng.randbytes(32)
                full = key
            else:
                key = rng.randbytes(16)
                full = key + bytes(16)
            pt = rng.randbytes(16)
            ct = ecb_encrypt(key, pt)
            f.write(f"{keylen:01x}{full.hex()}{pt.hex()}{ct.hex()}\n")

if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    path = sys.argv[2] if len(sys.argv) > 2 else "vectors.hex"
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 20261216
    main(n, path, seed)
