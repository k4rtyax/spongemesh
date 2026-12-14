"""Hasilkan ciphertext biner dari plaintext entropi-rendah untuk NIST SP 800-22."""
import argparse
import math
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.protocol import C
from core.sponge import aead_encrypt


def plaintext(kind, size):
    if kind == "zeros":
        return bytes(size)
    unit = b"SpongeMesh test vector. "
    return (unit * (size // len(unit) + 1))[:size]


def quick_checks(data):
    """Uji cepat monobit dan runs (bukan pengganti NIST STS)."""
    bits = int.from_bytes(data, "big")
    n = len(data) * 8
    ones = bin(bits).count("1")
    p_freq = math.erfc(abs(2 * ones - n) / math.sqrt(2 * n))
    pi = ones / n
    runs = bin((bits ^ (bits >> 1)) & ((1 << (n - 1)) - 1)).count("1") + 1
    p_runs = math.erfc(abs(runs - 2 * n * pi * (1 - pi)) / (2 * math.sqrt(2 * n) * pi * (1 - pi)))
    return p_freq, p_runs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mb", nargs="?", type=float, default=10, help="ukuran MB (default 10)")
    ap.add_argument("--kind", choices=["zeros", "text", "both"], default="both")
    ap.add_argument("--out", default=".")
    a = ap.parse_args()
    size = int(a.mb * 1024 * 1024)
    kinds = ["zeros", "text"] if a.kind == "both" else [a.kind]
    for kind in kinds:
        key = os.urandom(32)
        t0 = time.perf_counter()
        ct, _ = aead_encrypt(key, 1, plaintext(kind, size))
        dt = time.perf_counter() - t0
        path = os.path.join(a.out, f"nist_{kind}_{a.mb:g}MB.bin")
        with open(path, "wb") as f:
            f.write(ct)
        pf, pr = quick_checks(ct[:1 << 20])
        col = lambda p: C.G if p >= 0.01 else C.R
        print(f"{path}: {len(ct)} byte, {dt:.1f} s ({len(ct) / dt / 1e6:.2f} MB/s) | "
              f"cek cepat 1MB: frequency p={col(pf)}{pf:.4f}{C.X}, runs p={col(pr)}{pr:.4f}{C.X}")
    print(f"{C.DIM}Jalankan NIST STS (assess) pada file .bin di atas untuk uji lengkap.{C.X}")


if __name__ == "__main__":
    main()
