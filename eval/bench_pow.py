"""Benchmark waktu mining PoW vs difficulty (kurva eksponensial)."""
import argparse
import math
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.protocol import C, mine_pow, verify_pow
from core.sponge import hash


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--difficulties", default="8,10,12,14,16")
    ap.add_argument("--trials", type=int, default=5)
    a = ap.parse_args()
    psk = b"spongemesh-demo-psk"
    t0 = time.perf_counter()
    for _ in range(2000):
        hash(psk + os.urandom(24))
    per_hash = (time.perf_counter() - t0) / 2000 * 1000
    print(f"Biaya 1 hash PoW: {per_hash:.3f} ms\n")
    print(f"{'diff':>4} | {'rata ms':>9} | {'median ms':>9} | {'percobaan':>9} | {'2^d':>6} | {'verif ms':>8}")
    print("-" * 62)
    rows = []
    for d in map(int, a.difficulties.split(",")):
        times, tries, ver = [], [], []
        for _ in range(a.trials):
            ch = os.urandom(16)
            t = time.perf_counter()
            nonce, _ = mine_pow(psk, ch, d)
            times.append((time.perf_counter() - t) * 1000)
            tries.append(nonce + 1)
            t = time.perf_counter()
            assert verify_pow(psk, ch, nonce, d)
            ver.append((time.perf_counter() - t) * 1000)
        mean = statistics.mean(times)
        rows.append((d, mean))
        print(f"{d:>4} | {mean:>9.1f} | {statistics.median(times):>9.1f} | "
              f"{statistics.mean(tries):>9.0f} | {2 ** d:>6} | {statistics.mean(ver):>8.3f}")
    print(f"\n{C.BOLD}Kurva (skala log2 dari rata-rata ms){C.X}")
    for d, mean in rows:
        bar = "#" * max(1, round(2 * math.log2(max(mean, 1))))
        print(f"{d:>3} bit {C.CY}{bar}{C.X} {mean:.0f} ms")


if __name__ == "__main__":
    main()
