"""Uji korektness AEAD dan efek avalanche (hash, key, plaintext->tag)."""
import argparse
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.protocol import C
from core.sponge import IntegrityError, aead_decrypt, aead_encrypt, hash


def flip(b, bit):
    out = bytearray(b)
    out[bit // 8] ^= 0x80 >> (bit % 8)
    return bytes(out)


def ham(a, b):
    return bin(int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).count("1")


def verdict(ok):
    return f"{C.G}PASS{C.X}" if ok else f"{C.R}FAIL{C.X}"


def correctness(n, max_len):
    """Enkripsi/dekripsi n payload acak; cek bit-exact dan tolak tag palsu."""
    t0 = time.perf_counter()
    ok = rejected = total = 0
    for i in range(n):
        key, nonce = os.urandom(32), random.getrandbits(64)
        pt = os.urandom(random.randint(0, max_len))
        ad = os.urandom(random.randint(0, 16))
        ct, tag = aead_encrypt(key, nonce, pt, ad)
        ok += aead_decrypt(key, nonce, ct, tag, ad) == pt
        try:
            aead_decrypt(key, nonce, ct, flip(tag, random.randrange(128)), ad)
        except IntegrityError:
            rejected += 1
        total += len(pt)
    dt = time.perf_counter() - t0
    print(f"Korektness   : {ok}/{n} pulih bit-exact, {rejected}/{n} tag palsu ditolak "
          f"({total / 1e6:.1f} MB, {dt:.1f} s) {verdict(ok == n and rejected == n)}")
    return ok == n and rejected == n


def avalanche(name, trials, f):
    """Rata-rata persen bit output yang berubah saat 1 bit input dibalik."""
    rates = [f() for _ in range(trials)]
    mean = 100 * sum(rates) / len(rates)
    good = 48 <= mean <= 52
    print(f"Avalanche {name:<28}: {mean:6.2f}% (min {100 * min(rates):.1f}%, max {100 * max(rates):.1f}%) {verdict(good)}")
    return good


def av_hash():
    m = os.urandom(32)
    return ham(hash(m), hash(flip(m, random.randrange(256)))) / 256


def av_key():
    k, pt = os.urandom(32), os.urandom(64)
    c1, t1 = aead_encrypt(k, 1, pt)
    c2, t2 = aead_encrypt(flip(k, random.randrange(256)), 1, pt)
    return ham(c1 + t1, c2 + t2) / ((len(c1) + 16) * 8)


def av_pt_tag():
    k, pt = os.urandom(32), os.urandom(64)
    _, t1 = aead_encrypt(k, 1, pt)
    _, t2 = aead_encrypt(k, 1, flip(pt, random.randrange(512)))
    return ham(t1, t2) / 128


def av_nonce():
    k, pt, n = os.urandom(32), os.urandom(64), random.getrandbits(63)
    c1, t1 = aead_encrypt(k, n, pt)
    c2, t2 = aead_encrypt(k, n ^ (1 << random.randrange(63)), pt)
    return ham(c1 + t1, c2 + t2) / ((len(c1) + 16) * 8)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=1000, help="jumlah payload korektness")
    ap.add_argument("--max-len", type=int, default=65536)
    ap.add_argument("--trials", type=int, default=1000)
    a = ap.parse_args()
    res = [correctness(a.n, a.max_len),
           avalanche("Hash (1 bit input)", a.trials, av_hash),
           avalanche("AEAD (1 bit key)", a.trials, av_key),
           avalanche("AEAD (1 bit nonce)", a.trials, av_nonce),
           avalanche("Tag (1 bit plaintext)", a.trials, av_pt_tag)]
    print(f"\nHasil: {sum(res)}/{len(res)} lulus")
    sys.exit(0 if all(res) else 1)


if __name__ == "__main__":
    main()
