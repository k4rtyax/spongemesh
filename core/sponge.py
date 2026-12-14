"""Mini-Sponge 320-bit: permutasi P12, Hash, dan AEAD duplex (tanpa library kripto)."""

M = 0xFFFFFFFFFFFFFFFF
RC = (0xF0, 0xE1, 0xD2, 0xC3, 0xB4, 0xA5, 0x96, 0x87, 0x78, 0x69, 0x5A, 0x4B)
IV_HASH = 0x80400C0600000100
IV_AEAD = 0x80400C0600000200


class IntegrityError(Exception):
    pass


def rotr(x, n):
    return ((x >> n) | (x << (64 - n))) & M


def p12(x0, x1, x2, x3, x4):
    """Permutasi 12 ronde: pC (konstanta), pS (S-box 5-bit), pL (difusi linear)."""
    for c in RC:
        x2 ^= c
        x0 ^= x4; x4 ^= x3; x2 ^= x1
        t0 = ~x0 & x1; t1 = ~x1 & x2; t2 = ~x2 & x3; t3 = ~x3 & x4; t4 = ~x4 & x0
        x0 ^= t1; x1 ^= t2; x2 ^= t3; x3 ^= t4; x4 ^= t0
        x1 ^= x0; x0 ^= x4; x3 ^= x2; x2 ^= M
        x0 ^= (((x0 >> 19) | (x0 << 45)) ^ ((x0 >> 28) | (x0 << 36))) & M
        x1 ^= (((x1 >> 61) | (x1 << 3)) ^ ((x1 >> 39) | (x1 << 25))) & M
        x2 ^= (((x2 >> 1) | (x2 << 63)) ^ ((x2 >> 6) | (x2 << 58))) & M
        x3 ^= (((x3 >> 10) | (x3 << 54)) ^ ((x3 >> 17) | (x3 << 47))) & M
        x4 ^= (((x4 >> 7) | (x4 << 57)) ^ ((x4 >> 41) | (x4 << 23))) & M
    return x0, x1, x2, x3, x4


def pad(data):
    """Padding 10*: tambah 0x80 lalu 0x00 hingga kelipatan 8 byte."""
    n = len(data) + 1
    return bytes(data) + b"\x80" + b"\x00" * (-n % 8)


def _words(b):
    fb = int.from_bytes
    return [fb(b[i:i + 8], "big") for i in range(0, len(b), 8)]


def hash(data, out_len=32):
    """Sponge hash: serap blok 8 byte ke x0, lalu peras out_len byte."""
    s = (IV_HASH, 0, 0, 0, 0)
    for w in _words(pad(data)):
        s = p12(s[0] ^ w, *s[1:])
    out = bytearray()
    while True:
        out += s[0].to_bytes(8, "big")
        if len(out) >= out_len:
            return bytes(out[:out_len])
        s = p12(*s)


def _init(key, nonce, ad):
    if len(key) not in (16, 32):
        raise ValueError("key harus 16 atau 32 byte")
    k = _words(key.ljust(32, b"\x00"))
    iv = IV_AEAD if len(key) == 32 else IV_AEAD ^ 1
    x0, x1, x2, x3, x4 = p12(iv, k[0], k[1], k[2] ^ (nonce & M), k[3])
    for w in _words(pad(ad)):
        x0, x1, x2, x3, x4 = p12(x0 ^ w, x1, x2, x3, x4)
    return k, [x0, x1, x2, x3, x4 ^ 1]


def _crypt(key, nonce, ad, data, decrypt):
    k, s = _init(key, nonce, ad)
    x0, x1, x2, x3, x4 = s
    n = len(data)
    full = n - n % 8
    out = bytearray(n)
    fb = int.from_bytes
    for off in range(0, full, 8):
        d = fb(data[off:off + 8], "big")
        o = d ^ x0
        out[off:off + 8] = o.to_bytes(8, "big")
        x0, x1, x2, x3, x4 = p12(d if decrypt else o, x1, x2, x3, x4)
    rem = n - full
    ks = x0.to_bytes(8, "big")
    last = bytearray(8)
    for j in range(rem):
        out[full + j] = data[full + j] ^ ks[j]
        last[j] = out[full + j] if decrypt else data[full + j]
    last[rem] = 0x80
    x0 ^= fb(last, "big")
    x1 ^= k[0]; x2 ^= k[1]
    x0, x1, x2, x3, x4 = p12(x0, x1, x2, x3, x4)
    tag = (x3 ^ k[2]).to_bytes(8, "big") + (x4 ^ k[3]).to_bytes(8, "big")
    return bytes(out), tag


def ct_equal(a, b):
    """Perbandingan waktu-konstan untuk tag."""
    if len(a) != len(b):
        return False
    r = 0
    for x, y in zip(a, b):
        r |= x ^ y
    return r == 0


def aead_encrypt(key, nonce, plaintext, ad=b""):
    """Enkripsi + tag 16 byte. Return (ciphertext, tag)."""
    return _crypt(key, nonce, ad, plaintext, False)


def aead_decrypt(key, nonce, ciphertext, tag, ad=b""):
    """Dekripsi; plaintext dibuang dan IntegrityError jika tag tidak cocok."""
    pt, exp = _crypt(key, nonce, ad, ciphertext, True)
    if not ct_equal(exp, tag):
        raise IntegrityError("auth tag mismatch")
    return pt
