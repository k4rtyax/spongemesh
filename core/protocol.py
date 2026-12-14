"""Handshake PoW Hashcash, penurunan kunci, framing data terenkripsi, dan helper soket."""
import os
import socket
import struct
import time

from core.sponge import hash, aead_encrypt, aead_decrypt, IntegrityError

HELLO, CHALLENGE, SOLUTION, ACK = 1, 2, 3, 4
HDR = struct.Struct(">IQ")
TAG_LEN = 16
NONCE_LEN = 16
MAX_PAYLOAD = 1 << 20


class ReplayError(Exception):
    pass


class C:
    R, G, Y, B, M, CY, DIM, BOLD, X = ("\033[91m", "\033[92m", "\033[93m", "\033[94m",
                                       "\033[95m", "\033[96m", "\033[2m", "\033[1m", "\033[0m")


if os.name == "nt":
    os.system("")


def recv_exact(sock, n):
    """Baca tepat n byte atau ConnectionError."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("koneksi ditutup")
        buf += chunk
    return bytes(buf)


def send_msg(sock, mtype, payload=b""):
    sock.sendall(struct.pack(">BH", mtype, len(payload)) + payload)


def recv_msg(sock):
    """Pesan handshake: Type(1B) || Len(2B) || Payload."""
    mtype, n = struct.unpack(">BH", recv_exact(sock, 3))
    return mtype, recv_exact(sock, n)


def raw_msg(sock):
    """Pesan handshake mentah (untuk MITM)."""
    head = recv_exact(sock, 3)
    return head + recv_exact(sock, struct.unpack(">H", head[1:])[0])


def leading_zero_bits(b):
    n = 0
    for x in b:
        if x:
            return n + 8 - x.bit_length()
        n += 8
    return n


def pow_hash(psk, challenge, nonce):
    return hash(psk + challenge + nonce.to_bytes(8, "big"))


def mine_pow(psk, challenge, difficulty):
    """Cari nonce sehingga Hash(PSK||Challenge||Nonce) punya >= difficulty bit nol di depan."""
    nonce = 0
    while True:
        h = pow_hash(psk, challenge, nonce)
        if leading_zero_bits(h) >= difficulty:
            return nonce, h
        nonce += 1


def verify_pow(psk, challenge, nonce, difficulty):
    """Verifikasi 1 hash. Return winning hash atau None."""
    h = pow_hash(psk, challenge, nonce)
    return h if leading_zero_bits(h) >= difficulty else None


def derive_keys(win_hash, client_nonce, psk):
    """SessionKey lalu kunci per arah C2S / S2C."""
    sk = hash(win_hash + client_nonce + psk + b"SESSION")
    return sk, hash(sk + b"C2S"), hash(sk + b"S2C")


def read_frame(sock):
    """Frame mentah: Len(4B) || Counter(8B) || Ciphertext || Tag(16B)."""
    head = recv_exact(sock, HDR.size)
    n, _ = HDR.unpack(head)
    if n > MAX_PAYLOAD:
        raise ConnectionError("frame terlalu besar")
    return head + recv_exact(sock, n + TAG_LEN)


class Channel:
    """Sesi terenkripsi satu koneksi dengan counter anti-replay."""

    def __init__(self, key_send, key_recv):
        self.key_send, self.key_recv = key_send, key_recv
        self.send_counter, self.last_recv = 1, 0

    def seal(self, plaintext):
        head = HDR.pack(len(plaintext), self.send_counter)
        ct, tag = aead_encrypt(self.key_send, self.send_counter, plaintext, head)
        self.send_counter += 1
        return head + ct + tag

    def open(self, frame):
        """Cek tag dulu, lalu counter; counter maju hanya untuk frame valid."""
        head, body = frame[:HDR.size], frame[HDR.size:]
        n, ctr = HDR.unpack(head)
        if len(body) != n + TAG_LEN:
            raise IntegrityError("panjang frame tidak cocok")
        pt = aead_decrypt(self.key_recv, ctr, body[:n], body[n:], head)
        if ctr <= self.last_recv:
            raise ReplayError(f"counter {ctr} <= {self.last_recv}")
        self.last_recv = ctr
        return ctr, pt

    def send(self, sock, plaintext):
        sock.sendall(self.seal(plaintext))

    def recv(self, sock):
        return self.open(read_frame(sock))


def client_handshake(sock, psk, client_id):
    """Sisi client: HELLO (ClientNonce || ClientID), mining PoW, SOLUTION, tunggu ACK."""
    client_nonce = os.urandom(NONCE_LEN)
    send_msg(sock, HELLO, client_nonce + client_id.encode())
    t, p = recv_msg(sock)
    if t != CHALLENGE or len(p) != 17:
        raise ConnectionError("CHALLENGE tidak valid")
    challenge, diff = p[:16], p[16]
    t0 = time.perf_counter()
    nonce, win = mine_pow(psk, challenge, diff)
    ms = (time.perf_counter() - t0) * 1000
    send_msg(sock, SOLUTION, nonce.to_bytes(8, "big"))
    t, p = recv_msg(sock)
    if t != ACK or p != b"\x00":
        raise ConnectionError("handshake ditolak server")
    sk, c2s, s2c = derive_keys(win, client_nonce, psk)
    return Channel(c2s, s2c), dict(nonce=nonce, ms=ms, difficulty=diff, session=sk, challenge=challenge)


def server_handshake(sock, psk, difficulty, log=lambda *a, **k: None):
    """Sisi server: terima HELLO, kirim CHALLENGE, verifikasi SOLUTION, kirim ACK."""
    t, p = recv_msg(sock)
    if t != HELLO or len(p) < NONCE_LEN:
        raise ConnectionError("HELLO tidak valid")
    client_nonce, client_id = p[:NONCE_LEN], p[NONCE_LEN:].decode(errors="replace")
    challenge = os.urandom(16)
    log("hello", client_id=client_id, challenge=challenge, difficulty=difficulty)
    send_msg(sock, CHALLENGE, challenge + bytes([difficulty]))
    t, p = recv_msg(sock)
    if t != SOLUTION or len(p) != 8:
        raise ConnectionError("SOLUTION tidak valid")
    nonce = int.from_bytes(p, "big")
    t0 = time.perf_counter()
    win = verify_pow(psk, challenge, nonce, difficulty)
    ms = (time.perf_counter() - t0) * 1000
    log("verify", ok=win is not None, nonce=nonce, ms=ms)
    if win is None:
        send_msg(sock, ACK, b"\x01")
        raise ConnectionError("PoW tidak valid")
    send_msg(sock, ACK, b"\x00")
    sk, c2s, s2c = derive_keys(win, client_nonce, psk)
    return Channel(s2c, c2s), dict(client_id=client_id, session=sk)


def hexdump(data, color=C.Y, width=16):
    """Hex dump + ASCII yang bisa dicetak."""
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hx = " ".join(f"{b:02x}" for b in chunk).ljust(width * 3 - 1)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{C.DIM}{i:04x}{C.X}  {color}{hx}{C.X}  |{asc}|")
    return "\n".join(lines)


def listener(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(8)
    return s
