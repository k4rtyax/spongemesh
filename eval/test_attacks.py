"""Uji tamper, replay, PoW palsu, dan replay sesi lama ke client lewat soket lokal."""
import os
import socket
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.protocol import (ACK, CHALLENGE, C, HDR, HELLO, NONCE_LEN, SOLUTION, ReplayError, client_handshake,
                           leading_zero_bits, listener, pow_hash, read_frame, recv_msg, send_msg, server_handshake)
from core.sponge import IntegrityError

PSK = b"test-psk"


def serve(srv, results, n_frames):
    """Server uji: catat hasil tiap frame (ok/tamper/replay)."""
    conn, _ = srv.accept()
    try:
        ch, _ = server_handshake(conn, PSK, 8)
        for _ in range(n_frames):
            try:
                ctr, pt = ch.open(read_frame(conn))
                results.append(("ok", ctr, pt))
            except IntegrityError:
                results.append(("tamper", None, None))
            except ReplayError:
                results.append(("replay", None, None))
    except ConnectionError as e:
        results.append(("handshake", str(e), None))
    conn.close()


def run(frames_fn, n):
    srv = listener("127.0.0.1", 0)
    res = []
    t = threading.Thread(target=serve, args=(srv, res, n))
    t.start()
    s = socket.create_connection(srv.getsockname())
    frames_fn(s)
    t.join(10)
    s.close()
    srv.close()
    return res


def scenario(s):
    ch, _ = client_handshake(s, PSK, "tester")
    f1 = ch.seal(b"transfer 100 ke Budi")
    bad = bytearray(f1); bad[HDR.size] ^= 1
    f2 = ch.seal(b"pesan kedua")
    hdr_bad = bytearray(f2); hdr_bad[11] ^= 0x10
    tag_bad = bytearray(f2); tag_bad[-1] ^= 0x80
    for f in (bytes(bad), f1, f1, bytes(hdr_bad), bytes(tag_bad), f2, f2, f1):
        s.sendall(f)


def bad_pow(s):
    send_msg(s, HELLO, os.urandom(NONCE_LEN) + b"spammer")
    t, p = recv_msg(s)
    ch, diff = p[:16], p[16]
    n = 0
    while leading_zero_bits(pow_hash(PSK, ch, n)) >= diff:
        n += 1
    send_msg(s, SOLUTION, n.to_bytes(8, "big"))
    print(f"  server ACK status: {recv_msg(s)[1].hex()}")


def record_session():
    """Sesi asli: kembalikan info handshake client dan satu frame S2C."""
    srv, box = listener("127.0.0.1", 0), {}

    def real_server():
        conn, _ = srv.accept()
        ch, _ = server_handshake(conn, PSK, 8)
        box["frame"] = ch.seal(b"transfer disetujui")
        conn.close()

    t = threading.Thread(target=real_server)
    t.start()
    s = socket.create_connection(srv.getsockname())
    _, info = client_handshake(s, PSK, "tester")
    t.join(10)
    s.close()
    srv.close()
    return info, box["frame"]


def replay_to_client():
    """Server palsu tanpa PSK mengirim ulang Challenge, ACK, dan frame S2C dari sesi lama."""
    old, frame = record_session()
    atk = listener("127.0.0.1", 0)

    def fake_server():
        conn, _ = atk.accept()
        recv_msg(conn)
        send_msg(conn, CHALLENGE, old["challenge"] + bytes([old["difficulty"]]))
        recv_msg(conn)
        send_msg(conn, ACK, b"\x00")
        conn.sendall(frame)
        conn.close()

    t = threading.Thread(target=fake_server)
    t.start()
    s = socket.create_connection(atk.getsockname())
    ch, new = client_handshake(s, PSK, "tester")
    try:
        ch.recv(s)
        verdict = "diterima"
    except IntegrityError:
        verdict = "ditolak"
    t.join(10)
    s.close()
    atk.close()
    return new["session"] == old["session"], verdict


def check(name, got, want):
    ok = got == want
    print(f"{C.G if ok else C.R}{'PASS' if ok else 'FAIL'}{C.X} {name}: {got}")
    return ok


def main():
    res = run(scenario, 8)
    kinds = [r[0] for r in res]
    want = ["tamper", "ok", "replay", "tamper", "tamper", "ok", "replay", "replay"]
    ok = [check("urutan hasil frame", kinds, want),
          check("plaintext valid", [r[2] for r in res if r[0] == "ok"], [b"transfer 100 ke Budi", b"pesan kedua"]),
          check("bocoran plaintext dari frame ditolak", [r[2] for r in res if r[0] != "ok"], [None] * 6)]
    res = run(bad_pow, 0)
    ok.append(check("PoW palsu ditolak", res[0][:2] if res else None, ("handshake", "PoW tidak valid")))
    same_key, verdict = replay_to_client()
    ok.append(check("replay sesi lama ke client: kunci sesi sama", same_key, False))
    ok.append(check("replay sesi lama ke client: frame lama", verdict, "ditolak"))
    print(f"\nHasil: {sum(ok)}/{len(ok)} lulus")
    sys.exit(0 if all(ok) else 1)


if __name__ == "__main__":
    main()
