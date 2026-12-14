"""Interceptor: proxy :9001 -> :9002, hex dump, mode tamper dan replay."""
import argparse
import os
import socket
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.protocol import C, HDR, hexdump, listener, raw_msg, read_frame

NAMES = {1: "HELLO", 2: "CHALLENGE", 3: "SOLUTION", 4: "ACK"}
state = {"mode": "P", "last": None, "upstream": None}
lock = threading.Lock()
send_lock = threading.Lock()


def forward(dst, data):
    with send_lock:
        dst.sendall(data)


def show(direction, label, data, color=C.Y):
    with lock:
        print(f"\n{C.BOLD}{direction}{C.X} {label} ({len(data)} byte)")
        print(hexdump(data, color))


def pump(src, dst, direction, c2s):
    """Teruskan 2 pesan handshake lalu frame data, dengan intersepsi."""
    try:
        for _ in range(2):
            m = raw_msg(src)
            show(direction, f"{C.CY}handshake {NAMES.get(m[0], m[0])}{C.X}", m)
            forward(dst, m)
        while True:
            f = read_frame(src)
            n, ctr = HDR.unpack(f[:HDR.size])
            if c2s and state["mode"] == "T" and n > 0:
                bad = bytearray(f)
                bad[HDR.size] ^= 0x01
                state["mode"] = "P"
                show(direction, f"{C.R}DATA #{ctr} DI-TAMPER (bit 0 ciphertext dibalik){C.X}", bytes(bad), C.R)
                forward(dst, bytes(bad))
                continue
            if c2s:
                state["last"] = f
            show(direction, f"DATA #{ctr} len={n}", f)
            forward(dst, f)
    except (ConnectionError, OSError):
        pass
    finally:
        for s in (src, dst):
            try:
                s.close()
            except OSError:
                pass


def keyboard():
    """Toggle mode: p=pass, t=tamper frame berikut, r=replay frame terakhir."""
    for line in sys.stdin:
        k = line.strip().upper()[:1]
        if k == "P":
            state["mode"] = "P"
            print(f"{C.G}[MODE] Pass-through{C.X}")
        elif k == "T":
            state["mode"] = "T"
            print(f"{C.R}[MODE] Tamper: frame data berikutnya akan dibalik 1 bit{C.X}")
        elif k == "R":
            f, up = state["last"], state["upstream"]
            if not f or not up:
                print(f"{C.DIM}belum ada frame valid untuk di-replay{C.X}")
                continue
            show("C->S", f"{C.R}REPLAY frame #{HDR.unpack(f[:HDR.size])[1]}{C.X}", f, C.R)
            try:
                forward(up, f)
            except OSError as e:
                print(f"replay gagal: {e}")
        elif k == "Q":
            os._exit(0)


def main():
    ap = argparse.ArgumentParser(description="SpongeMesh MITM interceptor")
    ap.add_argument("--listen", type=int, default=9001)
    ap.add_argument("--target", type=int, default=9002)
    ap.add_argument("--host", default="127.0.0.1")
    a = ap.parse_args()
    srv = listener(a.host, a.listen)
    print(f"{C.BOLD}SpongeMesh MITM{C.X} :{a.listen} -> :{a.target}")
    print(f"{C.Y}Ketik lalu Enter: [p] pass-through  [t] tamper  [r] replay  [q] keluar{C.X}")
    threading.Thread(target=keyboard, daemon=True).start()
    try:
        while True:
            cli, _ = srv.accept()
            up = socket.create_connection((a.host, a.target))
            state["upstream"] = up
            print(f"{C.CY}client tersambung, diteruskan ke :{a.target}{C.X}")
            threading.Thread(target=pump, args=(cli, up, "C->S", True), daemon=True).start()
            threading.Thread(target=pump, args=(up, cli, "S->C", False), daemon=True).start()
    except KeyboardInterrupt:
        print("\nmitm berhenti")


if __name__ == "__main__":
    main()
