"""Node A: mining PoW, enkripsi pesan, dan chat CLI."""
import argparse
import os
import socket
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.protocol import C, client_handshake
from core.sponge import IntegrityError


def receiver(sock, ch):
    """Terima balasan server (kunci S2C)."""
    try:
        while True:
            ctr, pt = ch.recv(sock)
            print(f"\r{C.B}<< server #{ctr}: {pt.decode(errors='replace')}{C.X}\n> ", end="", flush=True)
    except IntegrityError:
        print(f"\r{C.R}[!] balasan server gagal autentikasi{C.X}")
    except Exception:
        print(f"\r{C.DIM}koneksi ditutup{C.X}")


def main():
    ap = argparse.ArgumentParser(description="SpongeMesh client (Node A)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9001)
    ap.add_argument("--psk", default="spongemesh-demo-psk")
    ap.add_argument("--id", default="node-A")
    a = ap.parse_args()
    sock = socket.create_connection((a.host, a.port))
    print(f"{C.BOLD}SpongeMesh Client{C.X} -> {a.host}:{a.port} sebagai '{a.id}'")
    print(f"{C.CY}mining PoW...{C.X}")
    ch, info = client_handshake(sock, a.psk.encode(), a.id)
    print(f"{C.G}Found nonce {info['nonce']} in {info['ms']:.1f}ms ({info['difficulty']}-bit difficulty){C.X}")
    print(f"{C.G}SessionKey {info['session'].hex()[:16]}...{C.X}  {C.DIM}(ketik pesan, /quit untuk keluar){C.X}")
    threading.Thread(target=receiver, args=(sock, ch), daemon=True).start()
    try:
        while True:
            msg = input("> ")
            if msg.strip() == "/quit":
                break
            if msg:
                ch.send(sock, msg.encode())
                print(f"{C.DIM}>> terkirim #{ch.send_counter - 1} ({len(msg.encode()) + 28} byte di wire){C.X}")
    except (EOFError, KeyboardInterrupt, OSError):
        pass
    sock.close()


if __name__ == "__main__":
    main()
