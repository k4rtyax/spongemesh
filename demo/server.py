"""Node B: listener, verifikasi PoW, dekripsi, dan deteksi tamper/replay."""
import argparse
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.protocol import C, Channel, ReplayError, listener, read_frame, server_handshake
from core.sponge import IntegrityError


def ts():
    return time.strftime("%H:%M:%S")


def handle(conn, addr, psk, difficulty):
    """Satu sesi client: handshake lalu loop terima frame."""
    tag = f"{addr[0]}:{addr[1]}"

    def log(ev, **k):
        if ev == "hello":
            print(f"{C.CY}[{ts()}] HELLO dari '{k['client_id']}' ({tag}){C.X}")
            print(f"{C.CY}[{ts()}] CHALLENGE {k['challenge'].hex()} | difficulty {k['difficulty']} bit{C.X}")
        elif ev == "verify":
            color, res = (C.G, "VALID") if k["ok"] else (C.R, "INVALID")
            print(f"{color}[{ts()}] PoW {res} | nonce {k['nonce']} | verifikasi {k['ms']:.3f} ms{C.X}")

    try:
        ch, info = server_handshake(conn, psk, difficulty, log)
        print(f"{C.G}[{ts()}] Handshake OK | SessionKey {info['session'].hex()[:16]}...{C.X}")
        while True:
            frame = read_frame(conn)
            try:
                ctr, pt = ch.open(frame)
            except IntegrityError:
                print(f"{C.R}{C.BOLD}[!] DROP: Auth Tag Mismatch (Tampering Detected){C.X}")
                continue
            except ReplayError as e:
                print(f"{C.R}{C.BOLD}[!] DROP: Replay Attack Detected (Counter <= Last) {C.DIM}{e}{C.X}")
                continue
            print(f"{C.G}[{ts()}] #{ctr} {info['client_id']}: {pt.decode(errors='replace')}{C.X}")
            ch.send(conn, f"ACK #{ctr} ({len(pt)} byte)".encode())
    except (ConnectionError, OSError) as e:
        print(f"{C.DIM}[{ts()}] sesi {tag} berakhir: {e}{C.X}")
    finally:
        conn.close()


def main():
    ap = argparse.ArgumentParser(description="SpongeMesh server (Node B)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9002)
    ap.add_argument("--psk", default="spongemesh-demo-psk")
    ap.add_argument("--difficulty", type=int, default=8)
    a = ap.parse_args()
    srv = listener(a.host, a.port)
    print(f"{C.BOLD}SpongeMesh Server{C.X} listen {a.host}:{a.port} | PoW {a.difficulty} bit")
    try:
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=handle, args=(conn, addr, a.psk.encode(), a.difficulty), daemon=True).start()
    except KeyboardInterrupt:
        print("\nserver berhenti")


if __name__ == "__main__":
    main()
