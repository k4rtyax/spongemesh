"""Known-answer test permutasi p12 terhadap Ascon-p12 (Ascon v1.2)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.protocol import C
from core.sponge import _words, p12, pad

ASCON_HASH_IV = 0x00400C0000000100
KAT_INIT_STATE = (0xEE9398AADB67F03D, 0x8BB21831C60F1002, 0xB48A92DB98D5DA62,
                  0x43189921B8F8E3E8, 0x348FA5C9D525E140)
KAT_EMPTY_MSG = "7346BC14F036E87AE03D0997913088F5F68411434B3CF8B54FA796A80D251F91"


def ascon_hash(msg, out_len=32):
    """Ascon-Hash v1.2 dari p12."""
    s = p12(ASCON_HASH_IV, 0, 0, 0, 0)
    for w in _words(pad(msg)):
        s = p12(s[0] ^ w, *s[1:])
    out = bytearray()
    while True:
        out += s[0].to_bytes(8, "big")
        if len(out) >= out_len:
            return bytes(out[:out_len])
        s = p12(*s)


def check(name, got, want):
    ok = got == want
    print(f"{C.G if ok else C.R}{'PASS' if ok else 'FAIL'}{C.X} {name}")
    if not ok:
        print(f"  dapat : {got}\n  harus : {want}")
    return ok


def main():
    ok = [check("p12(IV Ascon-Hash) == state awal referensi", p12(ASCON_HASH_IV, 0, 0, 0, 0), KAT_INIT_STATE),
          check("Ascon-Hash(\"\") == KAT Count=1", ascon_hash(b"").hex().upper(), KAT_EMPTY_MSG)]
    print(f"\nHasil: {sum(ok)}/{len(ok)} lulus")
    sys.exit(0 if all(ok) else 1)


if __name__ == "__main__":
    main()
