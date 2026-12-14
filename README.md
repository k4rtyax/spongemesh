# SpongeMesh

Protokol transport terenkripsi ringan. Semua primitif dibangun dari satu permutasi sponge 320-bit (setara Ascon-p12): hash, AEAD, dan handshake Proof-of-Work. Python 3.10+, hanya library standar, tanpa library kripto.

Spesifikasi lengkap ada di `prd.md`.

## Isi

```
core/sponge.py          permutasi P12, Hash, AEAD
core/protocol.py        handshake PoW, penurunan kunci, frame terenkripsi
demo/server.py          Node B (:9002)
demo/client.py          Node A (ke :9001)
demo/mitm.py            penyadap :9001 -> :9002, bisa tamper dan replay
eval/test_avalanche.py  korektness dan efek avalanche
eval/test_attacks.py    uji tamper, replay, PoW palsu
eval/test_kat.py        cek p12 terhadap vektor uji Ascon
eval/bench_pow.py       waktu PoW vs difficulty
eval/gen_nist_data.py   data biner untuk NIST SP 800-22
```

## Menjalankan demo

Buka 3 terminal di folder `spongemesh/`:

```
python demo/server.py
python demo/mitm.py
python demo/client.py
```

Di terminal MITM ketik lalu Enter: `t` tamper, `r` replay, `p` pass-through, `q` keluar.

## Evaluasi

```
python eval/test_avalanche.py --n 100 --max-len 4096
python eval/test_attacks.py
python eval/test_kat.py
python eval/bench_pow.py
python eval/gen_nist_data.py 10 --out data
```
