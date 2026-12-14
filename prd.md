# Product Requirements Document (PRD): SpongeMesh Transport Protocol

**Version:** 1.0  
**Type:** Custom Non-Library Cryptographic Transport Protocol & Live Demo Suite  
**Target Environment:** Lightweight / Resource-Constrained Devices & Standard CLI (Linux/macOS/Windows)  
**Constraint:** 100% Non-Library Cryptography (Zero external crypto libraries; standard networking/OS primitives only)

> Perubahan desain yang dipakai di implementasi tercatat di README.md bagian "Perubahan dari PRD v1.0".

---

## 1. Executive Summary

**SpongeMesh** is a lightweight, custom-built encrypted transport protocol designed for low-overhead peer-to-peer communication (inspired by BitChat/mesh networks) and academic cryptographic evaluation.

Instead of relying on heavy, separate primitives for hashing, encryption, and authentication, SpongeMesh unifies all cryptographic operations into a single **320-bit Mini-Sponge permutation engine** (inspired by Keccak and NIST Lightweight Cryptography standard Ascon). To mitigate spam and resource exhaustion on the transport layer, connection establishment is gated by a **lightweight Hashcash Proof-of-Work (PoW) handshake** with tunable difficulty.

The project delivers:
1. A from-scratch cryptographic core (`Mini-Sponge`) implemented using only native bitwise operations.
2. A stateful, authenticated encrypted transport layer over raw TCP sockets.
3. A 3-instance live demonstration suite (**Client**, **MITM Interceptor**, **Server**) capable of visualizing raw ciphertext and demonstrating live tamper and replay attack mitigations.
4. An automated evaluation suite for **Avalanche Effect**, **PoW latency**, **Throughput**, and **NIST SP 800-22** statistical randomness testing.

---

## 2. Goals & Non-Goals

### Goals
* **Zero Crypto Dependencies:** Implement all permutations, padding, key derivation, stream encryption, and MAC generation from scratch.
* **Lightweight Footprint:** Keep internal cryptographic state to **40 bytes** (5 × 64-bit words) with zero heavy memory tables (no multi-MB DAGs), suitable for low-end devices.
* **Demonstrable Security Properties:** Provide observable proof of Confidentiality, Integrity (AEAD), Freshness (Anti-Replay), and Anti-Spam (PoW).
* **NIST Testability:** Output raw binary ciphertext streams (1 MB – 10 MB) compatible with the NIST SP 800-22 Statistical Test Suite.

### Non-Goals
* Production-grade side-channel resistance (e.g., constant-time hardware masking against power analysis).
* Public-key infrastructure (PKI) or asymmetric key exchange (the protocol assumes a Pre-Shared Key / PSK for session bootstrapping).
* Full Bluetooth Low Energy (BLE) radio stack implementation (simulated over local TCP sockets with small-packet-friendly framing).

---

## 3. System Architecture

```text
+-------------------------------------------------------------------+
|                     Application / CLI Chat                        |
+-------------------------------------------------------------------+
|  Layer 2: Transport Layer (Sponge AEAD Stream + Counter Framing)  |
+-------------------------------------------------------------------+
|  Layer 1: Lightweight Hashcash PoW Handshake & Key Derivation     |
+-------------------------------------------------------------------+
|  Core Engine: 320-bit Mini-Sponge Permutation (12 Rounds)         |
+-------------------------------------------------------------------+
|  Raw TCP Sockets (Standard Library Only)                          |
+-------------------------------------------------------------------+
```

### Live Demo Topology (3-Instance Split-Screen)
```text
[ Terminal 1: Client ]  <──>  [ Terminal 2: MITM Proxy ]  <──>  [ Terminal 3: Server ]
  Connects to :9001            Listens :9001 -> :9002            Listens on :9002
```

---

## 4. Cryptographic Specification (Core Engine)

### 4.1. 320-bit Mini-Sponge State
* **State Size (b):** 320 bits, represented as five 64-bit unsigned integers: `S = (x0, x1, x2, x3, x4)`.
* **Rate (r):** 64 bits (`x0`). Data is absorbed into and squeezed from `x0`.
* **Capacity (c):** 256 bits (`x1, x2, x3, x4`). Never directly exposed to input/output.
* **Padding Rule:** Multi-rate `10*` padding — append a single `0x80` byte followed by `0x00` bytes until the input length is a multiple of 8 bytes (64 bits).

### 4.2. Permutation Function (P12)
Executes **12 rounds** (`i = 0..11`). Each round applies three bitwise layers in sequence (all operations masked to 64-bit `0xFFFFFFFFFFFFFFFF`):

1. **Constant Addition (pC):**
   XOR a round-dependent constant into `x2` to break symmetry:
   `x2 ^= C[i]`
   *(Standard Ascon-style 1-byte constants: `0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b`)*

2. **Substitution Layer (pS — Non-Linear Confusion):**
   A 5-bit S-box applied bit-sliced across all 64 bit positions in parallel (Keccak chi-style):
   ```python
   x0 ^= x4; x4 ^= x3; x2 ^= x1
   t0 = (~x0) & x1; t1 = (~x1) & x2; t2 = (~x2) & x3; t3 = (~x3) & x4; t4 = (~x4) & x0
   x0 ^= t1; x1 ^= t2; x2 ^= t3; x3 ^= t4; x4 ^= t0
   x1 ^= x0; x0 ^= x4; x3 ^= x2; x2 = ~x2
   ```

3. **Linear Diffusion Layer (pL — Avalanche Effect):**
   Each 64-bit word is mixed with two right-rotated copies of itself:
   * `x0 ^= ROTR(x0, 19) ^ ROTR(x0, 28)`
   * `x1 ^= ROTR(x1, 61) ^ ROTR(x1, 39)`
   * `x2 ^= ROTR(x2, 1)  ^ ROTR(x2, 6)`
   * `x3 ^= ROTR(x3, 10) ^ ROTR(x3, 17)`
   * `x4 ^= ROTR(x4, 7)  ^ ROTR(x4, 41)`

### 4.3. Supported Primitive Modes
* **`Hash(data, out_len=32)`:** Initialize state to IV, absorb padded `data` in 8-byte blocks (calling `P12` after each block), then squeeze `out_len` bytes (calling `P12` between 8-byte blocks).
* **`AEAD_Encrypt(key, nonce, plaintext)`:**
  1. Initialize state with `key` (128-bit or 256-bit) + `nonce` (64-bit packet counter), run `P12`.
  2. For each 8-byte plaintext block `P_i`:
     * `C_i = P_i ^ x0`
     * Absorb `C_i` into `x0` (`x0 = C_i`), then run `P12`.
  3. Finalize: XOR `key` into capacity, run `P12`, squeeze **16-byte `Auth_Tag`**.
* **`AEAD_Decrypt(key, nonce, ciphertext, tag)`:**
  1. Mirror encryption state setup.
  2. Recover `P_i = C_i ^ x0`, replace `x0 = C_i`, run `P12`.
  3. Compute expected `Auth_Tag`. If `expected_tag != tag`, **discard plaintext** and raise `IntegrityError`.

---

## 5. Protocol & Wire Format

### 5.1. Layer 1: Lightweight Hashcash PoW Handshake
Prevents connection flooding/spam and derives a fresh `SessionKey` per connection.

| Step | Direction | Message Type | Payload | Action |
| :--- | :--- | :--- | :--- | :--- |
| **1** | Client -> Server | `0x01 HELLO` | `ClientID` (UTF-8) | Request connection. |
| **2** | Server -> Client | `0x02 CHALLENGE` | `Challenge` (16B random) + `Difficulty` (1B, e.g., `12` bits) | Server stores `Challenge` for this socket. |
| **3** | Local (Client) | *Mining* | — | Increment `Nonce` (8B uint64) from `0` until `Hash(PSK \|\| Challenge \|\| Nonce)` has at least `Difficulty` leading zero bits. |
| **4** | Client -> Server | `0x03 SOLUTION` | `Nonce` (8B) | Client sends winning nonce. |
| **5** | Local (Server) | *Verification* | — | Server computes **1 hash**. If leading zeros < `Difficulty`, drop connection. |
| **6** | Server -> Client | `0x04 ACK` | `Status` (`0x00` OK) | Both derive `SessionKey = Hash(WinningHash \|\| PSK \|\| b"SESSION")`. |

### 5.2. Layer 2: Encrypted Data Frame
All post-handshake messages use a compact binary frame (28 bytes total overhead, suitable for small-MTU mesh packets):

```text
+------------------+------------------+------------------------+------------------+
| Packet_Len (4B)  | Counter (8B)     | Ciphertext (N bytes)   | Auth_Tag (16B)   |
+------------------+------------------+------------------------+------------------+
  Big-Endian uint32  Big-Endian uint64   Encrypted Payload       128-bit Sponge MAC
```

* **Anti-Replay Rule:** Both Client and Server maintain `send_counter` (starts at `1`) and `last_recv_counter` (starts at `0`). Any incoming frame where `Counter <= last_recv_counter` is immediately dropped.

---

## 6. Functional Requirements: 3-Instance Live Demo

### 6.1. `server.py` (Node B)
* Listens on `127.0.0.1:9002`.
* Logs incoming `HELLO`, generated `Challenge`, and PoW verification result (including verification time in ms).
* Displays derived `SessionKey` (truncated hex) upon successful handshake.
* Displays decrypted plaintext messages in **Green**.
* Displays explicit security alerts in **Red** when a packet is rejected:
  * `[!] DROP: Auth Tag Mismatch (Tampering Detected)`
  * `[!] DROP: Replay Attack Detected (Counter <= Last)`

### 6.2. `client.py` (Node A)
* Connects to `127.0.0.1:9001` (routed through MITM Proxy).
* Displays live PoW mining stats: `Found nonce 3841 in 18.4ms (12-bit difficulty)`.
* Provides interactive CLI prompt to send encrypted messages.

### 6.3. `mitm.py` (Interceptor / Attacker)
* Listens on `127.0.0.1:9001` and forwards traffic to `127.0.0.1:9002` (and vice versa).
* Prints every intercepted packet in real time with **Hex Dump + Printable ASCII** (in **Yellow/Red**) so observers can verify ciphertext randomness.
* Supports live interactive keyboard toggles during the demo:
  * **`[P]` Pass-through Mode (Default):** Forwards packets unmodified.
  * **`[T]` Tamper Mode:** Automatically flips 1 bit in the `Ciphertext` payload of the next forwarded data frame to trigger `Auth_Tag` failure on the Server.
  * **`[R]` Replay Attack:** Re-injects the last captured valid data frame directly to the Server to trigger `Counter` replay rejection.

---

## 7. Evaluation & Acceptance Criteria

| Test Category | Methodology | Target / Acceptance Criteria |
| :--- | :--- | :--- |
| **1. Correctness** | Encrypt/Decrypt 1,000 random-length payloads (0B to 64KB). | 100% bit-exact plaintext recovery. |
| **2. Avalanche Effect** | Flip 1 bit in input plaintext or key; measure Hamming distance of output ciphertext/hash over 1,000 trials. | Mean bit flip rate between **48% and 52%** (ideal: 50%). |
| **3. NIST SP 800-22** | Encrypt a 10 MB low-entropy plaintext (e.g., all-zeroes `0x00` and repeated text) to a `.bin` file; run NIST STS. | Pass core tests (Frequency, Block Frequency, Runs, Longest Run, FFT, Approximate Entropy) with `p-value >= 0.01`. |
| **4. PoW Benchmark** | Measure average handshake time across difficulties: `8, 10, 12, 14, 16` bits. | Exponential scaling curve documented; `12-bit` completes in < 50 ms in Python. |
| **5. Attack Resistance** | Execute `[T]` Tamper and `[R]` Replay via `mitm.py`. | 100% of tampered and replayed frames dropped by `server.py` with zero plaintext leakage. |

---

## 8. Repository Structure & Tech Stack

* **Language:** Python 3.10+ (Standard library only: `socket`, `struct`, `os`, `time`, `threading`, `sys`).

```text
spongemesh/
├── prd.md
├── README.md
├── core/
│   ├── sponge.py
│   └── protocol.py
├── demo/
│   ├── server.py
│   ├── client.py
│   └── mitm.py
└── eval/
    ├── test_avalanche.py
    ├── bench_pow.py
    └── gen_nist_data.py
```

---

## 9. Implementation Roadmap

1. **Phase 1 — Core Primitive (`core/sponge.py`):** Implement 64-bit `ROTR`, 12-round permutation `P12`, `Hash`, and `AEAD_Encrypt/Decrypt`. Validate with `test_avalanche.py`.
2. **Phase 2 — Protocol & PoW (`core/protocol.py`):** Implement `mine_pow`, `verify_pow`, `derive_session_key`, and length-prefixed binary framing. Run `bench_pow.py`.
3. **Phase 3 — 3-Instance Demo (`demo/`):** Build `server.py`, `client.py`, and `mitm.py` with ANSI color formatting and interactive `[T]`/`[R]` attack triggers.
4. **Phase 4 — NIST Evaluation & Report (`eval/`):** Generate 10 MB ciphertext datasets via `gen_nist_data.py`, execute NIST SP 800-22, and compile final performance/security tables for the presentation.
