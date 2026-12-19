# sigil-asm — 100% Pure x86-64 Assembly Zero-Libc Constant-Time Cryptographic Microkernel

[![CI](https://github.com/jdishongh3/sigil-asm/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/sigil-asm/actions/workflows/ci.yml)
[![Language: 100% x86-64 Assembly](https://img.shields.io/badge/x86--64%20Assembly-100%25-ef4444)](src/)
[![Binary Size: 21 KB](https://img.shields.io/badge/Static%20ELF-21.1%20KB%20(0%20libc)-10b981)](Makefile)
[![License: MIT](https://img.shields.io/badge/License-MIT-a855f7.svg)](LICENSE)

> **Interactive Opcode & AEAD Lab:** [x86-64 Constant-Time Disassembly Auditor & RFC 8439 Live Lab](https://jdishongh3.github.io/sigil-asm/explorer.html)
> **Hardware Audit & Benchmark Report:** [ELF Posture, 12-Vector RFC Compliance & `rdtsc` Side-Channel Report](https://jdishongh3.github.io/sigil-asm/report.html)
> **Project Home:** [https://jdishongh3.github.io/sigil-asm/](https://jdishongh3.github.io/sigil-asm/)

**`sigil-asm`** (`sigil`) is a **`21.1 KB` statically linked, zero-libc, zero-heap, 100% pure x86-64 assembly** cryptographic vault and side-channel-resistant primitive suite built directly on raw Linux `syscall` instructions (`-static -nostdlib --gc-sections -z noexecstack`).

High-level compilers routinely undermine cryptographic guarantees: optimizing passes reintroduce **secret-dependent branches**, silently strip `memset` secret zeroization via **dead-store elimination**, and drag in multi-megabyte dynamic runtimes (`glibc`, garbage collectors, heap allocators) that leave key material scattered across swap and core dumps. **`sigil-asm`** eliminates the compiler and C runtime completely — putting every single opcode under deterministic human and CI audit.

---

## Measured Security & Performance Telemetry

All metrics below are measured directly from the stripped static `./sigil` binary on Linux x86-64:

### 1. Static ELF Binary Footprint (`readelf -SW ./sigil`)

| ELF Section | Size | Flags | Purpose |
|---|---:|---|---|
| **`.text`** | **`10,232 bytes`** (`0x27f8`) | `AX` | Complete x86-64 machine code (SHA-256, HMAC, HKDF, ChaCha20, Poly1305, AEAD, Dudect `rdtsc` audit, CLI, syscalls) |
| **`.rodata`** | **`4,382 bytes`** (`0x111e`) | `A` | FIPS 180-4 round constants $K_0\dots K_{63}$, 12 official NIST/RFC test vectors, CLI strings |
| **`.bss`** | **`32,768 bytes`** (`0x8000`) | `WA` (4 KB aligned) | Dedicated `mlock(2)` + `madvise(MADV_DONTDUMP)` RAM vault (`0` bytes on disk, scrubbed via `rep stosb; mfence` on exit) |
| **Dynamic / Libc** | **`0 bytes`** | — | **ZERO `.dynamic`, ZERO `.plt`/`.got`, ZERO `libc`, Non-Executable Stack (`NX`), `21,120 bytes` total file size** |

### 2. Hardware `rdtsc` Dudect Constant-Time Side-Channel Audit (`./sigil audit`)

Using serialized hardware cycle counters (`lfence; rdtsc`) and Welford online variance over interleaved `SYS_getrandom`-seeded xorshift64 trials, `./sigil audit` computes Welch's $t$-statistic directly in x86-64 SSE2:

$$|t| = \frac{|\mu_0 - \mu_1|}{\sqrt{\frac{s_0^2}{n_0} + \frac{s_1^2}{n_1}}}$$

| Audited Routine | Class 0 Mean | Class 1 Mean | Welch's $\|t\|$ | Verdict (`\|t\| < 4.50` threshold) |
|---|---:|---:|---:|---|
| **`unsafe_memeq` (512 B early-exit control)** | `63.00 cyc` | `823.63 cyc` | **`1909.75`** | **TIMING LEAK DETECTED (control confirmed)** |
| **`ct_memeq_32` (`0` conditional jumps)** | `61.57 cyc` | `62.31 cyc` | **`1.82`** | **CONSTANT-TIME PASS** |
| **`chacha20_block` (pure ARX, zero S-box)** | `876.44 cyc` | `876.64 cyc` | **`0.37`** | **CONSTANT-TIME PASS** |
| **`poly1305_mac` (branchless $\bmod\ 2^{130}-5$)** | `330.07 cyc` | `331.62 cyc` | **`1.61`** | **CONSTANT-TIME PASS** |

### 3. Pure Scalar x86-64 Throughput (`./sigil bench`, 4 MiB payload)

| Primitive | Standard | Cycles / Byte | Throughput |
|---|---|---:|---:|
| **Poly1305** (3-limb radix-$2^{64}$ `mul`/`adc`) | RFC 8439 §2.5 | **`1.54 cyc/B`** | **`2,448.46 MB/s`** |
| **ChaCha20** (20-round ARX stream cipher) | RFC 8439 §2.3–2.4 | **`16.17 cyc/B`** | **`234.45 MB/s`** |
| **AEAD `ChaCha20-Poly1305`** (Encrypt-then-MAC Seal) | RFC 8439 §2.8 | **`16.88 cyc/B`** | **`224.54 MB/s`** |
| **SHA-256** (64-round streaming hash) | FIPS 180-4 | **`18.67 cyc/B`** | **`203.07 MB/s`** |
| **HMAC-SHA256** (auto >64 B key pre-hash) | RFC 2104 / RFC 4231 | **`19.64 cyc/B`** | **`193.08 MB/s`** |

---

## Verbatim Branchless Core Disassembly (`objdump -d -M intel`)

CI automatically verifies (`make verify-elf`) that `ct_memeq_16`, `ct_memeq_32`, and `poly1305_finalize_reduce` contain **literally zero conditional jump (`jcc`) instructions**:

```asm
0000000000000000 <ct_memeq_16>:             ; 28 bytes, 9 instructions, 0 conditional jumps
   0:  48 8b 07        mov    rax, QWORD PTR [rdi]
   3:  48 33 06        xor    rax, QWORD PTR [rsi]
   6:  48 8b 57 08     mov    rdx, QWORD PTR [rdi+0x8]
   a:  48 33 56 08     xor    rdx, QWORD PTR [rsi+0x8]
   e:  48 09 d0        or     rax, rdx
  11:  48 85 c0        test   rax, rax
  14:  0f 94 c0        sete   al
  17:  48 0f b6 c0     movzx  rax, al
  1b:  c3              ret

00000000000001c6 <poly1305_finalize_reduce>: ; branchless canonical mod (2^130 - 5) via CMOVAE
 1c6:  4c 8b 47 28     mov    r8,  QWORD PTR [rdi+0x28]   ; h0
 1ca:  4c 8b 4f 30     mov    r9,  QWORD PTR [rdi+0x30]   ; h1
 1ce:  4c 8b 57 38     mov    r10, QWORD PTR [rdi+0x38]   ; h2 in [0..4]
 1db:  48 83 c0 05     add    rax, 0x5                    ; g = h + 5
 1df:  48 83 d2 00     adc    rdx, 0x0
 1e3:  48 83 d1 00     adc    rcx, 0x0
 1e7:  48 83 f9 04     cmp    rcx, 0x4                    ; g >= 2^130 <=> h >= 2^130 - 5
 1eb:  4c 0f 43 c0     cmovae r8,  rax                    ; constant-time select
 1ef:  4c 0f 43 ca     cmovae r9,  rdx
 1f3:  4c 03 47 18     add    r8,  QWORD PTR [rdi+0x18]   ; + 128-bit pad s mod 2^128
 1f7:  4c 13 4f 20     adc    r9,  QWORD PTR [rdi+0x20]
 1fb:  4c 89 06        mov    QWORD PTR [rsi], r8
 1fe:  4c 89 4e 08     mov    QWORD PTR [rsi+0x8], r9
 202:  c3              ret
```

### Linux Kernel Process & Memory Hygiene (`src/hardening.s`)

Before parsing a single CLI argument, `_start` invokes raw syscalls to harden the process (`kernel_hardening_mask=15/15`):
- `prctl(PR_SET_DUMPABLE, 0)` — blocks core dumps and non-root `ptrace` attachment.
- `prctl(PR_SET_NO_NEW_PRIVS, 1)` — seals privilege escalation surface.
- `mlock(sigil_vault, 32768)` + `madvise(sigil_vault, 32768, MADV_DONTDUMP)` — pins the 4 KB-aligned 32 KB secret vault in physical RAM and excludes it from crash dumps.
- Every exit path runs `explicit_zeroize` (`rep stosb; mfence`), `munlock`, and volatile GPR scrubbing prior to `SYS_exit_group`.

---

## Quick Start

Requires only standard GNU `binutils` (`as`, `ld`, `strip`) on Linux x86-64 — zero C compiler, zero libraries, zero external packages:

```bash
git clone https://github.com/jdishongh3/sigil-asm.git
cd sigil-asm

# Assemble & link 21 KB static zero-libc binary
make sigil

# Audit ELF posture (0 libc, NX stack) & 0-branch constant-time opcodes
make verify-elf

# Run all 12 official NIST & IETF RFC cryptographic + kernel hardening vectors
./sigil selftest

# Run live hardware rdtsc Dudect side-channel audit & 4 MiB benchmark
./sigil audit
./sigil bench

# Production CLI: RFC 8439 AEAD ChaCha20-Poly1305 seal & constant-time open
KEY="808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
NONCE="070000004041424344454647"
AAD="50515253c0c1c2c3c4c5c6c7"
SEALED=$(printf "Secret payload" | ./sigil seal "$KEY" "$NONCE" "$AAD")
printf "%s" "${SEALED%%:*}" | ./sigil open "$KEY" "$NONCE" "$AAD" "${SEALED##*:}"
```

---

## Layer 0 of the `@jdishongh3` 7-Layer Full-Stack Security Architecture

| Layer | Repository | Language | Core Security Primitive |
|---|---|---|---|
| **0. Bare-Metal Silicon** | **[jdishongh3/sigil-asm](https://github.com/jdishongh3/sigil-asm)** | **100% x86-64 Assembly** | **21 KB zero-libc constant-time AEAD ChaCha20-Poly1305 (`2.45 GB/s` Poly1305), SHA-256/HMAC/HKDF, `mlock` vault & `rdtsc` Dudect audit** |
| **1. Linux Kernel Sandbox** | [jdishongh3/agentcage](https://github.com/jdishongh3/agentcage) | Zero-Dep Go | Unprivileged Landlock LSM + hand-assembled `seccomp-BPF` (41 insns) + Linux namespaces (`9/9` breakout probes blocked) |
| **2. Protocol Wire Proxy** | [jdishongh3/mcp-lattice](https://github.com/jdishongh3/mcp-lattice) | Zero-Dep Python | Dual-Lattice IFC + 7-channel canary exfiltration + MCP rug-pull quarantine proxy (`~38.5 µs` p50) |
| **3. Swarm Cryptography** | [jdishongh3/capchain](https://github.com/jdishongh3/capchain) | Python + Web Crypto | NDSS HMAC-SHA256 Macaroons, 3P HITL discharges, anti-taint-laundering & RFC 6962 Merkle audit receipts |
| **4. Formal Verification** | [jdishongh3/flowproof](https://github.com/jdishongh3/flowproof) | Zero-Dep Python | Bounded Model Checker ($\Phi_1\dots\Phi_6$), exact Min-Hitting-Set solver, SHA-256 Proof Certificates & SARIF 2.1.0 |
| **5. Doctrine & Reference** | [jdishongh3/trajectory-gap](https://github.com/jdishongh3/trajectory-gap) | Python / Pydantic v2 | Two-Room Airlock, MCP Manifest Pinning, Commit Ladders & `TCR@N` (*The Trajectory Gap*, ISBN `979-8-1541-3749-9`) |
| **6. Purple-Team QA** | [jdishongh3/purpletrace](https://github.com/jdishongh3/purpletrace) | Zero-Dep Go | Unified MITRE ATT&CK × ATLAS stateful correlation (`~992k ev/s`), Wilson 95% CI blind-spot blueprints & 5-perturbation Rule QA |

---

## Author

**Jacob William Dishongh** (`@jdishongh3`) — Principal AI Security Architect, Adversarial Systems Researcher & Technical Author.
