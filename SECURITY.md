# Security Policy & Cryptographic Side-Channel Scope

## Architectural Security Properties

`sigil-asm` (https://github.com/jdishongh3/sigil-asm) is a **100% pure x86-64 assembly** zero-libc cryptographic vault and constant-time primitives microkernel accompanying the `@jdishongh3` 7-Layer Enterprise Agentic Security Stack.

Key defensive guarantees enforced at the machine-instruction and raw Linux syscall boundary:

1. **Zero C Runtime / Zero Dynamic Linker (`-static -nostdlib`):** Eliminates `glibc`, `ld-linux.so`, dynamic symbol tables, PLT/GOT indirection, and heap allocator attack surfaces.
2. **Branchless Constant-Time Core:** All secret-touching verification (`ct_memeq`), AEAD encryption (`chacha20_block`), Poly1305 130-bit modular reduction (`poly1305_mac`), and tag finalization avoid secret-dependent conditional jumps and secret-indexed memory tables.
3. **Un-Eliminable Memory Hygiene:** Secret material is staged in a page-aligned `.bss` vault pinned via `mlock(2)` with `madvise(MADV_DONTDUMP)` and process-wide `prctl(PR_SET_DUMPABLE, 0)` + `prctl(PR_SET_NO_NEW_PRIVS, 1)`, and scrubbed via explicit `rep stosb` + `mfence` before `SYS_exit_group`.
4. **Hardware Cycle Self-Audit:** Built-in `rdtsc` Dudect-style statistical timing checks verify constant-time execution directly on target silicon.

## Scope & Responsible Disclosure

This repository is strictly defensive cryptographic engineering. It contains zero offensive exploits, shellcode, or side-channel exploitation tooling.

If you identify a constant-time violation, secret-dependent branch, nonce-handling flaw, or memory-hygiene defect in any assembly routine (`src/*.s`), please report it privately via a GitHub Security Advisory at `https://github.com/jdishongh3/sigil-asm/security/advisories/new`.
