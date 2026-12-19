.intel_syntax noprefix
.section .text

.global _start

# -----------------------------------------------------------------------------
# _start — Zero-libc raw Linux x86-64 ELF entry point
# Kernel initial stack layout:
#   [rsp + 0]  argc
#   [rsp + 8]  argv[0]
#   [rsp + 16] argv[1] (subcommand)
#   [rsp + 24] argv[2] ...
# -----------------------------------------------------------------------------
_start:
    mov r12, [rsp]          # argc
    lea r13, [rsp + 8]      # argv pointer array
    and rsp, -16            # enforce System V 16-byte stack alignment
    sub rsp, 128            # local scratch (aead_params[64], digest[64])

    # Immediately activate Linux kernel process & vault hardening
    call sys_hardening_init
    mov r14, rax            # save hardening_mask

    cmp r12, 2
    jb .Lcmd_usage_err

    mov r15, [r13 + 8]      # argv[1]

    # Dispatch subcommand
    mov rdi, r15
    lea rsi, [rip + .Lc_selftest]
    call str_eq
    test rax, rax
    jnz .Lcmd_selftest

    mov rdi, r15
    lea rsi, [rip + .Lc_audit]
    call str_eq
    test rax, rax
    jnz .Lcmd_audit

    mov rdi, r15
    lea rsi, [rip + .Lc_bench]
    call str_eq
    test rax, rax
    jnz .Lcmd_bench

    mov rdi, r15
    lea rsi, [rip + .Lc_sha256]
    call str_eq
    test rax, rax
    jnz .Lcmd_sha256

    mov rdi, r15
    lea rsi, [rip + .Lc_hmac]
    call str_eq
    test rax, rax
    jnz .Lcmd_hmac

    mov rdi, r15
    lea rsi, [rip + .Lc_hkdf]
    call str_eq
    test rax, rax
    jnz .Lcmd_hkdf

    mov rdi, r15
    lea rsi, [rip + .Lc_seal]
    call str_eq
    test rax, rax
    jnz .Lcmd_seal

    mov rdi, r15
    lea rsi, [rip + .Lc_open]
    call str_eq
    test rax, rax
    jnz .Lcmd_open

    mov rdi, r15
    lea rsi, [rip + .Lc_version]
    call str_eq
    test rax, rax
    jnz .Lcmd_version

    mov rdi, r15
    lea rsi, [rip + .Lc_help]
    call str_eq
    test rax, rax
    jnz .Lcmd_help

.Lcmd_usage_err:
    mov rdi, 2
    lea rsi, [rip + .Lm_usage]
    call write_cstr
    mov ebx, 2
    jmp .Lexit_clean

.Lcmd_help:
    mov rdi, 1
    lea rsi, [rip + .Lm_usage]
    call write_cstr
    xor ebx, ebx
    jmp .Lexit_clean

.Lcmd_version:
    mov rdi, 1
    lea rsi, [rip + .Lm_ver]
    call write_cstr
    xor ebx, ebx
    jmp .Lexit_clean

# -----------------------------------------------------------------------------
# selftest | audit | bench
# -----------------------------------------------------------------------------
.Lcmd_selftest:
    mov rdi, r14
    call run_selftest
    mov rbx, rax
    jmp .Lexit_clean

.Lcmd_audit:
    call run_audit
    mov rbx, rax
    jmp .Lexit_clean

.Lcmd_bench:
    call run_bench
    mov rbx, rax
    jmp .Lexit_clean

# -----------------------------------------------------------------------------
# sha256 — streams arbitrary stdin in 4KB chunks and prints 64-char hex digest
# -----------------------------------------------------------------------------
.Lcmd_sha256:
    sub rsp, 128            # sha256_ctx[112]
    mov rdi, rsp
    call sha256_init
.Ls256_read:
    xor eax, eax            # SYS_read
    xor edi, edi            # stdin
    lea rsi, [rip + vault_in]
    mov rdx, 4096
    syscall
    cmp rax, -4             # EINTR
    je .Ls256_read
    test rax, rax
    jle .Ls256_fin
    mov rdi, rsp
    lea rsi, [rip + vault_in]
    mov rdx, rax
    call sha256_update
    jmp .Ls256_read
.Ls256_fin:
    mov rdi, rsp
    lea rsi, [rip + vault_tag]
    call sha256_final
    add rsp, 128

    mov rdi, 1
    lea rsi, [rip + vault_tag]
    mov rdx, 32
    call write_hex
    mov rdi, 1
    lea rsi, [rip + .Lm_nl]
    call write_cstr
    xor ebx, ebx
    jmp .Lexit_clean

# -----------------------------------------------------------------------------
# hmac <key_hex> — computes RFC 2104 HMAC-SHA256 over stdin (<= 14 KB)
# -----------------------------------------------------------------------------
.Lcmd_hmac:
    cmp r12, 3
    jb .Lcmd_usage_err
    mov rdi, [r13 + 16]     # argv[2] = key_hex
    lea rsi, [rip + vault_key]
    mov rdx, 64
    call hex_decode_cstr
    test rax, rax
    js .Lbad_hex
    mov rbp, rax            # keylen

    xor edi, edi
    lea rsi, [rip + vault_in]
    mov rdx, 14336
    call sys_read_all
    mov rcx, rax            # msglen

    lea rdi, [rip + vault_key]
    mov rsi, rbp
    lea rdx, [rip + vault_in]
    lea r8, [rip + vault_tag]
    call hmac_sha256

    mov rdi, 1
    lea rsi, [rip + vault_tag]
    mov rdx, 32
    call write_hex
    mov rdi, 1
    lea rsi, [rip + .Lm_nl]
    call write_cstr
    xor ebx, ebx
    jmp .Lexit_clean

# -----------------------------------------------------------------------------
# hkdf <ikm_hex> <salt_hex> <info_hex> <out_len>
# -----------------------------------------------------------------------------
.Lcmd_hkdf:
    cmp r12, 6
    jb .Lcmd_usage_err

    # Decode IKM -> vault_key (<= 64B)
    mov rdi, [r13 + 16]
    lea rsi, [rip + vault_key]
    mov rdx, 64
    call hex_decode_cstr
    test rax, rax
    js .Lbad_hex
    mov [rsp + 64], rax     # ikm_len

    # Decode Salt -> vault_salt (<= 128B)
    mov rdi, [r13 + 24]
    lea rsi, [rip + vault_salt]
    mov rdx, 128
    call hex_decode_cstr
    test rax, rax
    js .Lbad_hex
    mov [rsp + 72], rax     # salt_len

    # Decode Info -> vault_aad (<= 256B)
    mov rdi, [r13 + 32]
    lea rsi, [rip + vault_aad]
    mov rdx, 256
    call hex_decode_cstr
    test rax, rax
    js .Lbad_hex
    mov [rsp + 80], rax     # info_len

    # Parse out_len (1..1024)
    mov rdi, [r13 + 40]
    call parse_u64
    cmp rax, 1
    jl .Lbad_hex
    cmp rax, 1024
    ja .Lbad_hex
    mov [rsp + 88], rax     # okm_len

    lea rdi, [rip + vault_salt]
    mov rsi, [rsp + 72]
    lea rdx, [rip + vault_key]
    mov rcx, [rsp + 64]
    lea r8, [rip + vault_tag]   # prk32
    call hkdf_extract

    lea rdi, [rip + vault_tag]
    lea rsi, [rip + vault_aad]
    mov rdx, [rsp + 80]
    lea rcx, [rip + vault_out]
    mov r8, [rsp + 88]
    call hkdf_expand
    test rax, rax
    js .Lbad_hex

    mov rdi, 1
    lea rsi, [rip + vault_out]
    mov rdx, [rsp + 88]
    call write_hex
    mov rdi, 1
    lea rsi, [rip + .Lm_nl]
    call write_cstr
    xor ebx, ebx
    jmp .Lexit_clean

# -----------------------------------------------------------------------------
# seal <key32_hex> <nonce12_hex> <aad_hex>
# Reads raw plaintext from stdin (<= 14 KB), emits "<ct_hex>:<tag_hex>\n"
# -----------------------------------------------------------------------------
.Lcmd_seal:
    cmp r12, 5
    jb .Lcmd_usage_err

    # Key (exact 32 bytes)
    mov rdi, [r13 + 16]
    lea rsi, [rip + vault_key]
    mov rdx, 32
    call hex_decode_cstr
    cmp rax, 32
    jne .Lbad_hex

    # Nonce (exact 12 bytes)
    mov rdi, [r13 + 24]
    lea rsi, [rip + vault_nonce]
    mov rdx, 12
    call hex_decode_cstr
    cmp rax, 12
    jne .Lbad_hex

    # AAD (0..1024 bytes)
    mov rdi, [r13 + 32]
    lea rsi, [rip + vault_aad]
    mov rdx, 1024
    call hex_decode_cstr
    test rax, rax
    js .Lbad_hex
    mov rbp, rax            # aad_len

    # Read plaintext from stdin -> vault_in
    xor edi, edi
    lea rsi, [rip + vault_in]
    mov rdx, 14336
    call sys_read_all
    mov r15, rax            # pt_len

    # Populate aead_params at [rsp + 0..63]
    lea rax, [rip + vault_key]
    mov [rsp + 0], rax
    lea rax, [rip + vault_nonce]
    mov [rsp + 8], rax
    lea rax, [rip + vault_aad]
    mov [rsp + 16], rax
    mov [rsp + 24], rbp
    lea rax, [rip + vault_in]
    mov [rsp + 32], rax
    mov [rsp + 40], r15
    lea rax, [rip + vault_out]
    mov [rsp + 48], rax
    lea rax, [rip + vault_tag]
    mov [rsp + 56], rax

    mov rdi, rsp
    call aead_seal

    # Emit <ct_hex>:<tag_hex>\n
    mov rdi, 1
    lea rsi, [rip + vault_out]
    mov rdx, r15
    call write_hex
    mov rdi, 1
    lea rsi, [rip + .Lm_colon]
    call write_cstr
    mov rdi, 1
    lea rsi, [rip + vault_tag]
    mov rdx, 16
    call write_hex
    mov rdi, 1
    lea rsi, [rip + .Lm_nl]
    call write_cstr

    xor ebx, ebx
    jmp .Lexit_clean

# -----------------------------------------------------------------------------
# open <key32_hex> <nonce12_hex> <aad_hex> <tag16_hex>
# Reads ciphertext hex from stdin, verifies Poly1305 tag in constant time
# BEFORE decrypting, writes plaintext ONLY if authentic (else exit 1, 0 bytes).
# -----------------------------------------------------------------------------
.Lcmd_open:
    cmp r12, 6
    jb .Lcmd_usage_err

    # Key (exact 32 bytes)
    mov rdi, [r13 + 16]
    lea rsi, [rip + vault_key]
    mov rdx, 32
    call hex_decode_cstr
    cmp rax, 32
    jne .Lbad_hex

    # Nonce (exact 12 bytes)
    mov rdi, [r13 + 24]
    lea rsi, [rip + vault_nonce]
    mov rdx, 12
    call hex_decode_cstr
    cmp rax, 12
    jne .Lbad_hex

    # AAD (0..1024 bytes)
    mov rdi, [r13 + 32]
    lea rsi, [rip + vault_aad]
    mov rdx, 1024
    call hex_decode_cstr
    test rax, rax
    js .Lbad_hex
    mov rbp, rax            # aad_len

    # Tag (exact 16 bytes)
    mov rdi, [r13 + 40]
    lea rsi, [rip + vault_tag]
    mov rdx, 16
    call hex_decode_cstr
    cmp rax, 16
    jne .Lbad_hex

    # Read ciphertext hex from stdin into vault_out (temp), decode into vault_in
    xor edi, edi
    lea rsi, [rip + vault_out]
    mov rdx, 14336
    call sys_read_all

    lea rdi, [rip + vault_out]
    mov rsi, rax
    lea rdx, [rip + vault_in]
    mov rcx, 7168
    call hex_decode_len
    test rax, rax
    js .Lbad_hex
    mov r15, rax            # ct_len

    # Populate aead_params
    lea rax, [rip + vault_key]
    mov [rsp + 0], rax
    lea rax, [rip + vault_nonce]
    mov [rsp + 8], rax
    lea rax, [rip + vault_aad]
    mov [rsp + 16], rax
    mov [rsp + 24], rbp
    lea rax, [rip + vault_in]
    mov [rsp + 32], rax
    mov [rsp + 40], r15
    lea rax, [rip + vault_out]
    mov [rsp + 48], rax
    lea rax, [rip + vault_tag]
    mov [rsp + 56], rax

    mov rdi, rsp
    call aead_open
    test rax, rax
    js .Lauth_fail

    # Authentic -> write recovered plaintext bytes to stdout
    mov rdi, 1
    lea rsi, [rip + vault_out]
    mov rdx, r15
    call sys_write_all
    xor ebx, ebx
    jmp .Lexit_clean

.Lauth_fail:
    mov rdi, 2
    lea rsi, [rip + .Lm_tamper]
    call write_cstr
    mov ebx, 1
    jmp .Lexit_clean

.Lbad_hex:
    mov rdi, 2
    lea rsi, [rip + .Lm_badhex]
    call write_cstr
    mov ebx, 2

.Lexit_clean:
    # Guaranteed vault zeroization + munlock + register scrub before SYS_exit_group
    call sys_vault_teardown
    mov rdi, rbx
    call sys_exit

.section .rodata
.Lc_selftest: .asciz "selftest"
.Lc_audit:    .asciz "audit"
.Lc_bench:    .asciz "bench"
.Lc_sha256:   .asciz "sha256"
.Lc_hmac:     .asciz "hmac"
.Lc_hkdf:     .asciz "hkdf"
.Lc_seal:     .asciz "seal"
.Lc_open:     .asciz "open"
.Lc_version:  .asciz "version"
.Lc_help:     .asciz "help"

.Lm_colon:  .asciz ":"
.Lm_nl:     .asciz "\n"
.Lm_ver:    .asciz "sigil-asm v1.0.0 — 100% pure x86-64 assembly zero-libc constant-time crypto microkernel\n"
.Lm_badhex: .asciz "error: invalid hex input or parameter length\n"
.Lm_tamper: .asciz "error: Poly1305 authentication failed (ciphertext/tag/AAD tampered; plaintext zeroized)\n"
.Lm_usage:
    .ascii "sigil-asm — Pure x86-64 Assembly Zero-libc Constant-Time Cryptographic Microkernel\n\n"
    .ascii "Usage:\n"
    .ascii "  sigil selftest                                     Run 12 official NIST/IETF RFC & hardening checks\n"
    .ascii "  sigil audit                                        Run hardware rdtsc Dudect side-channel timing audit\n"
    .ascii "  sigil bench                                        Run 4 MiB cycles/byte & MB/s throughput benchmark\n"
    .ascii "  sigil sha256                                       Hash stdin with FIPS 180-4 SHA-256\n"
    .ascii "  sigil hmac <key_hex>                               Compute RFC 2104 HMAC-SHA256 over stdin\n"
    .ascii "  sigil hkdf <ikm_hex> <salt_hex> <info_hex> <len>   Derive RFC 5869 HKDF-SHA256 key material\n"
    .ascii "  sigil seal <key32_hex> <nonce12_hex> <aad_hex>     AEAD ChaCha20-Poly1305 seal stdin -> ct_hex:tag_hex\n"
    .ascii "  sigil open <key32_hex> <nonce12_hex> <aad_hex> <tag16_hex>  Verify tag in CT & decrypt ct_hex from stdin\n"
    .asciz "  sigil version                                      Print binary build info\n"

.section .note.GNU-stack,"",@progbits
