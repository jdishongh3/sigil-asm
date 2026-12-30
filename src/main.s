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
    sub rsp, 128            # [0..63] aead_params, [64..95] hkdf lens, [96] argc, [104] argv
    mov [rsp + 96], r12
    mov [rsp + 104], r13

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

# Internal helper: scrub a NUL-terminated argv string in-place via explicit_zeroize
.Lscrub_cstr:
    push rbx
    test rdi, rdi
    jz .Lsc_done
    mov rbx, rdi
    call str_len
    mov rdi, rbx
    mov rsi, rax
    call explicit_zeroize
.Lsc_done:
    pop rbx
    ret

.Lcmd_usage_err:
    mov rdi, 2
    lea rsi, [rip + .Lm_usage]
    call write_cstr
    mov ebx, 2
    jmp .Lexit_clean

.Lcmd_help:
    cmp r12, 2
    jne .Lcmd_usage_err
    mov rdi, 1
    lea rsi, [rip + .Lm_usage]
    call write_cstr
    test rax, rax
    js .Lio_err
    xor ebx, ebx
    jmp .Lexit_clean

.Lcmd_version:
    cmp r12, 2
    jne .Lcmd_usage_err
    mov rdi, 1
    lea rsi, [rip + .Lm_ver]
    call write_cstr
    test rax, rax
    js .Lio_err
    xor ebx, ebx
    jmp .Lexit_clean

# -----------------------------------------------------------------------------
# selftest | audit | bench
# -----------------------------------------------------------------------------
.Lcmd_selftest:
    cmp r12, 2
    jne .Lcmd_usage_err
    mov rdi, r14
    call run_selftest
    mov rbx, rax
    jmp .Lexit_clean

.Lcmd_audit:
    cmp r12, 2
    jne .Lcmd_usage_err
    call run_audit
    mov rbx, rax
    jmp .Lexit_clean

.Lcmd_bench:
    cmp r12, 2
    jne .Lcmd_usage_err
    call run_bench
    mov rbx, rax
    jmp .Lexit_clean

# -----------------------------------------------------------------------------
# sha256 — streams arbitrary stdin in 4KB chunks and prints 64-char hex digest
# -----------------------------------------------------------------------------
.Lcmd_sha256:
    cmp r12, 2
    jne .Lcmd_usage_err
    sub rsp, 128            # sha256_ctx[112] (16B aligned)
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
    js .Ls256_io_err        # fail-closed on kernel read error (e.g., EISDIR/EIO)
    jz .Ls256_fin
    mov rdi, rsp
    lea rsi, [rip + vault_in]
    mov rdx, rax
    call sha256_update
    jmp .Ls256_read
.Ls256_io_err:
    mov rdi, rsp
    mov rsi, 112
    call explicit_zeroize
    add rsp, 128
    jmp .Lio_err
.Ls256_fin:
    mov rdi, rsp
    lea rsi, [rip + vault_tag]
    call sha256_final
    add rsp, 128

    mov rdi, 1
    lea rsi, [rip + vault_tag]
    mov rdx, 32
    call write_hex
    test rax, rax
    js .Lio_err
    mov rdi, 1
    lea rsi, [rip + .Lm_nl]
    call write_cstr
    test rax, rax
    js .Lio_err
    xor ebx, ebx
    jmp .Lexit_clean

# -----------------------------------------------------------------------------
# hmac <key_hex> — streams arbitrary stdin via RFC 2104 HMAC-SHA256 (keys <= 1024B)
# -----------------------------------------------------------------------------
.Lcmd_hmac:
    cmp r12, 3
    jne .Lcmd_usage_err
    mov rdi, [r13 + 16]     # argv[2] = key_hex
    lea rsi, [rip + vault_aad]
    mov rdx, 1024
    call hex_decode_cstr
    mov rbp, rax            # keylen (or -1)
    mov rdi, [r13 + 16]     # scrub raw key hex from argv memory immediately
    call .Lscrub_cstr
    test rbp, rbp
    js .Lbad_hex

    sub rsp, 176            # hmac_sha256_ctx[176] (176 % 16 == 0, 16B aligned)
    mov rdi, rsp
    lea rsi, [rip + vault_aad]
    mov rdx, rbp
    call hmac_sha256_init
.Lhmac_read:
    xor eax, eax            # SYS_read
    xor edi, edi            # stdin
    lea rsi, [rip + vault_in]
    mov rdx, 4096
    syscall
    cmp rax, -4             # EINTR
    je .Lhmac_read
    test rax, rax
    js .Lhmac_io_err        # fail-closed on read error
    jz .Lhmac_fin
    mov rdi, rsp
    lea rsi, [rip + vault_in]
    mov rdx, rax
    call hmac_sha256_update
    jmp .Lhmac_read
.Lhmac_io_err:
    mov rdi, rsp
    mov rsi, 176
    call explicit_zeroize
    add rsp, 176
    jmp .Lio_err
.Lhmac_fin:
    mov rdi, rsp
    lea rsi, [rip + vault_tag]
    call hmac_sha256_final
    add rsp, 176

    mov rdi, 1
    lea rsi, [rip + vault_tag]
    mov rdx, 32
    call write_hex
    test rax, rax
    js .Lio_err
    mov rdi, 1
    lea rsi, [rip + .Lm_nl]
    call write_cstr
    test rax, rax
    js .Lio_err
    xor ebx, ebx
    jmp .Lexit_clean

# -----------------------------------------------------------------------------
# hkdf <ikm_hex> <salt_hex> <info_hex> <out_len>
# -----------------------------------------------------------------------------
.Lcmd_hkdf:
    cmp r12, 6
    jne .Lcmd_usage_err

    # Decode IKM -> vault_key (<= 64B) & immediately scrub argv[2]
    mov rdi, [r13 + 16]
    lea rsi, [rip + vault_key]
    mov rdx, 64
    call hex_decode_cstr
    mov [rsp + 64], rax     # ikm_len
    mov rdi, [r13 + 16]
    call .Lscrub_cstr
    cmp qword ptr [rsp + 64], 0
    jl .Lbad_hex

    # Decode Salt -> vault_salt (<= 128B) & immediately scrub argv[3]
    mov rdi, [r13 + 24]
    lea rsi, [rip + vault_salt]
    mov rdx, 128
    call hex_decode_cstr
    mov [rsp + 72], rax     # salt_len
    mov rdi, [r13 + 24]
    call .Lscrub_cstr
    cmp qword ptr [rsp + 72], 0
    jl .Lbad_hex

    # Decode Info -> vault_aad (<= 1024B)
    mov rdi, [r13 + 32]
    lea rsi, [rip + vault_aad]
    mov rdx, 1024
    call hex_decode_cstr
    test rax, rax
    js .Lbad_hex
    mov [rsp + 80], rax     # info_len

    # Parse out_len (1..8160, full RFC 5869 255*HashLen range; overflow rejected)
    mov rdi, [r13 + 40]
    call parse_u64
    cmp rax, 1
    jl .Lbad_hex
    cmp rax, 8160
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
    test rax, rax
    js .Lio_err
    mov rdi, 1
    lea rsi, [rip + .Lm_nl]
    call write_cstr
    test rax, rax
    js .Lio_err
    xor ebx, ebx
    jmp .Lexit_clean

# -----------------------------------------------------------------------------
# seal <key32_hex> <nonce12_hex> <aad_hex>
# Reads raw plaintext from stdin (<= 14336B; rejects overflow fail-closed),
# emits "<ct_hex>:<tag_hex>\n"
# -----------------------------------------------------------------------------
.Lcmd_seal:
    cmp r12, 5
    jne .Lcmd_usage_err

    # Key (exact 32 bytes) & immediately scrub argv[2]
    mov rdi, [r13 + 16]
    lea rsi, [rip + vault_key]
    mov rdx, 32
    call hex_decode_cstr
    mov r15, rax
    mov rdi, [r13 + 16]
    call .Lscrub_cstr
    cmp r15, 32
    jne .Lbad_hex

    # Nonce (exact 12 bytes) & immediately scrub argv[3]
    mov rdi, [r13 + 24]
    lea rsi, [rip + vault_nonce]
    mov rdx, 12
    call hex_decode_cstr
    mov r15, rax
    mov rdi, [r13 + 24]
    call .Lscrub_cstr
    cmp r15, 12
    jne .Lbad_hex

    # AAD (0..1024 bytes)
    mov rdi, [r13 + 32]
    lea rsi, [rip + vault_aad]
    mov rdx, 1024
    call hex_decode_cstr
    test rax, rax
    js .Lbad_hex
    mov rbp, rax            # aad_len

    # Read plaintext from stdin -> vault_in (bounded <= 14336B, zero silent truncation)
    xor edi, edi
    lea rsi, [rip + vault_in]
    mov rdx, 14336
    call sys_read_bounded
    cmp rax, -75            # -EOVERFLOW
    je .Loverflow_err
    test rax, rax
    js .Lio_err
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
    test rax, rax
    js .Lio_err

    # Emit <ct_hex>:<tag_hex>\n
    mov rdi, 1
    lea rsi, [rip + vault_out]
    mov rdx, r15
    call write_hex
    test rax, rax
    js .Lio_err
    mov rdi, 1
    lea rsi, [rip + .Lm_colon]
    call write_cstr
    test rax, rax
    js .Lio_err
    mov rdi, 1
    lea rsi, [rip + vault_tag]
    mov rdx, 16
    call write_hex
    test rax, rax
    js .Lio_err
    mov rdi, 1
    lea rsi, [rip + .Lm_nl]
    call write_cstr
    test rax, rax
    js .Lio_err

    xor ebx, ebx
    jmp .Lexit_clean

# -----------------------------------------------------------------------------
# open <key32_hex> <nonce12_hex> <aad_hex> <tag16_hex>
# Streams ciphertext hex from stdin (<= 14336 decoded bytes, matching seal),
# verifies Poly1305 tag in constant time BEFORE decrypting, writes plaintext
# ONLY if authentic (else exit 1, 0 bytes emitted).
# -----------------------------------------------------------------------------
.Lcmd_open:
    cmp r12, 6
    jne .Lcmd_usage_err

    # Key (exact 32 bytes) & immediately scrub argv[2]
    mov rdi, [r13 + 16]
    lea rsi, [rip + vault_key]
    mov rdx, 32
    call hex_decode_cstr
    mov r15, rax
    mov rdi, [r13 + 16]
    call .Lscrub_cstr
    cmp r15, 32
    jne .Lbad_hex

    # Nonce (exact 12 bytes) & immediately scrub argv[3]
    mov rdi, [r13 + 24]
    lea rsi, [rip + vault_nonce]
    mov rdx, 12
    call hex_decode_cstr
    mov r15, rax
    mov rdi, [r13 + 24]
    call .Lscrub_cstr
    cmp r15, 12
    jne .Lbad_hex

    # AAD (0..1024 bytes)
    mov rdi, [r13 + 32]
    lea rsi, [rip + vault_aad]
    mov rdx, 1024
    call hex_decode_cstr
    test rax, rax
    js .Lbad_hex
    mov rbp, rax            # aad_len

    # Tag (exact 16 bytes) & immediately scrub argv[5]
    mov rdi, [r13 + 40]
    lea rsi, [rip + vault_tag]
    mov rdx, 16
    call hex_decode_cstr
    mov r15, rax
    mov rdi, [r13 + 40]
    call .Lscrub_cstr
    cmp r15, 16
    jne .Lbad_hex

    # Stream-read & hex-decode ciphertext stdin in 4KB chunks -> vault_in (<= 14336B)
    xor r15, r15            # decoded ct_len
    mov r12, -1             # pending hi nibble (-1 = none, 0..15 = pending)
    xor r13, r13            # trailing whitespace seen flag
.Lopen_read_chunk:
    xor eax, eax            # SYS_read
    xor edi, edi            # stdin
    lea rsi, [rip + vault_out]
    mov rdx, 4096
    syscall
    cmp rax, -4             # EINTR
    je .Lopen_read_chunk
    test rax, rax
    js .Lio_err             # fail-closed on kernel read error
    jz .Lopen_eof
    mov rbx, rax            # chunk length
    xor r14, r14            # chunk cursor
.Lopen_byte_loop:
    cmp r14, rbx
    jae .Lopen_read_chunk
    lea r8, [rip + vault_out]
    mov al, [r8 + r14]
    cmp al, 10              # '\n'
    je .Lopen_ws
    cmp al, 13              # '\r'
    je .Lopen_ws
    cmp al, 32              # ' '
    je .Lopen_ws
    cmp al, 9               # '\t'
    je .Lopen_ws

    # Reject non-whitespace after trailing whitespace (embedded/leading whitespace)
    test r13, r13
    jnz .Lbad_hex
    call hex_nibble
    test rax, rax
    js .Lbad_hex
    test r12, r12
    js .Lopen_store_hi
    cmp r15, 14336
    jae .Loverflow_err
    shl r12d, 4
    or r12d, eax
    lea r8, [rip + vault_in]
    mov [r8 + r15], r12b
    inc r15
    mov r12, -1
    inc r14
    jmp .Lopen_byte_loop
.Lopen_store_hi:
    mov r12, rax
    inc r14
    jmp .Lopen_byte_loop
.Lopen_ws:
    inc r13                 # bound trailing whitespace <= 64 bytes (blocks infinite-ws DoS)
    cmp r13, 64
    ja .Lbad_hex
    inc r14
    jmp .Lopen_byte_loop
.Lopen_eof:
    test r12, r12
    jns .Lbad_hex           # odd number of hex nibbles

    # Scrub temporary hex chunk buffer before aead_open writes plaintext into vault_out
    lea rdi, [rip + vault_out]
    mov rsi, 4096
    call explicit_zeroize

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
    test rax, rax
    js .Lio_err
    xor ebx, ebx
    jmp .Lexit_clean

.Lauth_fail:
    mov rdi, 2
    lea rsi, [rip + .Lm_tamper]
    call write_cstr
    mov ebx, 1
    jmp .Lexit_clean

.Lio_err:
    mov rdi, 2
    lea rsi, [rip + .Lm_ioerr]
    call write_cstr
    mov ebx, 1
    jmp .Lexit_clean

.Loverflow_err:
    mov rdi, 2
    lea rsi, [rip + .Lm_ovferr]
    call write_cstr
    mov ebx, 2
    jmp .Lexit_clean

.Lbad_hex:
    mov rdi, 2
    lea rsi, [rip + .Lm_badhex]
    call write_cstr
    mov ebx, 2

.Lexit_clean:
    # Blanket-scrub all argv[2..argc-1] on every exit path (covers error/usage exits too)
    mov r12, [rsp + 96]     # argc
    mov r13, [rsp + 104]    # argv
    mov r14, 2
.Lexit_scrub_argv:
    cmp r14, r12
    jae .Lexit_scrub_frame
    mov rdi, [r13 + r14*8]
    call .Lscrub_cstr
    inc r14
    jmp .Lexit_scrub_argv
.Lexit_scrub_frame:
    # Scrub _start local stack frame, then vault zeroization + munlock + register scrub
    mov rdi, rsp
    mov rsi, 128
    call explicit_zeroize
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
.Lm_ioerr:  .asciz "error: I/O read or write failed\n"
.Lm_ovferr: .asciz "error: stdin exceeds 14336-byte vault buffer limit\n"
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
