.intel_syntax noprefix
.section .text

.global aead_seal
.global aead_open

# aead_params struct (64 bytes):
#   [rdi + 0]   key     (ptr to 32B)
#   [rdi + 8]   nonce   (ptr to 12B)
#   [rdi + 16]  aad     (ptr)
#   [rdi + 24]  aad_len (u64)
#   [rdi + 32]  input   (ptr: plaintext for seal, ciphertext for open)
#   [rdi + 40]  in_len  (u64)
#   [rdi + 48]  output  (ptr: ciphertext for seal, plaintext for open)
#   [rdi + 56]  tag     (ptr to 16B)

# -----------------------------------------------------------------------------
# Internal helper: aead_compute_tag(rdi=params, rsi=ct_ptr, rdx=tag16_out)
# Derives 32B Poly1305 OTK from ChaCha20(key, counter=0, nonce) and authenticates:
#   AAD || pad16(aad_len) || CT || pad16(ct_len) || le64(aad_len) || le64(ct_len)
# Stack frame (192 bytes):
#   [rsp + 0..63]    otk_block64
#   [rsp + 64..151]  poly1305_ctx[88]
#   [rsp + 152..167] len_block[16]  (le64(aad_len) || le64(ct_len))
# -----------------------------------------------------------------------------
.Laead_compute_tag:
    push rbx
    push r12
    push r13
    sub rsp, 192

    mov rbx, rdi            # params
    mov r12, rsi            # ct_ptr
    mov r13, rdx            # tag16_out

    # 1. Derive Poly1305 One-Time Key via ChaCha20 block 0
    mov rdi, [rbx + 0]      # key32
    xor esi, esi            # counter = 0
    mov rdx, [rbx + 8]      # nonce12
    mov rcx, rsp            # otk_block64
    call chacha20_block

    # 2. poly1305_init(poly_ctx, otk_block64[0..31])
    lea rdi, [rsp + 64]
    mov rsi, rsp
    call poly1305_init

    # 3. Feed AAD + pad16(aad_len)
    mov rdx, [rbx + 24]     # aad_len
    test rdx, rdx
    jz .Lact_ct
    lea rdi, [rsp + 64]
    mov rsi, [rbx + 16]
    call poly1305_update

    mov rax, [rbx + 24]
    and rax, 15
    jz .Lact_ct
    mov rdx, 16
    sub rdx, rax
    lea rdi, [rsp + 64]
    lea rsi, [rip + .Lzeros16]
    call poly1305_update

.Lact_ct:
    # 4. Feed CT + pad16(in_len)
    mov rdx, [rbx + 40]     # in_len
    test rdx, rdx
    jz .Lact_lens
    lea rdi, [rsp + 64]
    mov rsi, r12
    call poly1305_update

    mov rax, [rbx + 40]
    and rax, 15
    jz .Lact_lens
    mov rdx, 16
    sub rdx, rax
    lea rdi, [rsp + 64]
    lea rsi, [rip + .Lzeros16]
    call poly1305_update

.Lact_lens:
    # 5. Feed le64(aad_len) || le64(ct_len)
    mov rax, [rbx + 24]
    mov [rsp + 152], rax
    mov rax, [rbx + 40]
    mov [rsp + 160], rax

    lea rdi, [rsp + 64]
    lea rsi, [rsp + 152]
    mov rdx, 16
    call poly1305_update

    # 6. Finalize tag16
    lea rdi, [rsp + 64]
    mov rsi, r13
    call poly1305_final

    # Scrub OTK + len_block (poly_ctx already scrubbed by poly1305_final)
    mov rdi, rsp
    mov rsi, 192
    call explicit_zeroize

    add rsp, 192
    pop r13
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# Internal helper: validate aead_params(rdi=params) -> rax (0 ok, -1 invalid)
# Enforces RFC 8439 §2.8 max message length ((2^32 - 1) * 64 = 0x3fffffffc0)
# to prevent 32-bit ChaCha20 block counter wrap-around into OTK block 0, plus
# non-NULL pointer invariants.
# -----------------------------------------------------------------------------
.Laead_validate_params:
    test rdi, rdi
    jz .Lavp_bad
    cmp qword ptr [rdi + 0], 0      # key32
    je .Lavp_bad
    cmp qword ptr [rdi + 8], 0      # nonce12
    je .Lavp_bad
    cmp qword ptr [rdi + 56], 0     # tag16
    je .Lavp_bad
    cmp qword ptr [rdi + 24], 0     # aad_len
    je .Lavp_chk_in
    cmp qword ptr [rdi + 16], 0     # aad != NULL when aad_len > 0
    je .Lavp_bad
.Lavp_chk_in:
    mov rax, 0x3fffffffc0           # RFC 8439 §2.8 P_MAX = (2^32 - 1) * 64
    cmp qword ptr [rdi + 40], rax   # in_len <= P_MAX
    ja .Lavp_bad
    cmp qword ptr [rdi + 40], 0
    je .Lavp_ok
    cmp qword ptr [rdi + 32], 0     # input != NULL when in_len > 0
    je .Lavp_bad
    cmp qword ptr [rdi + 48], 0     # output != NULL when in_len > 0
    je .Lavp_bad
.Lavp_ok:
    xor eax, eax
    ret
.Lavp_bad:
    mov rax, -1
    ret

# -----------------------------------------------------------------------------
# aead_seal(rdi=params) -> rax (0 on success, -1 on invalid params/overflow)
# RFC 8439 Section 2.8 AEAD_CHACHA20_POLY1305 authenticated encryption.
# -----------------------------------------------------------------------------
aead_seal:
    push rbx
    mov rbx, rdi

    call .Laead_validate_params
    test rax, rax
    js .Las_err

    # Encrypt plaintext with ChaCha20 starting at block counter = 1
    mov rdi, [rbx + 0]      # key32
    mov esi, 1              # counter = 1
    mov rdx, [rbx + 8]      # nonce12
    mov rcx, [rbx + 32]     # pt
    mov r8,  [rbx + 48]     # ct_out
    mov r9,  [rbx + 40]     # len
    call chacha20_xor

    # Authenticate AAD + CT -> tag16
    mov rdi, rbx
    mov rsi, [rbx + 48]     # ct_out
    mov rdx, [rbx + 56]     # tag16_out
    call .Laead_compute_tag

    xor eax, eax
    pop rbx
    ret

.Las_err:
    mov rax, -1
    pop rbx
    ret

# -----------------------------------------------------------------------------
# aead_open(rdi=params) -> rax (0 if authentic, -1 if tampered or invalid)
# Verifies Poly1305 tag via branchless ct_memeq_16 BEFORE decrypting.
# Zeroizes output buffer on authentication failure (zero unauthenticated release).
# -----------------------------------------------------------------------------
aead_open:
    push rbx
    sub rsp, 32             # [0..15] computed_tag, [16..23] verdict, 16B aligned
    mov rbx, rdi

    call .Laead_validate_params
    test rax, rax
    js .Lao_invalid

    # Compute expected tag over AAD + incoming ciphertext
    mov rdi, rbx
    mov rsi, [rbx + 32]     # ct input
    mov rdx, rsp            # computed_tag[16]
    call .Laead_compute_tag

    # Constant-time 16-byte tag verification (0 conditional jumps inside ct_memeq_16)
    mov rdi, rsp
    mov rsi, [rbx + 56]     # expected tag
    call ct_memeq_16
    mov [rsp + 16], rax     # save verdict while keeping rsp 16-byte aligned

    # Scrub computed tag regardless of verdict
    mov rdi, rsp
    mov rsi, 16
    call explicit_zeroize

    mov rax, [rsp + 16]
    mov qword ptr [rsp + 16], 0
    test rax, rax
    jz .Lao_tamper

    # Authentic -> decrypt ciphertext with counter = 1
    mov rdi, [rbx + 0]
    mov esi, 1
    mov rdx, [rbx + 8]
    mov rcx, [rbx + 32]     # ct
    mov r8,  [rbx + 48]     # pt_out
    mov r9,  [rbx + 40]     # len
    call chacha20_xor

    xor eax, eax
    add rsp, 32
    pop rbx
    ret

.Lao_tamper:
    # Authentication failed -> explicitly wipe output buffer and return -1
    mov rdi, [rbx + 48]
    mov rsi, [rbx + 40]
    call explicit_zeroize

.Lao_invalid:
    mov rax, -1
    add rsp, 32
    pop rbx
    ret

.section .rodata
.balign 16
.Lzeros16:
    .space 16, 0

.section .note.GNU-stack,"",@progbits
