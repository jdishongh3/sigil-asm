.intel_syntax noprefix
.section .text

.global hmac_sha256_init
.global hmac_sha256_update
.global hmac_sha256_final
.global hmac_sha256

# Streaming HMAC-SHA256 Context Layout (176 bytes):
#   [ctx + 0..63]    k_opad[64]     (holds key -> k_ipad during init, then k_opad)
#   [ctx + 64..175]  sha256_ctx[112]

# -----------------------------------------------------------------------------
# hmac_sha256_init(rdi=ctx, rsi=key, rdx=keylen)
# RFC 2104 streaming HMAC-SHA256 initialization with >64B key pre-hashing.
# -----------------------------------------------------------------------------
hmac_sha256_init:
    push rbx
    push r12
    push r13
    mov rbx, rdi            # ctx
    mov r12, rsi            # key
    mov r13, rdx            # keylen

    # Zero k_pad[64]
    mov rdi, rbx
    mov rsi, 64
    call explicit_zeroize

    # If keylen > 64, hash key into ctx[0..31]; else copy key bytes
    cmp r13, 64
    ja .Lhmi_hash_key
    cld
    mov rdi, rbx
    mov rsi, r12
    mov rcx, r13
    rep movsb
    jmp .Lhmi_ipad

.Lhmi_hash_key:
    mov rdi, r12
    mov rsi, r13
    mov rdx, rbx
    call sha256_oneshot

.Lhmi_ipad:
    # k_pad ^= 0x36 (64 bytes via 8x 64-bit XOR)
    mov rax, 0x3636363636363636
    xor ecx, ecx
.Lhmi_ipad_loop:
    xor [rbx + rcx*8], rax
    inc ecx
    cmp ecx, 8
    jb .Lhmi_ipad_loop

    # Initialize inner SHA-256 and absorb k_ipad
    lea rdi, [rbx + 64]
    call sha256_init

    lea rdi, [rbx + 64]
    mov rsi, rbx
    mov rdx, 64
    call sha256_update

    # Transform k_ipad -> k_opad in place via XOR with (0x36 ^ 0x5c = 0x6a)
    mov rax, 0x6a6a6a6a6a6a6a6a
    xor ecx, ecx
.Lhmi_opad_loop:
    xor [rbx + rcx*8], rax
    inc ecx
    cmp ecx, 8
    jb .Lhmi_opad_loop

    pop r13
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# hmac_sha256_update(rdi=ctx, rsi=data, rdx=len)
# -----------------------------------------------------------------------------
hmac_sha256_update:
    add rdi, 64
    jmp sha256_update

# -----------------------------------------------------------------------------
# hmac_sha256_final(rdi=ctx, rsi=out32)
# Finalizes inner & outer SHA-256 and scrubs both inner_digest and ctx[176].
# -----------------------------------------------------------------------------
hmac_sha256_final:
    push rbx
    push r12
    sub rsp, 40             # [0..31] inner_digest[32] + 8B align (16B aligned)
    mov rbx, rdi            # ctx
    mov r12, rsi            # out32

    # inner_digest = SHA256(k_ipad || msg)
    lea rdi, [rbx + 64]
    mov rsi, rsp
    call sha256_final

    # out32 = SHA256(k_opad || inner_digest)
    lea rdi, [rbx + 64]
    call sha256_init

    lea rdi, [rbx + 64]
    mov rsi, rbx
    mov rdx, 64
    call sha256_update

    lea rdi, [rbx + 64]
    mov rsi, rsp
    mov rdx, 32
    call sha256_update

    lea rdi, [rbx + 64]
    mov rsi, r12
    call sha256_final

    # Scrub inner_digest and full 176-byte HMAC context (k_opad + sha256_ctx)
    mov rdi, rsp
    mov rsi, 32
    call explicit_zeroize

    mov rdi, rbx
    mov rsi, 176
    call explicit_zeroize

    add rsp, 40
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# hmac_sha256(rdi=key, rsi=keylen, rdx=msg, rcx=msglen, r8=out32)
# Full RFC 2104 one-shot HMAC-SHA256 with >64B key hashing and stack scrubbing.
# -----------------------------------------------------------------------------
hmac_sha256:
    push rbx
    push r12
    push r13
    sub rsp, 176            # hmac_sha256_ctx[176] (32 + 176 = 208, 16B aligned)

    mov r12, rdx            # msg
    mov r13, rcx            # msglen
    mov rbx, r8             # out32

    mov rdx, rsi            # keylen
    mov rsi, rdi            # key
    mov rdi, rsp            # ctx
    call hmac_sha256_init

    mov rdi, rsp
    mov rsi, r12
    mov rdx, r13
    call hmac_sha256_update

    mov rdi, rsp
    mov rsi, rbx
    call hmac_sha256_final

    add rsp, 176
    pop r13
    pop r12
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
