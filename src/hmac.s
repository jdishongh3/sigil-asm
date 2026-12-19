.intel_syntax noprefix
.section .text

.global hmac_sha256

# -----------------------------------------------------------------------------
# hmac_sha256(rdi=key, rsi=keylen, rdx=msg, rcx=msglen, r8=out32)
# Full RFC 2104 HMAC-SHA256 with automatic >64B key hashing and stack scrubbing.
# Stack frame (224 bytes):
#   [rsp + 0..63]    k_pad[64]
#   [rsp + 64..95]   inner_digest[32]
#   [rsp + 96..207]  sha256_ctx[112]
# -----------------------------------------------------------------------------
hmac_sha256:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 224

    mov r12, rdi            # key
    mov r13, rsi            # keylen
    mov r14, rdx            # msg
    mov r15, rcx            # msglen
    mov rbx, r8             # out32

    # Zero k_pad[64]
    mov rdi, rsp
    mov rsi, 64
    call explicit_zeroize

    # If keylen > 64, hash key into k_pad[0..31]; else copy key bytes
    cmp r13, 64
    ja .Lhm_hash_key
    mov rdi, rsp
    mov rsi, r12
    mov rcx, r13
    rep movsb
    jmp .Lhm_ipad

.Lhm_hash_key:
    mov rdi, r12
    mov rsi, r13
    mov rdx, rsp
    call sha256_oneshot

.Lhm_ipad:
    # k_pad ^= 0x36 (64 bytes via 8x 64-bit XOR)
    mov rax, 0x3636363636363636
    xor ecx, ecx
.Lhm_ipad_loop:
    xor [rsp + rcx*8], rax
    inc ecx
    cmp ecx, 8
    jb .Lhm_ipad_loop

    # inner_digest = SHA256(k_ipad || msg)
    lea rdi, [rsp + 96]
    call sha256_init

    lea rdi, [rsp + 96]
    mov rsi, rsp
    mov rdx, 64
    call sha256_update

    lea rdi, [rsp + 96]
    mov rsi, r14
    mov rdx, r15
    call sha256_update

    lea rdi, [rsp + 96]
    lea rsi, [rsp + 64]
    call sha256_final

    # Transform k_ipad -> k_opad in place via XOR with (0x36 ^ 0x5c = 0x6a)
    mov rax, 0x6a6a6a6a6a6a6a6a
    xor ecx, ecx
.Lhm_opad_loop:
    xor [rsp + rcx*8], rax
    inc ecx
    cmp ecx, 8
    jb .Lhm_opad_loop

    # out32 = SHA256(k_opad || inner_digest)
    lea rdi, [rsp + 96]
    call sha256_init

    lea rdi, [rsp + 96]
    mov rsi, rsp
    mov rdx, 64
    call sha256_update

    lea rdi, [rsp + 96]
    lea rsi, [rsp + 64]
    mov rdx, 32
    call sha256_update

    lea rdi, [rsp + 96]
    mov rsi, rbx
    call sha256_final

    # Scrub k_pad + inner_digest + sha_ctx before returning
    mov rdi, rsp
    mov rsi, 224
    call explicit_zeroize

    add rsp, 224
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
