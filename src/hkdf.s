.intel_syntax noprefix
.section .text

.global hkdf_extract
.global hkdf_expand

# -----------------------------------------------------------------------------
# hkdf_extract(rdi=salt, rsi=salt_len, rdx=ikm, rcx=ikm_len, r8=prk32)
# RFC 5869 Section 2.2: PRK = HMAC-SHA256(salt, IKM).
# If salt == NULL or salt_len == 0, substitutes 32 zero bytes per RFC 5869.
# -----------------------------------------------------------------------------
hkdf_extract:
    test rdi, rdi
    jz .Lhe_zero_salt
    test rsi, rsi
    jz .Lhe_zero_salt
    jmp hmac_sha256         # tail call; preserves 16-byte stack alignment

.Lhe_zero_salt:
    push r12
    push r13
    push r14
    sub rsp, 32             # 32B zero salt (24 + 8 + 32 = 64, 16B aligned)
    mov r12, rdx            # ikm
    mov r13, rcx            # ikm_len
    mov r14, r8             # prk32

    mov rdi, rsp
    mov rsi, 32
    call explicit_zeroize

    mov rdi, rsp
    mov rsi, 32
    mov rdx, r12
    mov rcx, r13
    mov r8, r14
    call hmac_sha256

    add rsp, 32
    pop r14
    pop r13
    pop r12
    ret

# -----------------------------------------------------------------------------
# hkdf_expand(rdi=prk32, rsi=info, rdx=info_len, rcx=okm_out, r8=okm_len) -> rax
# RFC 5869 Section 2.3: T(i) = HMAC-SHA256(PRK, T(i-1) || info || i).
# Streams HMAC-SHA256 so arbitrary info_len is supported; okm_len <= 8160 (255*32).
# Returns 0 on success, -1 on invalid params.
# Stack frame (216 bytes, 16B aligned with 6 pushes + ret = 272):
#   [rsp + 0..31]    T_prev[32]
#   [rsp + 32..207]  hmac_sha256_ctx[176]
#   [rsp + 208]      counter byte i
# -----------------------------------------------------------------------------
hkdf_expand:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 216

    test rdi, rdi
    jz .Lhx_err
    cmp r8, 8160
    ja .Lhx_err
    test rdx, rdx
    jz .Lhx_chk_out
    test rsi, rsi
    jz .Lhx_err
.Lhx_chk_out:
    test r8, r8
    jz .Lhx_ok
    test rcx, rcx
    jz .Lhx_err

    mov r12, rdi            # prk32
    mov r13, rsi            # info
    mov r14, rdx            # info_len
    mov r15, rcx            # okm_out cursor
    mov rbx, r8             # remaining okm bytes
    xor ebp, ebp            # counter i (starts 0, incremented to 1..N)

.Lhx_loop:
    test rbx, rbx
    jz .Lhx_ok
    inc ebp
    cmp ebp, 255
    ja .Lhx_err

    # T(i) = HMAC-SHA256(prk32, T(i-1) || info || i) via streaming HMAC
    lea rdi, [rsp + 32]
    mov rsi, r12
    mov rdx, 32
    call hmac_sha256_init

    # If i > 1, feed T(i-1) (32 bytes)
    cmp ebp, 1
    je .Lhx_feed_info
    lea rdi, [rsp + 32]
    mov rsi, rsp
    mov rdx, 32
    call hmac_sha256_update

.Lhx_feed_info:
    test r14, r14
    jz .Lhx_feed_ctr
    lea rdi, [rsp + 32]
    mov rsi, r13
    mov rdx, r14
    call hmac_sha256_update

.Lhx_feed_ctr:
    mov byte ptr [rsp + 208], bpl
    lea rdi, [rsp + 32]
    lea rsi, [rsp + 208]
    mov rdx, 1
    call hmac_sha256_update

    lea rdi, [rsp + 32]
    mov rsi, rsp            # T(i) -> [rsp + 0..31]
    call hmac_sha256_final

    # Copy min(32, remaining) bytes to okm_out
    mov rcx, rbx
    cmp rcx, 32
    jbe .Lhx_copy_okm
    mov rcx, 32
.Lhx_copy_okm:
    cld
    mov rdi, r15
    mov rsi, rsp
    sub rbx, rcx
    add r15, rcx
    rep movsb
    jmp .Lhx_loop

.Lhx_ok:
    mov rdi, rsp
    mov rsi, 216
    call explicit_zeroize
    xor eax, eax
    add rsp, 216
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.Lhx_err:
    mov rdi, rsp
    mov rsi, 216
    call explicit_zeroize
    mov rax, -1
    add rsp, 216
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
