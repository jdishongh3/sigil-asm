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
    sub rsp, 40             # 32B zero salt + 8B alignment
    test rdi, rdi
    jz .Lhe_zero_salt
    test rsi, rsi
    jz .Lhe_zero_salt
    call hmac_sha256
    add rsp, 40
    ret

.Lhe_zero_salt:
    push rdx
    push rcx
    push r8
    lea rdi, [rsp + 24]
    mov rsi, 32
    call explicit_zeroize
    pop r8
    pop rcx
    pop rdx
    mov rdi, rsp
    mov rsi, 32
    call hmac_sha256
    add rsp, 40
    ret

# -----------------------------------------------------------------------------
# hkdf_expand(rdi=prk32, rsi=info, rdx=info_len, rcx=okm_out, r8=okm_len) -> rax
# RFC 5869 Section 2.3: T(i) = HMAC-SHA256(PRK, T(i-1) || info || i).
# Supports info_len <= 256, okm_len <= 8160 (255*32). Returns 0 on success, -1 err.
# Stack frame (352 bytes):
#   [rsp + 0..31]    T_prev[32]
#   [rsp + 32..320]  hmac_input[289] (up to 32 + 256 + 1)
# -----------------------------------------------------------------------------
hkdf_expand:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 360            # 352 bytes + 8 align

    cmp rdx, 256
    ja .Lhx_err
    cmp r8, 8160
    ja .Lhx_err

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

    lea rdi, [rsp + 32]     # hmac_input write cursor
    xor r9, r9              # hmac_input total length

    # If i > 1, prepend T(i-1) (32 bytes)
    cmp ebp, 1
    je .Lhx_copy_info
    mov rsi, rsp
    mov rcx, 32
    rep movsb
    add r9, 32

.Lhx_copy_info:
    test r14, r14
    jz .Lhx_append_ctr
    mov rsi, r13
    mov rcx, r14
    rep movsb
    add r9, r14

.Lhx_append_ctr:
    mov byte ptr [rdi], bpl
    inc r9

    # T(i) = HMAC-SHA256(prk32, hmac_input, r9) -> [rsp + 0..31]
    mov rdi, r12
    mov rsi, 32
    lea rdx, [rsp + 32]
    mov rcx, r9
    mov r8, rsp
    call hmac_sha256

    # Copy min(32, remaining) bytes to okm_out
    mov rcx, rbx
    cmp rcx, 32
    jbe .Lhx_copy_okm
    mov rcx, 32
.Lhx_copy_okm:
    mov rdi, r15
    mov rsi, rsp
    sub rbx, rcx
    add r15, rcx
    rep movsb
    jmp .Lhx_loop

.Lhx_ok:
    mov rdi, rsp
    mov rsi, 352
    call explicit_zeroize
    xor eax, eax
    add rsp, 360
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.Lhx_err:
    mov rdi, rsp
    mov rsi, 352
    call explicit_zeroize
    mov rax, -1
    add rsp, 360
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
