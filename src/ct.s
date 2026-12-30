.intel_syntax noprefix
.section .text

.global ct_memeq_16
.global ct_memeq_32
.global ct_memeq
.global ct_select_u64
.global explicit_zeroize
.global unsafe_memeq

# -----------------------------------------------------------------------------
# ct_memeq_16(rdi=a, rsi=b) -> rax (1 if equal, 0 if unequal)
# 100% branchless, fully unrolled, ZERO conditional jumps (Poly1305 16B tags).
# -----------------------------------------------------------------------------
ct_memeq_16:
    mov rax, [rdi]
    xor rax, [rsi]
    mov rdx, [rdi + 8]
    xor rdx, [rsi + 8]
    or rax, rdx
    xor edx, edx
    test rax, rax
    setz al
    movzx rax, al
    ret

# -----------------------------------------------------------------------------
# ct_memeq_32(rdi=a, rsi=b) -> rax (1 if equal, 0 if unequal)
# 100% branchless, fully unrolled, ZERO conditional jumps (SHA-256/HMAC 32B).
# -----------------------------------------------------------------------------
ct_memeq_32:
    mov rax, [rdi]
    xor rax, [rsi]
    mov rdx, [rdi + 8]
    xor rdx, [rsi + 8]
    or rax, rdx
    mov rcx, [rdi + 16]
    xor rcx, [rsi + 16]
    or rax, rcx
    mov r8, [rdi + 24]
    xor r8, [rsi + 24]
    or rax, r8
    xor edx, edx
    xor ecx, ecx
    xor r8d, r8d
    test rax, rax
    setz al
    movzx rax, al
    ret

# -----------------------------------------------------------------------------
# ct_memeq(rdi=a, rsi=b, rdx=len) -> rax (1 if equal, 0 if unequal)
# Constant-time over arbitrary public lengths: zero secret-dependent branches.
# -----------------------------------------------------------------------------
ct_memeq:
    xor eax, eax            # accumulator diff = 0
    xor rcx, rcx            # index = 0
    test rdx, rdx
    jz .Lct_finish
.Lct_loop:
    movzx r8d, byte ptr [rdi + rcx]
    movzx r9d, byte ptr [rsi + rcx]
    xor r8d, r9d
    or eax, r8d
    inc rcx
    cmp rcx, rdx
    jb .Lct_loop
.Lct_finish:
    test eax, eax
    setz al
    movzx rax, al
    ret

# -----------------------------------------------------------------------------
# ct_select_u64(rdi=cond, rsi=val_if_nonzero, rdx=val_if_zero) -> rax
# Pure branchless CMOV selection (zero conditional jumps).
# -----------------------------------------------------------------------------
ct_select_u64:
    mov rax, rdx
    test rdi, rdi
    cmovnz rax, rsi
    ret

# -----------------------------------------------------------------------------
# explicit_zeroize(rdi=buf, rsi=len)
# Guaranteed un-eliminable memory scrubbing with memory barrier (mfence).
# -----------------------------------------------------------------------------
explicit_zeroize:
    cld
    xor eax, eax
    mov rcx, rsi
    rep stosb
    mfence
    ret

# -----------------------------------------------------------------------------
# unsafe_memeq(rdi=a, rsi=b, rdx=len) -> rax (1 if equal, 0 if unequal)
# Deliberately early-exit byte comparator used ONLY as a leaky control baseline
# in `./sigil audit` to contrast timing side channels against `ct_memeq`.
# -----------------------------------------------------------------------------
unsafe_memeq:
    xor rcx, rcx
.Lum_loop:
    cmp rcx, rdx
    jae .Lum_eq
    mov al, [rdi + rcx]
    cmp al, [rsi + rcx]
    jne .Lum_ne
    inc rcx
    jmp .Lum_loop
.Lum_eq:
    mov eax, 1
    ret
.Lum_ne:
    xor eax, eax
    ret

.section .note.GNU-stack,"",@progbits
