.intel_syntax noprefix
.section .text

.global poly1305_init
.global poly1305_update
.global poly1305_final
.global poly1305_finalize_reduce
.global poly1305_mac

# Poly1305 Streaming Context Layout (88 bytes):
#   [ctx + 0]       r0      (clamped key[0..7]  & 0x0ffffffc0fffffff)
#   [ctx + 8]       r1      (clamped key[8..15] & 0x0ffffffc0ffffffc)
#   [ctx + 16]      s1      = r1 + (r1 >> 2)  = 5*(r1/4)
#   [ctx + 24]      pad0    (key[16..23])
#   [ctx + 32]      pad1    (key[24..31])
#   [ctx + 40]      h0      (accumulator limb 0)
#   [ctx + 48]      h1      (accumulator limb 1)
#   [ctx + 56]      h2      (accumulator limb 2, in [0..4])
#   [ctx + 64]      buf_len (0..15)
#   [ctx + 72..87]  buf[16]

# -----------------------------------------------------------------------------
# poly1305_init(rdi=ctx, rsi=key32)
# -----------------------------------------------------------------------------
poly1305_init:
    mov rax, [rsi + 0]
    mov rdx, 0x0ffffffc0fffffff
    and rax, rdx
    mov [rdi + 0], rax

    mov rax, [rsi + 8]
    mov rdx, 0x0ffffffc0ffffffc
    and rax, rdx
    mov [rdi + 8], rax

    mov rdx, rax
    shr rdx, 2
    add rax, rdx            # s1 = r1 + (r1 >> 2)
    mov [rdi + 16], rax

    mov rax, [rsi + 16]
    mov [rdi + 24], rax
    mov rax, [rsi + 24]
    mov [rdi + 32], rax

    xor eax, eax
    mov [rdi + 40], rax     # h0 = 0
    mov [rdi + 48], rax     # h1 = 0
    mov [rdi + 56], rax     # h2 = 0
    mov [rdi + 64], rax     # buf_len = 0
    mov [rdi + 72], rax
    mov [rdi + 80], rax
    ret

# -----------------------------------------------------------------------------
# poly1305_block(rdi=ctx, rsi=block16, rdx=pad_bit)
# Constant-time 3-limb radix-2^64 multiply-and-reduce mod (2^130 - 5).
# Zero branches; mathematically overflow-free across all limbs.
# -----------------------------------------------------------------------------
poly1305_block:
    push rbx
    push r12
    push r13
    push r14
    push r15

    # Load accumulator h = (r8, r9, r10) and add incoming 16-byte block + pad_bit
    mov r8,  [rdi + 40]
    mov r9,  [rdi + 48]
    mov r10, [rdi + 56]
    add r8,  [rsi + 0]
    adc r9,  [rsi + 8]
    adc r10, rdx

    # Load r0, r1, s1
    mov r14, [rdi + 0]      # r0
    mov r15, [rdi + 8]      # r1
    mov rbx, [rdi + 16]     # s1 = 5 * (r1 / 4)

    # d0, d1, d2 in (r11, r12, r13)
    # 1) t0 = h0 * r0
    mov rax, r8
    mul r14
    mov r11, rax            # d0
    mov r12, rdx            # d1
    xor r13d, r13d          # d2 = 0

    # 2) t1 = h1 * s1  (contributes at 2^0 since 2^128 * r1 == s1 mod 2^130-5)
    mov rax, r9
    mul rbx
    add r11, rax
    adc r12, rdx
    adc r13, 0

    # 3) t2 = h0 * r1  (contributes at 2^64)
    mov rax, r8
    mul r15
    add r12, rax
    adc r13, rdx

    # 4) t3 = h1 * r0  (contributes at 2^64)
    mov rax, r9
    mul r14
    add r12, rax
    adc r13, rdx

    # 5) t4 = h2 * s1  (contributes at 2^64 since 2^192 * r1 == 2^64 * s1)
    mov rax, r10
    mul rbx
    add r12, rax
    adc r13, rdx

    # 6) t5 = h2 * r0  (contributes at 2^128; h2 <= 6, r0 < 2^60 -> fits in 63 bits)
    mov rax, r10
    imul rax, r14
    add r13, rax

    # Partial reduction mod (2^130 - 5):
    #   h2 = d2 & 3
    #   q  = d2 >> 2   =>  5*q = (d2 >> 2) + (d2 & ~3)
    mov r10, r13
    and r10, 3
    mov rax, r13
    shr rax, 2
    and r13, -4
    add rax, r13
    add r11, rax
    adc r12, 0
    adc r10, 0

    mov [rdi + 40], r11
    mov [rdi + 48], r12
    mov [rdi + 56], r10

    # Scrub caller-saved secret accumulator & product registers
    xor eax, eax
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d

    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# poly1305_blocks(rdi=ctx, rsi=data, rdx=nblocks)
# Register-resident multi-block constant-time loop for full 16-byte blocks
# (pad_bit = 1): keeps h0..h2 and r0,r1,s1 live in registers across all blocks.
# -----------------------------------------------------------------------------
poly1305_blocks:
    test rdx, rdx
    jz .Lpb_ret
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    mov rbp, rdx            # remaining 16B blocks
    mov r8,  [rdi + 40]     # h0
    mov r9,  [rdi + 48]     # h1
    mov r10, [rdi + 56]     # h2
    mov r14, [rdi + 0]      # r0
    mov r15, [rdi + 8]      # r1
    mov rbx, [rdi + 16]     # s1 = 5*(r1/4)

.Lpb_loop:
    add r8,  [rsi + 0]
    adc r9,  [rsi + 8]
    adc r10, 1              # full block pad_bit = 1

    # 1) h0 * r0
    mov rax, r8
    mul r14
    mov r11, rax            # d0
    mov r12, rdx            # d1
    xor r13d, r13d          # d2 = 0

    # 2) h1 * s1
    mov rax, r9
    mul rbx
    add r11, rax
    adc r12, rdx
    adc r13, 0

    # 3) h0 * r1 (at 2^64)
    mov rax, r8
    mul r15
    add r12, rax
    adc r13, rdx

    # 4) h1 * r0 (at 2^64)
    mov rax, r9
    mul r14
    add r12, rax
    adc r13, rdx

    # 5) h2 * s1 (at 2^64)
    mov rax, r10
    mul rbx
    add r12, rax
    adc r13, rdx

    # 6) h2 * r0 (at 2^128)
    mov rax, r10
    imul rax, r14
    add r13, rax

    # Partial reduction mod (2^130 - 5)
    mov r10, r13
    and r10, 3
    mov rax, r13
    shr rax, 2
    and r13, -4
    add rax, r13
    add r11, rax
    adc r12, 0
    adc r10, 0

    mov r8, r11
    mov r9, r12
    add rsi, 16
    dec rbp
    jnz .Lpb_loop

    mov [rdi + 40], r8
    mov [rdi + 48], r9
    mov [rdi + 56], r10

    xor eax, eax
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d

    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
.Lpb_ret:
    ret

# -----------------------------------------------------------------------------
# poly1305_update(rdi=ctx, rsi=data, rdx=len)
# -----------------------------------------------------------------------------
poly1305_update:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 8
    mov rbx, rdi            # ctx
    mov r12, rsi            # data
    mov r13, rdx            # remaining

    test r13, r13
    jz .Lpu_end

    # If partial buffer is non-empty, fill it first
    mov rax, [rbx + 64]
    test rax, rax
    jz .Lpu_full_blocks

    mov r14, 16
    sub r14, rax
    cmp r13, r14
    jb .Lpu_append_partial

    lea rdi, [rbx + 72 + rax]
    mov rsi, r12
    mov rcx, r14
    rep movsb
    add r12, r14
    sub r13, r14
    mov qword ptr [rbx + 64], 0

    mov rdi, rbx
    lea rsi, [rbx + 72]
    mov edx, 1              # full block pad_bit = 1
    call poly1305_block

.Lpu_full_blocks:
    mov rdx, r13
    shr rdx, 4              # nblocks = remaining / 16
    test rdx, rdx
    jz .Lpu_tail
    mov r14, rdx
    shl r14, 4
    mov rdi, rbx
    mov rsi, r12
    call poly1305_blocks
    add r12, r14
    sub r13, r14

.Lpu_tail:
    test r13, r13
    jz .Lpu_end
    lea rdi, [rbx + 72]
    mov rsi, r12
    mov rcx, r13
    rep movsb
    mov [rbx + 64], r13
    jmp .Lpu_end

.Lpu_append_partial:
    lea rdi, [rbx + 72 + rax]
    mov rsi, r12
    mov rcx, r13
    rep movsb
    add rax, r13
    mov [rbx + 64], rax

.Lpu_end:
    add rsp, 8
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# poly1305_finalize_reduce(rdi=ctx, rsi=tag16)
# 100% branchless final canonical reduction mod (2^130 - 5) + add 128-bit pad.
# Contains ZERO conditional jumps (uses pure CMOVAE).
# -----------------------------------------------------------------------------
poly1305_finalize_reduce:
    mov r8,  [rdi + 40]     # h0
    mov r9,  [rdi + 48]     # h1
    mov r10, [rdi + 56]     # h2 (in [0..4])

    # Compute g = h + 5 (so g >= 2^130  <=>  h >= 2^130 - 5  <=>  g2 >= 4)
    mov rax, r8
    mov rdx, r9
    mov rcx, r10
    add rax, 5
    adc rdx, 0
    adc rcx, 0

    # Branchless select: if g2 >= 4, replace (h0, h1) with (g0, g1)
    cmp rcx, 4
    cmovae r8, rax
    cmovae r9, rdx

    # Add 128-bit secret pad s = (pad0, pad1) mod 2^128
    add r8, [rdi + 24]
    adc r9, [rdi + 32]

    mov [rsi + 0], r8
    mov [rsi + 8], r9

    # Scrub secret accumulator & intermediate limbs from caller-saved regs
    xor eax, eax
    xor edx, edx
    xor ecx, ecx
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    ret

# -----------------------------------------------------------------------------
# poly1305_final(rdi=ctx, rsi=tag16)
# Processes any partial tail block (appending 0x01 byte), reduces branchlessly,
# and scrubs the entire 88-byte context.
# -----------------------------------------------------------------------------
poly1305_final:
    push rbx
    push r12
    sub rsp, 8
    mov rbx, rdi
    mov r12, rsi

    mov rax, [rbx + 64]     # buf_len (0..15)
    test rax, rax
    jz .Lpf_reduce

    # Pad partial block: buf[buf_len] = 0x01, buf[buf_len+1..15] = 0x00, pad_bit = 0
    mov byte ptr [rbx + 72 + rax], 1
    inc rax
    cmp rax, 16
    jae .Lpf_proc_tail
    lea rdi, [rbx + 72 + rax]
    mov rcx, 16
    sub rcx, rax
    xor eax, eax
    rep stosb

.Lpf_proc_tail:
    mov rdi, rbx
    lea rsi, [rbx + 72]
    xor edx, edx            # pad_bit = 0 (0x01 already placed inside block)
    call poly1305_block

.Lpf_reduce:
    mov rdi, rbx
    mov rsi, r12
    call poly1305_finalize_reduce

    mov rdi, rbx
    mov rsi, 88
    call explicit_zeroize

    add rsp, 8
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# poly1305_mac(rdi=key32, rsi=msg, rdx=msglen, rcx=tag16)
# One-shot convenience wrapper around init + update + final.
# -----------------------------------------------------------------------------
poly1305_mac:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 104            # 88B ctx + 16B align

    mov rbx, rdi            # key32
    mov r12, rsi            # msg
    mov r13, rdx            # msglen
    mov r14, rcx            # tag16

    mov rdi, rsp
    mov rsi, rbx
    call poly1305_init

    mov rdi, rsp
    mov rsi, r12
    mov rdx, r13
    call poly1305_update

    mov rdi, rsp
    mov rsi, r14
    call poly1305_final

    add rsp, 104
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
