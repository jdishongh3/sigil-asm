.intel_syntax noprefix
.section .text

.global chacha20_block
.global chacha20_xor

# RFC 8439 Section 2.1 4-way Parallel SSE2 Quarter Round on rows xmm0..xmm3
# Pure baseline x86-64 SSE2 ARX: zero S-boxes, zero secret branches, zero stack spills.
.macro CHACHA_SSE2_QR
    paddd   xmm0, xmm1
    pxor    xmm3, xmm0
    pshuflw xmm3, xmm3, 0xb1        # rol32(d, 16) via 16-bit halfword swap
    pshufhw xmm3, xmm3, 0xb1

    paddd   xmm2, xmm3
    pxor    xmm1, xmm2
    movdqa  xmm4, xmm1
    pslld   xmm1, 12
    psrld   xmm4, 20
    por     xmm1, xmm4

    paddd   xmm0, xmm1
    pxor    xmm3, xmm0
    movdqa  xmm4, xmm3
    pslld   xmm3, 8
    psrld   xmm4, 24
    por     xmm3, xmm4

    paddd   xmm2, xmm3
    pxor    xmm1, xmm2
    movdqa  xmm4, xmm1
    pslld   xmm1, 7
    psrld   xmm4, 25
    por     xmm1, xmm4
.endm

# 2-Block Interleaved 4-way Parallel SSE2 Quarter Round (128 bytes/iter)
# Block A: xmm0..xmm3 (scratch xmm12), Block B: xmm4..xmm7 (scratch xmm13).
# Eliminates vector ALU pipeline bubbles with zero register spills to stack.
.macro CHACHA_SSE2_QR_2X
    paddd   xmm0, xmm1
    paddd   xmm4, xmm5
    pxor    xmm3, xmm0
    pxor    xmm7, xmm4
    pshuflw xmm3, xmm3, 0xb1
    pshuflw xmm7, xmm7, 0xb1
    pshufhw xmm3, xmm3, 0xb1
    pshufhw xmm7, xmm7, 0xb1

    paddd   xmm2, xmm3
    paddd   xmm6, xmm7
    pxor    xmm1, xmm2
    pxor    xmm5, xmm6
    movdqa  xmm12, xmm1
    movdqa  xmm13, xmm5
    pslld   xmm1, 12
    pslld   xmm5, 12
    psrld   xmm12, 20
    psrld   xmm13, 20
    por     xmm1, xmm12
    por     xmm5, xmm13

    paddd   xmm0, xmm1
    paddd   xmm4, xmm5
    pxor    xmm3, xmm0
    pxor    xmm7, xmm4
    movdqa  xmm12, xmm3
    movdqa  xmm13, xmm7
    pslld   xmm3, 8
    pslld   xmm7, 8
    psrld   xmm12, 24
    psrld   xmm13, 24
    por     xmm3, xmm12
    por     xmm7, xmm13

    paddd   xmm2, xmm3
    paddd   xmm6, xmm7
    pxor    xmm1, xmm2
    pxor    xmm5, xmm6
    movdqa  xmm12, xmm1
    movdqa  xmm13, xmm5
    pslld   xmm1, 7
    pslld   xmm5, 7
    psrld   xmm12, 25
    psrld   xmm13, 25
    por     xmm1, xmm12
    por     xmm5, xmm13
.endm

# 10 double-rounds (20 rounds) on initial state xmm8..xmm11 -> keystream in xmm0..xmm3
.macro CHACHA_SSE2_CORE lbl
    movdqa  xmm0, xmm8
    movdqa  xmm1, xmm9
    movdqa  xmm2, xmm10
    movdqa  xmm3, xmm11
    mov     eax, 10
\lbl:
    CHACHA_SSE2_QR

    pshufd  xmm1, xmm1, 0x39        # [5, 6, 7, 4]
    pshufd  xmm2, xmm2, 0x4e        # [10, 11, 8, 9]
    pshufd  xmm3, xmm3, 0x93        # [15, 12, 13, 14]

    CHACHA_SSE2_QR

    pshufd  xmm1, xmm1, 0x93        # [4, 5, 6, 7]
    pshufd  xmm2, xmm2, 0x4e        # [8, 9, 10, 11]
    pshufd  xmm3, xmm3, 0x39        # [12, 13, 14, 15]

    dec     eax
    jnz     \lbl

    paddd   xmm0, xmm8
    paddd   xmm1, xmm9
    paddd   xmm2, xmm10
    paddd   xmm3, xmm11
.endm

# -----------------------------------------------------------------------------
# chacha20_block(rdi=key32, esi=counter32, rdx=nonce12, rcx=out64)
# RFC 8439 Section 2.3 ChaCha20 block function (pure register-only SSE2 ARX).
# Key & working state never touch RAM/stack; all XMM registers scrubbed on exit.
# -----------------------------------------------------------------------------
chacha20_block:
    # Load initial 4x4 state into xmm8..xmm11 (zero stack usage)
    movdqa  xmm8,  [rip + .Lcc_sigma]
    movdqu  xmm9,  [rdi + 0]
    movdqu  xmm10, [rdi + 16]

    # Row 3 = [counter32, nonce[0..3], nonce[4..7], nonce[8..11]] (no OOB reads)
    mov     eax, [rdx + 0]
    movd    xmm11, esi
    movd    xmm4, eax
    punpckldq xmm11, xmm4
    movq    xmm5, qword ptr [rdx + 4]
    punpcklqdq xmm11, xmm5

    CHACHA_SSE2_CORE .Lcc_blk_round

    movdqu  [rcx + 0],  xmm0
    movdqu  [rcx + 16], xmm1
    movdqu  [rcx + 32], xmm2
    movdqu  [rcx + 48], xmm3

    # Scrub all touched XMM registers & scratch GPR
    pxor    xmm0, xmm0
    pxor    xmm1, xmm1
    pxor    xmm2, xmm2
    pxor    xmm3, xmm3
    pxor    xmm4, xmm4
    pxor    xmm5, xmm5
    pxor    xmm8, xmm8
    pxor    xmm9, xmm9
    pxor    xmm10, xmm10
    pxor    xmm11, xmm11
    xor     eax, eax
    ret

# -----------------------------------------------------------------------------
# chacha20_xor(rdi=key32, esi=counter32, rdx=nonce12, rcx=in, r8=out, r9=len)
# RFC 8439 Section 2.4 stream encryption/decryption (supports in == out).
# Processes 2-block (128B) interleaved SSE2 batches with zero register spills,
# then optional 64B block and 1..63B tail; scrubs all XMM0..15 + tail stack.
# -----------------------------------------------------------------------------
chacha20_xor:
    test    r9, r9
    jz      .Lcx_ret_empty

    sub     rsp, 72                 # 64B tail keystream + 8B align (ret(8)+72 = 80, 16B aligned)

    # Load initial state once for entire stream
    movdqa  xmm8,  [rip + .Lcc_sigma]
    movdqu  xmm9,  [rdi + 0]
    movdqu  xmm10, [rdi + 16]

    mov     eax, [rdx + 0]
    movd    xmm11, esi
    movd    xmm4, eax
    punpckldq xmm11, xmm4
    movq    xmm5, qword ptr [rdx + 4]
    punpcklqdq xmm11, xmm5
    movdqa  xmm14, [rip + .Lcc_inc1]

.Lcx_2x_blocks:
    cmp     r9, 128
    jb      .Lcx_1x_block

    movdqa  xmm15, xmm11
    paddd   xmm15, xmm14            # Block B counter = ctr + 1

    movdqa  xmm0, xmm8
    movdqa  xmm1, xmm9
    movdqa  xmm2, xmm10
    movdqa  xmm3, xmm11
    movdqa  xmm4, xmm8
    movdqa  xmm5, xmm9
    movdqa  xmm6, xmm10
    movdqa  xmm7, xmm15

    mov     eax, 10
.Lcx_2x_round:
    CHACHA_SSE2_QR_2X

    pshufd  xmm1, xmm1, 0x39
    pshufd  xmm5, xmm5, 0x39
    pshufd  xmm2, xmm2, 0x4e
    pshufd  xmm6, xmm6, 0x4e
    pshufd  xmm3, xmm3, 0x93
    pshufd  xmm7, xmm7, 0x93

    CHACHA_SSE2_QR_2X

    pshufd  xmm1, xmm1, 0x93
    pshufd  xmm5, xmm5, 0x93
    pshufd  xmm2, xmm2, 0x4e
    pshufd  xmm6, xmm6, 0x4e
    pshufd  xmm3, xmm3, 0x39
    pshufd  xmm7, xmm7, 0x39

    dec     eax
    jnz     .Lcx_2x_round

    paddd   xmm0, xmm8
    paddd   xmm1, xmm9
    paddd   xmm2, xmm10
    paddd   xmm3, xmm11
    paddd   xmm4, xmm8
    paddd   xmm5, xmm9
    paddd   xmm6, xmm10
    paddd   xmm7, xmm15

    # Direct 128-byte XMM XOR (supports in == out and unaligned buffers)
    movdqu  xmm12, [rcx + 0]
    movdqu  xmm13, [rcx + 16]
    pxor    xmm0, xmm12
    pxor    xmm1, xmm13
    movdqu  [r8 + 0],  xmm0
    movdqu  [r8 + 16], xmm1

    movdqu  xmm12, [rcx + 32]
    movdqu  xmm13, [rcx + 48]
    pxor    xmm2, xmm12
    pxor    xmm3, xmm13
    movdqu  [r8 + 32], xmm2
    movdqu  [r8 + 48], xmm3

    movdqu  xmm12, [rcx + 64]
    movdqu  xmm13, [rcx + 80]
    pxor    xmm4, xmm12
    pxor    xmm5, xmm13
    movdqu  [r8 + 64], xmm4
    movdqu  [r8 + 80], xmm5

    movdqu  xmm12, [rcx + 96]
    movdqu  xmm13, [rcx + 112]
    pxor    xmm6, xmm12
    pxor    xmm7, xmm13
    movdqu  [r8 + 96],  xmm6
    movdqu  [r8 + 112], xmm7

    movdqa  xmm11, xmm15
    paddd   xmm11, xmm14            # ctr += 2
    add     rcx, 128
    add     r8, 128
    sub     r9, 128
    jmp     .Lcx_2x_blocks

.Lcx_1x_block:
    cmp     r9, 64
    jb      .Lcx_tail

    CHACHA_SSE2_CORE .Lcx_1x_round

    movdqu  xmm4, [rcx + 0]
    movdqu  xmm5, [rcx + 16]
    movdqu  xmm6, [rcx + 32]
    movdqu  xmm7, [rcx + 48]
    pxor    xmm0, xmm4
    pxor    xmm1, xmm5
    pxor    xmm2, xmm6
    pxor    xmm3, xmm7
    movdqu  [r8 + 0],  xmm0
    movdqu  [r8 + 16], xmm1
    movdqu  [r8 + 32], xmm2
    movdqu  [r8 + 48], xmm3

    paddd   xmm11, xmm14            # ctr += 1
    add     rcx, 64
    add     r8, 64
    sub     r9, 64

.Lcx_tail:
    test    r9, r9
    jz      .Lcx_scrub_regs

    CHACHA_SSE2_CORE .Lcx_tail_round

    movdqu  [rsp + 0],  xmm0
    movdqu  [rsp + 16], xmm1
    movdqu  [rsp + 32], xmm2
    movdqu  [rsp + 48], xmm3

    xor     r10, r10
.Lcx_byte_loop:
    mov     al, [rcx + r10]
    xor     al, [rsp + r10]
    mov     [r8 + r10], al
    inc     r10
    cmp     r10, r9
    jb      .Lcx_byte_loop

    # Scrub 64-byte tail keystream from stack
    mov     rdi, rsp
    mov     rsi, 64
    call    explicit_zeroize

.Lcx_scrub_regs:
    pxor    xmm0, xmm0
    pxor    xmm1, xmm1
    pxor    xmm2, xmm2
    pxor    xmm3, xmm3
    pxor    xmm4, xmm4
    pxor    xmm5, xmm5
    pxor    xmm6, xmm6
    pxor    xmm7, xmm7
    pxor    xmm8, xmm8
    pxor    xmm9, xmm9
    pxor    xmm10, xmm10
    pxor    xmm11, xmm11
    pxor    xmm12, xmm12
    pxor    xmm13, xmm13
    pxor    xmm14, xmm14
    pxor    xmm15, xmm15
    xor     eax, eax
    add     rsp, 72
.Lcx_ret_empty:
    ret

.section .rodata
.balign 16
.Lcc_sigma:
    .long 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
.Lcc_inc1:
    .long 1, 0, 0, 0

.section .note.GNU-stack,"",@progbits
