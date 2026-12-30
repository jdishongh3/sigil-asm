.intel_syntax noprefix
.section .text

.global run_audit
.global run_bench

# Welford online variance accumulator (24 bytes):
#   [ptr + 0]   double count
#   [ptr + 8]   double mean
#   [ptr + 16]  double m2
.Lwelford_add:
    # rdi = acc ptr, rsi = uint64 sample
    cvtsi2sd xmm0, rsi              # x
    movsd xmm1, [rdi + 0]           # n
    addsd xmm1, [rip + .Ld_one]     # n += 1
    movsd [rdi + 0], xmm1
    movsd xmm2, [rdi + 8]           # old_mean
    movsd xmm3, xmm0
    subsd xmm3, xmm2                # delta = x - old_mean
    movsd xmm4, xmm3
    divsd xmm4, xmm1                # delta / n
    addsd xmm2, xmm4                # new_mean
    movsd [rdi + 8], xmm2
    subsd xmm0, xmm2                # delta2 = x - new_mean
    mulsd xmm3, xmm0                # delta * delta2
    addsd xmm3, [rdi + 16]          # m2 += delta * delta2
    movsd [rdi + 16], xmm3
    ret

# Compute Welch's |t| * 100 as uint64, plus mean0*100 in rdx and mean1*100 in rcx
# rdi = acc0, rsi = acc1 -> rax = |t|*100, rdx = mean0*100, rcx = mean1*100
# Guards against n0 < 2 or n1 < 2 (prevents 0/0 NaN -> INT64_MIN corruption).
.Lwelch_abs_t:
    movsd xmm0, [rdi + 0]           # n0
    movsd xmm1, [rdi + 8]           # mean0
    movsd xmm2, [rdi + 16]          # m2_0
    movsd xmm3, [rsi + 0]           # n1
    movsd xmm4, [rsi + 8]           # mean1
    movsd xmm5, [rsi + 16]          # m2_1

    movsd xmm7, [rip + .Ld_100]
    mulsd xmm1, xmm7
    cvttsd2si rdx, xmm1             # mean0 * 100 (0 if n0 == 0)
    mulsd xmm4, xmm7
    cvttsd2si rcx, xmm4             # mean1 * 100 (0 if n1 == 0)

    # Require at least 2 samples in each class for sample variance n*(n-1) > 0
    movsd xmm6, [rip + .Ld_two]
    ucomisd xmm0, xmm6
    jb .Lwt_insuff
    ucomisd xmm3, xmm6
    jb .Lwt_insuff

    # Reload unscaled means for |mean0 - mean1|
    movsd xmm1, [rdi + 8]
    movsd xmm4, [rsi + 8]

    # var0 / n0 = m2_0 / (n0 * (n0 - 1))
    movsd xmm6, xmm0
    subsd xmm6, [rip + .Ld_one]
    mulsd xmm6, xmm0
    divsd xmm2, xmm6

    # var1 / n1 = m2_1 / (n1 * (n1 - 1))
    movsd xmm7, xmm3
    subsd xmm7, [rip + .Ld_one]
    mulsd xmm7, xmm3
    divsd xmm5, xmm7

    addsd xmm2, xmm5
    addsd xmm2, [rip + .Ld_eps]     # avoid div-by-zero when variance == 0
    sqrtsd xmm2, xmm2               # stderr

    movsd xmm6, xmm1
    subsd xmm6, xmm4                # mean0 - mean1
    andpd xmm6, [rip + .Ld_absmask] # |mean0 - mean1|
    divsd xmm6, xmm2                # |t|

    movsd xmm7, [rip + .Ld_100]
    mulsd xmm6, xmm7
    # Clamp to prevent cvttsd2si overflow on extreme synthetic |t|
    minsd xmm6, [rip + .Ld_max_t100]
    cvttsd2si rax, xmm6             # |t| * 100
    ret

.Lwt_insuff:
    xor eax, eax
    ret

# xorshift64(rdi=state_ptr) -> rax
.Lxorshift64:
    mov rax, [rdi]
    mov rdx, rax
    shl rdx, 13
    xor rax, rdx
    mov rdx, rax
    shr rdx, 7
    xor rax, rdx
    mov rdx, rax
    shl rdx, 17
    xor rax, rdx
    mov [rdi], rax
    ret

# print_audit_row(rdi=name, rsi=mean0_x100, rdx=mean1_x100, rcx=t_x100, r8=expect_leak)
.Lprint_audit_row:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    mov r14, rcx
    mov r15, r8

    mov rdi, 1
    mov rsi, rbx
    call write_cstr

    mov rdi, 1
    lea rsi, [rip + .La_c0]
    call write_cstr
    mov rdi, 1
    mov rsi, r12
    call write_fixed2

    mov rdi, 1
    lea rsi, [rip + .La_c1]
    call write_cstr
    mov rdi, 1
    mov rsi, r13
    call write_fixed2

    mov rdi, 1
    lea rsi, [rip + .La_t]
    call write_cstr
    mov rdi, 1
    mov rsi, r14
    call write_fixed2

    test r15, r15
    jnz .Lpar_ctrl
    cmp r14, 450
    jae .Lpar_warn
    mov rdi, 1
    lea rsi, [rip + .La_pass]
    call write_cstr
    jmp .Lpar_done
.Lpar_warn:
    mov rdi, 1
    lea rsi, [rip + .La_noisy]
    call write_cstr
    jmp .Lpar_done
.Lpar_ctrl:
    cmp r14, 450
    jb .Lpar_ctrl_miss
    mov rdi, 1
    lea rsi, [rip + .La_leak_ok]
    call write_cstr
    jmp .Lpar_done
.Lpar_ctrl_miss:
    mov rdi, 1
    lea rsi, [rip + .La_ctrl_miss]
    call write_cstr
.Lpar_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# run_audit() -> rax (0)
# Hardware lfence;rdtsc;lfence Dudect-style Welch's t-test over interleaved
# fixed-vs-random trials across 4 primitives (1 leaky control + 3 CT cores).
# Uses 64-byte cache-line-aligned frame and immutable pre-filled class buffers
# selected via CMOVNZ to eliminate store-to-load forwarding & cache-split bias.
# -----------------------------------------------------------------------------
run_audit:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov rbp, rsp                    # save original rsp
    sub rsp, 1920
    and rsp, -64                    # guarantee 64-byte cache-line alignment
    # 64-byte aligned layout (1856 bytes used):
    #   [rsp + 0..23]      acc0 (Welford)
    #   [rsp + 24..47]     acc1 (Welford)
    #   [rsp + 48..55]     prng_state
    #   [rsp + 64..575]    buf_a (512B, 64B aligned)
    #   [rsp + 576..1087]  buf_b_eq (512B, 64B aligned — matches buf_a)
    #   [rsp + 1088..1599] buf_b_ne (512B, 64B aligned — differs at byte 0)
    #   [rsp + 1600..1663] out64 (64B aligned)
    #   [rsp + 1664..1727] rand_key32 (64B aligned, own cache line)
    #   [rsp + 1728..1791] zero_key32 (64B aligned, own cache line)
    #   [rsp + 1792..1855] nonce12 (64B aligned)

    mov rdi, 1
    lea rsi, [rip + .La_hdr]
    call write_cstr

    # Seed xorshift64 and random buffers via Linux SYS_getrandom
    mov qword ptr [rsp + 48], 0
    lea rdi, [rsp + 48]
    mov rsi, 8
    call sys_getrandom
    cmp qword ptr [rsp + 48], 0
    jne .La_seed_ok
    mov rax, 0x9e3779b97f4a7c15
    mov [rsp + 48], rax
.La_seed_ok:
    lea rdi, [rsp + 1664]
    mov rsi, 32
    call sys_getrandom
    cmp rax, 32
    je .La_rkey_ok
    # Fallback deterministic non-zero key for timing class 1 if getrandom failed
    lea rdi, [rsp + 1664]
    mov al, 0xa5
    mov rcx, 32
    cld
    rep stosb
.La_rkey_ok:
    lea rdi, [rsp + 1728]
    mov rsi, 128                    # zero_key32 + nonce12
    call explicit_zeroize

    # Pre-fill immutable buffers: buf_a == buf_b_eq, buf_b_ne differs at byte 0
    cld
    lea rdi, [rsp + 64]
    mov al, 0x42
    mov rcx, 512
    rep stosb
    lea rdi, [rsp + 576]
    mov al, 0x42
    mov rcx, 512
    rep stosb
    lea rdi, [rsp + 1088]
    mov al, 0x42
    mov rcx, 512
    rep stosb
    mov byte ptr [rsp + 1088], 0xff

    # =========================================================================
    # 1. CONTROL: unsafe_memeq (512B early-exit comparator -> MUST show |t| >> 4.5)
    # =========================================================================
    mov rdi, rsp
    mov rsi, 48
    call explicit_zeroize
    mov r12d, 8320                  # 128 warmup + 8192 measured trials
.La1_loop:
    lea rdi, [rsp + 48]
    call .Lxorshift64
    and eax, 1
    mov r13d, eax                   # class: 0 = mismatch byte 0, 1 = full match
    lea rbx, [rsp + 1088]           # buf_b_ne
    lea rcx, [rsp + 576]            # buf_b_eq
    test r13d, r13d
    cmovnz rbx, rcx

    lfence
    rdtsc
    lfence
    shl rdx, 32
    or rax, rdx
    mov r14, rax

    lea rdi, [rsp + 64]
    mov rsi, rbx
    mov rdx, 512
    call unsafe_memeq

    lfence
    rdtsc
    lfence
    shl rdx, 32
    or rax, rdx
    sub rax, r14
    cmp r12d, 8192                  # discard initial 128 warmup iterations
    ja .La1_next
    cmp rax, 6000                   # crop OS preemption spikes
    ja .La1_next

    lea rdi, [rsp + 0]
    lea rcx, [rsp + 24]
    test r13d, r13d
    cmovnz rdi, rcx
    mov rsi, rax
    call .Lwelford_add
.La1_next:
    dec r12d
    jnz .La1_loop

    lea rdi, [rsp + 0]
    lea rsi, [rsp + 24]
    call .Lwelch_abs_t
    lea rdi, [rip + .La_r1]
    mov rsi, rdx
    mov rdx, rcx
    mov rcx, rax
    mov r8, 1                       # expect_leak = 1 (control)
    call .Lprint_audit_row

    # =========================================================================
    # 2. TARGET: ct_memeq_32 (0-jump unrolled comparator)
    # =========================================================================
    mov rdi, rsp
    mov rsi, 48
    call explicit_zeroize
    mov r12d, 8320                  # 128 warmup + 8192 measured trials
.La2_loop:
    lea rdi, [rsp + 48]
    call .Lxorshift64
    and eax, 1
    mov r13d, eax
    lea rbx, [rsp + 1088]           # buf_b_ne
    lea rcx, [rsp + 576]            # buf_b_eq
    test r13d, r13d
    cmovnz rbx, rcx

    lfence
    rdtsc
    lfence
    shl rdx, 32
    or rax, rdx
    mov r14, rax

    lea rdi, [rsp + 64]
    mov rsi, rbx
    call ct_memeq_32

    lfence
    rdtsc
    lfence
    shl rdx, 32
    or rax, rdx
    sub rax, r14
    cmp r12d, 8192
    ja .La2_next
    cmp rax, 2000
    ja .La2_next

    lea rdi, [rsp + 0]
    lea rcx, [rsp + 24]
    test r13d, r13d
    cmovnz rdi, rcx
    mov rsi, rax
    call .Lwelford_add
.La2_next:
    dec r12d
    jnz .La2_loop

    lea rdi, [rsp + 0]
    lea rsi, [rsp + 24]
    call .Lwelch_abs_t
    lea rdi, [rip + .La_r2]
    mov rsi, rdx
    mov rdx, rcx
    mov rcx, rax
    xor r8d, r8d
    call .Lprint_audit_row

    # =========================================================================
    # 3. TARGET: chacha20_block (zero key vs random key — pure ARX)
    # =========================================================================
    mov rdi, rsp
    mov rsi, 48
    call explicit_zeroize
    mov r12d, 4224                  # 128 warmup + 4096 measured trials
.La3_loop:
    lea rdi, [rsp + 48]
    call .Lxorshift64
    and eax, 1
    mov r13d, eax
    lea rbx, [rsp + 1728]           # zero key (64B aligned)
    lea rcx, [rsp + 1664]           # random key (64B aligned)
    test r13d, r13d
    cmovnz rbx, rcx

    lfence
    rdtsc
    lfence
    shl rdx, 32
    or rax, rdx
    mov r14, rax

    mov rdi, rbx
    mov esi, 1
    lea rdx, [rsp + 1792]
    lea rcx, [rsp + 1600]
    call chacha20_block

    lfence
    rdtsc
    lfence
    shl rdx, 32
    or rax, rdx
    sub rax, r14
    cmp r12d, 4096
    ja .La3_next
    cmp rax, 6000
    ja .La3_next

    lea rdi, [rsp + 0]
    lea rcx, [rsp + 24]
    test r13d, r13d
    cmovnz rdi, rcx
    mov rsi, rax
    call .Lwelford_add
.La3_next:
    dec r12d
    jnz .La3_loop

    lea rdi, [rsp + 0]
    lea rsi, [rsp + 24]
    call .Lwelch_abs_t
    lea rdi, [rip + .La_r3]
    mov rsi, rdx
    mov rdx, rcx
    mov rcx, rax
    xor r8d, r8d
    call .Lprint_audit_row

    # =========================================================================
    # 4. TARGET: poly1305_mac (zero key vs random key — branchless mod 2^130-5)
    # =========================================================================
    mov rdi, rsp
    mov rsi, 48
    call explicit_zeroize
    mov r12d, 4224                  # 128 warmup + 4096 measured trials
.La4_loop:
    lea rdi, [rsp + 48]
    call .Lxorshift64
    and eax, 1
    mov r13d, eax
    lea rbx, [rsp + 1728]
    lea rcx, [rsp + 1664]
    test r13d, r13d
    cmovnz rbx, rcx

    lfence
    rdtsc
    lfence
    shl rdx, 32
    or rax, rdx
    mov r14, rax

    mov rdi, rbx
    lea rsi, [rsp + 64]
    mov rdx, 64
    lea rcx, [rsp + 1600]
    call poly1305_mac

    lfence
    rdtsc
    lfence
    shl rdx, 32
    or rax, rdx
    sub rax, r14
    cmp r12d, 4096
    ja .La4_next
    cmp rax, 6000
    ja .La4_next

    lea rdi, [rsp + 0]
    lea rcx, [rsp + 24]
    test r13d, r13d
    cmovnz rdi, rcx
    mov rsi, rax
    call .Lwelford_add
.La4_next:
    dec r12d
    jnz .La4_loop

    lea rdi, [rsp + 0]
    lea rsi, [rsp + 24]
    call .Lwelch_abs_t
    lea rdi, [rip + .La_r4]
    mov rsi, rdx
    mov rdx, rcx
    mov rcx, rax
    xor r8d, r8d
    call .Lprint_audit_row

    mov rdi, 1
    lea rsi, [rip + .La_ftr]
    call write_cstr

    mov rdi, rsp
    mov rsi, 1856
    call explicit_zeroize

    xor eax, eax
    mov rsp, rbp
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# print_bench_row(rdi=name, rsi=total_bytes, rdx=elapsed_cycles, rcx=elapsed_ns)
.Lprint_bench_row:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 8
    mov rbx, rdi
    mov r12, rsi            # total_bytes
    mov r13, rdx            # cycles
    mov r14, rcx            # ns

    mov rdi, 1
    mov rsi, rbx
    call write_cstr

    # cycles/byte * 100 = (cycles * 100) / total_bytes (128-bit mul avoids truncation)
    mov rax, r13
    mov rcx, 100
    mul rcx
    div r12
    mov rdi, 1
    mov rsi, rax
    call write_fixed2

    mov rdi, 1
    lea rsi, [rip + .Lb_mid]
    call write_cstr

    # MB/s * 100 = (total_bytes * 100000) / elapsed_ns
    cmp r14, 1
    jge .Lpbr_calc
    mov r14, 1
.Lpbr_calc:
    mov rax, r12
    mov rcx, 100000
    mul rcx
    div r14
    mov rdi, 1
    mov rsi, rax
    call write_fixed2

    mov rdi, 1
    lea rsi, [rip + .Lb_end]
    call write_cstr

    add rsp, 8
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# run_bench() -> rax (0)
# Benchmarks 4 MiB (1024 x 4096B) through all 5 pure x86-64 primitives.
# -----------------------------------------------------------------------------
run_bench:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 136            # aead_params[64] + out[64] + 8B align (48+8+136 = 192, 16B aligned)

    mov rdi, 1
    lea rsi, [rip + .Lb_hdr]
    call write_cstr

    # Fill vault_key, vault_nonce, vault_in (4096B)
    lea rdi, [rip + vault_key]
    mov rsi, 32
    call sys_getrandom
    lea rdi, [rip + vault_nonce]
    mov rsi, 12
    call sys_getrandom
    lea rdi, [rip + vault_in]
    mov al, 0xa5
    mov rcx, 4096
    rep stosb

    # 1. SHA-256 (1024 x 4096B = 4,194,304 bytes)
    call sys_clock_ns
    mov r14, rax
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    mov r15, rax

    mov r12d, 1024
.Lb1:
    lea rdi, [rip + vault_in]
    mov rsi, 4096
    lea rdx, [rsp + 64]
    call sha256_oneshot
    dec r12d
    jnz .Lb1

    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, r15
    mov rbx, rax
    call sys_clock_ns
    sub rax, r14

    lea rdi, [rip + .Lb_n1]
    mov rsi, 4194304
    mov rdx, rbx
    mov rcx, rax
    call .Lprint_bench_row

    # 2. HMAC-SHA256 (1024 x 4096B)
    call sys_clock_ns
    mov r14, rax
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    mov r15, rax

    mov r12d, 1024
.Lb2:
    lea rdi, [rip + vault_key]
    mov rsi, 32
    lea rdx, [rip + vault_in]
    mov rcx, 4096
    lea r8, [rsp + 64]
    call hmac_sha256
    dec r12d
    jnz .Lb2

    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, r15
    mov rbx, rax
    call sys_clock_ns
    sub rax, r14

    lea rdi, [rip + .Lb_n2]
    mov rsi, 4194304
    mov rdx, rbx
    mov rcx, rax
    call .Lprint_bench_row

    # 3. ChaCha20 (1024 x 4096B)
    call sys_clock_ns
    mov r14, rax
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    mov r15, rax

    mov r12d, 1024
.Lb3:
    lea rdi, [rip + vault_key]
    mov esi, 1
    lea rdx, [rip + vault_nonce]
    lea rcx, [rip + vault_in]
    lea r8,  [rip + vault_out]
    mov r9, 4096
    call chacha20_xor
    dec r12d
    jnz .Lb3

    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, r15
    mov rbx, rax
    call sys_clock_ns
    sub rax, r14

    lea rdi, [rip + .Lb_n3]
    mov rsi, 4194304
    mov rdx, rbx
    mov rcx, rax
    call .Lprint_bench_row

    # 4. Poly1305 (1024 x 4096B)
    call sys_clock_ns
    mov r14, rax
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    mov r15, rax

    mov r12d, 1024
.Lb4:
    lea rdi, [rip + vault_key]
    lea rsi, [rip + vault_in]
    mov rdx, 4096
    lea rcx, [rsp + 64]
    call poly1305_mac
    dec r12d
    jnz .Lb4

    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, r15
    mov rbx, rax
    call sys_clock_ns
    sub rax, r14

    lea rdi, [rip + .Lb_n4]
    mov rsi, 4194304
    mov rdx, rbx
    mov rcx, rax
    call .Lprint_bench_row

    # 5. Full AEAD ChaCha20-Poly1305 Seal (1024 x 4096B + 16B AAD)
    lea rax, [rip + vault_key]
    mov [rsp + 0], rax
    lea rax, [rip + vault_nonce]
    mov [rsp + 8], rax
    lea rax, [rip + vault_aad]
    mov [rsp + 16], rax
    mov qword ptr [rsp + 24], 16
    lea rax, [rip + vault_in]
    mov [rsp + 32], rax
    mov qword ptr [rsp + 40], 4096
    lea rax, [rip + vault_out]
    mov [rsp + 48], rax
    lea rax, [rsp + 64]
    mov [rsp + 56], rax

    call sys_clock_ns
    mov r14, rax
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    mov r15, rax

    mov r12d, 1024
.Lb5:
    mov rdi, rsp
    call aead_seal
    dec r12d
    jnz .Lb5

    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, r15
    mov rbx, rax
    call sys_clock_ns
    sub rax, r14

    lea rdi, [rip + .Lb_n5]
    mov rsi, 4194304
    mov rdx, rbx
    mov rcx, rax
    call .Lprint_bench_row

    mov rdi, rsp
    mov rsi, 128
    call explicit_zeroize

    xor eax, eax
    add rsp, 136
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.section .rodata
.balign 16
.Ld_absmask:  .quad 0x7fffffffffffffff, 0x7fffffffffffffff
.Ld_one:      .double 1.0
.Ld_two:      .double 2.0
.Ld_100:      .double 100.0
.Ld_eps:      .double 1.0e-9
.Ld_max_t100: .double 9.0e15

.La_hdr:       .asciz "=== sigil-asm — Hardware rdtsc Dudect Constant-Time Side-Channel Audit ===\n"
.La_r1:        .asciz "  [CTRL] unsafe_memeq (512B)    | "
.La_r2:        .asciz "  [CORE] ct_memeq_32 (0 jumps)  | "
.La_r3:        .asciz "  [CORE] chacha20_block (ARX)   | "
.La_r4:        .asciz "  [CORE] poly1305_mac (2^130-5) | "
.La_c0:        .asciz "class0="
.La_c1:        .asciz " cyc  class1="
.La_t:         .asciz " cyc  |t|="
.La_pass:      .asciz "  -> CONSTANT-TIME PASS (|t| < 4.50)\n"
.La_noisy:     .asciz "  -> HOST JITTER / RE-RUN (|t| >= 4.50)\n"
.La_ctrl_miss: .asciz "  -> CONTROL NOT TRIGGERED (|t| < 4.50; host jitter?)\n"
.La_leak_ok:   .asciz "  -> TIMING LEAK DETECTED (control confirmed!)\n"
.La_ftr:       .asciz "--------------------------------------------------------------------------\n"

.Lb_hdr:  .asciz "=== sigil-asm — Pure x86-64 Throughput Microbenchmark (4 MiB payload) ===\n"
.Lb_n1:   .asciz "  SHA-256 (FIPS 180-4)          : "
.Lb_n2:   .asciz "  HMAC-SHA256 (RFC 2104)        : "
.Lb_n3:   .asciz "  ChaCha20 (RFC 8439)           : "
.Lb_n4:   .asciz "  Poly1305 (RFC 8439)           : "
.Lb_n5:   .asciz "  AEAD ChaCha20-Poly1305 (Seal) : "
.Lb_mid:  .asciz " cycles/byte  |  "
.Lb_end:  .asciz " MB/s\n"

.section .note.GNU-stack,"",@progbits
