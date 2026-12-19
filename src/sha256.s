.intel_syntax noprefix
.section .text

.global sha256_init
.global sha256_update
.global sha256_final
.global sha256_oneshot

# SHA-256 Context Layout (112 bytes):
#   [ctx + 0..31]   uint32_t H[8]
#   [ctx + 32..39]  uint64_t total_bytes
#   [ctx + 40..43]  uint32_t buf_len
#   [ctx + 48..111] uint8_t  buf[64]

# -----------------------------------------------------------------------------
# sha256_init(rdi=ctx)
# -----------------------------------------------------------------------------
sha256_init:
    mov dword ptr [rdi + 0],  0x6a09e667
    mov dword ptr [rdi + 4],  0xbb67ae85
    mov dword ptr [rdi + 8],  0x3c6ef372
    mov dword ptr [rdi + 12], 0xa54ff53a
    mov dword ptr [rdi + 16], 0x510e527f
    mov dword ptr [rdi + 20], 0x9b05688c
    mov dword ptr [rdi + 24], 0x1f83d9ab
    mov dword ptr [rdi + 28], 0x5be0cd19
    mov qword ptr [rdi + 32], 0
    mov qword ptr [rdi + 40], 0
    ret

# -----------------------------------------------------------------------------
# sha256_compress(rdi=ctx, rsi=block64)
# Pure FIPS 180-4 64-round compression function; scrubs W[64] before return.
# -----------------------------------------------------------------------------
sha256_compress:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 280            # 256 bytes W[64] at [rsp] + 16 bytes locals + 8 align

    mov [rsp + 256], rdi    # save ctx ptr

    # Load W[0..15] big-endian -> little-endian
    xor ecx, ecx
.Lsc_load:
    mov eax, [rsi + rcx*4]
    bswap eax
    mov [rsp + rcx*4], eax
    inc ecx
    cmp ecx, 16
    jb .Lsc_load

    # Message schedule expansion W[16..63]
.Lsc_exp:
    # s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >> 3)
    mov eax, [rsp + rcx*4 - 60]
    mov edx, eax
    mov r8d, eax
    ror eax, 7
    ror edx, 18
    shr r8d, 3
    xor eax, edx
    xor eax, r8d

    # s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >> 10)
    mov r9d, [rsp + rcx*4 - 8]
    mov r10d, r9d
    mov r11d, r9d
    ror r9d, 17
    ror r10d, 19
    shr r11d, 10
    xor r9d, r10d
    xor r9d, r11d

    add eax, [rsp + rcx*4 - 64]    # + w[i-16]
    add eax, [rsp + rcx*4 - 28]    # + w[i-7]
    add eax, r9d                   # + s1
    mov [rsp + rcx*4], eax
    inc ecx
    cmp ecx, 64
    jb .Lsc_exp

    # Load working state a..h into registers:
    # r8d=a, r9d=b, r10d=c, r11d=d, r12d=e, r13d=f, r14d=g, r15d=h
    mov r8d,  [rdi + 0]
    mov r9d,  [rdi + 4]
    mov r10d, [rdi + 8]
    mov r11d, [rdi + 12]
    mov r12d, [rdi + 16]
    mov r13d, [rdi + 20]
    mov r14d, [rdi + 24]
    mov r15d, [rdi + 28]

    lea rbx, [rip + sha256_K]
    xor ecx, ecx

.Lsc_round:
    # S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25)
    mov eax, r12d
    mov edx, r12d
    mov ebp, r12d
    ror eax, 6
    ror edx, 11
    ror ebp, 25
    xor eax, edx
    xor eax, ebp

    # ch = (e & f) ^ ((~e) & g)
    mov edx, r12d
    and edx, r13d
    mov ebp, r12d
    not ebp
    and ebp, r14d
    xor edx, ebp

    # temp1 = h + S1 + ch + K[i] + W[i]
    add eax, r15d
    add eax, edx
    add eax, [rbx + rcx*4]
    add eax, [rsp + rcx*4]
    mov esi, eax            # esi = temp1

    # S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22)
    mov eax, r8d
    mov edx, r8d
    mov ebp, r8d
    ror eax, 2
    ror edx, 13
    ror ebp, 22
    xor eax, edx
    xor eax, ebp

    # maj = (a & b) ^ (a & c) ^ (b & c)
    mov edx, r8d
    and edx, r9d
    mov ebp, r8d
    and ebp, r10d
    xor edx, ebp
    mov ebp, r9d
    and ebp, r10d
    xor edx, ebp

    # temp2 = S0 + maj
    add eax, edx            # eax = temp2

    # Rotate state registers:
    # h = g; g = f; f = e; e = d + temp1; d = c; c = b; b = a; a = temp1 + temp2
    mov r15d, r14d
    mov r14d, r13d
    mov r13d, r12d
    mov r12d, r11d
    add r12d, esi
    mov r11d, r10d
    mov r10d, r9d
    mov r9d,  r8d
    add eax, esi
    mov r8d, eax

    inc ecx
    cmp ecx, 64
    jb .Lsc_round

    # Accumulate back into ctx->H[0..7]
    mov rdi, [rsp + 256]
    add [rdi + 0],  r8d
    add [rdi + 4],  r9d
    add [rdi + 8],  r10d
    add [rdi + 12], r11d
    add [rdi + 16], r12d
    add [rdi + 20], r13d
    add [rdi + 24], r14d
    add [rdi + 28], r15d

    # Scrub W[64] schedule from stack
    mov rdi, rsp
    mov rsi, 256
    call explicit_zeroize

    add rsp, 280
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# -----------------------------------------------------------------------------
# sha256_update(rdi=ctx, rsi=data, rdx=len)
# -----------------------------------------------------------------------------
sha256_update:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 8
    mov rbx, rdi            # ctx
    mov r12, rsi            # data
    mov r13, rdx            # remaining

    test r13, r13
    jz .Lsu_done

    add [rbx + 32], r13     # total_bytes += len

    # If partial buffer already has bytes, top it up to 64
    mov eax, [rbx + 40]     # buf_len
    test eax, eax
    jz .Lsu_blocks

    mov r14d, 64
    sub r14d, eax           # space = 64 - buf_len
    cmp r13, r14
    jb .Lsu_copy_tail_partial

    # Copy `space` bytes into ctx->buf[buf_len..] and compress
    lea rdi, [rbx + 48 + rax]
    mov rsi, r12
    mov rcx, r14
    rep movsb
    add r12, r14
    sub r13, r14
    mov dword ptr [rbx + 40], 0

    mov rdi, rbx
    lea rsi, [rbx + 48]
    call sha256_compress

.Lsu_blocks:
    cmp r13, 64
    jb .Lsu_tail
    mov rdi, rbx
    mov rsi, r12
    call sha256_compress
    add r12, 64
    sub r13, 64
    jmp .Lsu_blocks

.Lsu_tail:
    test r13, r13
    jz .Lsu_done
    lea rdi, [rbx + 48]
    mov rsi, r12
    mov rcx, r13
    rep movsb
    mov [rbx + 40], r13d
    jmp .Lsu_done

.Lsu_copy_tail_partial:
    lea rdi, [rbx + 48 + rax]
    mov rsi, r12
    mov rcx, r13
    rep movsb
    add eax, r13d
    mov [rbx + 40], eax

.Lsu_done:
    add rsp, 8
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# sha256_final(rdi=ctx, rsi=out32)
# -----------------------------------------------------------------------------
sha256_final:
    push rbx
    push r12
    sub rsp, 8
    mov rbx, rdi            # ctx
    mov r12, rsi            # out32

    mov eax, [rbx + 40]     # buf_len (0..63)
    mov byte ptr [rbx + 48 + rax], 0x80
    inc eax

    cmp eax, 56
    jbe .Lsf_pad_zeros

    # Zero remaining bytes up to 64 and compress overflow block
    lea rdi, [rbx + 48 + rax]
    mov ecx, 64
    sub ecx, eax
    xor eax, eax
    rep stosb
    mov rdi, rbx
    lea rsi, [rbx + 48]
    call sha256_compress
    xor eax, eax            # buf_len now 0

.Lsf_pad_zeros:
    lea rdi, [rbx + 48 + rax]
    mov ecx, 56
    sub ecx, eax
    xor eax, eax
    rep stosb

    # Append big-endian 64-bit bit count (total_bytes * 8)
    mov rax, [rbx + 32]
    shl rax, 3
    bswap rax
    mov [rbx + 48 + 56], rax

    mov rdi, rbx
    lea rsi, [rbx + 48]
    call sha256_compress

    # Write 8 big-endian words to out32
    xor ecx, ecx
.Lsf_out:
    mov eax, [rbx + rcx*4]
    bswap eax
    mov [r12 + rcx*4], eax
    inc ecx
    cmp ecx, 8
    jb .Lsf_out

    # Scrub SHA-256 context
    mov rdi, rbx
    mov rsi, 112
    call explicit_zeroize

    add rsp, 8
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# sha256_oneshot(rdi=data, rsi=len, rdx=out32)
# -----------------------------------------------------------------------------
sha256_oneshot:
    push rbx
    push r12
    push r13
    sub rsp, 128            # 112B ctx + 16B alignment
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx

    mov rdi, rsp
    call sha256_init

    mov rdi, rsp
    mov rsi, rbx
    mov rdx, r12
    call sha256_update

    mov rdi, rsp
    mov rsi, r13
    call sha256_final

    add rsp, 128
    pop r13
    pop r12
    pop rbx
    ret

.section .rodata
.balign 64
sha256_K:
    .long 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5
    .long 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    .long 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3
    .long 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
    .long 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc
    .long 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
    .long 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7
    .long 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
    .long 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13
    .long 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
    .long 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3
    .long 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
    .long 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5
    .long 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
    .long 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208
    .long 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2

.section .note.GNU-stack,"",@progbits
