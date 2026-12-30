.intel_syntax noprefix
.section .text

.global sys_write_all
.global sys_read_all
.global sys_read_bounded
.global sys_exit
.global sys_clock_ns
.global sys_getrandom
.global str_len
.global str_eq
.global write_cstr
.global write_u64
.global write_fixed2
.global write_hex
.global hex_nibble
.global hex_decode_len
.global hex_decode_cstr
.global parse_u64

# -----------------------------------------------------------------------------
# sys_write_all(rdi=fd, rsi=buf, rdx=len) -> rax (bytes written or negative err)
# -----------------------------------------------------------------------------
sys_write_all:
    push rbx
    push r12
    push r13
    mov rbx, rdi            # fd
    mov r12, rsi            # ptr
    mov r13, rdx            # remaining
.Lwa_loop:
    test r13, r13
    jz .Lwa_done
    mov rax, 1              # SYS_write
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    syscall
    cmp rax, -4             # EINTR
    je .Lwa_loop
    test rax, rax
    js .Lwa_err             # negative errno
    jz .Lwa_zero_err        # 0-byte write with remaining data -> -EIO
    add r12, rax
    sub r13, rax
    jmp .Lwa_loop
.Lwa_done:
    xor eax, eax
    pop r13
    pop r12
    pop rbx
    ret
.Lwa_zero_err:
    mov rax, -5             # -EIO
.Lwa_err:
    pop r13
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# sys_read_all(rdi=fd, rsi=buf, rdx=maxlen) -> rax (bytes read >=0, or <0 errno)
# Retries on -EINTR; propagates real kernel read errors (< 0) fail-closed.
# -----------------------------------------------------------------------------
sys_read_all:
    push rbx
    push r12
    push r13
    push r14
    mov rbx, rdi            # fd
    mov r12, rsi            # ptr
    mov r13, rdx            # remaining
    xor r14, r14            # total read
.Lra_loop:
    test r13, r13
    jz .Lra_done
    xor eax, eax            # SYS_read = 0
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    syscall
    cmp rax, -4             # EINTR
    je .Lra_loop
    test rax, rax
    js .Lra_err             # propagate negative errno fail-closed
    jz .Lra_done            # EOF
    add r12, rax
    sub r13, rax
    add r14, rax
    jmp .Lra_loop
.Lra_done:
    mov rax, r14
.Lra_err:
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# sys_read_bounded(rdi=fd, rsi=buf, rdx=maxlen) -> rax
# Reads up to maxlen bytes, then probes 1 extra byte if maxlen reached.
# Returns: >=0 exact bytes read on EOF, -75 (-EOVERFLOW) if input > maxlen,
# or negative kernel errno on read error. Never silently truncates.
# -----------------------------------------------------------------------------
sys_read_bounded:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 8              # [rsp] = 1-byte overflow probe + 16B align
    mov rbx, rdi            # fd
    mov r12, rsi            # ptr
    mov r13, rdx            # remaining
    xor r14, r14            # total read
.Lrb_loop:
    test r13, r13
    jz .Lrb_probe
    xor eax, eax            # SYS_read = 0
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    syscall
    cmp rax, -4             # EINTR
    je .Lrb_loop
    test rax, rax
    js .Lrb_out             # propagate negative errno
    jz .Lrb_eof
    add r12, rax
    sub r13, rax
    add r14, rax
    jmp .Lrb_loop
.Lrb_probe:
    xor eax, eax            # SYS_read = 0
    mov rdi, rbx
    mov rsi, rsp
    mov rdx, 1
    syscall
    cmp rax, -4             # EINTR
    je .Lrb_probe
    test rax, rax
    js .Lrb_out             # propagate negative errno
    jz .Lrb_eof             # exact maxlen bytes followed by EOF
    mov byte ptr [rsp], 0   # scrub probe byte
    mov rax, -75            # -EOVERFLOW: input exceeds maxlen
    jmp .Lrb_out
.Lrb_eof:
    mov rax, r14
.Lrb_out:
    mov byte ptr [rsp], 0
    add rsp, 8
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# sys_exit(rdi=status) -> noreturn
# -----------------------------------------------------------------------------
sys_exit:
    mov rax, 231            # SYS_exit_group
    syscall
    ud2

# -----------------------------------------------------------------------------
# sys_clock_ns() -> rax (monotonic nanoseconds)
# -----------------------------------------------------------------------------
sys_clock_ns:
    sub rsp, 24             # struct timespec (16 bytes) + align
    mov rax, 228            # SYS_clock_gettime
    mov rdi, 1              # CLOCK_MONOTONIC
    mov rsi, rsp
    syscall
    mov rax, [rsp]          # tv_sec
    imul rax, rax, 1000000000
    add rax, [rsp + 8]      # tv_nsec
    add rsp, 24
    ret

# -----------------------------------------------------------------------------
# sys_getrandom(rdi=buf, rsi=len) -> rax (bytes filled == len, or <0 errno)
# Loops over -EINTR and short reads until all requested entropy bytes arrive.
# -----------------------------------------------------------------------------
sys_getrandom:
    push rbx
    push r12
    push r13
    mov rbx, rdi            # ptr
    mov r12, rsi            # remaining
    xor r13, r13            # total filled
.Lgr_loop:
    test r12, r12
    jz .Lgr_done
    mov rax, 318            # SYS_getrandom
    mov rdi, rbx
    mov rsi, r12
    xor edx, edx            # flags = 0
    syscall
    cmp rax, -4             # EINTR
    je .Lgr_loop
    test rax, rax
    js .Lgr_err
    jz .Lgr_eio
    add rbx, rax
    sub r12, rax
    add r13, rax
    jmp .Lgr_loop
.Lgr_done:
    mov rax, r13
    pop r13
    pop r12
    pop rbx
    ret
.Lgr_eio:
    mov rax, -5
.Lgr_err:
    pop r13
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# str_len(rdi=cstr) -> rax (returns 0 safely on NULL)
# -----------------------------------------------------------------------------
str_len:
    xor rax, rax
    test rdi, rdi
    jz .Lsl_done
.Lsl_loop:
    cmp byte ptr [rdi + rax], 0
    je .Lsl_done
    inc rax
    jmp .Lsl_loop
.Lsl_done:
    ret

# -----------------------------------------------------------------------------
# str_eq(rdi=a, rsi=b) -> rax (1 if equal, 0 otherwise; CLI argv parsing only)
# -----------------------------------------------------------------------------
str_eq:
    xor rcx, rcx
.Lse_loop:
    mov al, [rdi + rcx]
    mov dl, [rsi + rcx]
    cmp al, dl
    jne .Lse_no
    test al, al
    jz .Lse_yes
    inc rcx
    jmp .Lse_loop
.Lse_yes:
    mov eax, 1
    ret
.Lse_no:
    xor eax, eax
    ret

# -----------------------------------------------------------------------------
# write_cstr(rdi=fd, rsi=cstr) -> rax (0 on success, <0 on error)
# -----------------------------------------------------------------------------
write_cstr:
    push rbx
    push r12
    sub rsp, 8              # System V 16-byte stack alignment
    mov rbx, rdi
    mov r12, rsi
    mov rdi, rsi
    call str_len
    mov rdi, rbx
    mov rsi, r12
    mov rdx, rax
    call sys_write_all
    add rsp, 8
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# write_u64(rdi=fd, rsi=val)
# -----------------------------------------------------------------------------
write_u64:
    push rbx
    sub rsp, 32
    mov rbx, rdi            # fd
    mov rax, rsi            # val
    lea r8, [rsp + 31]
    mov r9, r8              # end ptr
    mov r10, 10
    test rax, rax
    jnz .Lwu_div
    dec r8
    mov byte ptr [r8], '0'
    jmp .Lwu_emit
.Lwu_div:
    xor edx, edx
    div r10
    add dl, '0'
    dec r8
    mov [r8], dl
    test rax, rax
    jnz .Lwu_div
.Lwu_emit:
    mov rdi, rbx
    mov rsi, r8
    mov rdx, r9
    sub rdx, r8
    call sys_write_all
    add rsp, 32
    pop rbx
    ret

# -----------------------------------------------------------------------------
# write_fixed2(rdi=fd, rsi=val_times_100) -> prints "INT.FF"
# -----------------------------------------------------------------------------
write_fixed2:
    push rbx
    push r12
    sub rsp, 8
    mov rbx, rdi
    mov rax, rsi
    xor edx, edx
    mov rcx, 100
    div rcx                 # rax = int part, rdx = frac (0..99)
    mov r12, rdx
    mov rdi, rbx
    mov rsi, rax
    call write_u64
    mov byte ptr [rsp], '.'
    mov rax, r12
    xor edx, edx
    mov rcx, 10
    div rcx                 # rax = tens, rdx = ones
    add al, '0'
    add dl, '0'
    mov [rsp + 1], al
    mov [rsp + 2], dl
    mov rdi, rbx
    mov rsi, rsp
    mov rdx, 3
    call sys_write_all
    add rsp, 8
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# write_hex(rdi=fd, rsi=buf, rdx=len) -> rax (0 on success, <0 on write error)
# Constant-time, table-free nibble-to-ASCII encoding (zero secret-indexed loads)
# with guaranteed stack-buffer zeroization via explicit_zeroize before return.
# -----------------------------------------------------------------------------
write_hex:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 136            # [0..127] hex chunk buf, [128] saved chunk len (16B aligned)
    mov rbx, rdi            # fd
    mov r12, rsi            # src
    mov r13, rdx            # remaining
    xor r14, r14            # status = 0
.Lwh_outer:
    test r13, r13
    jz .Lwh_done
    mov rcx, r13
    cmp rcx, 64
    jbe .Lwh_chunk
    mov rcx, 64
.Lwh_chunk:
    mov [rsp + 128], rcx
    xor r8, r8              # in idx
    xor r9, r9              # out idx
.Lwh_inner:
    movzx eax, byte ptr [r12 + r8]
    mov edx, eax
    shr eax, 4              # hi nibble (0..15)
    and edx, 0x0f           # lo nibble (0..15)

    # Constant-time nibble -> '0'..'9','a'..'f': n + '0' + (39 & ((9 - n) >> 31))
    mov r10d, 9
    sub r10d, eax
    sar r10d, 31
    and r10d, 39
    lea eax, [rax + r10 + '0']

    mov r10d, 9
    sub r10d, edx
    sar r10d, 31
    and r10d, 39
    lea edx, [rdx + r10 + '0']

    mov [rsp + r9], al
    mov [rsp + r9 + 1], dl
    inc r8
    add r9, 2
    cmp r8, rcx
    jb .Lwh_inner

    mov rdi, rbx
    mov rsi, rsp
    mov rdx, r9
    call sys_write_all
    test rax, rax
    js .Lwh_err

    mov rcx, [rsp + 128]
    add r12, rcx
    sub r13, rcx
    jmp .Lwh_outer
.Lwh_err:
    mov r14, rax
.Lwh_done:
    # Scrub 128-byte hex stack buffer (may contain HKDF derived key material)
    mov rdi, rsp
    mov rsi, 128
    call explicit_zeroize
    mov rax, r14
    add rsp, 136
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# hex_nibble(al) -> rax (0..15 if valid hex ASCII, -1 if invalid)
# 100% branchless constant-time decoder (ZERO conditional jumps, zero tables).
# Clobbers only rax, rcx, rdx, r11; preserves rdi, rsi, r8, r9, r10.
# -----------------------------------------------------------------------------
hex_nibble:
    movzx eax, al               # c in 0..255

    # Digit '0'..'9' (0x30..0x39)
    lea edx, [rax - 0x30]       # d0 = c - '0'
    mov ecx, 0x39
    sub ecx, eax                # d1 = '9' - c
    or ecx, edx                 # >= 0 iff '0' <= c <= '9'
    sar ecx, 31
    not ecx                     # m_dig = 0xffffffff if digit else 0
    and edx, ecx                # dig_val = d0 if digit else 0

    # Alpha 'A'..'F' / 'a'..'f' (0x61 <= (c | 0x20) <= 0x66)
    or eax, 0x20                # cl = c | 0x20
    lea r11d, [rax - 0x61]      # a0 = cl - 'a'
    neg eax
    add eax, 0x66               # a1 = 'f' - cl
    or eax, r11d                # >= 0 iff 'a' <= cl <= 'f'
    sar eax, 31
    not eax                     # m_alpha = 0xffffffff if A-F/a-f else 0
    add r11d, 10                # a0 + 10
    and r11d, eax               # alpha_val = a0 + 10 if hex letter else 0

    or edx, r11d                # decoded value (0..15 if valid, 0 if invalid)
    or ecx, eax                 # valid_mask (-1 if valid, 0 if invalid)
    not ecx                     # invalid_mask (0 if valid, -1 if invalid)
    or edx, ecx                 # 0..15 if valid, -1 (0xffffffff) if invalid
    movsxd rax, edx             # sign-extend to 64-bit (0..15 or -1)
    ret

# -----------------------------------------------------------------------------
# hex_decode_len(rdi=src, rsi=srclen, rdx=out, rcx=max_out) -> rax (bytes or -1)
# Strips trailing ASCII whitespace (' ', '\t', '\r', '\n').
# Constant-time nibble decoding; scrubs partial output on error.
# -----------------------------------------------------------------------------
hex_decode_len:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi            # src
    mov r13, rsi            # srclen
    mov r14, rdx            # out
    mov rbx, rcx            # max_out
    test r13, r13
    jz .Lhd_ready
    test r12, r12           # NULL src with srclen > 0 -> fail closed
    jz .Lhd_fail_nowipe
.Lhd_trim:
    test r13, r13
    jz .Lhd_ready
    mov al, [r12 + r13 - 1]
    cmp al, 10              # '\n'
    je .Lhd_dec
    cmp al, 13              # '\r'
    je .Lhd_dec
    cmp al, 32              # ' '
    je .Lhd_dec
    cmp al, 9               # '\t'
    je .Lhd_dec
    jmp .Lhd_ready
.Lhd_dec:
    dec r13
    jmp .Lhd_trim
.Lhd_ready:
    test r13, 1             # odd length -> invalid
    jnz .Lhd_fail_nowipe
    mov rax, r13
    shr rax, 1
    cmp rax, rbx
    ja .Lhd_fail_nowipe     # exceeds max_out
    test rax, rax
    jz .Lhd_zero_ok
    test r14, r14           # NULL out with decoded bytes > 0 -> fail closed
    jz .Lhd_fail_nowipe
.Lhd_zero_ok:

    xor r8, r8              # src idx
    xor r9, r9              # out idx
    xor r15, r15            # accumulated error sign bits (0 if all valid, <0 if any invalid)
.Lhd_loop:
    cmp r8, r13
    jae .Lhd_check
    mov al, [r12 + r8]
    call hex_nibble
    or r15, rax
    shl eax, 4
    mov r10d, eax
    mov al, [r12 + r8 + 1]
    call hex_nibble
    or r15, rax
    or r10d, eax
    mov [r14 + r9], r10b
    add r8, 2
    inc r9
    jmp .Lhd_loop
.Lhd_check:
    test r15, r15
    js .Lhd_fail_wipe
    mov rax, r9
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.Lhd_fail_wipe:
    mov rdi, r14
    mov rsi, r9
    call explicit_zeroize
.Lhd_fail_nowipe:
    mov rax, -1
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# hex_decode_cstr(rdi=cstr, rsi=out, rdx=max_out) -> rax (bytes or -1)
# -----------------------------------------------------------------------------
hex_decode_cstr:
    push rbx
    push r12
    push r13
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    call str_len
    mov rdi, rbx
    mov rsi, rax
    mov rdx, r12
    mov rcx, r13
    call hex_decode_len
    pop r13
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# parse_u64(rdi=cstr) -> rax (value in 0..INT64_MAX, or -1 on invalid/overflow)
# -----------------------------------------------------------------------------
parse_u64:
    xor eax, eax
    mov cl, [rdi]
    test cl, cl
    jz .Lpu_bad
    mov r8d, 10
.Lpu_loop:
    movzx rcx, byte ptr [rdi]
    test cl, cl
    jz .Lpu_done
    sub cl, '0'
    cmp cl, 9
    ja .Lpu_bad
    mul r8                  # rdx:rax = rax * 10
    test rdx, rdx
    jnz .Lpu_bad            # unsigned 64-bit overflow
    add rax, rcx
    jc .Lpu_bad             # unsigned 64-bit overflow
    test rax, rax
    js .Lpu_bad             # reject >= 2^63 so -1 sentinel is unambiguous
    inc rdi
    jmp .Lpu_loop
.Lpu_done:
    ret
.Lpu_bad:
    mov rax, -1
    ret

.section .note.GNU-stack,"",@progbits
