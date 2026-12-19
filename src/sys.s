.intel_syntax noprefix
.section .text

.global sys_write_all
.global sys_read_all
.global sys_exit
.global sys_clock_ns
.global sys_getrandom
.global str_len
.global str_eq
.global write_cstr
.global write_u64
.global write_fixed2
.global write_hex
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
    jle .Lwa_err
    add r12, rax
    sub r13, rax
    jmp .Lwa_loop
.Lwa_done:
    xor eax, eax
    pop r13
    pop r12
    pop rbx
    ret
.Lwa_err:
    pop r13
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# sys_read_all(rdi=fd, rsi=buf, rdx=maxlen) -> rax (total bytes read)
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
    jle .Lra_done
    add r12, rax
    sub r13, rax
    add r14, rax
    jmp .Lra_loop
.Lra_done:
    mov rax, r14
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
# sys_getrandom(rdi=buf, rsi=len) -> rax
# -----------------------------------------------------------------------------
sys_getrandom:
    mov rax, 318            # SYS_getrandom
    xor edx, edx            # flags = 0
    syscall
    ret

# -----------------------------------------------------------------------------
# str_len(rdi=cstr) -> rax
# -----------------------------------------------------------------------------
str_len:
    xor rax, rax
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
# write_cstr(rdi=fd, rsi=cstr)
# -----------------------------------------------------------------------------
write_cstr:
    push rbx
    push r12
    mov rbx, rdi
    mov r12, rsi
    mov rdi, rsi
    call str_len
    mov rdi, rbx
    mov rsi, r12
    mov rdx, rax
    call sys_write_all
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
# write_hex(rdi=fd, rsi=buf, rdx=len)
# -----------------------------------------------------------------------------
write_hex:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 128            # local 128-byte hex chunk buffer (64 input bytes/iter)
    mov rbx, rdi            # fd
    mov r12, rsi            # src
    mov r13, rdx            # remaining
    lea r14, [rip + .Lhex_tbl]
.Lwh_outer:
    test r13, r13
    jz .Lwh_done
    mov rcx, r13
    cmp rcx, 64
    jbe .Lwh_chunk
    mov rcx, 64
.Lwh_chunk:
    xor r8, r8              # in idx
    xor r9, r9              # out idx
.Lwh_inner:
    movzx eax, byte ptr [r12 + r8]
    mov edx, eax
    shr eax, 4
    and edx, 0x0f
    mov al, [r14 + rax]
    mov dl, [r14 + rdx]
    mov [rsp + r9], al
    mov [rsp + r9 + 1], dl
    inc r8
    add r9, 2
    cmp r8, rcx
    jb .Lwh_inner

    push rcx
    mov rdi, rbx
    lea rsi, [rsp + 8]
    mov rdx, r9
    call sys_write_all
    pop rcx

    add r12, rcx
    sub r13, rcx
    jmp .Lwh_outer
.Lwh_done:
    add rsp, 128
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# hex_nibble(al) -> eax (0..15 or -1)
# -----------------------------------------------------------------------------
.Lhex_nibble:
    cmp al, '0'
    jb .Lhn_bad
    cmp al, '9'
    jbe .Lhn_dig
    cmp al, 'a'
    jb .Lhn_up
    cmp al, 'f'
    jbe .Lhn_lo
    jmp .Lhn_bad
.Lhn_up:
    cmp al, 'A'
    jb .Lhn_bad
    cmp al, 'F'
    ja .Lhn_bad
    sub al, 'A' - 10
    movzx eax, al
    ret
.Lhn_dig:
    sub al, '0'
    movzx eax, al
    ret
.Lhn_lo:
    sub al, 'a' - 10
    movzx eax, al
    ret
.Lhn_bad:
    mov rax, -1
    ret

# -----------------------------------------------------------------------------
# hex_decode_len(rdi=src, rsi=srclen, rdx=out, rcx=max_out) -> rax (bytes or -1)
# Strips trailing ASCII whitespace (' ', '\t', '\r', '\n').
# -----------------------------------------------------------------------------
hex_decode_len:
    push rbx
    push r12
    push r13
    push r14
    mov r12, rdi            # src
    mov r13, rsi            # srclen
    mov r14, rdx            # out
    mov rbx, rcx            # max_out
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
    jnz .Lhd_fail
    mov rax, r13
    shr rax, 1
    cmp rax, rbx
    ja .Lhd_fail            # exceeds max_out

    xor r8, r8              # src idx
    xor r9, r9              # out idx
.Lhd_loop:
    cmp r8, r13
    jae .Lhd_ok
    mov al, [r12 + r8]
    call .Lhex_nibble
    test rax, rax
    js .Lhd_fail
    shl eax, 4
    mov r10d, eax
    mov al, [r12 + r8 + 1]
    call .Lhex_nibble
    test rax, rax
    js .Lhd_fail
    or r10d, eax
    mov [r14 + r9], r10b
    add r8, 2
    inc r9
    jmp .Lhd_loop
.Lhd_ok:
    mov rax, r9
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.Lhd_fail:
    mov rax, -1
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
# parse_u64(rdi=cstr) -> rax (value or -1)
# -----------------------------------------------------------------------------
parse_u64:
    xor rax, rax
    mov cl, [rdi]
    test cl, cl
    jz .Lpu_bad
.Lpu_loop:
    movzx rcx, byte ptr [rdi]
    test cl, cl
    jz .Lpu_done
    sub cl, '0'
    cmp cl, 9
    ja .Lpu_bad
    imul rax, rax, 10
    add rax, rcx
    inc rdi
    jmp .Lpu_loop
.Lpu_done:
    ret
.Lpu_bad:
    mov rax, -1
    ret

.section .rodata
.Lhex_tbl:
    .ascii "0123456789abcdef"

.section .note.GNU-stack,"",@progbits
