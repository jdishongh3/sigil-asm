.intel_syntax noprefix
.section .text

.global chacha20_block
.global chacha20_xor

# RFC 8439 Section 2.1 Quarter Round on working state [rsp + 64 + idx*4]
.macro CHACHA_QR a, b, c, d
    mov eax, [rsp + 64 + (\a)*4]
    mov edx, [rsp + 64 + (\b)*4]
    mov r8d, [rsp + 64 + (\c)*4]
    mov r9d, [rsp + 64 + (\d)*4]

    add eax, edx
    xor r9d, eax
    rol r9d, 16

    add r8d, r9d
    xor edx, r8d
    rol edx, 12

    add eax, edx
    xor r9d, eax
    rol r9d, 8

    add r8d, r9d
    xor edx, r8d
    rol edx, 7

    mov [rsp + 64 + (\a)*4], eax
    mov [rsp + 64 + (\b)*4], edx
    mov [rsp + 64 + (\c)*4], r8d
    mov [rsp + 64 + (\d)*4], r9d
.endm

# -----------------------------------------------------------------------------
# chacha20_block(rdi=key32, esi=counter32, rdx=nonce12, rcx=out64)
# RFC 8439 Section 2.3 ChaCha20 block function (pure ARX, zero S-box lookups).
# Stack frame (144 bytes):
#   [rsp + 0..63]   initial state (16 x u32)
#   [rsp + 64..127] working state (16 x u32)
#   [rsp + 128]     saved out64 ptr
# -----------------------------------------------------------------------------
chacha20_block:
    push rbx
    sub rsp, 144

    mov [rsp + 128], rcx    # save out64

    # Constants: "expand 32-byte k"
    mov dword ptr [rsp + 0],  0x61707865
    mov dword ptr [rsp + 4],  0x3320646e
    mov dword ptr [rsp + 8],  0x79622d32
    mov dword ptr [rsp + 12], 0x6b206574

    # 256-bit key (8 x u32 little-endian)
    mov rax, [rdi + 0]
    mov [rsp + 16], rax
    mov rax, [rdi + 8]
    mov [rsp + 24], rax
    mov rax, [rdi + 16]
    mov [rsp + 32], rax
    mov rax, [rdi + 24]
    mov [rsp + 40], rax

    # 32-bit block counter + 96-bit nonce
    mov [rsp + 48], esi
    mov eax, [rdx + 0]
    mov [rsp + 52], eax
    mov eax, [rdx + 4]
    mov [rsp + 56], eax
    mov eax, [rdx + 8]
    mov [rsp + 60], eax

    # Copy initial state [rsp+0..63] -> working state [rsp+64..127]
    xor ecx, ecx
.Lcc_copy:
    mov rax, [rsp + rcx*8]
    mov [rsp + 64 + rcx*8], rax
    inc ecx
    cmp ecx, 8
    jb .Lcc_copy

    # 10 double-rounds (20 rounds total: 4 column QRs + 4 diagonal QRs)
    mov ebx, 10
.Lcc_round:
    CHACHA_QR 0, 4,  8, 12
    CHACHA_QR 1, 5,  9, 13
    CHACHA_QR 2, 6, 10, 14
    CHACHA_QR 3, 7, 11, 15

    CHACHA_QR 0, 5, 10, 15
    CHACHA_QR 1, 6, 11, 12
    CHACHA_QR 2, 7,  8, 13
    CHACHA_QR 3, 4,  9, 14

    dec ebx
    jnz .Lcc_round

    # Add initial state into working state and emit 64-byte keystream block
    mov rdi, [rsp + 128]
    xor ecx, ecx
.Lcc_add:
    mov eax, [rsp + 64 + rcx*4]
    add eax, [rsp + rcx*4]
    mov [rdi + rcx*4], eax
    inc ecx
    cmp ecx, 16
    jb .Lcc_add

    # Scrub state from stack
    mov rdi, rsp
    mov rsi, 128
    call explicit_zeroize

    add rsp, 144
    pop rbx
    ret

# -----------------------------------------------------------------------------
# chacha20_xor(rdi=key32, esi=counter32, rdx=nonce12, rcx=in, r8=out, r9=len)
# RFC 8439 Section 2.4 stream encryption/decryption (supports in == out).
# -----------------------------------------------------------------------------
chacha20_xor:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 72             # 64B keystream block + 8B alignment

    mov r12, rdi            # key32
    mov ebp, esi            # counter32
    mov r13, rdx            # nonce12
    mov r14, rcx            # in cursor
    mov r15, r8             # out cursor
    mov rbx, r9             # remaining len

.Lcx_loop:
    test rbx, rbx
    jz .Lcx_done

    mov rdi, r12
    mov esi, ebp
    mov rdx, r13
    mov rcx, rsp
    call chacha20_block
    inc ebp

    mov rcx, rbx
    cmp rcx, 64
    jbe .Lcx_xor_bytes
    mov rcx, 64

.Lcx_xor_bytes:
    xor r8, r8
.Lcx_byte_loop:
    mov al, [r14 + r8]
    xor al, [rsp + r8]
    mov [r15 + r8], al
    inc r8
    cmp r8, rcx
    jb .Lcx_byte_loop

    add r14, rcx
    add r15, rcx
    sub rbx, rcx
    jmp .Lcx_loop

.Lcx_done:
    mov rdi, rsp
    mov rsi, 64
    call explicit_zeroize

    add rsp, 72
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
