.intel_syntax noprefix
.section .text

.global run_selftest

# Helper: report_result(rdi=label_cstr, rsi=passed_0_or_1) -> increments r14 on pass, r15 on fail
.Lreport_test:
    push rbx
    push r12
    sub rsp, 8
    mov rbx, rdi
    mov r12, rsi

    test r12, r12
    jz .Lrt_fail
    inc r14
    mov rdi, 1
    lea rsi, [rip + .Ls_pass]
    call write_cstr
    jmp .Lrt_lbl
.Lrt_fail:
    inc r15
    mov rdi, 1
    lea rsi, [rip + .Ls_fail]
    call write_cstr
.Lrt_lbl:
    mov rdi, 1
    mov rsi, rbx
    call write_cstr
    mov rdi, 1
    lea rsi, [rip + .Ls_nl]
    call write_cstr
    add rsp, 8
    pop r12
    pop rbx
    ret

# -----------------------------------------------------------------------------
# run_selftest(rdi=hardening_mask) -> rax (0 if all 12 tests pass, 1 otherwise)
# Stack locals (512 bytes):
#   [rsp + 0..63]     out64 (digests / keystream / OKM)
#   [rsp + 64..127]   aead_params (64B)
#   [rsp + 128..255]  ct_buf (128B)
#   [rsp + 256..383]  pt_buf (128B)
#   [rsp + 384..399]  tag16
#   [rsp + 400..431]  prk32
#   [rsp + 432..495]  scratch64
# -----------------------------------------------------------------------------
run_selftest:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 512

    mov r12, rdi            # save kernel hardening bitmask
    xor r14, r14            # pass count
    xor r15, r15            # fail count

    mov rdi, 1
    lea rsi, [rip + .Ls_hdr]
    call write_cstr

    # -------------------------------------------------------------------------
    # [01/12] FIPS 180-4 SHA-256("")
    # -------------------------------------------------------------------------
    lea rdi, [rip + .Lv_empty]
    xor esi, esi
    mov rdx, rsp
    call sha256_oneshot
    mov rdi, rsp
    lea rsi, [rip + .Le_sha_empty]
    call ct_memeq_32
    lea rdi, [rip + .Lt_01]
    mov rsi, rax
    call .Lreport_test

    # -------------------------------------------------------------------------
    # [02/12] FIPS 180-4 SHA-256("abc")
    # -------------------------------------------------------------------------
    lea rdi, [rip + .Lv_abc]
    mov rsi, 3
    mov rdx, rsp
    call sha256_oneshot
    mov rdi, rsp
    lea rsi, [rip + .Le_sha_abc]
    call ct_memeq_32
    lea rdi, [rip + .Lt_02]
    mov rsi, rax
    call .Lreport_test

    # -------------------------------------------------------------------------
    # [03/12] FIPS 180-4 SHA-256 2-block 56-byte boundary
    # -------------------------------------------------------------------------
    lea rdi, [rip + .Lv_sha56]
    mov rsi, 56
    mov rdx, rsp
    call sha256_oneshot
    mov rdi, rsp
    lea rsi, [rip + .Le_sha56]
    call ct_memeq_32
    lea rdi, [rip + .Lt_03]
    mov rsi, rax
    call .Lreport_test

    # -------------------------------------------------------------------------
    # [04/12] RFC 4231 Test Case 1 — HMAC-SHA256 (20B key)
    # -------------------------------------------------------------------------
    lea rdi, [rip + .Lv_hmac1_k]
    mov rsi, 20
    lea rdx, [rip + .Lv_hmac1_m]
    mov rcx, 8
    mov r8, rsp
    call hmac_sha256
    mov rdi, rsp
    lea rsi, [rip + .Le_hmac1]
    call ct_memeq_32
    lea rdi, [rip + .Lt_04]
    mov rsi, rax
    call .Lreport_test

    # -------------------------------------------------------------------------
    # [05/12] RFC 4231 Test Case 6 — HMAC-SHA256 (131B > block-size key)
    # -------------------------------------------------------------------------
    lea rdi, [rip + .Lv_hmac6_k]
    mov rsi, 131
    lea rdx, [rip + .Lv_hmac6_m]
    mov rcx, 54
    mov r8, rsp
    call hmac_sha256
    mov rdi, rsp
    lea rsi, [rip + .Le_hmac6]
    call ct_memeq_32
    lea rdi, [rip + .Lt_05]
    mov rsi, rax
    call .Lreport_test

    # -------------------------------------------------------------------------
    # [06/12] RFC 5869 Appendix A Test Case 1 — HKDF-SHA256 (L=42)
    # -------------------------------------------------------------------------
    lea rdi, [rip + .Lv_hkdf1_salt]
    mov rsi, 13
    lea rdx, [rip + .Lv_hkdf1_ikm]
    mov rcx, 22
    lea r8, [rsp + 400]
    call hkdf_extract

    lea rdi, [rsp + 400]
    lea rsi, [rip + .Lv_hkdf1_info]
    mov rdx, 10
    mov rcx, rsp
    mov r8, 42
    call hkdf_expand
    mov rbx, 1
    test rax, rax
    jz .Lst06_cmp
    xor ebx, ebx
.Lst06_cmp:
    mov rdi, rsp
    lea rsi, [rip + .Le_hkdf1]
    mov rdx, 42
    call ct_memeq
    and rbx, rax
    lea rdi, [rip + .Lt_06]
    mov rsi, rbx
    call .Lreport_test

    # -------------------------------------------------------------------------
    # [07/12] RFC 5869 Appendix A Test Case 3 — HKDF-SHA256 (empty salt/info)
    # -------------------------------------------------------------------------
    xor edi, edi
    xor esi, esi
    lea rdx, [rip + .Lv_hkdf1_ikm]
    mov rcx, 22
    lea r8, [rsp + 400]
    call hkdf_extract

    lea rdi, [rsp + 400]
    xor esi, esi
    xor edx, edx
    mov rcx, rsp
    mov r8, 42
    call hkdf_expand
    mov rbx, 1
    test rax, rax
    jz .Lst07_cmp
    xor ebx, ebx
.Lst07_cmp:
    mov rdi, rsp
    lea rsi, [rip + .Le_hkdf3]
    mov rdx, 42
    call ct_memeq
    and rbx, rax
    lea rdi, [rip + .Lt_07]
    mov rsi, rbx
    call .Lreport_test

    # -------------------------------------------------------------------------
    # [08/12] RFC 8439 Section 2.3.2 — ChaCha20 Block Function (counter=1)
    # -------------------------------------------------------------------------
    lea rdi, [rip + .Lv_cc_key]
    mov esi, 1
    lea rdx, [rip + .Lv_cc_nonce]
    mov rcx, rsp
    call chacha20_block

    mov rdi, rsp
    lea rsi, [rip + .Le_cc_blk1]
    mov rdx, 64
    call ct_memeq
    lea rdi, [rip + .Lt_08]
    mov rsi, rax
    call .Lreport_test

    # -------------------------------------------------------------------------
    # [09/12] RFC 8439 Section 2.5.2 — Poly1305 One-Time Authenticator
    # -------------------------------------------------------------------------
    lea rdi, [rip + .Lv_poly_key]
    lea rsi, [rip + .Lv_poly_msg]
    mov rdx, 34
    mov rcx, rsp
    call poly1305_mac

    mov rdi, rsp
    lea rsi, [rip + .Le_poly_tag]
    call ct_memeq_16
    lea rdi, [rip + .Lt_09]
    mov rsi, rax
    call .Lreport_test

    # -------------------------------------------------------------------------
    # [10/12] RFC 8439 Section 2.8.2 — AEAD ChaCha20-Poly1305 Seal (Sunscreen)
    # -------------------------------------------------------------------------
    lea rax, [rip + .Lv_aead_key]
    mov [rsp + 64 + 0], rax
    lea rax, [rip + .Lv_aead_nonce]
    mov [rsp + 64 + 8], rax
    lea rax, [rip + .Lv_aead_aad]
    mov [rsp + 64 + 16], rax
    mov qword ptr [rsp + 64 + 24], 12
    lea rax, [rip + .Lv_aead_pt]
    mov [rsp + 64 + 32], rax
    mov qword ptr [rsp + 64 + 40], 114
    lea rax, [rsp + 128]
    mov [rsp + 64 + 48], rax
    lea rax, [rsp + 384]
    mov [rsp + 64 + 56], rax

    lea rdi, [rsp + 64]
    call aead_seal
    mov rbx, 1
    test rax, rax
    jz .Lst10_cmp
    xor ebx, ebx
.Lst10_cmp:
    # Verify both 114-byte ciphertext AND 16-byte Poly1305 tag
    lea rdi, [rsp + 128]
    lea rsi, [rip + .Le_aead_ct]
    mov rdx, 114
    call ct_memeq
    and rbx, rax
    lea rdi, [rsp + 384]
    lea rsi, [rip + .Le_aead_tag]
    call ct_memeq_16
    and rbx, rax

    lea rdi, [rip + .Lt_10]
    mov rsi, rbx
    call .Lreport_test

    # -------------------------------------------------------------------------
    # [11/12] RFC 8439 AEAD Open + 1-Bit Tag Tamper Rejection & Zeroization
    # -------------------------------------------------------------------------
    # First: valid open recovers exact 114-byte plaintext
    lea rax, [rsp + 128]
    mov [rsp + 64 + 32], rax        # input = ct_buf
    lea rax, [rsp + 256]
    mov [rsp + 64 + 48], rax        # output = pt_buf
    lea rdi, [rsp + 64]
    call aead_open
    mov rbx, 1
    test rax, rax
    jz .Lst11_cmp_pt
    xor ebx, ebx
.Lst11_cmp_pt:
    lea rdi, [rsp + 256]
    lea rsi, [rip + .Lv_aead_pt]
    mov rdx, 114
    call ct_memeq
    and rbx, rax

    # Second: flip 1 bit in tag, verify aead_open returns -1 AND wipes pt_buf to all zeros
    xor byte ptr [rsp + 384], 1
    lea rdi, [rsp + 64]
    call aead_open
    cmp rax, -1
    je .Lst11_chk_zero
    xor ebx, ebx
.Lst11_chk_zero:
    # Verify every byte of pt_buf[0..113] is 0x00
    xor ecx, ecx
    xor edx, edx
.Lst11_zloop:
    movzx eax, byte ptr [rsp + 256 + rcx]
    or edx, eax
    inc rcx
    cmp rcx, 114
    jb .Lst11_zloop
    test edx, edx
    jz .Lst11_chk_pmax
    xor ebx, ebx
.Lst11_chk_pmax:
    # Third: verify RFC 8439 §2.8 P_MAX + 1 (0x3fffffffc1) is rejected fail-closed
    mov rax, 0x3fffffffc1
    mov [rsp + 64 + 40], rax
    lea rdi, [rsp + 64]
    call aead_seal
    cmp rax, -1
    je .Lst11_pmax_open
    xor ebx, ebx
.Lst11_pmax_open:
    lea rdi, [rsp + 64]
    call aead_open
    cmp rax, -1
    je .Lst11_done
    xor ebx, ebx
.Lst11_done:
    lea rdi, [rip + .Lt_11]
    mov rsi, rbx
    call .Lreport_test

    # -------------------------------------------------------------------------
    # [12/12] Branchless ct_memeq_32 / explicit_zeroize / Kernel Hardening Check
    # -------------------------------------------------------------------------
    # Fill scratch64 with 0x5A, verify ct_memeq_32 detects 1-bit flip, verify explicit_zeroize wipes it
    mov rbx, 1
    cld
    lea rdi, [rsp + 432]
    mov al, 0x5a
    mov rcx, 64
    rep stosb

    lea rdi, [rsp + 432]
    lea rsi, [rsp + 464]
    call ct_memeq_32
    and rbx, rax            # must be 1 (equal)

    xor byte ptr [rsp + 495], 1
    lea rdi, [rsp + 432]
    lea rsi, [rsp + 464]
    call ct_memeq_32
    xor rax, 1
    and rbx, rax            # must be 0 -> inverted to 1

    lea rdi, [rsp + 432]
    mov rsi, 64
    call explicit_zeroize
    xor ecx, ecx
    xor edx, edx
.Lst12_zloop:
    movzx eax, byte ptr [rsp + 432 + rcx]
    or edx, eax
    inc rcx
    cmp rcx, 64
    jb .Lst12_zloop
    test edx, edx
    jz .Lst12_hex_chk
    xor ebx, ebx
.Lst12_hex_chk:
    # Verify branchless hex_nibble boundary values & parse_u64 overflow rejection
    mov al, '0'
    call hex_nibble
    cmp rax, 0
    je .Lst12_h1
    xor ebx, ebx
.Lst12_h1:
    mov al, '9'
    call hex_nibble
    cmp rax, 9
    je .Lst12_h2
    xor ebx, ebx
.Lst12_h2:
    mov al, 'f'
    call hex_nibble
    cmp rax, 15
    je .Lst12_h3
    xor ebx, ebx
.Lst12_h3:
    mov al, 'A'
    call hex_nibble
    cmp rax, 10
    je .Lst12_h4
    xor ebx, ebx
.Lst12_h4:
    mov al, 'g'
    call hex_nibble
    cmp rax, -1
    je .Lst12_h5
    xor ebx, ebx
.Lst12_h5:
    mov al, '/'
    call hex_nibble
    cmp rax, -1
    je .Lst12_ovf_chk
    xor ebx, ebx
.Lst12_ovf_chk:
    lea rdi, [rip + .Lv_u64_ovf]
    call parse_u64
    cmp rax, -1
    je .Lst12_hchk
    xor ebx, ebx
.Lst12_hchk:
    # Verify PR_SET_DUMPABLE=0 (bit 0) and PR_SET_NO_NEW_PRIVS=1 (bit 1) succeeded
    mov rax, r12
    and rax, 3
    cmp rax, 3
    je .Lst12_report
    xor ebx, ebx
.Lst12_report:
    lea rdi, [rip + .Lt_12]
    mov rsi, rbx
    call .Lreport_test

    # Summary footer
    mov rdi, 1
    lea rsi, [rip + .Ls_sum1]
    call write_cstr
    mov rdi, 1
    mov rsi, r14
    call write_u64
    mov rdi, 1
    lea rsi, [rip + .Ls_sum2]
    call write_cstr
    mov rdi, 1
    mov rsi, r12
    call write_u64
    mov rdi, 1
    lea rsi, [rip + .Ls_sum3]
    call write_cstr

    # Return 0 if fail count == 0, else 1 (store in rbx to keep rsp 16-byte aligned)
    xor ebx, ebx
    test r15, r15
    setnz bl

    # Scrub selftest stack frame
    mov rdi, rsp
    mov rsi, 512
    call explicit_zeroize

    mov rax, rbx
    add rsp, 512
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.section .rodata
.Ls_hdr:  .asciz "=== sigil-asm v1.0 — Official NIST & IETF RFC x86-64 Self-Test Suite ===\n"
.Ls_pass: .asciz "  [PASS] "
.Ls_fail: .asciz "  [FAIL] "
.Ls_nl:   .asciz "\n"
.Ls_sum1: .asciz "------------------------------------------------------------------------\nResult: "
.Ls_sum2: .asciz "/12 official vectors & hardening checks PASSED (kernel_hardening_mask="
.Ls_sum3: .asciz "/15)\n"

.Lt_01: .asciz "01/12 FIPS 180-4 SHA-256 (empty input)"
.Lt_02: .asciz "02/12 FIPS 180-4 SHA-256 (\"abc\")"
.Lt_03: .asciz "03/12 FIPS 180-4 SHA-256 (56-byte 2-block boundary)"
.Lt_04: .asciz "04/12 RFC 4231 Case 1 — HMAC-SHA256 (20-byte key)"
.Lt_05: .asciz "05/12 RFC 4231 Case 6 — HMAC-SHA256 (131-byte key pre-hashing)"
.Lt_06: .asciz "06/12 RFC 5869 Case 1 — HKDF-SHA256 (Extract + Expand, L=42)"
.Lt_07: .asciz "07/12 RFC 5869 Case 3 — HKDF-SHA256 (empty salt/info, L=42)"
.Lt_08: .asciz "08/12 RFC 8439 §2.3.2 — ChaCha20 20-round block function"
.Lt_09: .asciz "09/12 RFC 8439 §2.5.2 — Poly1305 130-bit modular authenticator"
.Lt_10: .asciz "10/12 RFC 8439 §2.8.2 — AEAD ChaCha20-Poly1305 Seal (Sunscreen vector)"
.Lt_11: .asciz "11/12 RFC 8439 AEAD Open + 1-bit tamper rejection & plaintext zeroize"
.Lt_12: .asciz "12/12 Branchless ct_memeq_32, explicit_zeroize & Linux prctl hardening"

.Lv_empty: .byte 0
.Lv_abc:   .ascii "abc"
.Lv_sha56: .ascii "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
.Lv_u64_ovf: .asciz "18446744073709551648"

.Le_sha_empty:
    .byte 0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24
    .byte 0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55
.Le_sha_abc:
    .byte 0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23
    .byte 0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
.Le_sha56:
    .byte 0x24,0x8d,0x6a,0x61,0xd2,0x06,0x38,0xb8,0xe5,0xc0,0x26,0x93,0x0c,0x3e,0x60,0x39
    .byte 0xa3,0x3c,0xe4,0x59,0x64,0xff,0x21,0x67,0xf6,0xec,0xed,0xd4,0x19,0xdb,0x06,0xc1

.Lv_hmac1_k: .fill 20, 1, 0x0b
.Lv_hmac1_m: .ascii "Hi There"
.Le_hmac1:
    .byte 0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b
    .byte 0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7

.Lv_hmac6_k: .fill 131, 1, 0xaa
.Lv_hmac6_m: .ascii "Test Using Larger Than Block-Size Key - Hash Key First"
.Le_hmac6:
    .byte 0x60,0xe4,0x31,0x59,0x1e,0xe0,0xb6,0x7f,0x0d,0x8a,0x26,0xaa,0xcb,0xf5,0xb7,0x7f
    .byte 0x8e,0x0b,0xc6,0x21,0x37,0x28,0xc5,0x14,0x05,0x46,0x04,0x0f,0x0e,0xe3,0x7f,0x54

.Lv_hkdf1_ikm:  .fill 22, 1, 0x0b
.Lv_hkdf1_salt: .byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c
.Lv_hkdf1_info: .byte 0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9
.Le_hkdf1:
    .byte 0x3c,0xb2,0x5f,0x25,0xfa,0xac,0xd5,0x7a,0x90,0x43,0x4f,0x64,0xd0,0x36,0x2f,0x2a
    .byte 0x2d,0x2d,0x0a,0x90,0xcf,0x1a,0x5a,0x4c,0x5d,0xb0,0x2d,0x56,0xec,0xc4,0xc5,0xbf
    .byte 0x34,0x00,0x72,0x08,0xd5,0xb8,0x87,0x18,0x58,0x65
.Le_hkdf3:
    .byte 0x8d,0xa4,0xe7,0x75,0xa5,0x63,0xc1,0x8f,0x71,0x5f,0x80,0x2a,0x06,0x3c,0x5a,0x31
    .byte 0xb8,0xa1,0x1f,0x5c,0x5e,0xe1,0x87,0x9e,0xc3,0x45,0x4e,0x5f,0x3c,0x73,0x8d,0x2d
    .byte 0x9d,0x20,0x13,0x95,0xfa,0xa4,0xb6,0x1a,0x96,0xc8

.Lv_cc_key:
    .byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    .byte 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
.Lv_cc_nonce:
    .byte 0x00,0x00,0x00,0x09,0x00,0x00,0x00,0x4a,0x00,0x00,0x00,0x00
.Le_cc_blk1:
    .byte 0x10,0xf1,0xe7,0xe4,0xd1,0x3b,0x59,0x15,0x50,0x0f,0xdd,0x1f,0xa3,0x20,0x71,0xc4
    .byte 0xc7,0xd1,0xf4,0xc7,0x33,0xc0,0x68,0x03,0x04,0x22,0xaa,0x9a,0xc3,0xd4,0x6c,0x4e
    .byte 0xd2,0x82,0x64,0x46,0x07,0x9f,0xaa,0x09,0x14,0xc2,0xd7,0x05,0xd9,0x8b,0x02,0xa2
    .byte 0xb5,0x12,0x9c,0xd1,0xde,0x16,0x4e,0xb9,0xcb,0xd0,0x83,0xe8,0xa2,0x50,0x3c,0x4e

.Lv_poly_key:
    .byte 0x85,0xd6,0xbe,0x78,0x57,0x55,0x6d,0x33,0x7f,0x44,0x52,0xfe,0x42,0xd5,0x06,0xa8
    .byte 0x01,0x03,0x80,0x8a,0xfb,0x0d,0xb2,0xfd,0x4a,0xbf,0xf6,0xaf,0x41,0x49,0xf5,0x1b
.Lv_poly_msg:
    .ascii "Cryptographic Forum Research Group"
.Le_poly_tag:
    .byte 0xa8,0x06,0x1d,0xc1,0x30,0x51,0x36,0xc6,0xc2,0x2b,0x8b,0xaf,0x0c,0x01,0x27,0xa9

.Lv_aead_key:
    .byte 0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f
    .byte 0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f
.Lv_aead_nonce:
    .byte 0x07,0x00,0x00,0x00,0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47
.Lv_aead_aad:
    .byte 0x50,0x51,0x52,0x53,0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7
.Lv_aead_pt:
    .ascii "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
.Le_aead_ct:
    .byte 0xd3,0x1a,0x8d,0x34,0x64,0x8e,0x60,0xdb,0x7b,0x86,0xaf,0xbc,0x53,0xef,0x7e,0xc2
    .byte 0xa4,0xad,0xed,0x51,0x29,0x6e,0x08,0xfe,0xa9,0xe2,0xb5,0xa7,0x36,0xee,0x62,0xd6
    .byte 0x3d,0xbe,0xa4,0x5e,0x8c,0xa9,0x67,0x12,0x82,0xfa,0xfb,0x69,0xda,0x92,0x72,0x8b
    .byte 0x1a,0x71,0xde,0x0a,0x9e,0x06,0x0b,0x29,0x05,0xd6,0xa5,0xb6,0x7e,0xcd,0x3b,0x36
    .byte 0x92,0xdd,0xbd,0x7f,0x2d,0x77,0x8b,0x8c,0x98,0x03,0xae,0xe3,0x28,0x09,0x1b,0x58
    .byte 0xfa,0xb3,0x24,0xe4,0xfa,0xd6,0x75,0x94,0x55,0x85,0x80,0x8b,0x48,0x31,0xd7,0xbc
    .byte 0x3f,0xf4,0xde,0xf0,0x8e,0x4b,0x7a,0x9d,0xe5,0x76,0xd2,0x65,0x86,0xce,0xc6,0x4b
    .byte 0x61,0x16
.Le_aead_tag:
    .byte 0x1a,0xe1,0x0b,0x59,0x4f,0x09,0xe2,0x6a,0x7e,0x90,0x2e,0xcb,0xd0,0x60,0x06,0x91

.section .note.GNU-stack,"",@progbits
