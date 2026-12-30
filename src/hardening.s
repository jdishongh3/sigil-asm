.intel_syntax noprefix

.equ VAULT_SIZE,          32768
.equ PR_SET_DUMPABLE,     4
.equ PR_SET_NO_NEW_PRIVS, 38
.equ MADV_DONTDUMP,       16
.equ MADV_WIPEONFORK,     18
.equ RLIMIT_CORE,         4

.section .bss
.balign 4096
.global sigil_vault
.global vault_key
.global vault_nonce
.global vault_tag
.global vault_salt
.global vault_aad
.global vault_in
.global vault_out

# Dedicated 32 KB (8 x 4KB pages) page-aligned RAM vault locked via mlock(2),
# excluded from core dumps via madvise(MADV_DONTDUMP), and wiped with mfence on exit.
sigil_vault:
vault_key:    .space 64     # offset 0     (key / IKM material)
vault_nonce:  .space 32     # offset 64    (12B nonce + scratch)
vault_tag:    .space 64     # offset 96    (16B Poly1305 tag / 32B digest)
vault_salt:   .space 128    # offset 160   (HKDF salt / info)
vault_aad:    .space 1024   # offset 288   (AEAD AAD buffer)
vault_in:     .space 14336  # offset 1312  (input plaintext / ciphertext)
vault_out:    .space 14336  # offset 15648 (output ciphertext / plaintext)
vault_pad:    .space 2784   # pads total vault cleanly to 32768 bytes

.section .text
.global sys_hardening_init
.global sys_vault_teardown

# -----------------------------------------------------------------------------
# sys_hardening_init() -> rax (bitmask of active Linux kernel protections)
#   bit 0 (1): PR_SET_DUMPABLE = 0      (blocks core dumps & non-root ptrace)
#   bit 1 (2): PR_SET_NO_NEW_PRIVS = 1  (locks privilege escalation surface)
#   bit 2 (4): mlock(sigil_vault)       (pins secret vault pages in RAM)
#   bit 3 (8): madvise(MADV_DONTDUMP)   (excludes vault pages from crash dumps)
# -----------------------------------------------------------------------------
sys_hardening_init:
    push rbx
    sub rsp, 16             # struct rlimit { rlim_cur=0, rlim_max=0 } (16B aligned)
    xor ebx, ebx

    # 1. prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
    mov rax, 157            # SYS_prctl
    mov rdi, PR_SET_DUMPABLE
    xor esi, esi
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    syscall
    test rax, rax
    jnz .Lhi_nnp
    or ebx, 1

.Lhi_nnp:
    # 2. prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    mov rax, 157            # SYS_prctl
    mov rdi, PR_SET_NO_NEW_PRIVS
    mov rsi, 1
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    syscall
    test rax, rax
    jnz .Lhi_mlock
    or ebx, 2

.Lhi_mlock:
    # 3. mlock(sigil_vault, VAULT_SIZE)
    mov rax, 149            # SYS_mlock
    lea rdi, [rip + sigil_vault]
    mov rsi, VAULT_SIZE
    syscall
    test rax, rax
    jnz .Lhi_madv
    or ebx, 4

.Lhi_madv:
    # 4. madvise(sigil_vault, VAULT_SIZE, MADV_DONTDUMP)
    mov rax, 28             # SYS_madvise
    lea rdi, [rip + sigil_vault]
    mov rsi, VAULT_SIZE
    mov rdx, MADV_DONTDUMP
    syscall
    test rax, rax
    jnz .Lhi_extra
    or ebx, 8

.Lhi_extra:
    # 5. Defense-in-depth (best-effort; preserves 4-bit mask 0..15):
    #    setrlimit(RLIMIT_CORE, {0, 0}) + madvise(sigil_vault, MADV_WIPEONFORK)
    mov qword ptr [rsp + 0], 0
    mov qword ptr [rsp + 8], 0
    mov rax, 160            # SYS_setrlimit
    mov rdi, RLIMIT_CORE
    mov rsi, rsp
    syscall

    mov rax, 28             # SYS_madvise
    lea rdi, [rip + sigil_vault]
    mov rsi, VAULT_SIZE
    mov rdx, MADV_WIPEONFORK
    syscall

.Lhi_done:
    mov eax, ebx
    add rsp, 16
    pop rbx
    ret

# -----------------------------------------------------------------------------
# sys_vault_teardown()
# Scrubs the entire 32 KB vault via explicit_zeroize + mfence, unlocks pages,
# and zeros volatile GPRs + all XMM registers before process termination.
# -----------------------------------------------------------------------------
sys_vault_teardown:
    sub rsp, 8              # maintain System V 16-byte stack alignment
    lea rdi, [rip + sigil_vault]
    mov rsi, VAULT_SIZE
    call explicit_zeroize

    mov rax, 150            # SYS_munlock
    lea rdi, [rip + sigil_vault]
    mov rsi, VAULT_SIZE
    syscall

    pxor xmm0, xmm0
    pxor xmm1, xmm1
    pxor xmm2, xmm2
    pxor xmm3, xmm3
    pxor xmm4, xmm4
    pxor xmm5, xmm5
    pxor xmm6, xmm6
    pxor xmm7, xmm7
    pxor xmm8, xmm8
    pxor xmm9, xmm9
    pxor xmm10, xmm10
    pxor xmm11, xmm11
    pxor xmm12, xmm12
    pxor xmm13, xmm13
    pxor xmm14, xmm14
    pxor xmm15, xmm15

    xor eax, eax
    xor ecx, ecx
    xor edx, edx
    xor edi, edi
    xor esi, esi
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d
    add rsp, 8
    ret

.section .note.GNU-stack,"",@progbits
