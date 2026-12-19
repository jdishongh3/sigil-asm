.intel_syntax noprefix

.equ VAULT_SIZE,          32768
.equ PR_SET_DUMPABLE,     4
.equ PR_SET_NO_NEW_PRIVS, 38
.equ MADV_DONTDUMP,       16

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
    jnz .Lhi_done
    or ebx, 8

.Lhi_done:
    mov eax, ebx
    pop rbx
    ret

# -----------------------------------------------------------------------------
# sys_vault_teardown()
# Scrubs the entire 32 KB vault via explicit_zeroize + mfence, unlocks pages,
# and zeros volatile scratch registers before process termination.
# -----------------------------------------------------------------------------
sys_vault_teardown:
    lea rdi, [rip + sigil_vault]
    mov rsi, VAULT_SIZE
    call explicit_zeroize

    mov rax, 150            # SYS_munlock
    lea rdi, [rip + sigil_vault]
    mov rsi, VAULT_SIZE
    syscall

    xor eax, eax
    xor ecx, ecx
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d
    ret

.section .note.GNU-stack,"",@progbits
