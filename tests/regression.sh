#!/bin/sh
set -eu

SIGIL="${1:-./sigil}"
TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

PASS=0
FAIL=0

pass() {
    PASS=$((PASS + 1))
    printf "  [PASS] %s\n" "$1"
}

fail() {
    FAIL=$((FAIL + 1))
    printf "  [FAIL] %s\n" "$1" >&2
}

KEY="808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
NONCE="070000004041424344454647"
AAD="50515253c0c1c2c3c4c5c6c7"

printf "=== sigil-asm — CLI Security, Boundary & Regression Suite ===\n"

# 1. SHA-256 known vectors + EISDIR fail-closed
H_ABC=$(printf "abc" | "$SIGIL" sha256)
if [ "$H_ABC" = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" ]; then
    pass "sha256(\"abc\") matches FIPS 180-4"
else
    fail "sha256(\"abc\") mismatch: $H_ABC"
fi

if "$SIGIL" sha256 < "$TMPDIR" > "$TMPDIR/sha_err.out" 2>/dev/null; then
    fail "sha256 < dir unexpectedly succeeded (fail-open)"
elif [ -s "$TMPDIR/sha_err.out" ]; then
    fail "sha256 < dir emitted stdout bytes on read error"
else
    pass "sha256 fails closed on EISDIR read error with 0 stdout bytes"
fi

# 2. HMAC streaming (>14336B) + >64B key (RFC 4231 Case 6) + EISDIR fail-closed
KEY131=$(printf '%0262d' 0 | tr '0' 'a')
H_RFC6=$(printf "Test Using Larger Than Block-Size Key - Hash Key First" | "$SIGIL" hmac "$KEY131")
if [ "$H_RFC6" = "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54" ]; then
    pass "hmac CLI RFC 4231 Case 6 (131-byte key > block size)"
else
    fail "hmac CLI RFC 4231 Case 6 mismatch: $H_RFC6"
fi

dd if=/dev/zero bs=1 count=14336 2>/dev/null | "$SIGIL" hmac 0b0b0b0b > "$TMPDIR/hm14k"
dd if=/dev/zero bs=1 count=20000 2>/dev/null | "$SIGIL" hmac 0b0b0b0b > "$TMPDIR/hm20k"
if [ "$(cat "$TMPDIR/hm14k")" != "$(cat "$TMPDIR/hm20k")" ]; then
    pass "hmac streams >14336B without silent truncation (14336B != 20000B)"
else
    fail "hmac silently truncated 20000B input to 14336B"
fi

if "$SIGIL" hmac 0b0b < "$TMPDIR" > "$TMPDIR/hm_err.out" 2>/dev/null; then
    fail "hmac < dir unexpectedly succeeded"
elif [ -s "$TMPDIR/hm_err.out" ]; then
    fail "hmac < dir emitted stdout bytes on read error"
else
    pass "hmac fails closed on EISDIR read error"
fi

# 3. HKDF RFC 5869 + large info (>256B) + max L=8160 + uint64 wrap-around rejection
IKM1="0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"
SALT1="000102030405060708090a0b0c"
INFO1="f0f1f2f3f4f5f6f7f8f9"
HK1=$("$SIGIL" hkdf "$IKM1" "$SALT1" "$INFO1" 42)
if [ "$HK1" = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865" ]; then
    pass "hkdf CLI RFC 5869 Case 1 (L=42)"
else
    fail "hkdf CLI RFC 5869 Case 1 mismatch: $HK1"
fi

INFO300=$(printf '%0600d' 0 | tr '0' 'a')
HK_BIG=$("$SIGIL" hkdf "$IKM1" "$SALT1" "$INFO300" 8160)
if [ "${#HK_BIG}" -eq 16320 ]; then
    pass "hkdf CLI supports 300B info and full RFC 5869 max L=8160"
else
    fail "hkdf CLI large info / L=8160 failed (len=${#HK_BIG})"
fi

for BAD_LEN in 0 8161 9223372036854775808 18446744073709551648 -1 32x; do
    if "$SIGIL" hkdf 0b0b 0001 f0f1 "$BAD_LEN" >/dev/null 2>&1; then
        fail "hkdf accepted invalid/overflow out_len=$BAD_LEN"
    fi
done
pass "hkdf rejects 0, >8160, negative, non-digit, and 2^64+32 wrap-around lengths"

# 4. AEAD seal/open boundary round-trips covering 0B, 1-block, 2-block (128B), 3-block (192B), 8000B, 14336B
for SZ in 0 1 63 64 65 127 128 129 191 192 193 255 256 257 8000 14336; do
    if [ "$SZ" -eq 0 ]; then
        : > "$TMPDIR/pt_$SZ"
    else
        dd if=/dev/zero bs=1 count="$SZ" 2>/dev/null | tr '\0' 'S' > "$TMPDIR/pt_$SZ"
    fi
    SEALED=$("$SIGIL" seal "$KEY" "$NONCE" "$AAD" < "$TMPDIR/pt_$SZ")
    CT="${SEALED%%:*}"
    TAG="${SEALED##*:}"
    printf "%s\r\n" "$CT" | "$SIGIL" open "$KEY" "$NONCE" "$AAD" "$TAG" > "$TMPDIR/rec_$SZ"
    if cmp -s "$TMPDIR/pt_$SZ" "$TMPDIR/rec_$SZ"; then
        pass "AEAD seal/open round-trip exact match (${SZ} bytes)"
    else
        fail "AEAD seal/open round-trip mismatch (${SZ} bytes)"
    fi
done

# 4b. Empty plaintext with whitespace-only stdin & 1-byte-at-a-time chunked pipe into open
SEALED_0=$(printf "" | "$SIGIL" seal "$KEY" "$NONCE" "$AAD")
TAG_0="${SEALED_0##*:}"
printf " \t\r\n" | "$SIGIL" open "$KEY" "$NONCE" "$AAD" "$TAG_0" > "$TMPDIR/ws0.out"
if [ ! -s "$TMPDIR/ws0.out" ]; then
    pass "open accepts valid empty ciphertext with trailing whitespace"
else
    fail "open emitted unexpected bytes on empty ciphertext"
fi

SEALED_PIPE=$(printf "Chunked 1-byte pipe boundary test across nibbles!" | "$SIGIL" seal "$KEY" "$NONCE" "$AAD")
CT_PIPE="${SEALED_PIPE%%:*}"
TAG_PIPE="${SEALED_PIPE##*:}"
# Feed hex in 1-byte chunks via dd to exercise cross-chunk nibble state machine
REC_PIPE=$(printf "%s" "$CT_PIPE" | dd bs=1 2>/dev/null | "$SIGIL" open "$KEY" "$NONCE" "$AAD" "$TAG_PIPE")
if [ "$REC_PIPE" = "Chunked 1-byte pipe boundary test across nibbles!" ]; then
    pass "open streaming hex decoder handles 1-byte chunk boundaries"
else
    fail "open failed 1-byte chunked pipe recovery"
fi

# 4c. Bounded trailing whitespace DoS protection (>64 whitespace bytes rejected)
WS65=$(printf '%065d' 0 | tr '0' ' ')
if printf "%s%s" "$CT_PIPE" "$WS65" | "$SIGIL" open "$KEY" "$NONCE" "$AAD" "$TAG_PIPE" >/dev/null 2>&1; then
    fail "open accepted unbounded trailing whitespace (>64B)"
else
    pass "open rejects excessive trailing whitespace (>64B) fail-closed"
fi

# 5. Uppercase hex & 14337B overflow rejection (fail-closed, zero silent truncation)
SEALED_UC=$(printf "Uppercase hex test" | "$SIGIL" seal "$(echo "$KEY" | tr 'a-f' 'A-F')" "$(echo "$NONCE" | tr 'a-f' 'A-F')" "$(echo "$AAD" | tr 'a-f' 'A-F')")
CT_UC=$(echo "${SEALED_UC%%:*}" | tr 'a-f' 'A-F')
TAG_UC=$(echo "${SEALED_UC##*:}" | tr 'a-f' 'A-F')
REC_UC=$(printf "%s" "$CT_UC" | "$SIGIL" open "$KEY" "$NONCE" "$AAD" "$TAG_UC")
if [ "$REC_UC" = "Uppercase hex test" ]; then
    pass "constant-time hex decoder handles uppercase A-F cleanly"
else
    fail "uppercase hex round-trip failed"
fi

dd if=/dev/zero bs=1 count=14337 2>/dev/null > "$TMPDIR/pt_14337"
if "$SIGIL" seal "$KEY" "$NONCE" "$AAD" < "$TMPDIR/pt_14337" > "$TMPDIR/ovf_seal.out" 2>/dev/null; then
    fail "seal silently truncated 14337-byte input instead of failing closed"
elif [ -s "$TMPDIR/ovf_seal.out" ]; then
    fail "seal emitted stdout bytes on 14337-byte overflow"
else
    pass "seal rejects 14337-byte stdin overflow fail-closed (0 stdout bytes)"
fi

printf '%028674d' 0 > "$TMPDIR/ct_14337.hex"
if "$SIGIL" open "$KEY" "$NONCE" "$AAD" "00000000000000000000000000000000" < "$TMPDIR/ct_14337.hex" > "$TMPDIR/ovf_open.out" 2>/dev/null; then
    fail "open silently truncated 14337-byte hex input"
elif [ -s "$TMPDIR/ovf_open.out" ]; then
    fail "open emitted stdout bytes on 14337-byte overflow"
else
    pass "open rejects 14337-byte hex overflow fail-closed (0 stdout bytes)"
fi

# 6. Tamper rejection (tag, ciphertext, AAD) & malformed hex rejection
SEALED_T=$(printf "Tamper test payload" | "$SIGIL" seal "$KEY" "$NONCE" "$AAD")
CT_T="${SEALED_T%%:*}"
TAG_T="${SEALED_T##*:}"
BAD_TAG="ff${TAG_T#??}"
BAD_CT="ff${CT_T#??}"

if printf "%s" "$CT_T" | "$SIGIL" open "$KEY" "$NONCE" "$AAD" "$BAD_TAG" > "$TMPDIR/t1.out" 2>/dev/null; then
    fail "open accepted tampered tag"
elif [ -s "$TMPDIR/t1.out" ]; then
    fail "open emitted bytes on tampered tag"
else
    pass "open rejects tampered tag with 0 stdout bytes"
fi

if printf "%s" "$BAD_CT" | "$SIGIL" open "$KEY" "$NONCE" "$AAD" "$TAG_T" > "$TMPDIR/t2.out" 2>/dev/null; then
    fail "open accepted tampered ciphertext"
elif [ -s "$TMPDIR/t2.out" ]; then
    fail "open emitted bytes on tampered ciphertext"
else
    pass "open rejects tampered ciphertext with 0 stdout bytes"
fi

if printf "%s" "$CT_T" | "$SIGIL" open "$KEY" "$NONCE" "50515254" "$TAG_T" > "$TMPDIR/t3.out" 2>/dev/null; then
    fail "open accepted tampered AAD"
elif [ -s "$TMPDIR/t3.out" ]; then
    fail "open emitted bytes on tampered AAD"
else
    pass "open rejects tampered AAD with 0 stdout bytes"
fi

for BAD_HEX in "abc" "zz" "aabb ccdd" " aabb" "gg"; do
    if printf "%s" "$BAD_HEX" | "$SIGIL" open "$KEY" "$NONCE" "$AAD" "$TAG_T" >/dev/null 2>&1; then
        fail "open accepted malformed hex: '$BAD_HEX'"
    fi
done
pass "open rejects odd, invalid, leading-ws, and embedded-ws hex"

# 7. Exact argc validation & EISDIR on seal/open
if printf "" | "$SIGIL" seal "$KEY" "$NONCE" "$AAD" "EXTRA_ARG" >/dev/null 2>&1; then
    fail "seal silently ignored extra CLI argument"
else
    pass "seal rejects unexpected extra CLI argument"
fi

if "$SIGIL" sha256 unexpected_file_arg </dev/null >/dev/null 2>&1; then
    fail "sha256 silently ignored extra CLI argument"
else
    pass "sha256 rejects unexpected extra CLI argument"
fi

if "$SIGIL" seal "$KEY" "$NONCE" "$AAD" < "$TMPDIR" >/dev/null 2>&1; then
    fail "seal < dir unexpectedly succeeded"
elif "$SIGIL" open "$KEY" "$NONCE" "$AAD" "$TAG_T" < "$TMPDIR" >/dev/null 2>&1; then
    fail "open < dir unexpectedly succeeded"
else
    pass "seal and open fail closed on EISDIR read error"
fi

# 8. Closed stdout (EBADF write failure) fails closed with non-zero exit + version/help/unknown CLI checks
if "$SIGIL" sha256 </dev/null >&- 2>/dev/null; then
    fail "sha256 exited 0 despite closed stdout (EBADF write error)"
else
    pass "sha256 fails closed on closed stdout write error (EBADF)"
fi

if "$SIGIL" version >/dev/null 2>&1 && "$SIGIL" help >/dev/null 2>&1; then
    pass "version and help subcommands succeed cleanly"
else
    fail "version or help subcommand failed"
fi

if "$SIGIL" >/dev/null 2>&1 || "$SIGIL" bogus_cmd >/dev/null 2>&1 || "$SIGIL" version extra >/dev/null 2>&1; then
    fail "invalid/missing/extra-arg subcommand did not return non-zero"
else
    pass "missing, unknown, and extra-arg subcommands fail closed (exit 2)"
fi

printf '%s\n' "------------------------------------------------------------------------"
printf "CLI Regression Result: %d PASSED, %d FAILED\n" "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
