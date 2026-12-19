AS      := as
LD      := ld
STRIP   := strip
ASFLAGS := --64
LDFLAGS := -static -nostdlib --gc-sections --build-id=none -z noexecstack

SRCS := \
	src/sys.s \
	src/ct.s \
	src/hardening.s \
	src/sha256.s \
	src/hmac.s \
	src/hkdf.s \
	src/chacha20.s \
	src/poly1305.s \
	src/aead.s \
	src/selftest.s \
	src/audit.s \
	src/main.s

OBJS := $(patsubst src/%.s,build/%.o,$(SRCS))

.PHONY: all clean test audit bench verify-elf

all: sigil

build:
	mkdir -p build

build/%.o: src/%.s | build
	$(AS) $(ASFLAGS) -o $@ $<

sigil: $(OBJS)
	$(LD) $(LDFLAGS) -o $@ $(OBJS)
	$(STRIP) --strip-all $@
	@ls -lh $@

test: sigil
	./sigil selftest

audit: sigil
	./sigil audit

bench: sigil
	./sigil bench

verify-elf: sigil
	@echo "==> Checking ELF headers (static, zero dynamic libs, NX stack)..."
	@readelf -d sigil | grep -q "There is no dynamic section" && echo "PASS: Zero dynamic dependencies (0 libc)"
	@readelf -lW sigil | grep "GNU_STACK" | grep -qv "RWE" && echo "PASS: Non-executable stack (NX)"
	@echo "==> Checking constant-time core functions for forbidden conditional jumps..."
	@! objdump -d -M intel build/ct.o | awk '/<ct_memeq_16>:/,/^$$/' | grep -Eq '\s(je|jne|jz|jnz|jg|jl|ja|jb|jae|jbe|jge|jle)\s' && echo "PASS: ct_memeq_16 contains 0 conditional jumps"
	@! objdump -d -M intel build/ct.o | awk '/<ct_memeq_32>:/,/^$$/' | grep -Eq '\s(je|jne|jz|jnz|jg|jl|ja|jb|jae|jbe|jge|jle)\s' && echo "PASS: ct_memeq_32 contains 0 conditional jumps"
	@! objdump -d -M intel build/poly1305.o | awk '/<poly1305_finalize_reduce>:/,/^$$/' | grep -Eq '\s(je|jne|jz|jnz|jg|jl|ja|jb|jae|jbe|jge|jle)\s' && echo "PASS: poly1305_finalize_reduce contains 0 conditional jumps"

clean:
	rm -rf build sigil
