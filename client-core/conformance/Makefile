CC ?= cc
CFLAGS := -std=c11 -Wall -Wextra -Werror -I../../specs/abi
HARNESS_CFLAGS := -std=c11 -Wall -Wextra -Werror -pedantic -I../../specs/abi

CARGO_TARGET_DIR ?= /tmp/libdagger-target
RUST_STATICLIB := $(CARGO_TARGET_DIR)/debug/liblibdagger_ffi.a
ZIG_PKG_DIR := ../zig/libdagger-zig
ZIG_STATICLIB := $(ZIG_PKG_DIR)/zig-out/lib/libdagger_zig.a
MAP_FILE := ../../specs/abi/libdagger.map
HARNESS_SRC := ../../specs/conformance/cabi-harness/harness.c
STUB_SRC := ../../specs/conformance/cabi-harness/stub_libdagger.c
OUT_DIR ?= /tmp/libdagger-conformance

UNAME_S := $(shell uname -s)
ZIG_CRYPTO_PREFIX ?= $(shell if [ -d /opt/homebrew/opt/openssl@3/lib ]; then echo "/opt/homebrew/opt/openssl@3"; elif [ -d /home/linuxbrew/.linuxbrew/opt/openssl@4/lib ]; then echo "/home/linuxbrew/.linuxbrew/opt/openssl@4"; elif [ -d /home/linuxbrew/.linuxbrew/opt/openssl@3/lib ]; then echo "/home/linuxbrew/.linuxbrew/opt/openssl@3"; fi)
COMMA := ,
ZIG_CRYPTO_LDFLAGS ?= $(if $(ZIG_CRYPTO_PREFIX),-L$(ZIG_CRYPTO_PREFIX)/lib -Wl$(COMMA)-rpath$(COMMA)$(ZIG_CRYPTO_PREFIX)/lib -lssl -lcrypto,-lssl -lcrypto)
LINUX_NOEXECSTACK := $(if $(filter Linux,$(UNAME_S)),-Wl$(COMMA)-z$(COMMA)noexecstack,)

# Cases that pass without pending owner decisions D1 (eval_async_is_async) and
# D2 (struct_size_accepts_zero_tail).
AUTHORIZED_CASES := backlog_does_not_hang poll_fd_matches_queue struct_size_rejects_nonzero_tail struct_size_rejects_short_and_absurd

.PHONY: test-rust test-zig linux-soname-rust linux-soname-zig verify-soname-script-elf check-windows-regressions clean

$(OUT_DIR):
	mkdir -p $(OUT_DIR)

test-rust: $(OUT_DIR)
	cd ../rust && CARGO_TARGET_DIR=$(CARGO_TARGET_DIR) cargo build --locked -p libdagger-ffi
	$(CC) $(CFLAGS) -o $(OUT_DIR)/gate-rust abi_regressions.c $(RUST_STATICLIB) $(LINUX_NOEXECSTACK) -lpthread -lm -ldl
	$(CC) $(CFLAGS) -o $(OUT_DIR)/gate-rust-1-2 abi_1_2_regressions.c $(RUST_STATICLIB) $(LINUX_NOEXECSTACK) -lpthread -lm -ldl
	DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} $(OUT_DIR)/gate-rust
	DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} $(OUT_DIR)/gate-rust-1-2

test-zig: $(OUT_DIR)
	cd $(ZIG_PKG_DIR) && zig build
	$(CC) $(CFLAGS) -o $(OUT_DIR)/gate-zig abi_regressions.c $(ZIG_STATICLIB) $(ZIG_CRYPTO_LDFLAGS) $(LINUX_NOEXECSTACK) -lpthread -lm
	$(CC) $(CFLAGS) -o $(OUT_DIR)/gate-zig-1-2 abi_1_2_regressions.c $(ZIG_STATICLIB) $(ZIG_CRYPTO_LDFLAGS) $(LINUX_NOEXECSTACK) -lpthread -lm
	DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} $(OUT_DIR)/gate-zig
	DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} $(OUT_DIR)/gate-zig-1-2

linux-soname-rust: $(OUT_DIR)
	@test "$(UNAME_S)" = "Linux" || { echo "error: linux-soname-rust requires a Linux host" >&2; exit 2; }
	cd ../rust && CARGO_TARGET_DIR=$(CARGO_TARGET_DIR) cargo build --locked -p libdagger-ffi
	sh ./link-linux-soname.sh --archive $(RUST_STATICLIB) --map $(MAP_FILE) --out $(OUT_DIR)/rust/libdagger.so.1 --extra-ldflags "-lpthread -lm -ldl -lgcc_s"
	$(CC) $(CFLAGS) -o $(OUT_DIR)/gate-rust-so abi_regressions.c -L$(OUT_DIR)/rust -Wl,-rpath,$(OUT_DIR)/rust -l:libdagger.so.1 -lpthread
	$(CC) $(CFLAGS) -o $(OUT_DIR)/gate-rust-1-2-so abi_1_2_regressions.c -L$(OUT_DIR)/rust -Wl,-rpath,$(OUT_DIR)/rust -l:libdagger.so.1 -lpthread
	$(CC) $(HARNESS_CFLAGS) -o $(OUT_DIR)/harness-rust-so $(HARNESS_SRC) -L$(OUT_DIR)/rust -Wl,-rpath,$(OUT_DIR)/rust -l:libdagger.so.1 -lpthread
	DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} $(OUT_DIR)/gate-rust-so
	DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} $(OUT_DIR)/gate-rust-1-2-so
	cd ../../specs/conformance/cabi-harness && DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} $(OUT_DIR)/harness-rust-so

linux-soname-zig: $(OUT_DIR)
	@test "$(UNAME_S)" = "Linux" || { echo "error: linux-soname-zig requires a Linux host" >&2; exit 2; }
	cd $(ZIG_PKG_DIR) && zig build
	sh ./link-linux-soname.sh --archive $(ZIG_STATICLIB) --map $(MAP_FILE) --out $(OUT_DIR)/zig/libdagger.so.1 --extra-ldflags "$(ZIG_CRYPTO_LDFLAGS) -lpthread -lm -ldl"
	$(CC) $(CFLAGS) -o $(OUT_DIR)/gate-zig-so abi_regressions.c -L$(OUT_DIR)/zig -Wl,-rpath,$(OUT_DIR)/zig -l:libdagger.so.1 -lpthread
	$(CC) $(CFLAGS) -o $(OUT_DIR)/gate-zig-1-2-so abi_1_2_regressions.c -L$(OUT_DIR)/zig -Wl,-rpath,$(OUT_DIR)/zig -l:libdagger.so.1 -lpthread
	$(CC) $(HARNESS_CFLAGS) -o $(OUT_DIR)/harness-zig-so $(HARNESS_SRC) -L$(OUT_DIR)/zig -Wl,-rpath,$(OUT_DIR)/zig -l:libdagger.so.1 -lpthread
	DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} $(OUT_DIR)/gate-zig-so
	DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} $(OUT_DIR)/gate-zig-1-2-so
	cd ../../specs/conformance/cabi-harness && DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} $(OUT_DIR)/harness-zig-so

# Cross-target ELF SONAME + version-script self-test (works on macOS and Linux using zig cc).
verify-soname-script-elf: $(OUT_DIR)
	zig cc -target x86_64-linux-gnu -std=c11 -fPIC -I../../specs/abi -c $(STUB_SRC) -o $(OUT_DIR)/stub_linux.o
	zig ar rcs $(OUT_DIR)/libstub_linux.a $(OUT_DIR)/stub_linux.o
	sh ./link-linux-soname.sh --archive $(OUT_DIR)/libstub_linux.a --map $(MAP_FILE) --out $(OUT_DIR)/stub/libdagger.so.1 --cc zig --target x86_64-linux-gnu --extra-ldflags "-lpthread"

check-windows-regressions:
	@if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then \
		x86_64-w64-mingw32-gcc -std=c11 -Wall -Wextra -Werror -fsyntax-only -I../../specs/abi abi_windows_regressions.c && \
		echo "check-windows-regressions: PASS"; \
	elif [ "$(REQUIRE_MINGW)" = "1" ]; then \
		echo "check-windows-regressions: ERROR (REQUIRE_MINGW=1 but x86_64-w64-mingw32-gcc not installed)" >&2; \
		exit 1; \
	else \
		echo "check-windows-regressions: SKIPPED (x86_64-w64-mingw32-gcc not installed)"; \
	fi

clean:
	rm -rf $(OUT_DIR)
