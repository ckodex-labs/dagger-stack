CC ?= cc
CFLAGS := -std=c11 -Wall -Wextra -Werror -pedantic -Wshadow -I../../abi

RUST_CARGO_TOML := ../../../client-core/rust/Cargo.toml
RUST_TARGET_DIR := ../../../client-core/rust/target-cabi
RUST_STATICLIB := $(RUST_TARGET_DIR)/debug/liblibdagger_ffi.a

ZIG_PKG_DIR := ../../../client-core/zig/libdagger-zig
ZIG_STATICLIB := $(ZIG_PKG_DIR)/zig-out/lib/libdagger_zig.a
UNAME_S := $(shell uname -s)
ZIG_CRYPTO_PREFIX ?= $(shell if [ -d /opt/homebrew/opt/openssl@3/lib ]; then echo "/opt/homebrew/opt/openssl@3"; elif [ -d /home/linuxbrew/.linuxbrew/opt/openssl@4/lib ]; then echo "/home/linuxbrew/.linuxbrew/opt/openssl@4"; fi)
COMMA := ,
ZIG_CRYPTO_LDFLAGS ?= $(if $(ZIG_CRYPTO_PREFIX),-L$(ZIG_CRYPTO_PREFIX)/lib -Wl$(COMMA)-rpath$(COMMA)$(ZIG_CRYPTO_PREFIX)/lib -lssl -lcrypto,-lssl -lcrypto)
ZIG_BUILD_FLAGS := $(if $(ZIG_CRYPTO_PREFIX),-Dcrypto-prefix=$(ZIG_CRYPTO_PREFIX),)
LINUX_NOEXECSTACK := $(if $(filter Linux,$(UNAME_S)),-Wl$(COMMA)-z$(COMMA)noexecstack,)

.PHONY: all test test-rust test-zig live-upstream-rust live-upstream-zig clean

all: harness

harness: harness.c stub_libdagger.c ../../abi/dagger.h
	$(CC) $(CFLAGS) -o harness harness.c stub_libdagger.c -lpthread

test: harness
	./harness

RUST_SOURCES := $(wildcard ../../../client-core/rust/libdagger-*/src/*.rs) $(wildcard ../../../client-core/rust/libdagger-*/Cargo.toml)

CARGO_OFFLINE_FLAG := $(if $(filter true 1,$(AIRGAP_OFFLINE) $(CARGO_NET_OFFLINE)),--offline,)

$(RUST_STATICLIB): $(RUST_SOURCES)
	RUSTFLAGS="-D warnings" cargo build $(CARGO_OFFLINE_FLAG) --locked --manifest-path $(RUST_CARGO_TOML) -p libdagger-ffi --target-dir $(RUST_TARGET_DIR)

harness-rust: harness.c $(RUST_STATICLIB) ../../abi/dagger.h
	$(CC) $(CFLAGS) -o harness-rust harness.c $(RUST_STATICLIB) $(LINUX_NOEXECSTACK) -lpthread -lm -ldl

test-rust: harness-rust
	DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} ./harness-rust

$(ZIG_STATICLIB): $(ZIG_PKG_DIR)/build.zig $(ZIG_PKG_DIR)/src/root.zig $(ZIG_PKG_DIR)/src/cabi.zig $(ZIG_PKG_DIR)/src/cnsa2_crypto.zig $(ZIG_PKG_DIR)/src/leased_scope.zig
	(cd $(ZIG_PKG_DIR) && zig build $(ZIG_BUILD_FLAGS))

harness-zig: harness.c $(ZIG_STATICLIB) ../../abi/dagger.h
	$(CC) $(CFLAGS) -o harness-zig harness.c $(ZIG_STATICLIB) $(ZIG_CRYPTO_LDFLAGS) $(LINUX_NOEXECSTACK) -lpthread -lm

test-zig: harness-zig
	DAGGER_SESSION_TOKEN=$${DAGGER_SESSION_TOKEN:-loopback-fixture} ./harness-zig

live-upstream-rust: live_upstream_test.c $(RUST_STATICLIB) ../../abi/dagger.h
	$(CC) $(CFLAGS) -o live-upstream-rust live_upstream_test.c $(RUST_STATICLIB) $(LINUX_NOEXECSTACK) -lpthread -lm -ldl

live-upstream-zig: live_upstream_test.c $(ZIG_STATICLIB) ../../abi/dagger.h
	$(CC) $(CFLAGS) -o live-upstream-zig live_upstream_test.c $(ZIG_STATICLIB) $(ZIG_CRYPTO_LDFLAGS) $(LINUX_NOEXECSTACK) -lpthread -lm

clean:
	rm -f harness harness-rust harness-zig live-upstream-rust live-upstream-zig *.o
