export PATH := /opt/homebrew/opt/rustup/bin:/usr/local/opt/rustup/bin:$(HOME)/.cargo/bin:$(PATH)

BIN := herdr-relay
DIST_DIR := dist
VERSION := v$(shell sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n1)

TARGET_DARWIN_ARM64 := aarch64-apple-darwin
TARGET_DARWIN_AMD64 := x86_64-apple-darwin
TARGET_LINUX_AMD64  := x86_64-unknown-linux-musl
TARGET_LINUX_ARM64  := aarch64-unknown-linux-musl
CHAOS_IMAGE         := herdr-relay-chaos:latest
CHAOS_PYTHON        ?= python3

ALL_TARGETS := \
	$(TARGET_DARWIN_ARM64) \
	$(TARGET_DARWIN_AMD64) \
	$(TARGET_LINUX_AMD64) \
	$(TARGET_LINUX_ARM64)

.DEFAULT_GOAL := help

.PHONY: help setup \
	build-darwin-arm64 build-darwin-amd64 build-darwin \
	build-linux-amd64 build-linux-arm64 build-linux \
	build-all dist check chaos clean

help:
	@printf "herdr-relay (%s) build targets:\n" "$(VERSION)"
	@printf "  make setup               Install all 4 rustup targets and verify zig + cargo-zigbuild\n"
	@printf "  make build-darwin-arm64  Build macOS arm64 release binary (%s)\n" "$(TARGET_DARWIN_ARM64)"
	@printf "  make build-darwin-amd64  Build macOS x86_64 release binary (%s)\n" "$(TARGET_DARWIN_AMD64)"
	@printf "  make build-darwin        Build both macOS targets\n"
	@printf "  make build-linux-amd64   Build static Linux x86_64 musl binary (%s)\n" "$(TARGET_LINUX_AMD64)"
	@printf "  make build-linux-arm64   Build static Linux arm64 musl binary (%s)\n" "$(TARGET_LINUX_ARM64)"
	@printf "  make build-linux         Build both static Linux musl targets\n"
	@printf "  make build-all           Build all 4 release binaries (Darwin + Linux musl)\n"
	@printf "  make dist                Build all 4 targets and package tar.gz + SHA256SUMS.txt in %s/\n" "$(DIST_DIR)"
	@printf "  make check               Run cargo fmt, clippy, and workspace tests\n"
	@printf "  make chaos               Build Linux ARM64 binary, chaos Docker image, and run C01-C08\n"
	@printf "  make clean               Remove %s/ and cargo build artifacts\n" "$(DIST_DIR)"

setup:
	@command -v rustup >/dev/null 2>&1 || { \
		echo "error: rustup not found. Install via https://rustup.rs or 'brew install rustup'." >&2; \
		exit 1; \
	}
	rustup target add $(ALL_TARGETS)
	@command -v zig >/dev/null 2>&1 || { \
		echo "error: zig not found. Install via 'brew install zig' or https://ziglang.org/download/." >&2; \
		exit 1; \
	}
	@command -v cargo-zigbuild >/dev/null 2>&1 || { \
		echo "error: cargo-zigbuild not found. Install via 'cargo install --locked cargo-zigbuild'." >&2; \
		exit 1; \
	}
	@echo "Setup complete: 4 rustup targets installed, zig and cargo-zigbuild ready."

build-darwin-arm64:
	cargo build --release --locked --target $(TARGET_DARWIN_ARM64) --bin $(BIN)

build-darwin-amd64:
	cargo build --release --locked --target $(TARGET_DARWIN_AMD64) --bin $(BIN)

build-darwin: build-darwin-arm64 build-darwin-amd64

build-linux-amd64:
	cargo zigbuild --release --locked --target $(TARGET_LINUX_AMD64) --bin $(BIN)
	@file target/$(TARGET_LINUX_AMD64)/release/$(BIN) | grep -q 'statically linked' || { \
		echo "error: target/$(TARGET_LINUX_AMD64)/release/$(BIN) is not statically linked" >&2; \
		file target/$(TARGET_LINUX_AMD64)/release/$(BIN) >&2; \
		exit 1; \
	}

build-linux-arm64:
	cargo zigbuild --release --locked --target $(TARGET_LINUX_ARM64) --bin $(BIN)
	@file target/$(TARGET_LINUX_ARM64)/release/$(BIN) | grep -q 'statically linked' || { \
		echo "error: target/$(TARGET_LINUX_ARM64)/release/$(BIN) is not statically linked" >&2; \
		file target/$(TARGET_LINUX_ARM64)/release/$(BIN) >&2; \
		exit 1; \
	}

build-linux: build-linux-amd64 build-linux-arm64

build-all: build-darwin build-linux

dist: build-all
	rm -rf $(DIST_DIR)
	mkdir -p $(DIST_DIR)
	@set -e; \
	for target in $(ALL_TARGETS); do \
		stage="$(BIN)-$(VERSION)-$$target"; \
		mkdir -p "$(DIST_DIR)/$$stage"; \
		cp "target/$$target/release/$(BIN)" "$(DIST_DIR)/$$stage/$(BIN)"; \
		cp LICENSE README.md README.zh-CN.md "$(DIST_DIR)/$$stage/"; \
		COPYFILE_DISABLE=1 tar -C "$(DIST_DIR)" -czf "$(DIST_DIR)/$$stage.tar.gz" "$$stage"; \
		rm -rf "$(DIST_DIR)/$$stage"; \
	done
	@set -e; \
	cd "$(DIST_DIR)"; \
	if command -v sha256sum >/dev/null 2>&1; then \
		sha256sum $(BIN)-$(VERSION)-*.tar.gz > SHA256SUMS.txt; \
	elif command -v shasum >/dev/null 2>&1; then \
		shasum -a 256 $(BIN)-$(VERSION)-*.tar.gz > SHA256SUMS.txt; \
	else \
		echo "error: checksum tool not found (need sha256sum or shasum)" >&2; \
		exit 1; \
	fi; \
	cat SHA256SUMS.txt

check:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings
	cargo test --workspace

chaos: build-linux-arm64
	docker build -t $(CHAOS_IMAGE) chaos
	$(CHAOS_PYTHON) chaos/run_chaos.py

clean:
	rm -rf $(DIST_DIR) && cargo clean
