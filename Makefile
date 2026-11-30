# Raccourcis. Usage : make build | make test | make interop | make clean
CARGO_DIR := rust/satcrypt-frame
ENCODE    := build/debug/encode_frame
DECODE    := $(CARGO_DIR)/target/debug/decode_frame

.PHONY: all build build-cpp build-rust test test-cpp test-rust asan interop lint clean

all: build test interop

build: build-cpp build-rust

build-cpp:
	cmake --preset debug
	cmake --build --preset debug -j

build-rust:
	cargo build --manifest-path $(CARGO_DIR)/Cargo.toml

test: test-cpp test-rust

test-cpp: build-cpp
	ctest --preset debug

test-rust:
	cargo test --manifest-path $(CARGO_DIR)/Cargo.toml

asan:
	cmake --preset asan
	cmake --build --preset asan -j
	ctest --preset asan

# Test d'interopérabilité : le C++ écrit une trame, le Rust la relit.
interop: build
	$(ENCODE) 66 1 PING build/frame.bin
	$(DECODE) build/frame.bin

lint:
	cargo clippy --manifest-path $(CARGO_DIR)/Cargo.toml --all-targets -- -D warnings
	cargo fmt --manifest-path $(CARGO_DIR)/Cargo.toml --check

clean:
	rm -rf build $(CARGO_DIR)/target
