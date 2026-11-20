#!/usr/bin/env bash
# Multi-threaded browser build (wasm-bindgen-rayon). Needs nightly + rust-src:
#   rustup component add rust-src --toolchain nightly
#   rustup target add wasm32-unknown-unknown --toolchain nightly
# The page using it must be cross-origin isolated (COOP: same-origin, COEP: require-corp).
set -euo pipefail
cd "$(dirname "$0")/.."

# Current nightlies no longer imply a shared, imported memory from +atomics alone, so the
# shared-memory and TLS linker flags are spelled out.
export RUSTFLAGS="-C target-feature=+atomics,+bulk-memory \
  -C link-arg=--shared-memory -C link-arg=--import-memory -C link-arg=--max-memory=4294967296 \
  -C link-arg=--export=__wasm_init_tls -C link-arg=--export=__tls_size \
  -C link-arg=--export=__tls_align -C link-arg=--export=__tls_base"
export CARGO_TARGET_DIR=target/mt

rustup run nightly wasm-pack build --release --target web --out-dir pkg-web-mt \
  -- --features wasm-threads -Z build-std=panic_abort,std
