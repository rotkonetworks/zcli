#!/bin/sh
# build mike-wasm into zafu's packages/mike-wasm (glue + .wasm; webpack emits the
# .wasm as its own file, fetched only under the pqContacts experiment)
# usage: ./build-wasm.sh [out-dir]
set -e

OUT_DIR="${1:-../../../zafu/packages/mike-wasm}"

cd "$(dirname "$0")"
# the zcli workspace config enables atomics/shared memory for the proving
# blobs; this module is single-threaded, so it builds with plain flags
RUSTFLAGS="-C opt-level=3" cargo +stable build --release --lib --target wasm32-unknown-unknown
wasm-bindgen --target web --out-dir "$OUT_DIR" --out-name mike_wasm \
  target/wasm32-unknown-unknown/release/mike_wasm.wasm
if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt -O3 "$OUT_DIR/mike_wasm_bg.wasm" -o "$OUT_DIR/mike_wasm_bg.wasm"
fi

SIZE=$(wc -c < "$OUT_DIR/mike_wasm_bg.wasm")
echo "mike-wasm: ${SIZE} bytes -> $OUT_DIR"
