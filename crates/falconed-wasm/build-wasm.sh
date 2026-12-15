#!/bin/sh
# build falconed-wasm into zafu's packages/falconed-wasm (glue + .wasm)
# usage: ./build-wasm.sh [out-dir]
set -e

OUT_DIR="${1:-../../../zafu/packages/falconed-wasm}"

cd "$(dirname "$0")"
# the zcli workspace config enables atomics/shared memory for the proving
# blobs; this module is single-threaded, so it builds with plain flags
RUSTFLAGS="-C opt-level=3" cargo +stable build --release --lib --target wasm32-unknown-unknown
wasm-bindgen --target web --out-dir "$OUT_DIR" --out-name falconed_wasm \
  target/wasm32-unknown-unknown/release/falconed_wasm.wasm
if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt -O3 "$OUT_DIR/falconed_wasm_bg.wasm" -o "$OUT_DIR/falconed_wasm_bg.wasm"
fi

SIZE=$(wc -c < "$OUT_DIR/falconed_wasm_bg.wasm")
echo "falconed-wasm: ${SIZE} bytes -> $OUT_DIR"
