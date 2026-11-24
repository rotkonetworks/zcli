# maybe-rayon

Local fork of [`maybe-rayon`](https://crates.io/crates/maybe-rayon) 0.1.1, the
shim `halo2_proofs` uses to run with or without rayon.

The fork exists for wasm32 builds with atomics: it re-exports rayon's
submodules so `halo2_proofs` compiles against a real thread pool there, and
keeps upstream's single-threaded fallback everywhere else.

## Behaviour

| Build | Result |
|-------|--------|
| `threads` on, and a native target or wasm32 with atomics | Re-exports rayon |
| `threads` off, or wasm32 without atomics | Single-threaded stand-ins with the same names (`ThreadPoolBuilder`, `ThreadPool`, the `iter` traits) |

`threads` is on by default.

## Use

The root workspace, `voting-wasm`, `bin/poker` and `bin/pokerbot` each replace
the crates.io `maybe-rayon` with this directory through `[patch.crates-io]`, so
every crate in the dependency graph gets this copy. It is not meant to be
depended on directly.

Whether `threads` ends up enabled is decided by the crates above it. In the
browser builds of `zafu-wasm` it stays off for halo2's own parallelism and the
crate runs single-threaded; in the native `zcli` build it is on.

## License

MIT, as upstream.
