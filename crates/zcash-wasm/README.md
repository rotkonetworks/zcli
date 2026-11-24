# zcash-wasm (crate: `zafu-wasm`)

The wallet core of the [zafu](https://github.com/rotkonetworks/zafu) browser
extension, compiled to WASM. The directory is `zcash-wasm`; the package is
`zafu-wasm`, so build and test it with `-p zafu-wasm`.

`zcli` links the same crate natively (as an `rlib`), which is why transaction
building, proving and PCZT handling behave identically in the CLI and the
browser.

Shielded voting is not in this crate. It lives in the separate
[`voting-wasm`](../voting-wasm) module, which the extension loads only when the
voting UI opens.

## What it does

| Area | Where | Notes |
|------|-------|-------|
| Keys and addresses | `lib.rs` | Seed phrase or UFVK wallets, unified and transparent addresses, FVK export for cold signers |
| Scanning | `lib.rs` | Parallel trial decryption of Orchard and Ironwood actions, balance, memo decryption |
| Transactions | `lib.rs` | Unsigned transactions and PCZTs: Ironwood sends (single and multi-recipient), Orchard to Ironwood turnstile migration, shielding |
| Witnesses | `witness`, `note_tree` | Commitment tree tracking and merkle paths for both pools |
| Hot signing | `hot_sign` | Signs an already-proven PCZT from the seed, so the prover never holds spend authority |
| Cold signing | `lib.rs`, `ledger` | Sign requests and compact PCZT redaction for zigner (QR), and the APDU exchange for Ledger |
| FROST multisig | `frost` | Bindings over [`frost-spend`](../frost-spend): DKG, signing, spend authorization |
| Chain verification | `flyclient` | FlyClient proofs from a single zidecar, via [`zync-flyclient`](../zync-flyclient) |
| QR transport | `lib.rs` | UR frames and erasure-coded frames from [`zoda-vss`](../zoda-vss) |
| Transparent sends | `transparent_send` | Transparent payment with an `OP_RETURN` payload (THORChain deposits) |
| Door codes | `pake` | SPAKE2 over a short code's words, for pairing through a relay |
| Consensus parameters | `node_params` | Follows the branch id the node reports for NU7 |

## Features

| Feature | Default | Description |
|---------|---------|-------------|
| `parallel` | yes | rayon and `wasm-bindgen-rayon` for trial decryption; exports `init_thread_pool` |
| `multicore` | no | halo2's own multi-threaded proving. On in the native `zcli` build, deliberately off in the WASM builds |

## Build

WASM builds need nightly and `-Zbuild-std`. The workspace's
`.cargo/config.toml` defines the aliases and carries the required target
features and link arguments (atomics, shared memory, SIMD):

```sh
cargo +nightly wasm-parallel   # default features
cargo +nightly wasm-single     # --no-default-features, no rayon pool
```

Both produce the raw `.wasm` under
`target/wasm32-unknown-unknown/release/`. Generating the JS glue with
`wasm-bindgen` is a separate step; the zafu repository's `BUILD_PROVENANCE.md`
records the exact recipe.

Do not set `RUSTFLAGS` on the command line for these builds. It replaces the
whole flag array in `.cargo/config.toml` and silently drops shared memory,
which breaks the rayon pool and proving. For the same reason even the
single-threaded build requires `SharedArrayBuffer` at run time, so pages must
be served with COOP/COEP headers.

`pkg/` holds a checked-in build of the JS bindings.

## Tests

```sh
cargo test --release -p zafu-wasm
```

Use `--release`: the tests build a Halo 2 proving key and prove real bundles.

The `regtest_*` tests are `#[ignore]`d and need a zebrad regtest node. The
scripts start one and run them:

```sh
deploy/regtest/run-ironwood-e2e.sh
deploy/regtest/run-turnstile-e2e.sh
```

## License

MIT. The files under `src/ledger/` contain portions adapted from
[vizor-wallet](https://github.com/chainapsis/vizor-wallet) under Apache-2.0;
see [`LICENSE-APACHE-vizor`](LICENSE-APACHE-vizor).
