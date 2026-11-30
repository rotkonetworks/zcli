# voting-wasm

Standalone WASM bindings for zafu shielded voting: the delegation PCZT and its
zero-knowledge proof, hot vote casting, and PIR non-membership proofs.

It is deliberately separate from [`zafu-wasm`](../zcash-wasm), the core wallet
module. The voting circuits must match the live voting chain, so this crate
and its dependencies ([`zcash-voting`](../zcash-voting),
[`pir-client`](../pir-client)) stay on Zakura Common 2.0 while the wallet has
moved to 4.0. The two cannot share a lockfile, so `voting-wasm` is its own
workspace root with its own `Cargo.lock`, excluded from the repository
workspace. The extension loads this module only when the voting UI opens.

## Exports

| Function | Purpose |
|----------|---------|
| `generate_voting_hotkey` | Create the hotkey that casts votes on the wallet's behalf |
| `build_delegation_pczt` | Build the governance PCZT that delegates voting weight to the hotkey, for the wallet to sign |
| `finalize_delegation` | Prove the delegation and assemble the fields to submit |
| `pir_fetch_imt_proofs` | Fetch nullifier non-membership proofs by PIR, through a JS `fetch` callback (wasm32 only) |
| `build_vote_commitment_wire`, `cast_vote_hot_wire` | Build and sign a cast-vote transaction with the hotkey |
| `build_vote_shares_from_recovery` | Build the helper shares for a vote once it is included on chain |
| `initThreadPool` | Start the rayon pool (`parallel` feature). Call once before any proving function |
| `voting_wasm_init_panic_hook` | Forward Rust panics to the JS console |

## Features

| Feature | Default | Description |
|---------|---------|-------------|
| `parallel` | no | Multi-threaded proving through rayon and `wasm-bindgen-rayon` |
| `selftest` | no | Exports `selftest_prove_delegation`, a synthetic K=14 proving probe for timing builds. Not in release blobs |

## Build

```sh
./build-wasm.sh /path/to/output-dir
```

Pass the output directory explicitly: the script's default is a path on the
maintainer's machine (the zafu extension's `public/voting-wasm`).

The script builds with nightly and `-Zbuild-std` with the `parallel` feature,
runs `wasm-bindgen --target web` and `wasm-opt -Oz`, then patches the
generated JS so it loads inside a browser extension (a directory import that
Chrome rejects, and a `blob:` worker that the extension's CSP refuses). It
needs `wasm-bindgen`, `wasm-opt` and `perl` on the path; set `WASM_OPT` to use
a specific binaryen.

The script unsets `RUSTFLAGS` on purpose. The required target features and
link arguments come from the repository's `.cargo/config.toml`, and a
command-line `RUSTFLAGS` would replace them and drop shared memory.

## Tests

`local_chain_e2e` compiles the same bindings natively and drives them against
a local single-validator [vote-sdk](https://github.com/valargroup/vote-sdk)
chain, checking that the chain finalizes a tally for the votes cast. It is
`#[ignore]`d because it needs a running `svoted`:

```sh
# from the repository root
VOTE_SDK=/path/to/vote-sdk SVOTED=/path/to/svoted SVOTE_HOME=/path/to/svhome \
VM_PRIVKEYS=<hex> crates/voting-wasm/scripts/local-vote-chain.sh start

VOTE_CHAIN_REST=http://127.0.0.1:21317 SVOTE_NODE=tcp://127.0.0.1:27657 \
SVOTE_HOME=/path/to/svhome SVOTED=/path/to/svoted \
cargo test --manifest-path crates/voting-wasm/Cargo.toml --release -- --ignored --nocapture local_chain
```

The wallet in this test is synthetic, so it touches neither Zcash mainnet nor a
PIR server. CI runs it in `.github/workflows/voting-e2e.yml`.

## License

MIT
