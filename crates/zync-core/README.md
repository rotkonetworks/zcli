# zync-core

Zcash light client primitives shared by `zcli`, `zclid`, `zidecar` and the
license server: Orchard note scanning, gRPC clients, cross-verification helpers,
and FlyClient chain verification (re-exported from
[`zync-flyclient`](../zync-flyclient)).

> Earlier versions of this crate proved the header chain with ligerito and
> checked notes and nullifiers with NOMT merkle proofs. That system is retired.
> The `verifier`, `nomt`, `actions`, `prover` and `trace` modules no longer
> exist; the chain is now checked against Zcash's own proof of work.

## Trust model

1. **Chain.** `flyclient` checks a server's chain against proof of work through
   the ZIP-221 history tree that every header commits to, down to an anchor
   block compiled into the client. See the
   [`zync-flyclient` README](../zync-flyclient/README.md) for what is and is
   not checked.
2. **Notes and spends.** Found on the client by scanning every block. A note is
   accepted only if trial decryption succeeds *and* the commitment recomputed
   from the decrypted fields equals the `cmx` the server sent, so a server
   cannot forge a ciphertext that decrypts to an arbitrary value. Wallets find
   spends by matching their notes' nullifiers against the nullifiers in the
   scanned actions. Nothing about the wallet's notes is sent to the server.
3. **Cross-verification.** Tip hashes are compared across independent
   lightwalletd endpoints; at least 2/3 of the responding nodes must agree.

Scope: Orchard-format actions only. There is no Sapling support.

## Modules

| Module | Purpose |
|--------|---------|
| `flyclient` | Re-export of the `zync-flyclient` crate: FlyClient verification over the ZIP-221 history tree |
| `scanner` | Orchard trial decryption with `cmx` recomputation; sequential, or parallel with rayon |
| `sync` | Pure helpers: cross-verification tally, block hash comparison, memo ciphertext extraction |
| `endpoints` | Public lightwalletd endpoints used for cross-verification |
| `client` | gRPC clients for zidecar and lightwalletd (`client` feature) |
| `wasm_api` | `wasm-bindgen` exports of the constants and `sync` helpers (`wasm` feature) |
| `error` | `ZyncError` and `Result` |

Also re-exported at the crate root: `Scanner`, `BatchScanner`, `ScanAction`,
`DecryptedNote`, the Orchard key types (`OrchardFvk`, `IncomingViewingKey`,
`Scope`, `SpendingKey`), and the activation constants
(`ORCHARD_ACTIVATION_HEIGHT`, `IRONWOOD_ACTIVATION_HEIGHT`, their testnet
counterparts, `ACTIVATION_HASH_MAINNET`, `IRONWOOD_ACTIVATION_HASH_MAINNET`).

## Usage

### Note scanning

```rust
use zync_core::{ScanAction, Scanner, Scope};

// external scope: notes received from others
let scanner = Scanner::from_fvk(&fvk);
// or pick the scope (Scope::Internal finds change)
let change = Scanner::from_fvk_scoped(&fvk, Scope::Internal);

// parallel when the `parallel` feature is on, sequential otherwise
let found = scanner.scan(&actions);
for note in &found {
    println!("{} zat at height {}", note.value, note.block_height);
}
```

`ScanAction` carries the compact action as the server sends it: `nullifier`,
`cmx`, `ephemeral_key`, `enc_ciphertext`, `block_height` and
`position_in_block`.

`DecryptedNote::nullifier` is copied from the action the note was found in. It
is the nullifier that action reveals, not the nullifier of the new note, so it
cannot be used to detect a spend.

`BatchScanner` does that for you across blocks:

```rust
use zync_core::BatchScanner;

let mut batch = BatchScanner::from_fvk(&fvk);
for (height, actions) in blocks {
    batch.scan_block(height, &actions);
}
println!("balance: {} zat", batch.unspent_balance());
```

Built with `from_fvk`, it derives each found note's own nullifier from the
viewing key and counts the note as spent once a scanned action reveals it.
Built with `BatchScanner::new` from an incoming viewing key alone it cannot
derive nullifiers, so every note it finds stays unspent. It scans the external
scope, so change notes are not included.

### Chain verification

```rust
use zync_core::flyclient::{verify_wallet, Checkpoint, FlyParams, Network};

let checkpoint = Checkpoint::mainnet();
let chain = verify_wallet(
    &proof,               // FlyClientProof from zidecar
    Network::Mainnet,
    &FlyParams::default(),
    &checkpoint,
    now_secs,             // caller's clock
    last_seen_height,     // refuse a tip below this
)?;
```

### Cross-verification

```rust
use zync_core::endpoints::CROSSVERIFY_MAINNET;
use zync_core::sync::{hashes_match, CrossVerifyTally};

// handles the byte-order difference between lightwalletd and zidecar
assert!(hashes_match(&zidecar_hash, &lightwalletd_hash));

let tally = CrossVerifyTally { agree: 4, disagree: 1 };
assert!(tally.has_majority()); // needs >= ceil(2/3 * total)
```

`hashes_match` returns `true` when either hash is empty, so check for a missing
hash before relying on it.

### Memo extraction

```rust
use zync_core::sync::extract_enc_ciphertext;

// the 580-byte enc_ciphertext of the action matching cmx + epk in a raw V5 tx
if let Some(enc) = extract_enc_ciphertext(&raw_tx, &cmx, &epk) {
    // decrypt with try_note_decryption from your own orchard dependency
}
```

## Features

| Feature | Default | Description |
|---------|---------|-------------|
| `client` | yes | gRPC clients for zidecar and lightwalletd (tonic, tokio) |
| `parallel` | yes | rayon-based parallel note scanning |
| `wasm` | no | `wasm-bindgen` exports in `wasm_api` |
| `wasm-parallel` | no | `wasm` + `parallel` through `wasm-bindgen-rayon` (needs `SharedArrayBuffer`) |

For a WASM build, turn the defaults off:

```toml
zync-core = { version = "0.6", default-features = false, features = ["wasm-parallel"] }
```

Nothing in this repository builds `zync-core` for wasm32 today. The browser
wallet (`zafu-wasm`) depends on `zync-flyclient` directly, which avoids this
crate's Orchard and gRPC dependencies, and does its own scanning. If you do
build this crate for wasm32, follow the recipe in the
[`zcash-wasm` README](../zcash-wasm/README.md#build): nightly, `-Zbuild-std`,
and the target flags from the workspace `.cargo/config.toml`.

## Cross-verification endpoints

`endpoints::CROSSVERIFY_MAINNET`, one node per region from two operators, and
a third operator that routes one name to the nearest region:

| Endpoint | Operator | Region |
|----------|----------|--------|
| `na.zec.rocks` | zec.rocks | North America |
| `eu.zec.rocks` | zec.rocks | Europe |
| `ap.zec.rocks` | zec.rocks | Asia Pacific |
| `us.zec.stardust.rest` | Chainsafe | US |
| `eu.zec.stardust.rest` | Chainsafe | Europe |
| `jp.zec.stardust.rest` | Chainsafe | Japan |
| `rpc.fastz.cash` | Zcash Labs | Nearest region |

`endpoints::CROSSVERIFY_TESTNET` holds `testnet.zec.rocks` and
`testnet.fastz.cash`. The individual
`LIGHTWALLETD_*` constants are public too, and `client` re-exports all of them.

## License

MIT
