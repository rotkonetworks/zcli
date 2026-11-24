# zync-flyclient

FlyClient verification over the Zcash ZIP-221 chain history tree.

Every block header since Heartwood commits to a Merkle mountain range (MMR)
over the earlier blocks of its network-upgrade epoch. Each MMR node carries its
subtree's cumulative work, note commitment tree roots and shielded transaction
counts. Because that commitment sits in a proof-of-work header, a client that
checks a handful of headers and MMR paths learns, with high probability, that a
server's chain is the one miners built, without downloading every header.

This crate was split out of [`zync-core`](../zync-core) so a browser wallet can
verify proofs without `zync-core`'s Orchard and gRPC dependencies. `zync-core`
re-exports it as `zync_core::flyclient`. It also carries the server-side MMR
store, so `zidecar` and the verifier share one tree shape and one sampling rule.

## What is checked

Per epoch, newest first:

1. The committing header (the tip, or an older epoch's last block) has a valid
   Equihash solution and meets its own target.
2. The bagged MMR peaks hash to the root that header commits to: directly
   (`hashLightClientRoot`, Heartwood and Canopy) or through
   `hashBlockCommitments` (NU5 onward, ZIP-244).
3. Every sampled leaf sits on an authenticated path to a peak, its block header
   has valid proof of work, and the header matches the leaf (hash, time, nBits,
   work).
4. The samples cover work points drawn by Fiat-Shamir from the committed root,
   so the server cannot choose which blocks answer.
5. Epochs link through `hashPrevBlock` down to a compiled anchor block.

## What is not checked

- **Nullifiers.** They are not in the history tree. A wallet finds its spends
  by scanning blocks and matching nullifiers itself.
- **Difficulty adjustment between samples.** It is not re-derived; ZIP-221
  describes FlyClient's guarantee under Zcash's per-block adjustment as
  heuristic.
- **Total work, by `verify_flyclient` alone.** It sums whatever work the
  headers claim and only checks each target against the network's proof-of-work
  limit, so a chain of minimum-difficulty blocks passes. Either compare several
  servers (what `zcli` does) or use `verify_wallet`, below.

## Single-server wallets: floors

`verify_wallet` runs `verify_flyclient` from a compiled `Checkpoint` and then
`check_floors`:

- **Work floor:** chain work since the anchor is at least the checkpoint's,
  plus a quarter of the checkpoint's per-block work for every block past it.
- **Difficulty floor:** every checked header past the checkpoint carries at
  least a quarter of that per-block work.
- **Freshness:** the tip's timestamp is at most 90 minutes behind, or two hours
  ahead of, the caller's clock.
- **No rollback:** the tip is at least the height the caller has already seen.

The floors trade liveness for safety: if mainnet hashrate stayed more than 4x
below the checkpoint's, honest proofs would be refused until the checkpoint is
lowered. There is a compiled checkpoint for mainnet only
(`Checkpoint::compiled(Network::Testnet)` is `None`, because testnet's
minimum-difficulty rule allows pow-limit blocks).

## Usage

```rust
use zync_flyclient::{verify_wallet, Checkpoint, FlyParams, Network};

let chain = verify_wallet(
    &proof,                  // FlyClientProof
    Network::Mainnet,
    &FlyParams::default(),   // lambda = 40, tail = 16
    &Checkpoint::mainnet(),
    now_secs,
    last_seen_height,
)?;
let root = chain.tip_root();  // tree roots and counts as of the block before the tip
```

`FlyParams` is part of the protocol: prover and verifier must use the same
values.

Without floors, against a chosen anchor:

```rust
use zync_flyclient::{verify_flyclient, Anchor, FlyParams, Network};

let chain = verify_flyclient(
    &proof,
    Network::Mainnet,
    &FlyParams::default(),
    &Anchor::nu6_3_mainnet(),   // or Anchor::nu5_mainnet()
)?;
```

With the `proto` feature, decode zidecar's `GetFlyClientProof` response:

```rust
let response = zync_flyclient::proto::decode_response(&bytes)?;
// response.proof, response.anchor_height, response.burial
```

`verify_burial` opens a `Burial` against an already-verified proof and returns
the note commitment tree roots a block buried under the tip commits to.

## Modules

| Module | Purpose |
|--------|---------|
| `verify` | `verify_flyclient`, `verify_burial`, `Anchor`, `VerifiedChain` |
| `floor` | `Checkpoint`, `check_floors`, `verify_wallet` |
| `sampling` | `FlyParams` and the integer-only sampling rule shared by prover and verifier |
| `proof` | Proof types and the server-side assembly helpers |
| `store` | MMR shape helpers and `HistoryStore`, an in-memory tree for one epoch |
| `epochs` | `Network`, `Epoch`, `Schedule`: which upgrades carry which node format |
| `header` | Block header parsing, Equihash and target checks |
| `node` | `HistoryNode` (ZIP-221 V1, V2 with Orchard, V3 with Ironwood) |
| `proto` | Hand-declared prost messages for zidecar's response (`proto` feature) |

Network upgrades are not hardcoded. A `Schedule` comes from the upgrades
`zcash_protocol` knows (`Schedule::compiled`) or from any list of
`(activation height, branch id)` pairs (`Schedule::from_upgrades`). An unknown
upgrade gets the newest node format; if it changed the format, parsing fails and
proofs are rejected, not accepted wrongly.

## Features

| Feature | Default | Description |
|---------|---------|-------------|
| `proto` | no | Decode zidecar's `GetFlyClientProof` response; needs no `protoc` |

## Tests

```sh
cargo test -p zync-flyclient
```

`tests/live.rs` checks a proof captured from mainnet (`tests/fixtures/`).

To raise the mainnet checkpoint for a release, save a `FlyClientProofResponse`
from a zidecar as protobuf bytes and run:

```sh
FLY_PROOF=/abs/proof.pb FLY_LAMBDA=40 FLY_TAIL=16 \
  cargo test -p zync-flyclient --release --test live -- --ignored derive_checkpoint --nocapture
```

## License

MIT
