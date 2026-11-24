# frost-spend

FROST threshold spend authorization for Zcash Orchard. A t-of-n group holds one
Orchard spending key between them; the signatures they produce are ordinary
RedPallas spend authorizations, indistinguishable on chain from a single
signer's.

Shared by `zcli` (native) and `zafu-wasm` (browser). The crate is glue over
existing libraries and adds no cryptography of its own:

| Library | Used for |
|---------|----------|
| `zakura-reddsa-frost` | FROST(Pallas, BLAKE2b-512) ciphersuite |
| `frost-core`, `frost-rerandomized` (Zcash Foundation) | DKG, signing rounds, rerandomized aggregation |
| `zakura-orchard` | Full viewing key and address derivation |
| `frostito` | Nested FROST, hardened DKG, resharing |
| `ed25519-consensus` | Authenticating round messages |
| `snow`, `x25519-dalek`, `xeddsa` | Relay and round-2 package encryption |

## Modules

| Module | Purpose |
|--------|---------|
| `orchestrate` | High-level flows: dealer keygen, three-part DKG, signing rounds, aggregation. Inputs and outputs are hex strings, and every round message travels in an ed25519-signed envelope |
| `sign` | Signing bound to an Orchard sighash, with each action's `alpha` as the FROST randomizer |
| `keys` | FROST group key to Orchard `FullViewingKey` and addresses |
| `message` | Ephemeral per-session ed25519 identities and `SignedMessage` envelopes |
| `sealed` | Per-recipient encryption of DKG round-2 packages |
| `relay_cipher` | frostd-compatible end-to-end encryption that builds for wasm32 |
| `transport` | `FrostTransport` trait, so DKG and signing run over a relay, memos or anything else |
| `memo_codec` | ZIP-302 structured memos, with fragmentation, for carrying round data in notes |
| `nested` | Stake-weighted nested FROST: a validator holding several shares answers with one commitment and one response |
| `hierarchical` | Bridge custody: a 2-party outer key with a t-of-n inner group, plus reshare gating |
| `attestation` | Anchor attestations signed with the same FROST key over a SHA-256 pre-hash |

The crate root re-exports the FROST types (`frost`, `frost_keys`, `dkg`,
`round1`, `round2`, `Identifier`, `SigningPackage`), the rerandomized
`aggregate`, `RandomizedParams` and `Randomizer`, and `ed25519_consensus`.

## Flow

Key generation, either with a trusted dealer or by DKG:

```rust
use frost_spend::orchestrate::{dealer_keygen, dkg_part1, dkg_part2, dkg_part3};

// trusted dealer: 2-of-3
let dealt = dealer_keygen(2, 3)?;

// or distributed: each participant runs the three parts,
// exchanging the hex broadcasts between them
let round1 = dkg_part1(/* max_signers */ 3, /* min_signers */ 2)?;
```

Note the argument order differs: `dealer_keygen(min, max)` but
`dkg_part1(max, min)`.

Spending:

1. The coordinator builds the unsigned transaction and extracts the sighash and
   each action's `alpha`.
2. Signers run `sign_round1` and exchange commitments.
3. Each signer produces a share with `spend_sign_round2`. Use
   `spend_sign_round2_signed` when shares cross an untrusted channel (relay,
   memos): it wraps the share in a signed envelope bound to the sender.
4. The coordinator combines them with `spend_aggregate` into one RedPallas
   signature per action.

`sign_round2` and `aggregate_shares` are the generic variants that sign an
arbitrary message with a random randomizer; they exist for tests and utilities,
not for transactions.

## Viewing key

After key generation the group verifying key becomes the Orchard
`SpendValidatingKey` (`ak`). A separate `SpendingKey` supplies `nk` and `rivk`;
those affect scanning and address derivation only, so spending still needs
t-of-n signatures.

- `keys::derive_fvk` samples that key at random. Use it when one party (a
  dealer) derives the viewing key for everyone.
- `keys::derive_fvk_from_sk` takes the 32 bytes as input. In an interactive
  DKG one participant rolls them and broadcasts them, so everyone reconstructs
  the same viewing key; with `derive_fvk` each would get a different one.

A viewing key of this shape is not derivable from a single spending key, so
FROST-controlled addresses are not quantum-recoverable under the draft
[quantum recoverability ZIP](https://zips.z.cash/draft-ecc-quantum-recoverability).

## Features

| Feature | Default | Description |
|---------|---------|-------------|
| `wasm` | no | Enables `getrandom`'s JS backend for wasm32 builds |

## License

MIT
