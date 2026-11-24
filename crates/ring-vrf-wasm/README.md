# ring-vrf-wasm

Bandersnatch ring VRF prover for zafu pro membership proofs, compiled to WASM.

A subscriber proves "my key is one of the keys in the pro ring" without
revealing which one. The VRF output serves as a per-context alias: the same
for one context string, unlinkable across different ones.

This crate is the prover only. Verification runs natively in `zidecar`
(`bin/zidecar/src/ring_vrf.rs`).

## Exports

| Function | Purpose |
|----------|---------|
| `derive_ring_pubkey(zid_seed)` | Hex-encoded 32-byte Bandersnatch public key for a ZID seed. The extension registers it so it is included in the ring |
| `ring_vrf_prove(zid_seed, ring_keys_hex, my_index, context)` | Hex-encoded proof: the 32-byte VRF output followed by the ring proof (about 752 bytes) |

- `zid_seed`: the 32-byte ZID private seed (anything shorter than 16 bytes is
  rejected). The Bandersnatch key is
  derived from it with HKDF-SHA256 under the label `zafu-ring-vrf-v1`, so it is
  independent of other keys derived from the same seed.
- `ring_keys_hex`: comma-separated hex public keys of the ring members.
- `my_index`: the caller's position in that list.
- `context`: the epoch context string, for example `zafu-pro-2026-03-30`.

The suite is `BandersnatchSha512Ell2` from
[`ark-vrf`](https://crates.io/crates/ark-vrf).

## Build

```sh
./build-wasm.sh /path/to/output-dir
```

This runs `wasm-pack build --target web --release`. Pass the output directory
explicitly: the default in the script is a path on the maintainer's machine
(the zafu extension's `public/ring-vrf-wasm`).

The ring's KZG parameters (`data/bls12-381-srs-2-11-uncompressed-zcash.bin`,
about 590 KB) are embedded in the binary at compile time.

## License

The manifest does not declare a license of its own; the repository is MIT.
