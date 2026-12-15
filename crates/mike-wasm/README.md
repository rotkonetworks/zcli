# mike-wasm

MIKE (Module Isogeny Key Exchange, Basso et al., ePrint 2026/2377), the
RigorousMIKE level I parameter set, compiled for zafu. It is a post-quantum
non-interactive key exchange: two people derive one secret from each other's
published 96-byte keys, with no message between them.

zafu uses it only beside X25519, hashing both secrets together, because the
scheme is new and unaudited.

- `mikePublicKey(seed32) -> pk96`
- `mikeSharedSecret(seed32, peerPk96) -> secret32` (refuses invalid keys)

A key pair is a fixed function of the seed: SHAKE256("zafu-mike-r1-keygen-v1"
|| seed) feeds the scalar sampler. `derivation_vectors` in `src/lib.rs` freezes
it; changing it changes every contact key.

`vendor/mike_rs` is tensor-MIKE/mike_rs at 29052e0 (Apache-2.0) with the two
changes in `ZAFU-PATCHES.diff`: the public key type is exported so a peer key
can be decoded, and the OS RNG moves to dev-dependencies so it builds for
wasm32-unknown-unknown.

Build: `./build-wasm.sh [out-dir]` (default: a sibling zafu checkout's
`packages/mike-wasm`).
