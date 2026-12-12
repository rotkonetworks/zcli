# falconed-wasm

[falconed](https://github.com/rotkonetworks/falconed) (ed25519 and
Falcon-512 together, both must verify; Falcon from Pornin's fn-dsa 0.4) built
for zafu's ZID signatures. On wasm32, fn-dsa emulates floating point with
integer code written to be constant-time.

- `new FalconedKey(seed32)`: the key stays inside the wasm; `free()` zeroizes
- `key.publicKey()`: 929 bytes, ed25519 (32) || Falcon-512 (897)
- `key.sign(message, entropy48)`: 730 bytes, ed25519 (64) || Falcon-512 (666),
  both halves over `zafu-zid-v1`, the whole key and the message;
  `entropy48` is fresh platform CSPRNG output for every signature
- `falconedVerify(publicKey, message, signature)`: both halves, else false

falconed is pinned by commit (5cc281e, the 2026-12 audit fixes): its seed -> key derivation defines every ZID
identity. `derivation_vectors` freezes it here as well; a change there is a
migration, never a re-pin.

Build: `./build-wasm.sh [out-dir]` (default: a sibling zafu checkout's
`packages/falconed-wasm`). ~290 KB; in Node keygen ~6 ms, sign ~3 ms,
verify ~0.2 ms.
