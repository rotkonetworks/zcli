# zoda-vss

secret sharing with a commitment, via reed-solomon coding over GF(2^8), plus an
erasure-coded frame transport for air-gapped QR codes.

based on observations from guillermo angeris: for messages larger than ~128
bits, a shamir sharing can be made verifiable with very little overhead.

note: this is VSS (verifiable secret sharing), not to be confused with
commonware's ZODA, which is a data availability coding scheme.

## security warning

this crate has not been audited. use at your own risk.

## secret sharing

- **threshold**: any t of n shares reconstruct the secret
- **committed**: the header carries a SHA-256 commitment to the polynomials, and
  reconstruction fails with `CommitmentMismatch` unless the shares interpolate
  to exactly those polynomials
- **low overhead**: the header is 34 bytes whatever the secret's length
  (threshold, total, 32-byte commitment)
- **no_std**: builds without `std` (needs `alloc`)

```rust
use zoda_vss::{Dealer, Player};

// 3-of-5 shares of a 32-byte secret
let secret = [0x42u8; 32];
let dealer = Dealer::new(3, 5);
let (header, shares) = dealer.share(&secret, &mut rng);

// any 3 shares reconstruct, and the result is checked against the header
let reconstructed = Player::reconstruct(&header, &shares[0..3])?;
assert_eq!(reconstructed, secret);
```

### what is and is not verified

the check happens in `Player::reconstruct`, not on a single share:

- the polynomials interpolated from the first t shares must hash to the
  header's commitment
- any further shares passed in must lie on those same polynomials

so players who hold the same header and reach the threshold either recover the
same secret or get an error. a wrong or tampered share is caught at that point.

`Share::verify(&header)` is only a format check: the index is in `1..=total`
and the data is not empty. it does **not** tell a player that their share is
consistent with the commitment. a single share cannot be checked on its own in
this scheme, because the commitment is a hash of the coefficients.

limits: `total` must be below 255, and `Dealer::new` panics on a zero threshold
or `total < threshold`.

### theory

1. each secret byte is the constant term of a degree-(t-1) polynomial
2. random coefficients fill the higher-degree terms
3. shares are the evaluations at points 1..=n
4. the header is SHA-256 over (t, n, all coefficients)
5. reconstruction is lagrange interpolation, then a commitment check

### comparison with polynomial commitments

| aspect | polynomial commitments | zoda-vss |
|--------|----------------------|------|
| header size | O(threshold) group elements | one hash |
| share checkable on its own | yes | no, only at reconstruction |
| verification cost | group operations | interpolation and one hash |
| homomorphic | yes | no |
| dealer construction | collective possible | dealer only |

use zoda-vss when bandwidth matters more than algebraic properties and it is
enough to detect a bad share at reconstruction. use polynomial commitments when
each party must be able to check its own share on receipt, or when commitments
need to be combined.

## qr transport

`zoda_vss::transport` splits a payload into k data frames and n-k parity
frames. `zcli` and `zafu-wasm` use it to move transactions between a wallet and
an air-gapped signer.

```rust
use zoda_vss::transport::{Decoder, Encoder};

let (frames, session_id) = Encoder::encode(payload, 3, 5); // 3-of-5

let mut decoder = Decoder::new();
for frame in &frames[..3] {
    decoder.receive(&frame.to_bytes())?;
}
let recovered = decoder.reconstruct()?;
```

- each frame is `session_id(8) || index(1) || data`; the session id is the
  first 8 bytes of SHA-256(payload), so a stray QR from another source is
  rejected on scan
- data frames are verbatim payload chunks; parity frames allow recovery when
  some are missed
- the reconstructed payload is checked against the full SHA-256 carried in
  frame 0
- `Encoder::encode_auto(payload, max_qr_bytes, redundancy_pct)` picks k and n
  from the payload size and the QR capacity

frame 0 carries the metadata (version, k, n, length, hash) and the decoder
needs it first: `receive` returns `NeedMetadataFirst` for any other frame that
arrives before it, and that frame has to be scanned again afterwards. so frame
0 is always one of the k frames.

## features

| feature | default | description |
|---------|---------|-------------|
| `std` | yes | `std::error::Error` impls; turn off for `no_std` |
| `serde` | no | `Serialize` / `Deserialize` on `Header` and `Share` |

## license

MIT OR Apache-2.0
