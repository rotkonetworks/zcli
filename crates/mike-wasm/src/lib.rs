//! MIKE (Module Isogeny Key Exchange), RigorousMIKE at NIST level I, as the
//! post-quantum half of zafu's contact key agreement. Two people derive the same
//! secret from each other's published keys alone, like X25519, so it can sit
//! beside X25519 in a NIKE without adding a message.
//!
//! The scheme is new (2026) and unaudited: callers combine its secret with an
//! X25519 secret, never use it alone.
//!
//! A key pair is a pure function of a 32-byte seed. The seed is expanded by
//! SHAKE256 under a fixed domain, so the derivation is ours and frozen by the
//! vectors in the tests below, not tied to the upstream KAT DRBG.

use mike_rs::mike::{MikeIPublicKey, MIKE_I};
use rand_core::{CryptoRng, RngCore};
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Bytes of an encoded public key.
pub const PUBLIC_KEY_BYTES: usize = 96;
/// Bytes of a seed.
pub const SEED_BYTES: usize = 32;
/// Bytes of a shared secret.
pub const SHARED_BYTES: usize = 32;

const KEYGEN_DOMAIN: &[u8] = b"zafu-mike-r1-keygen-v1";

/// SHAKE256 rate in bytes.
const RATE: usize = 136;

/// SHAKE256(domain || seed) as an RNG, so the scalar is a fixed function of the
/// seed. Our own sponge over keccak-f[1600] rather than sha3's reader: its state
/// gives the scalar back (the permutation inverts), and this one is wiped on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
struct SeedXof {
    state: [u64; 25],
    block: [u8; RATE],
    at: usize,
}

impl SeedXof {
    fn new(seed: &[u8; SEED_BYTES]) -> Self {
        let mut x = Self { state: [0; 25], block: [0; RATE], at: RATE };
        // one absorbed block: domain || seed || SHAKE padding (0x1f ... 0x80)
        let mut msg = [0u8; RATE];
        msg[..KEYGEN_DOMAIN.len()].copy_from_slice(KEYGEN_DOMAIN);
        msg[KEYGEN_DOMAIN.len()..KEYGEN_DOMAIN.len() + SEED_BYTES].copy_from_slice(seed);
        msg[KEYGEN_DOMAIN.len() + SEED_BYTES] ^= 0x1f;
        msg[RATE - 1] ^= 0x80;
        for (i, lane) in msg.chunks_exact(8).enumerate() {
            x.state[i] ^= u64::from_le_bytes(lane.try_into().unwrap());
        }
        msg.zeroize();
        x
    }

    fn squeeze(&mut self, dest: &mut [u8]) {
        for b in dest {
            if self.at == RATE {
                keccak::f1600(&mut self.state);
                for (i, lane) in self.state[..RATE / 8].iter().enumerate() {
                    self.block[i * 8..i * 8 + 8].copy_from_slice(&lane.to_le_bytes());
                }
                self.at = 0;
            }
            *b = self.block[self.at];
            self.at += 1;
        }
    }
}

impl RngCore for SeedXof {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.squeeze(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.squeeze(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.squeeze(dest);
    }
}

impl CryptoRng for SeedXof {}

fn seed_of(seed: &[u8]) -> Result<[u8; SEED_BYTES], String> {
    seed.try_into().map_err(|_| format!("mike: seed must be {SEED_BYTES} bytes"))
}

/// The public key for `seed`.
pub fn public_key(seed: &[u8]) -> Result<[u8; PUBLIC_KEY_BYTES], String> {
    let mut s = seed_of(seed)?;
    let kp = MIKE_I.keygen(&mut SeedXof::new(&s));
    s.zeroize();
    let (pk, _sk) = kp.map_err(|e| format!("mike: keygen failed: {e:?}"))?;
    let enc = pk.encode();
    enc.as_ref()
        .try_into()
        .map_err(|_| "mike: unexpected public key length".to_string())
}

/// The secret shared by the owner of `seed` and the owner of `peer_public_key`.
/// Fails on a key that is not a valid, canonical MIKE public key.
pub fn shared_secret(seed: &[u8], peer_public_key: &[u8]) -> Result<[u8; SHARED_BYTES], String> {
    if peer_public_key.len() != PUBLIC_KEY_BYTES {
        return Err(format!("mike: public key must be {PUBLIC_KEY_BYTES} bytes"));
    }
    let peer = MikeIPublicKey::decode(peer_public_key)
        .map_err(|e| format!("mike: invalid public key: {e:?}"))?;
    let mut s = seed_of(seed)?;
    let kp = MIKE_I.keygen(&mut SeedXof::new(&s));
    s.zeroize();
    let (_pk, sk) = kp.map_err(|e| format!("mike: keygen failed: {e:?}"))?;
    sk.shared_secret(&peer)
        .map_err(|e| format!("mike: key exchange refused: {e:?}"))
}

#[wasm_bindgen(js_name = mikePublicKey)]
pub fn mike_public_key(seed: &[u8]) -> Result<Vec<u8>, JsError> {
    public_key(seed).map(|k| k.to_vec()).map_err(|e| JsError::new(&e))
}

#[wasm_bindgen(js_name = mikeSharedSecret)]
pub fn mike_shared_secret(seed: &[u8], peer_public_key: &[u8]) -> Result<Vec<u8>, JsError> {
    shared_secret(seed, peer_public_key)
        .map(|k| k.to_vec())
        .map_err(|e| JsError::new(&e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn both_sides_agree() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let (pa, pb) = (public_key(&a).unwrap(), public_key(&b).unwrap());
        assert_ne!(pa, pb);
        assert_eq!(shared_secret(&a, &pb).unwrap(), shared_secret(&b, &pa).unwrap());
    }

    #[test]
    fn a_third_key_gets_a_different_secret() {
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let pb = public_key(&b).unwrap();
        let pc = public_key(&c).unwrap();
        assert_ne!(shared_secret(&a, &pb).unwrap(), shared_secret(&a, &pc).unwrap());
    }

    #[test]
    fn invalid_keys_are_refused() {
        let a = [1u8; 32];
        assert!(shared_secret(&a, &[0u8; PUBLIC_KEY_BYTES]).is_err());
        assert!(shared_secret(&a, &[0xffu8; PUBLIC_KEY_BYTES]).is_err());
        assert!(shared_secret(&a, &[0u8; 80]).is_err());
        let mut pk = public_key(&[2u8; 32]).unwrap();
        pk[5] ^= 1;
        assert!(shared_secret(&a, &pk).is_err());
        assert!(public_key(&[0u8; 31]).is_err());
    }

    /// The sponge is SHAKE256(domain || seed), byte for byte, over several blocks.
    #[test]
    fn seed_stream_is_shake256() {
        use sha3::digest::{ExtendableOutput, Update, XofReader};
        let seed = [7u8; 32];
        let mut want = [0u8; 500];
        let mut h = sha3::Shake256::default();
        h.update(KEYGEN_DOMAIN);
        h.update(&seed);
        h.finalize_xof().read(&mut want);
        let mut got = [0u8; 500];
        let mut x = SeedXof::new(&seed);
        x.fill_bytes(&mut got[..3]);
        x.fill_bytes(&mut got[3..200]);
        x.fill_bytes(&mut got[200..]);
        assert_eq!(got, want);
        x.zeroize();
        assert!(x.state.iter().all(|&l| l == 0) && x.block.iter().all(|&b| b == 0));
    }

    /// Frozen: changing these changes every contact's key. Never edit.
    #[test]
    fn derivation_vectors() {
        let pa = public_key(&[1u8; 32]).unwrap();
        let ss = shared_secret(&[1u8; 32], &public_key(&[2u8; 32]).unwrap()).unwrap();
        assert_eq!(hex(&pa), PK1);
        assert_eq!(hex(&ss), SS12);
    }

    const PK1: &str = "10e4c6609ca67f17f2878808cac965849d6561edd25cb487bdc8e9d7f1a702cc10dc88a91965cd83eaea277d41c7091b0a2d9367227dc7a8f8179dd010a358b6380dee6f3bc777562616845463311e3640506e33fb2491a5040809a56434321c";
    const SS12: &str = "df32c698dcccc23b4503c90305548421f8170166ae9f31b0403e6a26f32dd59d";
}
