//! falconed - ed25519 and Falcon-512 together, both must verify - as zafu's
//! ZID signature. A key is a pure function of a 32-byte seed (falconed's own
//! derivation, pinned by its vectors and by `derivation_vectors` below).
//!
//! Falcon signing is randomized: the caller hands in 48 fresh bytes from the
//! platform CSPRNG for every signature, expanded here by SHAKE256, so the
//! wasm needs no entropy source of its own.

use falconed::{Signature, SigningKey, VerifyingKey, SIGNATURE_SIZE, VERIFYING_KEY_SIZE};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

pub use falconed::{SIGNATURE_SIZE as SIG_BYTES, VERIFYING_KEY_SIZE as PUBLIC_KEY_BYTES};

/// Fresh bytes a signature needs from the caller.
pub const ENTROPY_BYTES: usize = 48;

/// The context every ZID signature is made under (falconed binds it, with the
/// whole key, into both halves): a falconed signature made for anything else
/// never verifies here.
pub const ZID_CONTEXT: &[u8] = b"zafu-zid-v1";

const SIGN_RNG_DOMAIN: &[u8] = b"zafu-falconed-sign-rng-v1";

/// SHAKE256(domain || entropy) as the signing RNG.
struct EntropyXof(sha3::Shake256Reader);

impl EntropyXof {
    fn new(entropy: &[u8]) -> Self {
        let mut h = Shake256::default();
        h.update(SIGN_RNG_DOMAIN);
        h.update(entropy);
        Self(h.finalize_xof())
    }
}

impl rand_core::TryRng for EntropyXof {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.0.read(&mut b);
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.0.read(&mut b);
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.0.read(dest);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for EntropyXof {}

fn seed_of(seed: &[u8]) -> Result<[u8; 32], String> {
    seed.try_into().map_err(|_| "falconed: seed must be 32 bytes".to_string())
}

/// A signing key held inside the wasm, so Falcon's key is expanded once, not
/// per signature. `free()` it (or let it drop) when done: it zeroizes.
#[wasm_bindgen]
pub struct FalconedKey {
    inner: SigningKey,
    public: [u8; VERIFYING_KEY_SIZE],
}

impl FalconedKey {
    pub fn from_seed(seed: &[u8]) -> Result<Self, String> {
        let mut s = seed_of(seed)?;
        let inner = SigningKey::from_seed(&s);
        s.zeroize();
        let public = inner
            .verifying_key()
            .map_err(|e| format!("falconed: {e:?}"))?
            .to_bytes();
        Ok(Self { inner, public })
    }

    pub fn sign_bytes(&self, message: &[u8], entropy: &[u8]) -> Result<[u8; SIGNATURE_SIZE], String> {
        if entropy.len() != ENTROPY_BYTES {
            return Err(format!("falconed: signing needs {ENTROPY_BYTES} fresh bytes"));
        }
        self.inner
            .sign_with_context(&mut EntropyXof::new(entropy), ZID_CONTEXT, message)
            .map(|s| s.to_bytes())
            .map_err(|e| format!("falconed: {e:?}"))
    }
}

#[wasm_bindgen]
impl FalconedKey {
    #[wasm_bindgen(constructor)]
    pub fn new(seed: &[u8]) -> Result<FalconedKey, JsError> {
        Self::from_seed(seed).map_err(|e| JsError::new(&e))
    }

    /// the 929-byte public key: ed25519 (32) || Falcon-512 (897)
    #[wasm_bindgen(js_name = publicKey)]
    pub fn public_key(&self) -> Vec<u8> {
        self.public.to_vec()
    }

    /// a 730-byte signature: ed25519 (64) || Falcon-512 (666)
    pub fn sign(&self, message: &[u8], entropy: &[u8]) -> Result<Vec<u8>, JsError> {
        self.sign_bytes(message, entropy)
            .map(|s| s.to_vec())
            .map_err(|e| JsError::new(&e))
    }
}

/// Both halves must verify; a malformed key or signature is simply false.
pub fn verify_bytes(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        <&[u8; VERIFYING_KEY_SIZE]>::try_from(public_key),
        <&[u8; SIGNATURE_SIZE]>::try_from(signature),
    ) else {
        return false;
    };
    let (Ok(vk), Ok(sig)) = (VerifyingKey::from_bytes(pk), Signature::from_bytes(sig)) else {
        return false;
    };
    vk.verify_with_context(ZID_CONTEXT, message, &sig).is_ok()
}

#[wasm_bindgen(js_name = falconedVerify)]
pub fn falconed_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    verify_bytes(public_key, message, signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    fn sha(b: &[u8]) -> String {
        let mut h = Shake256::default();
        h.update(b);
        let mut out = [0u8; 32];
        h.finalize_xof().read(&mut out);
        hex(&out)
    }

    #[test]
    fn signs_and_verifies() {
        let k = FalconedKey::from_seed(&[7; 32]).unwrap();
        let sig = k.sign_bytes(b"zid card", &[1; 48]).unwrap();
        assert!(verify_bytes(&k.public, b"zid card", &sig));
        assert!(!verify_bytes(&k.public, b"zid card!", &sig));
        let other = FalconedKey::from_seed(&[8; 32]).unwrap();
        assert!(!verify_bytes(&other.public, b"zid card", &sig));
    }

    #[test]
    fn a_broken_half_fails_the_whole() {
        let k = FalconedKey::from_seed(&[7; 32]).unwrap();
        let sig = k.sign_bytes(b"m", &[1; 48]).unwrap();
        let mut ed = sig;
        ed[3] ^= 1; // ed25519 half
        assert!(!verify_bytes(&k.public, b"m", &ed));
        let mut fa = sig;
        fa[100] ^= 1; // Falcon half
        assert!(!verify_bytes(&k.public, b"m", &fa));
        assert!(!verify_bytes(&k.public, b"m", &sig[..700]));
        assert!(!verify_bytes(&k.public[..900], b"m", &sig));
    }

    #[test]
    fn only_zid_context_signatures_verify() {
        // a plain falconed signature by the same key is not a ZID signature
        struct Fixed;
        impl rand_core::TryRng for Fixed {
            type Error = core::convert::Infallible;
            fn try_next_u32(&mut self) -> Result<u32, Self::Error> { Ok(1) }
            fn try_next_u64(&mut self) -> Result<u64, Self::Error> { Ok(1) }
            fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), Self::Error> { d.fill(1); Ok(()) }
        }
        impl rand_core::TryCryptoRng for Fixed {}
        let k = FalconedKey::from_seed(&[7; 32]).unwrap();
        let plain = k.inner.sign_with_rng(&mut Fixed, b"zid card").unwrap().to_bytes();
        assert!(!verify_bytes(&k.public, b"zid card", &plain));
        let zid = k.sign_bytes(b"zid card", &[1; 48]).unwrap();
        assert!(verify_bytes(&k.public, b"zid card", &zid));
    }

    #[test]
    fn fresh_entropy_gives_a_fresh_falcon_half() {
        let k = FalconedKey::from_seed(&[7; 32]).unwrap();
        let a = k.sign_bytes(b"m", &[1; 48]).unwrap();
        let b = k.sign_bytes(b"m", &[2; 48]).unwrap();
        assert_ne!(a[64..], b[64..]);
        assert!(k.sign_bytes(b"m", &[1; 47]).is_err());
    }

    /// Frozen: the key every ZID identity derives from its seed. Never edit.
    #[test]
    fn derivation_vectors() {
        let k = FalconedKey::from_seed(&[1; 32]).unwrap();
        assert_eq!(sha(&k.public), PK1_DIGEST);
    }

    const PK1_DIGEST: &str = "c5de0622b451f3d5549ecf7d02bd5f948655dd4207cd5caa05d64448bae0612c";
}
