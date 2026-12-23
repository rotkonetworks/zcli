// pure PCZT (Partially Created Zcash Transaction) functions
// no filesystem, no async, no wallet — suitable for wasm compilation
//
// extracted from ops/airgap.rs for reuse in zafu-wasm

use orchard::builder::{Builder, BundleType};
use orchard::keys::{FullViewingKey, Scope};
use orchard::tree::Anchor;
use orchard::value::NoteValue;
use zcash_protocol::value::ZatBalance;

use crate::error::Error;
use crate::tx::OsRng10;
use crate::tx;

// -- FVK parsing --

/// parse zigner FVK export QR
/// supports:
/// - raw binary: [0x53][0x04][0x01] + flags + account(4 LE) + label_len(1) + label + fvk(96)
/// - UR string: "ur:zcash-fvk/..." (as exported by zigner android app)
pub fn parse_fvk_export(data: &[u8]) -> Result<([u8; 96], bool, u32, String), Error> {
    // check if data is a UR string (starts with "ur:")
    if let Ok(text) = std::str::from_utf8(data) {
        let text = text.trim();
        if text.starts_with("ur:") {
            return parse_fvk_from_ur(text);
        }
    }

    if data.len() < 3 {
        return Err(Error::Other("FVK export too short".into()));
    }
    if data[0] != 0x53 || data[1] != 0x04 || data[2] != 0x01 {
        return Err(Error::Other(format!(
            "not a zigner FVK export: {:02x}{:02x}{:02x}",
            data[0], data[1], data[2]
        )));
    }

    let mut offset = 3;

    // flags: bit0=mainnet, bit1=has_orchard, bit2=has_transparent
    if offset >= data.len() {
        return Err(Error::Other("FVK export truncated at flags".into()));
    }
    let flags = data[offset];
    let mainnet = flags & 0x01 != 0;
    offset += 1;

    // account index (4 bytes LE)
    if offset + 4 > data.len() {
        return Err(Error::Other("FVK export truncated at account".into()));
    }
    let account = u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ]);
    offset += 4;

    // label length + label
    if offset >= data.len() {
        return Err(Error::Other("FVK export truncated at label_len".into()));
    }
    let label_len = data[offset] as usize;
    offset += 1;
    if offset + label_len > data.len() {
        return Err(Error::Other("FVK export truncated at label".into()));
    }
    let label = String::from_utf8_lossy(&data[offset..offset + label_len]).to_string();
    offset += label_len;

    // orchard FVK (96 bytes)
    if offset + 96 > data.len() {
        return Err(Error::Other(format!(
            "FVK export truncated at fvk: need {} more bytes, have {}",
            96,
            data.len() - offset
        )));
    }
    let mut fvk = [0u8; 96];
    fvk.copy_from_slice(&data[offset..offset + 96]);

    Ok((fvk, mainnet, account, label))
}

/// parse FVK from UR string: "ur:zcash-accounts/<bytewords>"
fn parse_fvk_from_ur(ur_str: &str) -> Result<([u8; 96], bool, u32, String), Error> {
    let rest = ur_str.strip_prefix("ur:").unwrap_or(ur_str);
    let ur_type = rest.split('/').next().unwrap_or("");

    if !ur_type.starts_with("zcash") {
        return Err(Error::Other(format!(
            "wrong UR type '{}' — expected a zcash account export. \
             make sure zigner is showing the Zcash account QR, not {}",
            ur_type, ur_type
        )));
    }

    let (_kind, payload) =
        ur::ur::decode(ur_str).map_err(|e| Error::Other(format!("UR decode: {}", e)))?;

    // try parsing as zcash-accounts CBOR (Keystone/Zashi format from zigner)
    if payload.first() == Some(&0xa2) || payload.get(..3) == Some(&[0xd9, 0xc0, 0x31]) {
        return parse_zcash_accounts_cbor(&payload);
    }

    // try stripping CBOR byte string wrapper
    let inner = strip_cbor_bytes(&payload)?;

    // try as raw FVK export (0x53 0x04 0x01 header)
    if inner.len() >= 3 && inner[0] == 0x53 && inner[1] == 0x04 && inner[2] == 0x01 {
        return parse_fvk_raw(inner);
    }

    // raw 96-byte FVK
    if inner.len() == 96 {
        let mut fvk = [0u8; 96];
        fvk.copy_from_slice(inner);
        return Ok((fvk, true, 0, String::new()));
    }

    Err(Error::Other(format!(
        "UR payload not recognized: {} bytes, starts with {:02x?}",
        inner.len(),
        &inner[..inner.len().min(6)]
    )))
}

/// parse zcash-accounts CBOR (Keystone/Zashi format, as exported by zigner)
///
/// Top level: { 1: bstr seed_fingerprint, 2: [ account, ... ] }
/// Account:   #6.49203({ 1: tstr ufvk, 2: uint index, ? 3: tstr name,
///                       ? 4: bstr zid, ? 5: bstr bonsai_pubkey, ... })
///
/// zigner 0.20 adds key 5 (40-byte Bonsai PQ pubkey), so the account map has
/// up to 5 entries. Fields are read by key and any unknown key or trailing
/// field is skipped, so future extensions do not break the import.
fn parse_zcash_accounts_cbor(data: &[u8]) -> Result<([u8; 96], bool, u32, String), Error> {
    let mut offset = 0;

    // optional CBOR tag 49201 (zcash-accounts) around the top-level map
    if data.get(..3) == Some(&[0xd9, 0xc0, 0x31]) {
        offset += 3;
    }

    let top = cbor_read_len(data, &mut offset, 5)
        .map_err(|_| Error::Other("expected CBOR map for zcash-accounts".into()))?;

    let mut accounts: Option<(usize, usize)> = None;
    for _ in 0..top {
        match cbor_read_map_key(data, &mut offset)? {
            // key 2: accounts array
            Some(2) => {
                let count = cbor_read_len(data, &mut offset, 4)
                    .map_err(|_| Error::Other("expected CBOR array for accounts".into()))?;
                accounts = Some((offset, count));
                for _ in 0..count {
                    cbor_skip(data, &mut offset)?;
                }
            }
            // key 1: seed fingerprint, and any future top-level field
            _ => cbor_skip(data, &mut offset)?,
        }
    }

    let (mut offset, count) =
        accounts.ok_or_else(|| Error::Other("zcash-accounts export has no accounts".into()))?;
    if count == 0 {
        return Err(Error::Other(
            "zcash-accounts export has an empty accounts array".into(),
        ));
    }

    // optional tag 49203 (zcash-unified-full-viewing-key) around the account
    if data.get(offset..offset + 3) == Some(&[0xd9, 0xc0, 0x33]) {
        offset += 3;
    }

    let entries = cbor_read_len(data, &mut offset, 5)
        .map_err(|_| Error::Other("expected CBOR map for account".into()))?;

    let mut ufvk_str: Option<String> = None;
    let mut account = 0u32;
    let mut label = String::new();
    for _ in 0..entries {
        match cbor_read_map_key(data, &mut offset)? {
            Some(1) => ufvk_str = Some(cbor_read_text(data, &mut offset)?),
            Some(2) => account = cbor_read_uint(data, &mut offset)?,
            Some(3) => label = cbor_read_text(data, &mut offset)?,
            // key 4 zid pubkey, key 5 bonsai pubkey, and any future field
            _ => cbor_skip(data, &mut offset)?,
        }
    }

    let ufvk_str =
        ufvk_str.ok_or_else(|| Error::Other("zcash-accounts export has no UFVK".into()))?;
    let (fvk_bytes, mainnet) = decode_ufvk(&ufvk_str)?;
    Ok((fvk_bytes, mainnet, account, label))
}

/// read a CBOR head and return its major type and argument
fn cbor_read_head(data: &[u8], offset: &mut usize) -> Result<(u8, u64), Error> {
    let truncated = || Error::Other("CBOR truncated".into());
    let header = *data.get(*offset).ok_or_else(truncated)?;
    *offset += 1;
    let major = header >> 5;
    let additional = header & 0x1f;
    let arg = match additional {
        n @ 0..=23 => n as u64,
        24 => {
            let v = *data.get(*offset).ok_or_else(truncated)? as u64;
            *offset += 1;
            v
        }
        25 => {
            let b = data.get(*offset..*offset + 2).ok_or_else(truncated)?;
            *offset += 2;
            u16::from_be_bytes([b[0], b[1]]) as u64
        }
        26 => {
            let b = data.get(*offset..*offset + 4).ok_or_else(truncated)?;
            *offset += 4;
            u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64
        }
        27 => {
            let b = data.get(*offset..*offset + 8).ok_or_else(truncated)?;
            *offset += 8;
            u64::from_be_bytes(b.try_into().unwrap())
        }
        _ => {
            return Err(Error::Other(
                "CBOR: unsupported or indefinite length".into(),
            ))
        }
    };
    Ok((major, arg))
}

/// read a CBOR head of the expected major type and return its length/count
fn cbor_read_len(data: &[u8], offset: &mut usize, major: u8) -> Result<usize, Error> {
    let start = *offset;
    let (m, arg) = cbor_read_head(data, offset)?;
    if m != major {
        *offset = start;
        return Err(Error::Other(format!(
            "expected CBOR major type {}, got {}",
            major, m
        )));
    }
    usize::try_from(arg).map_err(|_| Error::Other("CBOR length too large".into()))
}

/// Read a map key: returns `Ok(Some(k))` for a uint key, or skips any other
/// key item and returns `Ok(None)` so the caller's fallback skips its value.
fn cbor_read_map_key(data: &[u8], offset: &mut usize) -> Result<Option<u32>, Error> {
    let header = *data
        .get(*offset)
        .ok_or_else(|| Error::Other("CBOR truncated".into()))?;
    if (header >> 5) == 0 {
        return cbor_read_uint(data, offset).map(Some);
    }
    cbor_skip(data, offset)?;
    Ok(None)
}

/// skip one CBOR item of any type (definite lengths only, bounded depth)
fn cbor_skip(data: &[u8], offset: &mut usize) -> Result<(), Error> {
    cbor_skip_depth(data, offset, 32)
}

fn cbor_skip_depth(data: &[u8], offset: &mut usize, depth: usize) -> Result<(), Error> {
    if depth == 0 {
        return Err(Error::Other("CBOR nesting too deep".into()));
    }
    let (major, arg) = cbor_read_head(data, offset)?;
    let arg = usize::try_from(arg).map_err(|_| Error::Other("CBOR length too large".into()))?;
    match major {
        0 | 1 | 7 => Ok(()),
        2 | 3 => {
            let end = offset
                .checked_add(arg)
                .filter(|&end| end <= data.len())
                .ok_or_else(|| Error::Other("CBOR truncated".into()))?;
            *offset = end;
            Ok(())
        }
        4 => {
            for _ in 0..arg {
                cbor_skip_depth(data, offset, depth - 1)?;
            }
            Ok(())
        }
        5 => {
            for _ in 0..arg {
                cbor_skip_depth(data, offset, depth - 1)?;
                cbor_skip_depth(data, offset, depth - 1)?;
            }
            Ok(())
        }
        6 => cbor_skip_depth(data, offset, depth - 1),
        _ => Err(Error::Other("CBOR: unsupported item".into())),
    }
}

fn cbor_read_text(data: &[u8], offset: &mut usize) -> Result<String, Error> {
    let len = cbor_read_len(data, offset, 3)?;
    let end = offset
        .checked_add(len)
        .filter(|&end| end <= data.len())
        .ok_or_else(|| Error::Other("CBOR text extends beyond data".into()))?;
    let s = std::str::from_utf8(&data[*offset..end])
        .map_err(|_| Error::Other("CBOR text not valid UTF-8".into()))?
        .to_string();
    *offset = end;
    Ok(s)
}

fn cbor_read_uint(data: &[u8], offset: &mut usize) -> Result<u32, Error> {
    let start = *offset;
    let (major, arg) = cbor_read_head(data, offset)?;
    if major != 0 {
        *offset = start;
        return Err(Error::Other(format!(
            "expected CBOR uint, got major {}",
            major
        )));
    }
    u32::try_from(arg).map_err(|_| Error::Other("CBOR: uint exceeds u32".into()))
}

fn decode_ufvk(ufvk: &str) -> Result<([u8; 96], bool), Error> {
    use zcash_address::unified::{Container, Encoding, Ufvk};

    let (network, _revision, ufvk) =
        Ufvk::decode(ufvk).map_err(|e| Error::Other(format!("UFVK decode: {}", e)))?;

    // NU6.3 fork: Ufvk::decode now yields a zcash_protocol NetworkType.
    let mainnet = matches!(network, zcash_protocol::consensus::NetworkType::Main);

    for item in ufvk.items() {
        if let zcash_address::unified::Fvk::Orchard(bytes) = item {
            return Ok((bytes, mainnet));
        }
    }

    Err(Error::Other("UFVK contains no orchard key".into()))
}

fn parse_fvk_raw(data: &[u8]) -> Result<([u8; 96], bool, u32, String), Error> {
    if data.len() < 3 || data[0] != 0x53 || data[1] != 0x04 || data[2] != 0x01 {
        return Err(Error::Other("not raw FVK export".into()));
    }

    let mut offset = 3;

    if offset >= data.len() {
        return Err(Error::Other("FVK export truncated at flags".into()));
    }
    let flags = data[offset];
    let mainnet = flags & 0x01 != 0;
    offset += 1;

    if offset + 4 > data.len() {
        return Err(Error::Other("FVK export truncated at account".into()));
    }
    let account = u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ]);
    offset += 4;

    if offset >= data.len() {
        return Err(Error::Other("FVK export truncated at label_len".into()));
    }
    let label_len = data[offset] as usize;
    offset += 1;
    if offset + label_len > data.len() {
        return Err(Error::Other("FVK export truncated at label".into()));
    }
    let label = String::from_utf8_lossy(&data[offset..offset + label_len]).to_string();
    offset += label_len;

    if offset + 96 > data.len() {
        return Err(Error::Other(format!(
            "FVK export truncated at fvk: need {} more bytes, have {}",
            96,
            data.len() - offset
        )));
    }
    let mut fvk = [0u8; 96];
    fvk.copy_from_slice(&data[offset..offset + 96]);

    Ok((fvk, mainnet, account, label))
}

fn strip_cbor_bytes(data: &[u8]) -> Result<&[u8], Error> {
    if data.is_empty() {
        return Err(Error::Other("empty CBOR data".into()));
    }

    let mut offset = 0;

    // skip CBOR tag if present (major type 6)
    if data[offset] >> 5 == 6 {
        let additional = data[offset] & 0x1f;
        offset += 1;
        match additional {
            0..=23 => {}
            24 => offset += 1,
            25 => offset += 2,
            26 => offset += 4,
            _ => {}
        }
    }

    if offset >= data.len() {
        return Err(Error::Other("CBOR: truncated after tag".into()));
    }

    let major = data[offset] >> 5;
    let additional = data[offset] & 0x1f;
    offset += 1;

    if major == 2 {
        let len = match additional {
            n @ 0..=23 => n as usize,
            24 => {
                if offset >= data.len() {
                    return Err(Error::Other("CBOR: truncated length".into()));
                }
                let l = data[offset] as usize;
                offset += 1;
                l
            }
            25 => {
                if offset + 2 > data.len() {
                    return Err(Error::Other("CBOR: truncated length".into()));
                }
                let l = u16::from_be_bytes([data[offset], data[offset + 1]]) as usize;
                offset += 2;
                l
            }
            _ => return Err(Error::Other("CBOR: unsupported length encoding".into())),
        };
        if offset + len > data.len() {
            return Err(Error::Other("CBOR: byte string extends beyond data".into()));
        }
        return Ok(&data[offset..offset + len]);
    }

    Ok(data)
}

// -- zigner QR protocol --

/// encode a sign request for zigner QR scanning
pub fn encode_sign_request(
    sighash: &[u8; 32],
    alphas: &[[u8; 32]],
    mainnet: bool,
    summary: &str,
) -> Vec<u8> {
    let mut data = Vec::new();

    // prelude: [0x53][0x04][0x02]
    data.push(0x53);
    data.push(0x04);
    data.push(0x02);

    // flags: bit 0 = mainnet
    data.push(if mainnet { 0x01 } else { 0x00 });

    // account index (always 0 for now)
    data.extend_from_slice(&0u32.to_le_bytes());

    // sighash
    data.extend_from_slice(sighash);

    // action count
    data.extend_from_slice(&(alphas.len() as u16).to_le_bytes());

    // alpha values
    for alpha in alphas {
        data.extend_from_slice(alpha);
    }

    // summary
    let summary_bytes = summary.as_bytes();
    data.extend_from_slice(&(summary_bytes.len() as u16).to_le_bytes());
    data.extend_from_slice(summary_bytes);

    data
}

/// parse zigner QR signature response
pub fn parse_sign_response(data: &[u8]) -> Result<(Vec<[u8; 64]>, [u8; 32]), Error> {
    if data.len() < 37 {
        return Err(Error::Transaction("response too short".into()));
    }
    if data[0] != 0x53 || data[1] != 0x04 || data[2] != 0x03 {
        return Err(Error::Transaction(format!(
            "invalid response prelude: {:02x}{:02x}{:02x}",
            data[0], data[1], data[2]
        )));
    }

    let mut offset = 3;

    // sighash
    let mut sighash = [0u8; 32];
    sighash.copy_from_slice(&data[offset..offset + 32]);
    offset += 32;

    // transparent sigs (skip)
    if offset + 2 > data.len() {
        return Err(Error::Transaction("response truncated at t_count".into()));
    }
    let t_count = u16::from_le_bytes([data[offset], data[offset + 1]]) as usize;
    offset += 2;
    for _ in 0..t_count {
        if offset + 2 > data.len() {
            return Err(Error::Transaction("response truncated at t_sig len".into()));
        }
        let sig_len = u16::from_le_bytes([data[offset], data[offset + 1]]) as usize;
        offset += 2 + sig_len;
    }

    // orchard sigs
    if offset + 2 > data.len() {
        return Err(Error::Transaction("response truncated at o_count".into()));
    }
    let o_count = u16::from_le_bytes([data[offset], data[offset + 1]]) as usize;
    offset += 2;

    let mut sigs = Vec::with_capacity(o_count);
    for _ in 0..o_count {
        if offset + 64 > data.len() {
            return Err(Error::Transaction(
                "response truncated at orchard sig".into(),
            ));
        }
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&data[offset..offset + 64]);
        sigs.push(sig);
        offset += 64;
    }

    Ok((sigs, sighash))
}

// -- PCZT build/complete --

fn blake2b_personal(personalization: &[u8; 16], data: &[u8]) -> [u8; 32] {
    let h = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(personalization)
        .hash(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(h.as_bytes());
    out
}

fn compute_pczt_orchard_digest(bundle: &orchard::pczt::Bundle) -> Result<[u8; 32], Error> {
    let mut compact_data = Vec::new();
    let mut memos_data = Vec::new();
    let mut noncompact_data = Vec::new();

    for action in bundle.actions() {
        compact_data.extend_from_slice(&action.spend().nullifier().to_bytes());
        compact_data.extend_from_slice(&action.output().cmx().to_bytes());
        let enc = &action.output().encrypted_note().enc_ciphertext;
        let epk = &action.output().encrypted_note().epk_bytes;
        compact_data.extend_from_slice(epk);
        compact_data.extend_from_slice(&enc[..52]);

        memos_data.extend_from_slice(&enc[52..564]);

        noncompact_data.extend_from_slice(&action.cv_net().to_bytes());
        noncompact_data.extend_from_slice(&<[u8; 32]>::from(action.spend().rk()));
        noncompact_data.extend_from_slice(&enc[564..580]);
        noncompact_data.extend_from_slice(&action.output().encrypted_note().out_ciphertext);
    }

    let compact_digest = blake2b_personal(b"ZTxIdOrcActCHash", &compact_data);
    let memos_digest = blake2b_personal(b"ZTxIdOrcActMHash", &memos_data);
    let noncompact_digest = blake2b_personal(b"ZTxIdOrcActNHash", &noncompact_data);

    let value_balance = i64::try_from(*bundle.value_sum())
        .map_err(|_| Error::Transaction("value_sum overflow".into()))?;

    let mut orchard_data = Vec::new();
    orchard_data.extend_from_slice(&compact_digest);
    orchard_data.extend_from_slice(&memos_digest);
    orchard_data.extend_from_slice(&noncompact_digest);
    // Legacy pre-NU6.3 V5 orchard digest (fail-closed at NU6.3+ via
    // `guard_pre_nu6_2_orchard_builder_allowed`). Post-NU6.3 ironwood airgap
    // spends use `build_ironwood_airgap_pczt_and_request` instead.
    orchard_data.push(
        bundle
            .flags()
            .to_byte(orchard::bundle::BundleVersion::orchard_v2())
            .ok_or_else(|| {
                Error::Transaction("orchard flags not representable in pre-NU6.3 format".into())
            })?,
    );
    orchard_data.extend_from_slice(&value_balance.to_le_bytes());
    orchard_data.extend_from_slice(&bundle.anchor().to_bytes());

    Ok(blake2b_personal(b"ZTxIdOrchardHash", &orchard_data))
}

/// state needed between prepare and complete phases
pub struct PcztState {
    pub pczt_bundle: orchard::pczt::Bundle,
    pub sighash: [u8; 32],
    pub alphas: Vec<[u8; 32]>,
    pub branch_id: u32,
    pub expiry_height: u32,
    pub t_output_scripts: Vec<(Vec<u8>, u64)>,
}

/// build PCZT bundle, prove, compute sighash, encode zigner QR
/// accepts FVK bytes (96) directly — no spending key needed
///
/// Orchard spends only, and fail-closed at/after NU6.3: the bundle protocol and
/// circuit below are pre-NU6.2, so the call is rejected up front rather than
/// proving for minutes into a transaction the node would refuse.
#[allow(clippy::too_many_arguments)]
pub fn build_pczt_and_qr(
    fvk_bytes: &[u8; 96],
    spends: &[(orchard::Note, orchard::tree::MerklePath)],
    z_outputs: &[(orchard::Address, u64, [u8; 512])],
    t_outputs: &[(String, u64)],
    change: u64,
    anchor: Anchor,
    anchor_height: u32,
    branch_id: u32,
    mainnet: bool,
) -> Result<(Vec<u8>, PcztState), Error> {
    // FAIL CLOSED, same gate as `tx::build_orchard_spend_tx`: this builder pins
    // the pre-NU6.2 orchard bundle version and circuit (see the TODO below), so
    // post-activation it would spend minutes proving and then produce a
    // transaction the node rejects — which the automated callers (zclid
    // spend/sweep, merchant, bridge, airgap) would retry forever.
    tx::guard_pre_nu6_2_orchard_builder_allowed(anchor_height, branch_id, mainnet)?;

    let fvk: FullViewingKey = FullViewingKey::from_bytes(fvk_bytes)
        .ok_or_else(|| Error::Transaction("invalid FVK bytes".into()))?;

    // NU6.3 fork: BundleType::Transactional replaced the `flags` field with
    // explicit spends_enabled/outputs_enabled; Builder::new gained a leading
    // BundleProtocol. orchard::bundle::Flags::ENABLED == spends+outputs enabled.
    // Historical pre-NU6.2 V5 orchard bundle format (gated off at NU6.3+).
    // Post-NU6.3 ironwood airgap spends use `build_ironwood_airgap_pczt_and_request`.
    let bundle_type = BundleType::Transactional {
        bundle_required: true,
        pad_to_minimum: None,
    };
    let mut builder = Builder::new(
        bundle_type,
        orchard::bundle::BundleVersion::orchard_insecure_v1(),
        orchard::bundle::Flags::ENABLED,
        anchor,
    )
    .expect("flags are representable under this bundle version");

    for (note, path) in spends {
        builder
            .add_spend(fvk.clone(), *note, path.clone())
            .map_err(|e| Error::Transaction(format!("add_spend: {:?}", e)))?;
    }

    for (addr, amount, memo) in z_outputs {
        let ovk = Some(fvk.to_ovk(Scope::External));
        builder
            .add_output(ovk, *addr, NoteValue::from_raw(*amount), *memo)
            .map_err(|e| Error::Transaction(format!("add_output: {:?}", e)))?;
    }

    if change > 0 {
        let change_addr = fvk.address_at(0u64, Scope::Internal);
        let ovk = Some(fvk.to_ovk(Scope::Internal));
        builder
            .add_output(
                ovk,
                change_addr,
                NoteValue::from_raw(change),
                crate::tx::ZIP302_NO_MEMO,
            )
            .map_err(|e| Error::Transaction(format!("add_output (change): {:?}", e)))?;
    }

    let mut rng = OsRng10;

    let (mut pczt_bundle, _meta) = builder
        .build_for_pczt(&mut rng)
        .map_err(|e| Error::Transaction(format!("build_for_pczt: {:?}", e)))?;

    // branch_id comes from the live chain (GetLightdInfo.consensus_branch_id)
    let expiry_height = anchor_height.saturating_add(100);

    let t_output_scripts: Vec<(Vec<u8>, u64)> = t_outputs
        .iter()
        .map(|(addr, amount)| {
            let script = tx::decode_t_address_script(addr, mainnet)?;
            Ok((script, *amount))
        })
        .collect::<Result<_, Error>>()?;

    let orchard_digest = compute_pczt_orchard_digest(&pczt_bundle)?;

    let header_data = {
        let mut d = Vec::new();
        d.extend_from_slice(&(5u32 | (1u32 << 31)).to_le_bytes());
        d.extend_from_slice(&0x26A7270Au32.to_le_bytes());
        d.extend_from_slice(&branch_id.to_le_bytes());
        d.extend_from_slice(&0u32.to_le_bytes());
        d.extend_from_slice(&expiry_height.to_le_bytes());
        d
    };
    let header_digest = blake2b_personal(b"ZTxIdHeadersHash", &header_data);

    let transparent_digest = if t_output_scripts.is_empty() {
        blake2b_personal(b"ZTxIdTranspaHash", &[])
    } else {
        let prevouts_digest = blake2b_personal(b"ZTxIdPrevoutHash", &[]);
        let sequence_digest = blake2b_personal(b"ZTxIdSequencHash", &[]);
        let mut outputs_data = Vec::new();
        for (script, amount) in &t_output_scripts {
            outputs_data.extend_from_slice(&amount.to_le_bytes());
            outputs_data.extend_from_slice(&tx::compact_size(script.len() as u64));
            outputs_data.extend_from_slice(script);
        }
        let outputs_digest = blake2b_personal(b"ZTxIdOutputsHash", &outputs_data);
        let mut d = Vec::new();
        d.extend_from_slice(&prevouts_digest);
        d.extend_from_slice(&sequence_digest);
        d.extend_from_slice(&outputs_digest);
        blake2b_personal(b"ZTxIdTranspaHash", &d)
    };

    let sapling_digest = blake2b_personal(b"ZTxIdSaplingHash", &[]);

    let sighash_personal = {
        let mut p = [0u8; 16];
        p[..12].copy_from_slice(b"ZcashTxHash_");
        p[12..16].copy_from_slice(&branch_id.to_le_bytes());
        p
    };
    let sighash = {
        let mut d = Vec::new();
        d.extend_from_slice(&header_digest);
        d.extend_from_slice(&transparent_digest);
        d.extend_from_slice(&sapling_digest);
        d.extend_from_slice(&orchard_digest);
        blake2b_personal(&sighash_personal, &d)
    };

    pczt_bundle
        .finalize_io(sighash.into(), rng)
        .map_err(|e| Error::Transaction(format!("finalize_io: {}", e)))?;

    // NU6.3 fork: ProvingKey::build takes an OrchardCircuitVersion.
    // Historical pre-NU6.2 V5 proving key (gated off at NU6.3+). Post-NU6.3
    // ironwood proving uses `OrchardCircuitVersion::PostNu6_3` inside
    // `build_ironwood_airgap_pczt_and_request`.
    // Common 3.0 refuses the pre-NU6.3 circuits, so this V5 path errors here.
    let pk = orchard::circuit::ProvingKey::build(
        orchard::circuit::OrchardCircuitVersion::InsecurePreNu6_2,
    )
    .map_err(|e| Error::Transaction(format!("orchard proving key: {e:?}")))?;
    pczt_bundle
        .create_proof(&pk, rng)
        .map_err(|e| Error::Transaction(format!("create_proof: {}", e)))?;

    // extract alphas for non-dummy actions
    let mut alphas = Vec::new();
    for action in pczt_bundle.actions() {
        if action.spend().spend_auth_sig().is_none() {
            let alpha =
                action.spend().alpha().as_ref().ok_or_else(|| {
                    Error::Transaction("missing alpha on non-dummy action".into())
                })?;
            alphas.push(alpha.to_bytes());
        }
    }

    let summary = if !z_outputs.is_empty() {
        let total_z: u64 = z_outputs.iter().map(|(_, v, _)| *v).sum();
        format!("Send {:.8} ZEC (shielded)", total_z as f64 / 1e8)
    } else {
        let total_t: u64 = t_outputs.iter().map(|(_, v)| *v).sum();
        format!("Send {:.8} ZEC → transparent", total_t as f64 / 1e8)
    };

    let qr_data = encode_sign_request(&sighash, &alphas, mainnet, &summary);

    let state = PcztState {
        pczt_bundle,
        sighash,
        alphas,
        branch_id,
        expiry_height,
        t_output_scripts,
    };

    Ok((qr_data, state))
}

/// apply external signatures, extract authorized bundle, serialize v5 tx
pub fn complete_pczt_tx(mut state: PcztState, orchard_sigs: &[[u8; 64]]) -> Result<Vec<u8>, Error> {
    // apply signatures to non-dummy actions
    let mut sig_idx = 0;
    for action in state.pczt_bundle.actions_mut() {
        if action.spend().spend_auth_sig().is_none() {
            let sig = orchard::primitives::redpallas::Signature::<
                orchard::primitives::redpallas::SpendAuth,
            >::from(orchard_sigs[sig_idx]);
            action
                .apply_signature(state.sighash, sig)
                .map_err(|e| Error::Transaction(format!("apply_signature: {}", e)))?;
            sig_idx += 1;
        }
    }

    // extract to Bundle<Unbound>
    let bundle = state
        .pczt_bundle
        .extract::<ZatBalance>()
        .map_err(|e| Error::Transaction(format!("extract: {}", e)))?
        .ok_or_else(|| Error::Transaction("extract returned None".into()))?;

    // apply binding signature
    let rng = OsRng10;
    let authorized = bundle
        .apply_binding_signature(state.sighash.into(), rng)
        .map_err(|e| Error::Transaction(format!("binding signature verification failed: {e:?}")))?;

    // serialize v5 transaction
    let mut tx_bytes = Vec::new();

    // header
    tx_bytes.extend_from_slice(&(5u32 | (1u32 << 31)).to_le_bytes());
    tx_bytes.extend_from_slice(&0x26A7270Au32.to_le_bytes());
    tx_bytes.extend_from_slice(&state.branch_id.to_le_bytes());
    tx_bytes.extend_from_slice(&0u32.to_le_bytes()); // nLockTime
    tx_bytes.extend_from_slice(&state.expiry_height.to_le_bytes());

    // transparent inputs (none for orchard spend)
    tx_bytes.extend_from_slice(&tx::compact_size(0));

    // transparent outputs
    if state.t_output_scripts.is_empty() {
        tx_bytes.extend_from_slice(&tx::compact_size(0));
    } else {
        tx_bytes.extend_from_slice(&tx::compact_size(state.t_output_scripts.len() as u64));
        for (script, amount) in &state.t_output_scripts {
            tx_bytes.extend_from_slice(&amount.to_le_bytes());
            tx_bytes.extend_from_slice(&tx::compact_size(script.len() as u64));
            tx_bytes.extend_from_slice(script);
        }
    }

    // sapling (none)
    tx_bytes.extend_from_slice(&tx::compact_size(0));
    tx_bytes.extend_from_slice(&tx::compact_size(0));

    // orchard bundle
    tx::serialize_orchard_bundle(&authorized, &mut tx_bytes)?;

    Ok(tx_bytes)
}

// -- Zigner PCZT envelope (0x03 full / 0x05 compact -> 0x07 compact / 0x03 full) --
//
// Matches zigner's `pczt_signing::envelope` wire format byte-for-byte:
//   0x03 request:  [0x53, 0x04, 0x03] || signer_redacted_pczt
//   0x05 request:  [0x53, 0x04, 0x05] || compact_redacted_pczt
//   0x03 response: [0x53, 0x04, 0x03] || sha256(signed_pczt):32 || len:u32 LE || signed_pczt
//   0x07 response: [0x53, 0x04, 0x07] || ver_len:u8 || version || sig_count:u16 LE ||
//                  sig_count * (pool:u8 || action_index:u32 LE || signature:64)

pub const ZIGNER_PRELUDE: u8 = 0x53;
pub const ZIGNER_CRYPTO_ZCASH: u8 = 0x04;
pub const ZIGNER_TX_PCZT_SINGLE: u8 = 0x03;
pub const ZIGNER_TX_PCZT_SINGLE_COMPACT: u8 = 0x05;
pub const ZIGNER_TX_PCZT_SINGLE_COMPACT_RESPONSE: u8 = 0x07;
pub const ZIGNER_COMPACT_RESPONSE_VERSION: &str = "1";
pub const ZIGNER_POOL_ORCHARD: u8 = 0;
pub const ZIGNER_POOL_IRONWOOD: u8 = 1;

/// One RedPallas spend-auth signature contribution from a Zigner compact (`0x07`) response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureContribution {
    /// `ZIGNER_POOL_ORCHARD` (0) or `ZIGNER_POOL_IRONWOOD` (1).
    pub pool: u8,
    pub action_index: u32,
    pub signature: [u8; 64],
}

/// Parsed Zigner PCZT signing response (compact `0x07` or full signed PCZT `0x03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZignerPcztResponse {
    /// `tx_type 0x07`: compact signatures-only response.
    Compact {
        version: String,
        signatures: Vec<SignatureContribution>,
    },
    /// `tx_type 0x03`: full signed PCZT response (SHA-256 integrity verified).
    Full { signed_pczt: Vec<u8> },
}

/// Wrap a redacted PCZT in a Zigner single-message QR envelope.
///
/// `compact == true` emits `[0x53, 0x04, 0x05]` (expecting a `0x07` compact
/// signatures-only response); `compact == false` emits `[0x53, 0x04, 0x03]`
/// (expecting a `0x03` full signed PCZT response).
pub fn encode_pczt_sign_request(pczt_bytes: &[u8], compact: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + pczt_bytes.len());
    out.push(ZIGNER_PRELUDE);
    out.push(ZIGNER_CRYPTO_ZCASH);
    out.push(if compact {
        ZIGNER_TX_PCZT_SINGLE_COMPACT
    } else {
        ZIGNER_TX_PCZT_SINGLE
    });
    out.extend_from_slice(pczt_bytes);
    out
}

/// Parse a Zigner PCZT signing response (`0x07` compact or `0x03` full).
pub fn parse_pczt_sign_response(data: &[u8]) -> Result<ZignerPcztResponse, Error> {
    use sha2::{Digest, Sha256};

    let [prelude, crypto, tx_type, rest @ ..] = data else {
        return Err(Error::Transaction("zigner response shorter than prelude".into()));
    };
    if *prelude != ZIGNER_PRELUDE {
        return Err(Error::Transaction(format!(
            "not a zigner payload (prelude 0x{prelude:02x})"
        )));
    }
    if *crypto != ZIGNER_CRYPTO_ZCASH {
        return Err(Error::Transaction(format!(
            "not a zcash zigner payload (crypto 0x{crypto:02x})"
        )));
    }

    match *tx_type {
        ZIGNER_TX_PCZT_SINGLE_COMPACT_RESPONSE => {
            let (&ver_len, rest) = rest
                .split_first()
                .ok_or_else(|| Error::Transaction("compact response truncated at version len".into()))?;
            let ver_len = ver_len as usize;
            if rest.len() < ver_len {
                return Err(Error::Transaction("compact response truncated at version".into()));
            }
            let (ver_bytes, rest) = rest.split_at(ver_len);
            let version = std::str::from_utf8(ver_bytes)
                .map_err(|_| Error::Transaction("compact response version is not valid UTF-8".into()))?
                .to_string();
            if version != ZIGNER_COMPACT_RESPONSE_VERSION {
                return Err(Error::Transaction(format!(
                    "unsupported compact response version '{version}' (expected '{ZIGNER_COMPACT_RESPONSE_VERSION}')"
                )));
            }
            if rest.len() < 2 {
                return Err(Error::Transaction("compact response truncated at sig_count".into()));
            }
            let sig_count = u16::from_le_bytes([rest[0], rest[1]]) as usize;
            let mut body = &rest[2..];
            let needed = sig_count
                .checked_mul(69)
                .ok_or_else(|| Error::Transaction("compact response sig_count overflow".into()))?;
            if body.len() != needed {
                return Err(Error::Transaction(format!(
                    "compact response length mismatch: expected {needed} bytes for {sig_count} signature(s), got {}",
                    body.len()
                )));
            }
            let mut signatures = Vec::with_capacity(sig_count);
            for _ in 0..sig_count {
                let pool = body[0];
                if !matches!(pool, ZIGNER_POOL_ORCHARD | ZIGNER_POOL_IRONWOOD) {
                    return Err(Error::Transaction(format!(
                        "compact response has unknown value pool tag 0x{pool:02x}"
                    )));
                }
                let action_index = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
                let mut signature = [0u8; 64];
                signature.copy_from_slice(&body[5..69]);
                signatures.push(SignatureContribution {
                    pool,
                    action_index,
                    signature,
                });
                body = &body[69..];
            }
            Ok(ZignerPcztResponse::Compact {
                version,
                signatures,
            })
        }
        ZIGNER_TX_PCZT_SINGLE => {
            if rest.len() < 36 {
                return Err(Error::Transaction(
                    "full PCZT response truncated before digest and length".into(),
                ));
            }
            let expected_digest = &rest[..32];
            let pczt_len = u32::from_le_bytes([rest[32], rest[33], rest[34], rest[35]]) as usize;
            let body = &rest[36..];
            if body.len() != pczt_len {
                return Err(Error::Transaction(format!(
                    "full PCZT response length mismatch: header declares {pczt_len} bytes, got {}",
                    body.len()
                )));
            }
            let actual_digest = Sha256::digest(body);
            if actual_digest.as_slice() != expected_digest {
                return Err(Error::Transaction(
                    "full PCZT response SHA-256 integrity digest mismatch".into(),
                ));
            }
            Ok(ZignerPcztResponse::Full {
                signed_pczt: body.to_vec(),
            })
        }
        other => Err(Error::Transaction(format!(
            "unsupported zigner PCZT response tx_type 0x{other:02x} (expected 0x07 compact or 0x03 full)"
        ))),
    }
}

/// State retained by the watch-only/hot machine between building a Zigner
/// ironwood PCZT sign request and finalizing the signed V6 transaction.
#[cfg(feature = "cli")]
pub struct IronwoodAirgapState {
    /// Unredacted proven PCZT (retains FVK so `apply_ironwood_signature` can
    /// verify nullifiers and `TransactionExtractor` can verify proofs). Never
    /// leaves the local machine.
    pub retained_pczt_bytes: Vec<u8>,
    /// Shielded sighash computed from the signer-redacted PCZT.
    pub sighash: [u8; 32],
    /// Number of real ironwood spends requiring external signatures.
    pub spend_count: usize,
}

/// Build and prove a V6 ironwood spend PCZT with FVK only, redact it with
/// lossless compaction for Zigner (`0x05`), and return `(request_bytes, state)`.
#[cfg(feature = "cli")]
#[allow(clippy::too_many_arguments)]
pub fn build_ironwood_airgap_pczt_and_request(
    fvk_bytes: &[u8; 96],
    prepared: Vec<(orchard::Note, orchard::tree::MerklePath)>,
    recipient: &str,
    amount: u64,
    fee: u64,
    ironwood_anchor: Anchor,
    target_height: u32,
    branch_id: u32,
    memo: zcash_protocol::memo::MemoBytes,
    mainnet: bool,
) -> Result<(Vec<u8>, IronwoodAirgapState), Error> {
    if mainnet {
        build_ironwood_airgap_pczt_and_request_with_params(
            zcash_protocol::consensus::MainNetwork,
            fvk_bytes,
            prepared,
            recipient,
            amount,
            fee,
            ironwood_anchor,
            target_height,
            branch_id,
            memo,
            true,
        )
    } else {
        build_ironwood_airgap_pczt_and_request_with_params(
            zcash_protocol::consensus::TestNetwork,
            fvk_bytes,
            prepared,
            recipient,
            amount,
            fee,
            ironwood_anchor,
            target_height,
            branch_id,
            memo,
            false,
        )
    }
}

/// Generic-over-`Parameters` core of [`build_ironwood_airgap_pczt_and_request`]
/// so tests can drive NU6.3, NU7, and NU8 activation schedules natively.
#[cfg(feature = "cli")]
#[allow(clippy::too_many_arguments)]
pub fn build_ironwood_airgap_pczt_and_request_with_params<P>(
    params: P,
    fvk_bytes: &[u8; 96],
    prepared: Vec<(orchard::Note, orchard::tree::MerklePath)>,
    recipient: &str,
    amount: u64,
    fee: u64,
    ironwood_anchor: Anchor,
    target_height: u32,
    branch_id: u32,
    memo: zcash_protocol::memo::MemoBytes,
    mainnet: bool,
) -> Result<(Vec<u8>, IronwoodAirgapState), Error>
where
    P: zcash_protocol::consensus::Parameters,
{
    let fvk: FullViewingKey = FullViewingKey::from_bytes(fvk_bytes)
        .ok_or_else(|| Error::Transaction("invalid FVK bytes".into()))?;
    let parsed_recipient =
        zafu_wasm::parse_ironwood_recipient(recipient, mainnet).map_err(Error::Address)?;
    let spend_count = prepared.len();
    let expiry_delta = zafu_wasm::node_params::default_expiry_delta(branch_id);

    let built = zafu_wasm::build_ironwood_send_pczt_proven(
        params,
        &fvk,
        prepared,
        parsed_recipient,
        amount,
        fee,
        ironwood_anchor,
        target_height,
        branch_id,
        memo,
        expiry_delta,
    )
    .map_err(Error::Transaction)?;

    let retained_pczt_bytes = built
        .pczt
        .clone()
        .serialize()
        .map_err(|e| Error::Transaction(format!("serialize retained PCZT: {e:?}")))?;

    // Redact once, compute the shielded sighash before field compaction
    // (matching `zafu_wasm::build_ironwood_send_pczt`), then compact for Zigner.
    let signer_redacted = zafu_wasm::redact_pczt_for_signer(built.pczt);
    let signer = pczt::roles::signer::Signer::new(signer_redacted)
        .map_err(|e| Error::Transaction(format!("signer init for sighash: {e:?}")))?;
    let sighash = signer.shielded_sighash();
    let compact_pczt = zafu_wasm::compact_redacted_pczt(signer.finish());
    let compact_bytes = compact_pczt
        .serialize()
        .map_err(|e| Error::Transaction(format!("serialize compact PCZT: {e:?}")))?;
    let request_bytes = encode_pczt_sign_request(&compact_bytes, true);

    Ok((
        request_bytes,
        IronwoodAirgapState {
            retained_pczt_bytes,
            sighash,
            spend_count,
        },
    ))
}

/// Apply a parsed Zigner response (`0x07` compact or `0x03` full) to the
/// retained proven ironwood PCZT and extract the verified V6 transaction bytes.
#[cfg(feature = "cli")]
pub fn complete_ironwood_airgap_tx(
    state: IronwoodAirgapState,
    response: &ZignerPcztResponse,
) -> Result<Vec<u8>, Error> {
    let (sigs, indices): (Vec<[u8; 64]>, Vec<u32>) = match response {
        ZignerPcztResponse::Compact { signatures, .. } => {
            if signatures.is_empty() {
                return Err(Error::Transaction(
                    "zigner compact response contains zero signatures".into(),
                ));
            }
            let mut sigs = Vec::with_capacity(signatures.len());
            let mut indices = Vec::with_capacity(signatures.len());
            for c in signatures {
                if c.pool != ZIGNER_POOL_IRONWOOD {
                    return Err(Error::Transaction(format!(
                        "unexpected value pool {} in ironwood airgap response (expected {} = ironwood)",
                        c.pool, ZIGNER_POOL_IRONWOOD
                    )));
                }
                if indices.contains(&c.action_index) {
                    return Err(Error::Transaction(format!(
                        "duplicate ironwood action index {} in zigner compact response",
                        c.action_index
                    )));
                }
                sigs.push(c.signature);
                indices.push(c.action_index);
            }
            (sigs, indices)
        }
        ZignerPcztResponse::Full { signed_pczt } => {
            let retained = pczt::Pczt::parse(&state.retained_pczt_bytes)
                .map_err(|e| Error::Transaction(format!("parse retained PCZT: {e:?}")))?;
            let signed = pczt::Pczt::parse(signed_pczt)
                .map_err(|e| Error::Transaction(format!("parse signed PCZT: {e:?}")))?;
            let ret_actions = retained.ironwood().actions();
            let sig_actions = signed.ironwood().actions();
            if ret_actions.len() != sig_actions.len() {
                return Err(Error::Transaction(format!(
                    "signed PCZT ironwood action count mismatch: expected {}, got {}",
                    ret_actions.len(),
                    sig_actions.len()
                )));
            }
            let mut sigs = Vec::new();
            let mut indices = Vec::new();
            for (i, (ret_a, sig_a)) in ret_actions.iter().zip(sig_actions.iter()).enumerate() {
                if ret_a.spend().spend_auth_sig().is_none() {
                    let sig = sig_a.spend().spend_auth_sig().ok_or_else(|| {
                        Error::Transaction(format!(
                            "signed PCZT missing spend_auth_sig for ironwood action {i}"
                        ))
                    })?;
                    sigs.push(sig);
                    indices.push(i as u32);
                }
            }
            (sigs, indices)
        }
    };

    if sigs.len() != state.spend_count {
        return Err(Error::Transaction(format!(
            "expected {} ironwood signature(s), got {}",
            state.spend_count,
            sigs.len()
        )));
    }

    zafu_wasm::complete_ironwood_pczt_core(&state.retained_pczt_bytes, &sigs, &indices)
        .map_err(Error::Transaction)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FAIL CLOSED: the PCZT builder pins the pre-NU6.2 bundle protocol, so at
    /// NU6.3 it must refuse before touching the FVK, proving key or anchor.
    #[test]
    fn pczt_builder_refuses_post_nu6_3() {
        let Err(err) = build_pczt_and_qr(
            &[0u8; 96],
            &[],
            &[],
            &[],
            0,
            Anchor::empty_tree(),
            tx::NU6_3_ACTIVATION_HEIGHT_MAINNET,
            tx::NU6_3_BRANCH_ID,
            true,
        ) else {
            panic!("expected the NU6.3 gate to refuse");
        };
        let msg = err.to_string();
        assert!(
            msg.contains("cannot produce a valid transaction at NU6.3"),
            "expected the NU6.3 gate error, got: {msg}"
        );
    }

    /// The same call one block before activation gets past the gate (and then
    /// fails on the empty FVK), which proves the gate is height/branch driven
    /// and not a blanket refusal.
    #[test]
    fn pczt_builder_gate_opens_before_nu6_3() {
        let Err(err) = build_pczt_and_qr(
            &[0u8; 96],
            &[],
            &[],
            &[],
            0,
            Anchor::empty_tree(),
            tx::NU6_3_ACTIVATION_HEIGHT_MAINNET - 1,
            0,
            true,
        ) else {
            panic!("expected the gate to open before NU6.3");
        };
        assert!(
            err.to_string().contains("invalid FVK bytes"),
            "expected FVK validation past the gate, got: {err}"
        );
    }

    // -- zigner zcash-accounts UR export --

    /// synthetic orchard-only UFVK (never a real wallet)
    fn test_ufvk(seed_byte: u8) -> (String, [u8; 96]) {
        use zcash_address::unified::{self, Encoding};
        let sk = orchard::keys::SpendingKey::from_zip32_seed(
            &[seed_byte; 64],
            133,
            zip32::AccountId::ZERO,
        )
        .unwrap();
        let fvk = orchard::keys::FullViewingKey::from(&sk);
        let fvk_bytes = fvk.to_bytes();
        let ufvk = unified::Ufvk::try_from_items(
            unified::Revision::R0,
            vec![unified::Uitem::Data(unified::Fvk::Orchard(fvk_bytes))],
        )
        .unwrap()
        .encode(&zcash_protocol::consensus::NetworkType::Main);
        (ufvk, fvk_bytes)
    }

    fn cbor_text(out: &mut Vec<u8>, s: &str) {
        let b = s.as_bytes();
        if b.len() < 24 {
            out.push(0x60 + b.len() as u8);
        } else if b.len() < 256 {
            out.push(0x78);
            out.push(b.len() as u8);
        } else {
            out.push(0x79);
            out.extend_from_slice(&(b.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(b);
    }

    /// mirror zigner's export_zcash_fvk CBOR layout
    fn zcash_accounts_cbor(
        ufvk: &str,
        fingerprint_len: usize,
        account: u8,
        label: Option<&str>,
        zid: bool,
    ) -> Vec<u8> {
        zcash_accounts_cbor_full(ufvk, fingerprint_len, account, label, zid, false, true)
    }

    /// Byte-for-byte mirror of zigner export_zcash_fvk (origin/master,
    /// release 0.20.0, default features include bonsai-pq):
    ///   a2 01 58 20 <32 fp> 02 81 d9 c0 33 aN
    ///     01 <tstr ufvk> 02 <uint index> [03 <tstr name>]
    ///     [04 58 20 <32 zid>] [05 58 28 <40 bonsai pk>]
    fn zcash_accounts_cbor_full(
        ufvk: &str,
        fingerprint_len: usize,
        account: u8,
        label: Option<&str>,
        zid: bool,
        bonsai: bool,
        tagged: bool,
    ) -> Vec<u8> {
        let mut c = vec![0xa2, 0x01];
        if fingerprint_len == 16 {
            c.push(0x50);
        } else {
            c.push(0x58);
            c.push(fingerprint_len as u8);
        }
        c.extend(std::iter::repeat_n(0xab, fingerprint_len));
        c.extend_from_slice(&[0x02, 0x81]);
        if tagged {
            c.extend_from_slice(&[0xd9, 0xc0, 0x33]);
        }
        let entries = 2 + label.is_some() as u8 + zid as u8 + bonsai as u8;
        c.push(0xa0 + entries);
        c.push(0x01);
        cbor_text(&mut c, ufvk);
        c.extend_from_slice(&[0x02, account]);
        if let Some(l) = label {
            c.push(0x03);
            cbor_text(&mut c, l);
        }
        if zid {
            c.extend_from_slice(&[0x04, 0x58, 0x20]);
            c.extend(std::iter::repeat_n(0xcd, 32));
        }
        if bonsai {
            c.extend_from_slice(&[0x05, 0x58, 0x28]);
            c.extend(std::iter::repeat_n(0xef, 40));
        }
        c
    }

    fn ur_of(cbor: &[u8]) -> String {
        ur::ur::encode(cbor, &ur::ur::Type::Custom("zcash-accounts"))
    }

    #[test]
    fn parses_zigner_ur_with_32_byte_seed_fingerprint() {
        let (ufvk, fvk) = test_ufvk(7);
        let ur = ur_of(&zcash_accounts_cbor(&ufvk, 32, 0, None, false));
        let (got, mainnet, account, label) = parse_fvk_export(ur.as_bytes()).unwrap();
        assert_eq!(got, fvk);
        assert!(mainnet);
        assert_eq!(account, 0);
        assert_eq!(label, "");
    }

    #[test]
    fn parses_zigner_ur_with_name_and_zid() {
        let (ufvk, fvk) = test_ufvk(9);
        let ur = ur_of(&zcash_accounts_cbor(&ufvk, 32, 3, Some("custody"), true));
        let (got, _, account, label) = parse_fvk_export(ur.as_bytes()).unwrap();
        assert_eq!(got, fvk);
        assert_eq!(account, 3);
        assert_eq!(label, "custody");

        // zid without a name: map(3) whose third entry is key 4
        let ur = ur_of(&zcash_accounts_cbor(&ufvk, 32, 1, None, true));
        let (got, _, account, label) = parse_fvk_export(ur.as_bytes()).unwrap();
        assert_eq!(got, fvk);
        assert_eq!(account, 1);
        assert_eq!(label, "");
    }

    #[test]
    fn parses_legacy_ur_with_16_byte_seed_fingerprint() {
        let (ufvk, fvk) = test_ufvk(11);
        let ur = ur_of(&zcash_accounts_cbor(&ufvk, 16, 0, Some("legacy"), false));
        let (got, _, _, label) = parse_fvk_export(ur.as_bytes()).unwrap();
        assert_eq!(got, fvk);
        assert_eq!(label, "legacy");
    }

    #[test]
    fn skips_seed_fingerprint_of_any_length() {
        // the fingerprint is never used, so its length must not block import
        let (ufvk, fvk) = test_ufvk(13);
        let ur = ur_of(&zcash_accounts_cbor(&ufvk, 20, 0, None, false));
        let (got, _, _, _) = parse_fvk_export(ur.as_bytes()).unwrap();
        assert_eq!(got, fvk);
    }

    #[cfg(feature = "cli")]
    /// The macOS camera helper returns the QR text; cam::decode_payload must
    /// hand the UR string through unchanged (it is not hex), including an
    /// export whose UR is 896 bytes, the size seen in the live scan.
    #[test]
    fn camera_decoded_ur_text_reaches_fvk_parser() {
        let (ufvk, fvk) = test_ufvk(17);
        let mut label = String::from("rotko-rental");
        let mut ur = ur_of(&zcash_accounts_cbor_full(
            &ufvk,
            32,
            0,
            Some(&label),
            true,
            true,
            true,
        ));
        // pad the label so the UR string is exactly 896 bytes
        while ur.len() < 896 {
            label.push('x');
            ur = ur_of(&zcash_accounts_cbor_full(
                &ufvk,
                32,
                0,
                Some(&label),
                true,
                true,
                true,
            ));
        }
        assert_eq!(ur.len(), 896, "test fixture should hit the 896-byte shape");
        let scanned = format!("  {}\n", ur);
        let payload = crate::cam::decode_payload(scanned.as_bytes()).unwrap();
        assert_eq!(payload, ur.as_bytes());
        let (got, _, _, got_label) = parse_fvk_export(&payload).unwrap();
        assert_eq!(got, fvk);
        assert_eq!(got_label, label);
    }

    #[test]
    fn parses_zigner_0_20_export_with_name_zid_and_bonsai() {
        // account map(5) = 0xa5: the layout that failed live with
        // "expected CBOR map for account"
        let (ufvk, fvk) = test_ufvk(19);
        let cbor = zcash_accounts_cbor_full(&ufvk, 32, 2, Some("Main seed"), true, true, true);
        // header is exactly what zigner writes
        assert_eq!(&cbor[..4], &[0xa2, 0x01, 0x58, 0x20]);
        let acct = cbor
            .windows(4)
            .position(|w| w == [0xd9, 0xc0, 0x33, 0xa5])
            .expect("tag 49203 followed by map(5)");
        assert!(acct > 0);
        let ur = ur_of(&cbor);
        let (got, mainnet, account, label) = parse_fvk_export(ur.as_bytes()).unwrap();
        assert_eq!(got, fvk);
        assert!(mainnet);
        assert_eq!(account, 2);
        assert_eq!(label, "Main seed");
    }

    #[test]
    fn parses_zigner_0_20_export_without_name() {
        // bonsai + zid, no name: map(4), key 3 absent
        let (ufvk, fvk) = test_ufvk(23);
        let ur = ur_of(&zcash_accounts_cbor_full(
            &ufvk, 32, 0, None, true, true, true,
        ));
        let (got, _, _, label) = parse_fvk_export(ur.as_bytes()).unwrap();
        assert_eq!(got, fvk);
        assert_eq!(label, "");

        // bonsai only
        let ur = ur_of(&zcash_accounts_cbor_full(
            &ufvk,
            32,
            0,
            Some("b"),
            false,
            true,
            true,
        ));
        let (got, _, _, label) = parse_fvk_export(ur.as_bytes()).unwrap();
        assert_eq!(got, fvk);
        assert_eq!(label, "b");
    }

    #[test]
    fn parses_untagged_account_map_and_top_level_tag() {
        let (ufvk, fvk) = test_ufvk(29);
        // backward compat: account map without tag 49203
        let ur = ur_of(&zcash_accounts_cbor_full(
            &ufvk,
            32,
            1,
            Some("untagged"),
            true,
            false,
            false,
        ));
        let (got, _, account, label) = parse_fvk_export(ur.as_bytes()).unwrap();
        assert_eq!(got, fvk);
        assert_eq!(account, 1);
        assert_eq!(label, "untagged");

        // top-level tag 49201 (zcash-accounts) before the map
        let mut cbor = vec![0xd9, 0xc0, 0x31];
        cbor.extend(zcash_accounts_cbor_full(
            &ufvk,
            32,
            0,
            Some("tagged"),
            true,
            true,
            true,
        ));
        let (got, _, _, label) = parse_fvk_export(ur_of(&cbor).as_bytes()).unwrap();
        assert_eq!(got, fvk);
        assert_eq!(label, "tagged");
    }

    #[test]
    fn skips_unknown_future_account_fields() {
        let (ufvk, fvk) = test_ufvk(31);
        let mut cbor = zcash_accounts_cbor_full(&ufvk, 32, 4, Some("future"), true, true, true);
        // bump account map 5 -> 7 and append key 6 (array) and key 7 (map)
        let i = cbor
            .windows(4)
            .position(|w| w == [0xd9, 0xc0, 0x33, 0xa5])
            .unwrap();
        cbor[i + 3] = 0xa7;
        cbor.extend_from_slice(&[0x06, 0x82, 0x01, 0x63, b'a', b'b', b'c']);
        cbor.extend_from_slice(&[0x07, 0xa1, 0x01, 0x18, 0x2a]);
        let (got, _, account, label) = parse_fvk_export(ur_of(&cbor).as_bytes()).unwrap();
        assert_eq!(got, fvk);
        assert_eq!(account, 4);
        assert_eq!(label, "future");

        // Non-uint map keys (e.g. a text key) must skip BOTH key and value.
        let mut acct = vec![0xd9, 0xc0, 0x33, 0xa3];
        cbor_text(&mut acct, "ext");
        cbor_text(&mut acct, "ignored");
        acct.push(0x01);
        cbor_text(&mut acct, &ufvk);
        acct.extend_from_slice(&[0x02, 0x04]);
        let mut top = vec![0xa2, 0x01, 0x50];
        top.extend_from_slice(&[0xaa; 16]);
        top.extend_from_slice(&[0x02, 0x81]);
        top.extend_from_slice(&acct);
        let (got2, _, account2, label2) = parse_fvk_export(ur_of(&top).as_bytes()).unwrap();
        assert_eq!(got2, fvk);
        assert_eq!(account2, 4);
        assert_eq!(label2, "");
    }

    #[test]
    fn parses_ufvk_with_transparent_and_orchard_components() {
        use zcash_address::unified::{self, Encoding};
        let (_, fvk) = test_ufvk(37);
        let mut p2pkh = [0u8; 65];
        p2pkh[32..].copy_from_slice(&[2u8; 33]);
        let ufvk = unified::Ufvk::try_from_items(
            unified::Revision::R0,
            vec![
                unified::Uitem::Data(unified::Fvk::Orchard(fvk)),
                unified::Uitem::Data(unified::Fvk::P2pkh(p2pkh)),
            ],
        )
        .unwrap()
        .encode(&zcash_protocol::consensus::NetworkType::Main);
        let ur = ur_of(&zcash_accounts_cbor_full(
            &ufvk,
            32,
            0,
            Some("zt"),
            true,
            true,
            true,
        ));
        let (got, mainnet, _, _) = parse_fvk_export(ur.as_bytes()).unwrap();
        assert_eq!(got, fvk);
        assert!(mainnet);
    }

    // -- Zigner PCZT envelope codec tests --

    fn encode_compact_resp(version: &str, contribs: &[(u8, u32, [u8; 64])]) -> Vec<u8> {
        let mut out = vec![
            ZIGNER_PRELUDE,
            ZIGNER_CRYPTO_ZCASH,
            ZIGNER_TX_PCZT_SINGLE_COMPACT_RESPONSE,
            version.len() as u8,
        ];
        out.extend_from_slice(version.as_bytes());
        out.extend_from_slice(&(contribs.len() as u16).to_le_bytes());
        for (pool, idx, sig) in contribs {
            out.push(*pool);
            out.extend_from_slice(&idx.to_le_bytes());
            out.extend_from_slice(sig);
        }
        out
    }

    fn encode_full_resp(signed_pczt: &[u8]) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(signed_pczt);
        let mut out = vec![ZIGNER_PRELUDE, ZIGNER_CRYPTO_ZCASH, ZIGNER_TX_PCZT_SINGLE];
        out.extend_from_slice(&digest);
        out.extend_from_slice(&(signed_pczt.len() as u32).to_le_bytes());
        out.extend_from_slice(signed_pczt);
        out
    }

    #[test]
    fn pczt_request_envelope_framing() {
        let body = b"PCZT_PAYLOAD";
        let compact = encode_pczt_sign_request(body, true);
        assert_eq!(&compact[..3], &[0x53, 0x04, 0x05]);
        assert_eq!(&compact[3..], body);

        let full = encode_pczt_sign_request(body, false);
        assert_eq!(&full[..3], &[0x53, 0x04, 0x03]);
        assert_eq!(&full[3..], body);
    }

    #[test]
    fn parse_pczt_response_compact_and_full_roundtrip() {
        let sig0 = [0x11u8; 64];
        let sig1 = [0x22u8; 64];
        let compact_raw = encode_compact_resp("1", &[(1, 0, sig0), (1, 2, sig1)]);
        let parsed = parse_pczt_sign_response(&compact_raw).unwrap();
        assert_eq!(
            parsed,
            ZignerPcztResponse::Compact {
                version: "1".into(),
                signatures: vec![
                    SignatureContribution {
                        pool: ZIGNER_POOL_IRONWOOD,
                        action_index: 0,
                        signature: sig0,
                    },
                    SignatureContribution {
                        pool: ZIGNER_POOL_IRONWOOD,
                        action_index: 2,
                        signature: sig1,
                    },
                ],
            }
        );

        let fake_pczt = b"signed-pczt-bytes";
        let full_raw = encode_full_resp(fake_pczt);
        let parsed_full = parse_pczt_sign_response(&full_raw).unwrap();
        assert_eq!(
            parsed_full,
            ZignerPcztResponse::Full {
                signed_pczt: fake_pczt.to_vec(),
            }
        );
    }

    #[test]
    fn parse_pczt_response_rejects_malformed_inputs() {
        // too short
        assert!(parse_pczt_sign_response(&[0x53, 0x04]).is_err());
        // wrong prelude / crypto / legacy tx_type 0x02
        assert!(parse_pczt_sign_response(&[0x52, 0x04, 0x07, 1, b'1', 0, 0]).is_err());
        assert!(parse_pczt_sign_response(&[0x53, 0x05, 0x07, 1, b'1', 0, 0]).is_err());
        assert!(parse_pczt_sign_response(&[0x53, 0x04, 0x02, 0, 0]).is_err());

        // unsupported compact wire version
        let bad_ver = encode_compact_resp("2", &[(1, 0, [0xaa; 64])]);
        assert!(parse_pczt_sign_response(&bad_ver).is_err());

        // unknown value pool tag
        let bad_pool = encode_compact_resp("1", &[(2, 0, [0xaa; 64])]);
        assert!(parse_pczt_sign_response(&bad_pool).is_err());

        // trailing byte on compact response
        let mut trailing = encode_compact_resp("1", &[(1, 0, [0xaa; 64])]);
        trailing.push(0x00);
        assert!(parse_pczt_sign_response(&trailing).is_err());

        // corrupted SHA-256 digest on full response
        let mut bad_digest = encode_full_resp(b"abc");
        bad_digest[3] ^= 0xff;
        assert!(parse_pczt_sign_response(&bad_digest).is_err());

        // u32::MAX length must not overflow or panic
        let mut huge = vec![0x53, 0x04, 0x03];
        huge.extend_from_slice(&[0xab; 32]);
        huge.extend_from_slice(&u32::MAX.to_le_bytes());
        huge.extend_from_slice(&[0xcd; 8]);
        assert!(parse_pczt_sign_response(&huge).is_err());
    }

    // -- End-to-end cryptographic ironwood airgap tests --

    #[cfg(feature = "cli")]
    mod ironwood_airgap_tests {
        use super::*;
        use zcash_protocol::consensus::{
            BlockHeight, MainNetwork, NetworkType, NetworkUpgrade, Parameters,
        };
        use zcash_protocol::memo::MemoBytes;

        const NU6_3_BRANCH_ID: u32 = 0x37a5_165b;
        const NU7_BRANCH_ID: u32 = 0x7719_0ad9;
        const NU8_BRANCH_ID: u32 = 0x42e1_3092;

        #[derive(Clone, Copy, Debug)]
        struct Nu63MainNet;
        impl Parameters for Nu63MainNet {
            fn network_type(&self) -> NetworkType {
                NetworkType::Main
            }
            fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
                match nu {
                    NetworkUpgrade::Nu6_3 => Some(BlockHeight::from_u32(3_428_143)),
                    NetworkUpgrade::Nu7 | NetworkUpgrade::Nu8 => None,
                    other => MainNetwork.activation_height(other),
                }
            }
        }

        fn test_keys(seed_byte: u8) -> (orchard::keys::FullViewingKey, orchard::keys::SpendAuthorizingKey) {
            let sk = orchard::keys::SpendingKey::from_zip32_seed(
                &[seed_byte; 64],
                133,
                zip32::AccountId::ZERO,
            )
            .unwrap();
            (
                orchard::keys::FullViewingKey::from(&sk),
                orchard::keys::SpendAuthorizingKey::from(&sk),
            )
        }

        fn test_uaddr(fvk: &orchard::keys::FullViewingKey, mainnet: bool) -> String {
            crate::address::orchard_address_from_fvk(fvk, mainnet).unwrap()
        }

        fn make_v3_note(fvk: &orchard::keys::FullViewingKey, value: u64, rho_seed: u8) -> orchard::Note {
            let rho = orchard::note::Rho::from_bytes(&[rho_seed; 32]).unwrap();
            let rseed = (0u8..=255)
                .find_map(|b| Option::from(orchard::note::RandomSeed::from_bytes([b; 32], &rho)))
                .expect("valid test rseed");
            Option::from(orchard::Note::from_parts(
                fvk.address_at(0u64, orchard::keys::Scope::External),
                orchard::value::NoteValue::from_raw(value),
                rho,
                rseed,
                orchard::note::NoteVersion::V3,
            ))
            .expect("valid v3 note")
        }

        fn single_note_witness(
            fvk: &orchard::keys::FullViewingKey,
            value: u64,
        ) -> (Vec<(orchard::Note, orchard::tree::MerklePath)>, Anchor) {
            let note = make_v3_note(fvk, value, 7);
            let zero =
                Option::from(orchard::tree::MerkleHashOrchard::from_bytes(&[0u8; 32])).unwrap();
            let path = orchard::tree::MerklePath::from_parts(0, [zero; 32]);
            let cmx: orchard::note::ExtractedNoteCommitment = note.commitment().into();
            let anchor = path.root(cmx);
            (vec![(note, path)], anchor)
        }

        fn two_note_witness(
            fvk: &orchard::keys::FullViewingKey,
            v0: u64,
            v1: u64,
        ) -> (Vec<(orchard::Note, orchard::tree::MerklePath)>, Anchor) {
            use incrementalmerkletree::Hashable;
            let n0 = make_v3_note(fvk, v0, 1);
            let n1 = make_v3_note(fvk, v1, 2);
            let c0: orchard::note::ExtractedNoteCommitment = n0.commitment().into();
            let c1: orchard::note::ExtractedNoteCommitment = n1.commitment().into();
            let h0 = orchard::tree::MerkleHashOrchard::from_cmx(&c0);
            let h1 = orchard::tree::MerkleHashOrchard::from_cmx(&c1);
            let mut auth0 = [orchard::tree::MerkleHashOrchard::empty_root(0u8.into()); 32];
            let mut auth1 = [orchard::tree::MerkleHashOrchard::empty_root(0u8.into()); 32];
            for lvl in 1..32u8 {
                let empty = orchard::tree::MerkleHashOrchard::empty_root(lvl.into());
                auth0[lvl as usize] = empty;
                auth1[lvl as usize] = empty;
            }
            auth0[0] = h1;
            auth1[0] = h0;
            let p0 = orchard::tree::MerklePath::from_parts(0, auth0);
            let p1 = orchard::tree::MerklePath::from_parts(1, auth1);
            let anchor = p0.root(c0);
            assert_eq!(anchor.to_bytes(), p1.root(c1).to_bytes());
            (vec![(n0, p0), (n1, p1)], anchor)
        }

        /// Simulates Zigner 0.20 device-side signing of a `[0x53, 0x04, 0x05]` compact
        /// ironwood PCZT request: parses the compact PCZT, runs `resolve_fields()`,
        /// recomputes the shielded sighash from the resolved PCZT, signs every
        /// unsigned ironwood spend with `ask`, and returns the `0x07` compact
        /// signatures-only response bytes.
        fn simulate_zigner_sign_compact(
            request: &[u8],
            ask: &orchard::keys::SpendAuthorizingKey,
            expected_sighash: &[u8; 32],
        ) -> Vec<u8> {
            assert_eq!(&request[..3], &[0x53, 0x04, 0x05]);
            let mut pczt = ::pczt::Pczt::parse(&request[3..]).expect("compact pczt parses");
            pczt.resolve_fields().expect("compact resolve_fields succeeds");

            let signer = ::pczt::roles::signer::Signer::new(pczt.clone()).expect("signer init");
            let device_sighash = signer.shielded_sighash();
            assert_eq!(
                &device_sighash, expected_sighash,
                "device recomputed sighash must match wallet sighash"
            );

            let rng = crate::tx::OsRng10;
            let mut contribs = Vec::new();
            let low = ::pczt::roles::low_level_signer::Signer::new(pczt);
            let _ = low
                .sign_ironwood_with(|_pczt_ref, bundle, _| -> Result<(), ::pczt::roles::low_level_signer::OrchardParseError> {
                    for (idx, action) in bundle.actions().iter().enumerate() {
                        if action.spend().spend_auth_sig().is_none() {
                            let alpha = action
                                .spend()
                                .alpha()
                                .as_ref()
                                .expect("unsigned spend has alpha");
                            let sig = ask.randomize(alpha).sign(rng, &device_sighash);
                            contribs.push((ZIGNER_POOL_IRONWOOD, idx as u32, <[u8; 64]>::from(&sig)));
                        }
                    }
                    Ok(())
                })
                .expect("low level sign");
            assert!(!contribs.is_empty(), "must sign at least one ironwood spend");
            encode_compact_resp("1", &contribs)
        }

        fn simulate_zigner_full_response(
            retained_pczt_bytes: &[u8],
            ask: &orchard::keys::SpendAuthorizingKey,
            expected_sighash: &[u8; 32],
        ) -> Vec<u8> {
            let pczt = ::pczt::Pczt::parse(retained_pczt_bytes).expect("retained pczt parses");
            let mut signer = ::pczt::roles::signer::Signer::new(pczt).expect("signer init");
            let sighash = signer.shielded_sighash();
            assert_eq!(&sighash, expected_sighash);
            let rng = crate::tx::OsRng10;
            let mut to_sign = Vec::new();
            let p = ::pczt::Pczt::parse(retained_pczt_bytes).unwrap();
            let _ = ::pczt::roles::low_level_signer::Signer::new(p)
                .sign_ironwood_with(|_r, bundle, _| -> Result<(), ::pczt::roles::low_level_signer::OrchardParseError> {
                    for (i, a) in bundle.actions().iter().enumerate() {
                        if a.spend().spend_auth_sig().is_none() {
                            let alpha = a.spend().alpha().as_ref().unwrap();
                            to_sign.push((i, ask.randomize(alpha).sign(rng, &sighash)));
                        }
                    }
                    Ok(())
                })
                .unwrap();
            for (idx, sig) in to_sign {
                signer.apply_ironwood_signature(idx, sig).expect("apply sig");
            }
            let signed_bytes = signer.finish().serialize().expect("serialize signed pczt");
            encode_full_resp(&signed_bytes)
        }

        #[test]
        fn ironwood_airgap_shielded_send_compact_and_full_nu6_3() {
            let (fvk, ask) = test_keys(11);
            let (recip_fvk, _) = test_keys(22);
            let recip = test_uaddr(&recip_fvk, true);
            let (prepared, anchor) = single_note_witness(&fvk, 100_000);

            let (req, state) = build_ironwood_airgap_pczt_and_request_with_params(
                Nu63MainNet,
                &fvk.to_bytes(),
                prepared,
                &recip,
                50_000,
                10_000,
                anchor,
                3_450_000,
                NU6_3_BRANCH_ID,
                MemoBytes::empty(),
                true,
            )
            .expect("build ironwood airgap request");
            assert_eq!(state.spend_count, 1);

            // 1. Compact 0x05 -> 0x07 path
            let compact_resp = simulate_zigner_sign_compact(&req, &ask, &state.sighash);
            let parsed_compact = parse_pczt_sign_response(&compact_resp).unwrap();
            let retained_copy = state.retained_pczt_bytes.clone();
            let sighash_copy = state.sighash;
            let tx_compact = complete_ironwood_airgap_tx(state, &parsed_compact)
                .expect("compact finalize produces verified V6 tx");
            // V6 tx header starts with (6 | (1 << 31)) LE = [0x06, 0x00, 0x00, 0x80]
            assert_eq!(&tx_compact[..4], &(6u32 | (1u32 << 31)).to_le_bytes());

            // 2. Full 0x03 response path
            let full_resp = simulate_zigner_full_response(&retained_copy, &ask, &sighash_copy);
            let parsed_full = parse_pczt_sign_response(&full_resp).unwrap();
            let state2 = IronwoodAirgapState {
                retained_pczt_bytes: retained_copy,
                sighash: sighash_copy,
                spend_count: 1,
            };
            let tx_full = complete_ironwood_airgap_tx(state2, &parsed_full)
                .expect("full finalize produces verified V6 tx");
            assert_eq!(&tx_full[..4], &(6u32 | (1u32 << 31)).to_le_bytes());
        }

        #[test]
        fn ironwood_airgap_shielded_send_with_memo_nu7() {
            let (fvk, ask) = test_keys(13);
            let (recip_fvk, _) = test_keys(24);
            let recip = test_uaddr(&recip_fvk, true);
            let (prepared, anchor) = single_note_witness(&fvk, 200_000);
            let memo = MemoBytes::from_bytes(b"rotko-vps-invoice-42").unwrap();

            let (req, state) = build_ironwood_airgap_pczt_and_request(
                &fvk.to_bytes(),
                prepared,
                &recip,
                100_000,
                10_000,
                anchor,
                3_600_000,
                NU7_BRANCH_ID,
                memo,
                true,
            )
            .expect("build NU7 memo ironwood airgap request");

            let compact_resp = simulate_zigner_sign_compact(&req, &ask, &state.sighash);
            let parsed = parse_pczt_sign_response(&compact_resp).unwrap();
            let tx = complete_ironwood_airgap_tx(state, &parsed)
                .expect("NU7 memo compact finalize succeeds");
            assert_eq!(&tx[..4], &(6u32 | (1u32 << 31)).to_le_bytes());
        }

        #[test]
        fn ironwood_airgap_shielded_send_nu8_mainnet() {
            let (fvk, ask) = test_keys(15);
            let (recip_fvk, _) = test_keys(26);
            let recip = test_uaddr(&recip_fvk, true);
            // 0.10000000 ZEC at height 3,708,215 (matches live mainnet NU8)
            let (prepared, anchor) = single_note_witness(&fvk, 10_000_000);

            let (req, state) = build_ironwood_airgap_pczt_and_request(
                &fvk.to_bytes(),
                prepared,
                &recip,
                5_000_000,
                10_000,
                anchor,
                3_708_215,
                NU8_BRANCH_ID,
                MemoBytes::empty(),
                true,
            )
            .expect("build NU8 mainnet ironwood airgap request");

            let compact_resp = simulate_zigner_sign_compact(&req, &ask, &state.sighash);
            let parsed = parse_pczt_sign_response(&compact_resp).unwrap();
            let tx = complete_ironwood_airgap_tx(state, &parsed)
                .expect("NU8 mainnet compact finalize succeeds");
            assert_eq!(&tx[..4], &(6u32 | (1u32 << 31)).to_le_bytes());
        }

        #[test]
        fn ironwood_airgap_transparent_withdrawal() {
            let (fvk, ask) = test_keys(17);
            let (prepared, anchor) = single_note_witness(&fvk, 500_000);
            // Valid mainnet P2PKH address (hash160 = [0x11; 20])
            let t_addr = zcash_transparent::address::TransparentAddress::PublicKeyHash([0x11; 20]);
            let t_str = zcash_keys::encoding::encode_transparent_address(
                &[0x1C, 0xB8],
                &[0x1C, 0xBD],
                &t_addr,
            );

            let (req, state) = build_ironwood_airgap_pczt_and_request(
                &fvk.to_bytes(),
                prepared,
                &t_str,
                100_000,
                15_000,
                anchor,
                3_708_215,
                NU8_BRANCH_ID,
                MemoBytes::empty(),
                true,
            )
            .expect("build z->t ironwood airgap request");

            let compact_resp = simulate_zigner_sign_compact(&req, &ask, &state.sighash);
            let parsed = parse_pczt_sign_response(&compact_resp).unwrap();
            let tx = complete_ironwood_airgap_tx(state, &parsed)
                .expect("z->t compact finalize succeeds");
            assert_eq!(&tx[..4], &(6u32 | (1u32 << 31)).to_le_bytes());
        }

        #[test]
        fn ironwood_airgap_multinote_spend() {
            let (fvk, ask) = test_keys(19);
            let (recip_fvk, _) = test_keys(28);
            let recip = test_uaddr(&recip_fvk, true);
            let (prepared, anchor) = two_note_witness(&fvk, 60_000, 70_000);

            let (req, state) = build_ironwood_airgap_pczt_and_request(
                &fvk.to_bytes(),
                prepared,
                &recip,
                100_000,
                10_000,
                anchor,
                3_708_215,
                NU8_BRANCH_ID,
                MemoBytes::empty(),
                true,
            )
            .expect("build multinote ironwood airgap request");
            assert_eq!(state.spend_count, 2);

            let compact_resp = simulate_zigner_sign_compact(&req, &ask, &state.sighash);
            let parsed = parse_pczt_sign_response(&compact_resp).unwrap();
            let tx = complete_ironwood_airgap_tx(state, &parsed)
                .expect("multinote compact finalize succeeds");
            assert_eq!(&tx[..4], &(6u32 | (1u32 << 31)).to_le_bytes());
        }

        #[test]
        fn ironwood_airgap_rejects_wrong_key_and_wrong_pool() {
            let (fvk, _ask) = test_keys(31);
            let (_, wrong_ask) = test_keys(99);
            let (recip_fvk, _) = test_keys(32);
            let recip = test_uaddr(&recip_fvk, true);
            let (prepared, anchor) = single_note_witness(&fvk, 100_000);

            let (req, state) = build_ironwood_airgap_pczt_and_request(
                &fvk.to_bytes(),
                prepared,
                &recip,
                50_000,
                10_000,
                anchor,
                3_708_215,
                NU8_BRANCH_ID,
                MemoBytes::empty(),
                true,
            )
            .unwrap();

            // Wrong pool tag (Orchard = 0 instead of Ironwood = 1) must be refused
            let bad_pool = ZignerPcztResponse::Compact {
                version: "1".into(),
                signatures: vec![SignatureContribution {
                    pool: ZIGNER_POOL_ORCHARD,
                    action_index: 0,
                    signature: [0x55; 64],
                }],
            };
            let retained_copy = state.retained_pczt_bytes.clone();
            let sighash_copy = state.sighash;
            assert!(complete_ironwood_airgap_tx(state, &bad_pool).is_err());

            // Validly framed compact response signed by the WRONG spending key must fail closed
            let wrong_resp = simulate_zigner_sign_compact(&req, &wrong_ask, &sighash_copy);
            let parsed_wrong = parse_pczt_sign_response(&wrong_resp).unwrap();
            let state2 = IronwoodAirgapState {
                retained_pczt_bytes: retained_copy.clone(),
                sighash: sighash_copy,
                spend_count: 1,
            };
            assert!(complete_ironwood_airgap_tx(state2, &parsed_wrong).is_err());

            // Duplicate action_index entries in a compact response must fail closed
            let dup_idx = ZignerPcztResponse::Compact {
                version: "1".into(),
                signatures: vec![
                    SignatureContribution {
                        pool: ZIGNER_POOL_IRONWOOD,
                        action_index: 0,
                        signature: [0x11; 64],
                    },
                    SignatureContribution {
                        pool: ZIGNER_POOL_IRONWOOD,
                        action_index: 0,
                        signature: [0x22; 64],
                    },
                ],
            };
            let state3 = IronwoodAirgapState {
                retained_pczt_bytes: retained_copy,
                sighash: sighash_copy,
                spend_count: 2,
            };
            assert!(complete_ironwood_airgap_tx(state3, &dup_idx).is_err());
        }
    }

}
