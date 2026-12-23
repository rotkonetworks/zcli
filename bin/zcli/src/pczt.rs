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
        let key = cbor_read_uint(data, &mut offset).ok();
        match key {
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
        let key = cbor_read_uint(data, &mut offset).ok();
        match key {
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

/// skip one CBOR item of any type (definite lengths only)
fn cbor_skip(data: &[u8], offset: &mut usize) -> Result<(), Error> {
    let (major, arg) = cbor_read_head(data, offset)?;
    let arg = usize::try_from(arg).map_err(|_| Error::Other("CBOR length too large".into()))?;
    match major {
        0 | 1 | 7 => Ok(()),
        2 | 3 => {
            if *offset + arg > data.len() {
                return Err(Error::Other("CBOR truncated".into()));
            }
            *offset += arg;
            Ok(())
        }
        4 => {
            for _ in 0..arg {
                cbor_skip(data, offset)?;
            }
            Ok(())
        }
        5 => {
            for _ in 0..arg.saturating_mul(2) {
                cbor_skip(data, offset)?;
            }
            Ok(())
        }
        6 => cbor_skip(data, offset),
        _ => Err(Error::Other("CBOR: unsupported item".into())),
    }
}

fn cbor_read_text(data: &[u8], offset: &mut usize) -> Result<String, Error> {
    let header = *data
        .get(*offset)
        .ok_or_else(|| Error::Other("CBOR truncated".into()))?;
    let major = header >> 5;
    let additional = header & 0x1f;
    if major != 3 {
        return Err(Error::Other(format!(
            "expected CBOR text string, got major {}",
            major
        )));
    }
    *offset += 1;

    let len = match additional {
        n @ 0..=23 => n as usize,
        24 => {
            let l = *data
                .get(*offset)
                .ok_or_else(|| Error::Other("CBOR truncated".into()))? as usize;
            *offset += 1;
            l
        }
        25 => {
            if *offset + 2 > data.len() {
                return Err(Error::Other("CBOR truncated".into()));
            }
            let l = u16::from_be_bytes([data[*offset], data[*offset + 1]]) as usize;
            *offset += 2;
            l
        }
        _ => return Err(Error::Other("CBOR: unsupported text length".into())),
    };

    if *offset + len > data.len() {
        return Err(Error::Other("CBOR text extends beyond data".into()));
    }
    let s = std::str::from_utf8(&data[*offset..*offset + len])
        .map_err(|_| Error::Other("CBOR text not valid UTF-8".into()))?
        .to_string();
    *offset += len;
    Ok(s)
}

fn cbor_read_uint(data: &[u8], offset: &mut usize) -> Result<u32, Error> {
    let header = *data
        .get(*offset)
        .ok_or_else(|| Error::Other("CBOR truncated".into()))?;
    let major = header >> 5;
    let additional = header & 0x1f;
    if major != 0 {
        return Err(Error::Other(format!(
            "expected CBOR uint, got major {}",
            major
        )));
    }
    *offset += 1;

    match additional {
        n @ 0..=23 => Ok(n as u32),
        24 => {
            let v = *data
                .get(*offset)
                .ok_or_else(|| Error::Other("CBOR truncated".into()))? as u32;
            *offset += 1;
            Ok(v)
        }
        25 => {
            if *offset + 2 > data.len() {
                return Err(Error::Other("CBOR truncated".into()));
            }
            let v = u16::from_be_bytes([data[*offset], data[*offset + 1]]) as u32;
            *offset += 2;
            Ok(v)
        }
        _ => Err(Error::Other("CBOR: unsupported uint size".into())),
    }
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
    // TODO(ironwood correctness): NU6.3 fork made Flags::to_byte take a
    // BundleFormat and return Option (bit 2 = enableCrossAddress under Nu6_3).
    // Pinned to PreNu6_3 to preserve the current NU6.1/V5 wire digest; a real
    // Ironwood/NU6.3 sighash must select Nu6_3 for post-activation bundles.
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
    // TODO(ironwood correctness): OrchardPreNu6_2 keeps the historical (V5,
    // branch 0x4DEC4DF0) circuit + flag-byte format used by this PCZT path;
    // post-activation this must become OrchardPostNu6_3 / IronwoodPostNu6_3.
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
    // TODO(ironwood correctness): InsecurePreNu6_2 matches the historical V5
    // verifying key this PCZT path targets (branch 0x4DEC4DF0); post-NU6.3
    // proving must use PostNu6_3.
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
}
