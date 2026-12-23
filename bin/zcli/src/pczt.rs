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
    if payload.first() == Some(&0xa2) {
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

/// parse zcash-accounts CBOR (Keystone/Zashi format)
fn parse_zcash_accounts_cbor(data: &[u8]) -> Result<([u8; 96], bool, u32, String), Error> {
    let mut offset = 0;

    if data.get(offset) != Some(&0xa2) {
        return Err(Error::Other("expected CBOR map(2)".into()));
    }
    offset += 1;

    // key 1: seed fingerprint (skip it)
    if data.get(offset) != Some(&0x01) {
        return Err(Error::Other("expected CBOR key 1".into()));
    }
    offset += 1;
    // seed fingerprint: legacy exports used 16 bytes (CBOR 0x50), current
    // zigner / Keystone exports use the 32-byte ZIP-32 fingerprint
    // (CBOR 0x58 0x20). It is only skipped, so accept either length.
    match data.get(offset) {
        Some(&0x50) => offset += 1 + 16,
        Some(&0x58) if data.get(offset + 1) == Some(&0x20) => offset += 2 + 32,
        _ => {
            return Err(Error::Other(
                "expected bytes(16) or bytes(32) for seed fingerprint".into(),
            ))
        }
    }
    if offset > data.len() {
        return Err(Error::Other("CBOR truncated in seed fingerprint".into()));
    }

    // key 2: accounts array
    if data.get(offset) != Some(&0x02) {
        return Err(Error::Other("expected CBOR key 2".into()));
    }
    offset += 1;
    if data.get(offset) != Some(&0x81) {
        return Err(Error::Other("expected CBOR array(1)".into()));
    }
    offset += 1;

    // tag 49203 = d9 c0 33
    if data.get(offset..offset + 3) != Some(&[0xd9, 0xc0, 0x33]) {
        return Err(Error::Other("expected CBOR tag 49203".into()));
    }
    offset += 3;

    let map_size = match data.get(offset) {
        Some(&0xa2) => 2,
        Some(&0xa3) => 3,
        // zigner adds key 4 (zid pubkey) on top of the optional name
        Some(&0xa4) => 4,
        _ => return Err(Error::Other("expected CBOR map for account".into())),
    };
    offset += 1;

    // key 1: UFVK string
    if data.get(offset) != Some(&0x01) {
        return Err(Error::Other("expected CBOR key 1 (ufvk)".into()));
    }
    offset += 1;

    let ufvk_str = cbor_read_text(data, &mut offset)?;

    // key 2: account index
    let account = if data.get(offset) == Some(&0x02) {
        offset += 1;
        cbor_read_uint(data, &mut offset)?
    } else {
        0
    };

    // key 3: label (optional)
    let label = if map_size >= 3 && data.get(offset) == Some(&0x03) {
        offset += 1;
        cbor_read_text(data, &mut offset)?
    } else {
        String::new()
    };

    let (fvk_bytes, mainnet) = decode_ufvk(&ufvk_str)?;
    Ok((fvk_bytes, mainnet, account, label))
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
        let mut c = vec![0xa2, 0x01];
        if fingerprint_len == 16 {
            c.push(0x50);
        } else {
            c.push(0x58);
            c.push(fingerprint_len as u8);
        }
        c.extend(std::iter::repeat(0xab).take(fingerprint_len));
        c.extend_from_slice(&[0x02, 0x81, 0xd9, 0xc0, 0x33]);
        let entries = 2 + label.is_some() as u8 + zid as u8;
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
            c.extend(std::iter::repeat(0xcd).take(32));
        }
        c
    }

    fn ur_of(cbor: &[u8]) -> String {
        ur::ur::encode(cbor, &ur::ur::Type::Custom("zcash-accounts".into()))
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
    fn rejects_other_seed_fingerprint_lengths() {
        let (ufvk, _) = test_ufvk(13);
        let ur = ur_of(&zcash_accounts_cbor(&ufvk, 20, 0, None, false));
        let err = parse_fvk_export(ur.as_bytes()).unwrap_err().to_string();
        assert!(err.contains("seed fingerprint"), "{err}");
    }

    #[cfg(feature = "cli")]
    /// The macOS camera helper returns the QR text; cam::decode_payload must
    /// hand the UR string through unchanged (it is not hex), including an
    /// export whose UR is 896 bytes, the size seen in the live scan.
    #[test]
    fn camera_decoded_ur_text_reaches_fvk_parser() {
        let (ufvk, fvk) = test_ufvk(17);
        let mut label = String::from("rotko-rental");
        let mut ur = ur_of(&zcash_accounts_cbor(&ufvk, 32, 0, Some(&label), true));
        // pad the label so the UR string is exactly 896 bytes
        while ur.len() < 896 {
            label.push('x');
            ur = ur_of(&zcash_accounts_cbor(&ufvk, 32, 0, Some(&label), true));
        }
        assert_eq!(ur.len(), 896, "test fixture should hit the 896-byte shape");
        let scanned = format!("  {}\n", ur);
        let payload = crate::cam::decode_payload(scanned.as_bytes()).unwrap();
        assert_eq!(payload, ur.as_bytes());
        let (got, _, _, got_label) = parse_fvk_export(&payload).unwrap();
        assert_eq!(got, fvk);
        assert_eq!(got_label, label);
    }
}
