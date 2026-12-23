// airgap signing via zigner QR protocol
//
// flow:
// 1. build PCZT bundle (with ZK proof) on hot machine
// 2. display QR: sighash + alphas for zigner to scan
// 3. zigner signs on cold device, displays response QR
// 4. user pastes response hex into zcli
// 5. apply external signatures, finalize, broadcast

use orchard::keys::{FullViewingKey, SpendingKey};

use crate::client::ZidecarClient;
use crate::error::Error;
use crate::key::WalletSeed;
use crate::ops::send::compute_fee;
use crate::pczt;
use crate::wallet::Wallet;
use crate::witness;

// re-export for external callers
pub use crate::pczt::parse_fvk_export;

/// display QR code on terminal using unicode half-blocks
fn display_qr(data: &[u8]) {
    use qrcode::QrCode;
    let code = match QrCode::new(hex::encode(data).as_bytes()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("qr encode failed: {}", e);
            return;
        }
    };
    let width = code.width();
    let modules = code.into_colors();

    let dark = |r: usize, c: usize| -> bool {
        if r < width && c < width {
            modules[r * width + c] == qrcode::Color::Dark
        } else {
            false
        }
    };

    let quiet = 1;
    let total = width + quiet * 2;
    for row in (0..total).step_by(2) {
        for col in 0..total {
            let r0 = row.wrapping_sub(quiet);
            let c0 = col.wrapping_sub(quiet);
            let r1 = r0.wrapping_add(1);
            let top = dark(r0, c0);
            let bot = dark(r1, c0);
            match (top, bot) {
                (true, true) => print!("\u{2588}"),
                (true, false) => print!("\u{2580}"),
                (false, true) => print!("\u{2584}"),
                (false, false) => print!(" "),
            }
        }
        println!();
    }
    println!();
}

/// read response: try webcam QR scan, fall back to hex paste
fn read_response() -> Result<Vec<u8>, Error> {
    crate::cam::scan_or_manual(crate::cam::ScanTarget::AirgapResponse, read_response_manual)
}

/// manual response input: hex string or file path
fn read_response_manual() -> Result<Vec<u8>, Error> {
    use std::io::{self, BufRead};

    eprintln!("enter zigner response (hex or file path):");
    let stdin = io::stdin();
    let line = stdin
        .lock()
        .lines()
        .next()
        .ok_or_else(|| Error::Other("no input".into()))?
        .map_err(|e| Error::Other(format!("read stdin: {}", e)))?;

    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(Error::Other("empty response".into()));
    }

    if trimmed.starts_with('/') || trimmed.starts_with('.') || trimmed.starts_with('~') {
        let path = if let Some(rest) = trimmed.strip_prefix("~/") {
            if let Some(home) = std::env::var_os("HOME") {
                format!("{}/{}", home.to_string_lossy(), rest)
            } else {
                trimmed.to_string()
            }
        } else {
            trimmed.to_string()
        };
        let contents = std::fs::read_to_string(&path)
            .map_err(|e| Error::Other(format!("read {}: {}", path, e)))?;
        hex::decode(contents.trim())
            .map_err(|e| Error::Other(format!("invalid hex in file: {}", e)))
    } else {
        hex::decode(trimmed).map_err(|e| Error::Other(format!("invalid hex: {}", e)))
    }
}

/// Optional file handoff for tx send --airgap. Every field defaults to the
/// existing interactive behavior.
#[derive(Clone, Debug, Default)]
pub struct AirgapIo {
    /// --no-broadcast: stop after finalizing the signed transaction.
    pub no_broadcast: bool,
    /// --request-out: also write the zigner sign request (hex) to this file.
    pub request_out: Option<std::path::PathBuf>,
    /// --response-file: read the signer response (hex) from this file, waiting
    /// for it to appear, instead of the camera or stdin.
    pub response_file: Option<std::path::PathBuf>,
    /// --tx-out: write the finalized signed transaction (hex) to this file.
    pub tx_out: Option<std::path::PathBuf>,
}

impl AirgapIo {
    fn writes_request(&self, qr_data: &[u8]) -> Result<(), Error> {
        if let Some(path) = &self.request_out {
            std::fs::write(path, hex::encode(qr_data))
                .map_err(|e| Error::Other(format!("write {}: {}", path.display(), e)))?;
        }
        Ok(())
    }

    fn reads_response_file(&self) -> Option<Result<Vec<u8>, Error>> {
        let path = self.response_file.as_ref()?;
        Some((|| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(900);
            loop {
                if let Ok(text) = std::fs::read_to_string(path) {
                    if !text.trim().is_empty() {
                        return hex::decode(text.trim()).map_err(|e| {
                            Error::Other(format!("invalid hex in {}: {}", path.display(), e))
                        });
                    }
                }
                if std::time::Instant::now() >= deadline {
                    return Err(Error::Other(format!(
                        "timed out waiting for signer response file {}",
                        path.display()
                    )));
                }
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
        })())
    }

    /// Write --tx-out and, with --no-broadcast, report and stop.
    /// Returns true when the caller must not broadcast.
    fn finish(&self, tx_bytes: &[u8], sighash: &[u8; 32], json: bool) -> Result<bool, Error> {
        if let Some(path) = &self.tx_out {
            std::fs::write(path, hex::encode(tx_bytes))
                .map_err(|e| Error::Other(format!("write {}: {}", path.display(), e)))?;
        }
        if !self.no_broadcast {
            return Ok(false);
        }
        if json {
            println!(
                "{}",
                serde_json::json!({
                    "action": "signed",
                    "broadcast": false,
                    "sighash": hex::encode(sighash),
                    "tx_hex": hex::encode(tx_bytes),
                    "tx_out": self.tx_out.as_ref().map(|p| p.display().to_string()),
                })
            );
        } else {
            eprintln!("signed transaction finalized; not broadcast (--no-broadcast)");
        }
        Ok(true)
    }
}

/// send airgap with seed (hot wallet has spending key)
#[allow(clippy::too_many_arguments)]
pub async fn send_airgap(
    seed: &WalletSeed,
    amount_str: &str,
    recipient: &str,
    memo: Option<&str>,
    endpoint: &str,
    mainnet: bool,
    json: bool,
    io: &AirgapIo,
) -> Result<(), Error> {
    let coin_type = if mainnet { 133 } else { 1 };
    let sk = SpendingKey::from_zip32_seed(seed.as_bytes(), coin_type, zip32::AccountId::ZERO)
        .map_err(|_| Error::Transaction("failed to derive spending key".into()))?;
    let fvk = FullViewingKey::from(&sk);
    send_airgap_with_fvk(&fvk, amount_str, recipient, memo, endpoint, mainnet, json, io).await
}

/// send airgap with FVK only (watch-only wallet, signing delegated to zigner)
///
/// Spends IRONWOOD notes via a V6 PCZT wrapped in Zigner's compact (`0x05`)
/// envelope, accepting either a compact (`0x07`) or full (`0x03`) Zigner
/// response. Supports both shielded (`u1`/`utest1`) and transparent (`t1`/`tm`)
/// recipients and fails closed before proving if NU6.3+ is not active.
#[allow(clippy::too_many_arguments)]
pub async fn send_airgap_with_fvk(
    fvk: &FullViewingKey,
    amount_str: &str,
    recipient: &str,
    memo: Option<&str>,
    endpoint: &str,
    mainnet: bool,
    json: bool,
    io: &AirgapIo,
) -> Result<(), Error> {
    use zcash_protocol::memo::MemoBytes;
    use crate::ops::send_ironwood::{select_ironwood_notes, NU6_3_BRANCH_ID};
    use crate::wallet::Pool;

    let amount_zat = crate::ops::send::parse_amount(amount_str)?;
    let parsed = zafu_wasm::parse_ironwood_recipient(recipient, mainnet).map_err(Error::Address)?;
    let transparent = matches!(parsed, zafu_wasm::IronwoodRecipient::Transparent(_));
    if transparent && memo.is_some_and(|m| !m.is_empty()) {
        return Err(Error::Transaction(
            "a memo cannot be attached to a transparent recipient: transparent \
             outputs have no memo field. Drop --memo, or send to a shielded \
             (u1…) address."
                .into(),
        ));
    }

    let memo_bytes = match memo.filter(|t| !t.is_empty()) {
        Some(text) => MemoBytes::from_bytes(text.as_bytes()).map_err(|_| {
            Error::Transaction(format!(
                "memo is {} bytes; the ZIP-302 limit is 512",
                text.len()
            ))
        })?,
        None => MemoBytes::empty(),
    };

    let (n_z_outputs, n_t_outputs) = if transparent { (0, 1) } else { (1, 0) };

    let (selected, cached_frontier, sync_height) = {
        let wallet = Wallet::open(&Wallet::default_path())?;
        let (_balance, notes) = wallet.shielded_balance()?;
        let frontier = wallet.tree_frontier(Pool::Ironwood).ok().flatten();
        let sh = wallet.sync_height().unwrap_or(0);
        let est_fee = compute_fee(1, n_z_outputs, n_t_outputs, true);
        let selected = select_ironwood_notes(&notes, amount_zat + est_fee)?;
        (selected, frontier, sh)
    };

    let total_in: u64 = selected.iter().map(|n| n.value).sum();
    let has_change = total_in > amount_zat + compute_fee(selected.len(), n_z_outputs, n_t_outputs, true);
    let fee = compute_fee(selected.len(), n_z_outputs, n_t_outputs, has_change);
    if total_in < amount_zat + fee {
        return Err(Error::InsufficientFunds {
            have: total_in,
            need: amount_zat + fee,
        });
    }

    if !json {
        let preview = recipient.chars().take(20).collect::<String>();
        eprintln!(
            "airgap: {:.8} ZEC → {}... ({} ironwood note(s), fee {:.8} ZEC)",
            amount_zat as f64 / 1e8,
            preview,
            selected.len(),
            fee as f64 / 1e8
        );
    }

    let client = ZidecarClient::connect(endpoint).await?;
    let (tip, _) = client.get_tip().await?;
    let branch_id = client.resolve_branch_id().await?;
    if !zafu_wasm::ironwood_active(branch_id) {
        return Err(Error::Transaction(format!(
            "refusing to build an ironwood airgap send: the node reports consensus \
             branch id {:#010x}, but an ironwood spend is a V6 transaction, valid \
             from NU6.3 ({:#010x}) on.",
            branch_id, NU6_3_BRANCH_ID
        )));
    }

    if !json {
        eprintln!("building merkle witnesses...");
    }
    let (anchor, paths) = witness::build_witnesses(
        &client,
        &selected,
        tip,
        Pool::Ironwood,
        json,
        cached_frontier,
        sync_height,
    )
    .await?;

    let ironwood_notes: Vec<orchard::Note> = selected
        .iter()
        .map(|n| n.reconstruct_note())
        .collect::<Result<_, _>>()?;
    let prepared: Vec<(orchard::Note, orchard::tree::MerklePath)> =
        ironwood_notes.into_iter().zip(paths).collect();

    if !json {
        eprintln!("building ironwood PCZT bundle (halo 2 proving)...");
    }

    let fvk_bytes = fvk.to_bytes();
    let recipient_owned = recipient.to_string();
    let recipient_str = recipient.to_string();

    let (qr_data, pczt_state) = tokio::task::spawn_blocking(move || {
        pczt::build_ironwood_airgap_pczt_and_request(
            &fvk_bytes,
            prepared,
            &recipient_owned,
            amount_zat,
            fee,
            anchor,
            tip,
            branch_id,
            memo_bytes,
            mainnet,
        )
    })
    .await
    .map_err(|e| Error::Other(format!("spawn_blocking: {}", e)))??;

    if json {
        println!(
            "{}",
            serde_json::json!({
                "action": "sign_request",
                "format": "zigner_pczt_compact",
                "qr_hex": hex::encode(&qr_data),
                "sighash": hex::encode(pczt_state.sighash),
                "actions": pczt_state.spend_count,
            })
        );
    } else {
        if qr_data.len() <= 1400 {
            eprintln!("scan this QR with zigner:");
            display_qr(&qr_data);
        } else {
            eprintln!(
                "compact PCZT sign request ready ({} bytes; pass --request-out to hand off to zigner)",
                qr_data.len()
            );
        }
        eprintln!("sighash: {}", hex::encode(pczt_state.sighash));
        eprintln!("{} ironwood spend(s) require signing", pczt_state.spend_count);
    }

    io.writes_request(&qr_data)?;
    let response_bytes = if let Some(from_file) = io.reads_response_file() {
        from_file?
    } else if json {
        use std::io::{self, Read};
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| Error::Other(format!("read stdin: {}", e)))?;
        hex::decode(buf.trim()).map_err(|e| Error::Other(format!("invalid hex: {}", e)))?
    } else {
        read_response()?
    };

    let parsed_response = pczt::parse_pczt_sign_response(&response_bytes)?;

    if !json {
        eprintln!("applying signatures and finalizing...");
    }

    let sighash = pczt_state.sighash;
    let tx_bytes = tokio::task::spawn_blocking(move || {
        pczt::complete_ironwood_airgap_tx(pczt_state, &parsed_response)
    })
    .await
    .map_err(|e| Error::Other(format!("spawn_blocking: {}", e)))??;

    if io.finish(&tx_bytes, &sighash, json)? {
        return Ok(());
    }

    let tx_type = if transparent {
        "z\u{2192}t (airgap)"
    } else {
        "z\u{2192}z (airgap)"
    };
    let result = client.send_transaction(tx_bytes).await?;

    if result.is_success() {
        let w = Wallet::open(&Wallet::default_path())?;
        let _ = w.insert_sent_tx(&crate::wallet::SentTx {
            txid: result.txid.clone(),
            amount: amount_zat,
            fee,
            recipient: recipient_str.clone(),
            tx_type: tx_type.into(),
            block_height: 0,
            memo: if transparent { None } else { memo.map(String::from) },
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        });
    }

    if json {
        println!(
            "{}",
            serde_json::json!({
                "txid": result.txid,
                "amount_zat": amount_zat,
                "fee_zat": fee,
                "recipient": recipient_str,
                "type": tx_type,
                "success": result.is_success(),
                "error": result.error_message,
            })
        );
    } else if result.is_success() {
        println!("txid: {}", result.txid);
    } else {
        return Err(Error::Transaction(format!(
            "broadcast failed ({}): {}",
            result.error_code, result.error_message
        )));
    }

    Ok(())
}

#[cfg(test)]
mod io_tests {
    use super::*;

    #[test]
    fn default_io_keeps_interactive_behavior() {
        let io = AirgapIo::default();
        io.writes_request(&[0x53]).unwrap();
        assert!(io.reads_response_file().is_none());
        assert!(!io.finish(&[1, 2, 3], &[0u8; 32], true).unwrap());
    }

    #[test]
    fn response_file_request_out_tx_out_and_no_broadcast() {
        let dir = tempfile::tempdir().unwrap();
        let request = dir.path().join("request.hex");
        let response = dir.path().join("response.hex");
        let tx_out = dir.path().join("tx.hex");
        let io = AirgapIo {
            no_broadcast: true,
            request_out: Some(request.clone()),
            response_file: Some(response.clone()),
            tx_out: Some(tx_out.clone()),
        };
        io.writes_request(&[0x53, 0x04, 0x02]).unwrap();
        assert_eq!(std::fs::read_to_string(&request).unwrap(), "530402");

        // response arrives later from the signer side
        let writer = response.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            std::fs::write(&writer, "deadbeef\n").unwrap();
        });
        assert_eq!(io.reads_response_file().unwrap().unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);

        assert!(io.finish(&[0xaa, 0xbb], &[7u8; 32], true).unwrap());
        assert_eq!(std::fs::read_to_string(&tx_out).unwrap(), "aabb");
    }

    #[test]
    fn tx_out_without_no_broadcast_still_broadcasts() {
        let dir = tempfile::tempdir().unwrap();
        let tx_out = dir.path().join("tx.hex");
        let io = AirgapIo { tx_out: Some(tx_out.clone()), ..Default::default() };
        assert!(!io.finish(&[0x01], &[0u8; 32], false).unwrap());
        assert_eq!(std::fs::read_to_string(&tx_out).unwrap(), "01");
    }

    #[test]
    fn ironwood_airgap_file_handoff_no_broadcast_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let request_path = dir.path().join("request.hex");
        let response_path = dir.path().join("response.hex");
        let tx_out_path = dir.path().join("tx.hex");
        let io = AirgapIo {
            no_broadcast: true,
            request_out: Some(request_path.clone()),
            response_file: Some(response_path.clone()),
            tx_out: Some(tx_out_path.clone()),
        };

        let sk = SpendingKey::from_zip32_seed(&[41u8; 64], 133, zip32::AccountId::ZERO).unwrap();
        let fvk = FullViewingKey::from(&sk);
        let ask = orchard::keys::SpendAuthorizingKey::from(&sk);
        let recip_sk =
            SpendingKey::from_zip32_seed(&[42u8; 64], 133, zip32::AccountId::ZERO).unwrap();
        let recip = crate::address::orchard_address_from_fvk(&FullViewingKey::from(&recip_sk), true)
            .unwrap();

        let rho = orchard::note::Rho::from_bytes(&[9u8; 32]).unwrap();
        let rseed = (0u8..=255)
            .find_map(|b| Option::from(orchard::note::RandomSeed::from_bytes([b; 32], &rho)))
            .unwrap();
        let note: orchard::Note = Option::from(orchard::Note::from_parts(
            fvk.address_at(0u64, orchard::keys::Scope::External),
            orchard::value::NoteValue::from_raw(10_000_000),
            rho,
            rseed,
            orchard::note::NoteVersion::V3,
        ))
        .unwrap();
        let zero =
            Option::from(orchard::tree::MerkleHashOrchard::from_bytes(&[0u8; 32])).unwrap();
        let path = orchard::tree::MerklePath::from_parts(0, [zero; 32]);
        let cmx: orchard::note::ExtractedNoteCommitment = note.commitment().into();
        let anchor = path.root(cmx);

        let (req_bytes, state) = pczt::build_ironwood_airgap_pczt_and_request(
            &fvk.to_bytes(),
            vec![(note, path)],
            &recip,
            5_000_000,
            10_000,
            anchor,
            3_708_215,
            0x42e1_3092,
            zcash_protocol::memo::MemoBytes::empty(),
            true,
        )
        .unwrap();

        // Write --request-out
        io.writes_request(&req_bytes).unwrap();
        let req_hex = std::fs::read_to_string(&request_path).unwrap();
        let req_decoded = hex::decode(req_hex.trim()).unwrap();
        assert_eq!(&req_decoded[..3], &[0x53, 0x04, 0x05]);

        // External signer reads --request-out, resolves compact fields, signs, writes --response-file
        let mut pczt_obj = ::pczt::Pczt::parse(&req_decoded[3..]).unwrap();
        pczt_obj.resolve_fields().unwrap();
        let device_sighash = ::pczt::roles::signer::Signer::new(pczt_obj.clone())
            .unwrap()
            .shielded_sighash();
        assert_eq!(device_sighash, state.sighash);
        let mut rng = crate::tx::OsRng10;
        let mut resp = vec![0x53, 0x04, 0x07, 1, b'1'];
        let mut contribs = Vec::new();
        let _ = ::pczt::roles::low_level_signer::Signer::new(pczt_obj)
            .sign_ironwood_with(|_r, bundle, _| -> Result<(), ::pczt::roles::low_level_signer::OrchardParseError> {
                for (i, a) in bundle.actions().iter().enumerate() {
                    if a.spend().spend_auth_sig().is_none() {
                        let alpha = a.spend().alpha().as_ref().unwrap();
                        let sig = <[u8; 64]>::from(&ask.randomize(alpha).sign(&mut rng, &device_sighash));
                        contribs.push((1u8, i as u32, sig));
                    }
                }
                Ok(())
            })
            .unwrap();
        resp.extend_from_slice(&(contribs.len() as u16).to_le_bytes());
        for (pool, idx, sig) in contribs {
            resp.push(pool);
            resp.extend_from_slice(&idx.to_le_bytes());
            resp.extend_from_slice(&sig);
        }
        std::fs::write(&response_path, hex::encode(&resp)).unwrap();

        // zcli reads --response-file, parses, finalizes, writes --tx-out, skips broadcast
        let resp_bytes = io.reads_response_file().unwrap().unwrap();
        let parsed = pczt::parse_pczt_sign_response(&resp_bytes).unwrap();
        let sighash = state.sighash;
        let tx_bytes = pczt::complete_ironwood_airgap_tx(state, &parsed).unwrap();
        assert!(io.finish(&tx_bytes, &sighash, true).unwrap());
        let saved_tx = hex::decode(std::fs::read_to_string(&tx_out_path).unwrap().trim()).unwrap();
        assert_eq!(saved_tx, tx_bytes);
        assert_eq!(&saved_tx[..4], &(6u32 | (1u32 << 31)).to_le_bytes());
    }

}
