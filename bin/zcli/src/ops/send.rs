//! `zcli tx send` — spending IRONWOOD notes.
//!
//! Past NU6.3 orchard OUTPUTS are consensus-disabled, so the orchard send path
//! (which pinned the pre-NU6.2 orchard bundle protocol) cannot produce a valid
//! transaction at all. Rather than keep a second, unreachable spend path with
//! its own note selection, fee arithmetic and broadcast handling, `send` routes
//! unconditionally to [`crate::ops::send_ironwood`]; `zcli tx migrate` is what
//! moves value through the one-way turnstile into the pool that path spends.
//!
//! [`select_notes`] and [`compute_fee`] stay: the orchard-spending services
//! (`bridge`, `merchant`, `airgap`) still use them.

use crate::error::Error;
use crate::key::WalletSeed;

const MARGINAL_FEE: u64 = 5_000;
const GRACE_ACTIONS: usize = 2;
const MIN_ORCHARD_ACTIONS: usize = 2;

/// ZIP-317 fee computation
pub fn compute_fee(
    n_spends: usize,
    n_z_outputs: usize,
    n_t_outputs: usize,
    has_change: bool,
) -> u64 {
    let n_orchard_outputs = n_z_outputs + if has_change { 1 } else { 0 };
    let n_orchard_actions = n_spends.max(n_orchard_outputs).max(MIN_ORCHARD_ACTIONS);
    let n_t_logical = n_t_outputs; // no transparent inputs in orchard spends
    let logical_actions = n_orchard_actions + n_t_logical;
    MARGINAL_FEE * logical_actions.max(GRACE_ACTIONS) as u64
}

#[allow(clippy::too_many_arguments)]
pub async fn send(
    seed: &WalletSeed,
    amount_str: &str,
    recipient: &str,
    memo: Option<&str>,
    endpoint: &str,
    dry_run: bool,
    fee_override: Option<u64>,
    mainnet: bool,
    json: bool,
) -> Result<(), Error> {
    // Unconditional: ironwood is the only spendable pool. The NU6.3 branch
    // check that used to gate this routing lives in `send_ironwood`, which
    // fails closed by name before spending minutes on Halo 2 proving.
    let amount_zat = parse_amount(amount_str)?;
    crate::ops::send_ironwood::send_ironwood(
        seed,
        amount_zat,
        recipient,
        memo,
        endpoint,
        fee_override,
        dry_run,
        mainnet,
        json,
    )
    .await
}

/// Convert a `ZidecarClient` UTXO (whose `txid` is already reversed to internal
/// little-endian `OutPoint` byte order by `client.rs::native_utxo_txid`) into a
/// `PqTransparentUtxo` whose `txid` field is display big-endian hex, as expected by
/// `zafu_wasm::pq_transparent`.
pub(crate) fn client_utxo_to_pq_utxo(
    u: &crate::client::Utxo,
    pq_addr: &str,
) -> zafu_wasm::pq_transparent::PqTransparentUtxo {
    let mut display_be = u.txid;
    display_be.reverse();
    zafu_wasm::pq_transparent::PqTransparentUtxo {
        txid: hex::encode(display_be),
        vout: u.output_index,
        value: u.value_zat,
        address: Some(pq_addr.to_string()),
    }
}

/// Spend NU8 Bonsai PQ transparent UTXOs directly to another PQ transparent address
/// (`tu1...` / `tutest1...`). Zero Halo 2 proving — fast v7 PQ→PQ transfer.
#[allow(clippy::too_many_arguments)]
pub async fn send_from_pq(
    seed: &WalletSeed,
    account: u32,
    amount_str: &str,
    recipient: &str,
    memo: Option<&str>,
    endpoint: &str,
    dry_run: bool,
    fee_override: Option<u64>,
    mainnet: bool,
    json: bool,
) -> Result<(), Error> {
    use crate::client::ZidecarClient;
    use crate::wallet::{SentTx, Wallet};
    use zcash_protocol::consensus::{MainNetwork, TestNetwork};

    let is_pq_dest = zafu_wasm::pq_transparent::parse_pq_recipient(recipient, mainnet).is_ok();
    let shielded_dest = if is_pq_dest {
        if memo.is_some_and(|m| !m.is_empty()) {
            return Err(Error::Transaction(
                "a memo cannot be attached to a PQ transparent transfer. Drop --memo.".into(),
            ));
        }
        None
    } else {
        match zafu_wasm::parse_ironwood_recipient(recipient, mainnet).map_err(Error::Address)? {
            zafu_wasm::IronwoodRecipient::Shielded(addr) => Some(addr),
            zafu_wasm::IronwoodRecipient::Transparent(_) => {
                return Err(Error::Transaction(
                    "sending directly from PQ transparent to legacy t-address is not supported; \
                     send to a PQ transparent (tu1…/tutest1…) or shielded Ironwood (u1…/utest1…) address."
                        .into(),
                ));
            }
        }
    };
    let amount_zat = parse_amount(amount_str)?;
    if amount_zat == 0 {
        return Err(Error::Transaction("amount must be > 0".into()));
    }

    let own = zafu_wasm::pq_transparent::derive_bonsai_address_core(
        seed.as_bytes(),
        account,
        mainnet,
    )
    .map_err(Error::Address)?;

    let client = ZidecarClient::connect(endpoint).await?;
    let branch_id = client.resolve_branch_id().await?;
    let tx_kind = if is_pq_dest { "pq→pq" } else { "pq→z" };
    if branch_id != zafu_wasm::node_params::NU8_BRANCH_ID {
        return Err(Error::Transaction(format!(
            "refusing to build a {tx_kind} send: the node reports consensus branch id {:#010x}, \
             but v7 PQ transparent spends require NU8 ({:#010x}).",
            branch_id,
            zafu_wasm::node_params::NU8_BRANCH_ID
        )));
    }
    let (tip, _) = client.get_tip().await?;
    let mut utxos = client.get_address_utxos(vec![own.address.clone()]).await?;
    if utxos.is_empty() {
        return Err(Error::Transaction(format!(
            "no PQ transparent UTXOs found for {}",
            own.address
        )));
    }
    // Largest-first selection to minimize expensive Bonsai signatures (~7.8 KiB each).
    utxos.sort_by_key(|u| std::cmp::Reverse(u.value_zat));
    let mut selected = Vec::new();
    let mut total_in = 0u64;
    for u in utxos {
        total_in = total_in.saturating_add(u.value_zat);
        selected.push(u);
        let est_fee = fee_override.unwrap_or_else(|| {
            if is_pq_dest {
                zafu_wasm::pq_transparent::zip317_pq_to_pq_fee(selected.len(), true)
            } else {
                zafu_wasm::pq_transparent::zip317_pq_to_ironwood_fee(selected.len(), true)
            }
        });
        let sweep_fee = fee_override.unwrap_or_else(|| {
            if is_pq_dest {
                zafu_wasm::pq_transparent::zip317_pq_to_pq_fee(selected.len(), false)
            } else {
                zafu_wasm::pq_transparent::zip317_pq_to_ironwood_fee(selected.len(), false)
            }
        });
        if total_in >= amount_zat.saturating_add(est_fee)
            || total_in == amount_zat.saturating_add(sweep_fee)
        {
            break;
        }
    }

    let pq_utxos: Vec<_> = selected
        .iter()
        .map(|u| client_utxo_to_pq_utxo(u, &own.address))
        .collect();

    let built = if let Some(dest_addr) = shielded_dest {
        let mut memo_bytes = [0u8; 512];
        if let Some(m) = memo {
            let mb = m.as_bytes();
            if mb.len() > 512 {
                return Err(Error::Transaction("memo exceeds 512 bytes".into()));
            }
            memo_bytes[..mb.len()].copy_from_slice(mb);
        }
        let memo_parsed = zcash_protocol::memo::MemoBytes::from_bytes(&memo_bytes)
            .map_err(|e| Error::Transaction(format!("invalid memo: {e}")))?;
        let seed_bytes = *seed.as_bytes();
        let pq_utxos_owned = pq_utxos;
        tokio::task::spawn_blocking(move || {
            if mainnet {
                zafu_wasm::pq_transparent::build_pq_to_ironwood_tx_core(
                    MainNetwork,
                    &seed_bytes,
                    account,
                    &pq_utxos_owned,
                    dest_addr,
                    amount_zat,
                    fee_override,
                    tip,
                    branch_id,
                    memo_parsed,
                )
            } else {
                zafu_wasm::pq_transparent::build_pq_to_ironwood_tx_core(
                    TestNetwork,
                    &seed_bytes,
                    account,
                    &pq_utxos_owned,
                    dest_addr,
                    amount_zat,
                    fee_override,
                    tip,
                    branch_id,
                    memo_parsed,
                )
            }
        })
        .await
        .map_err(|e| Error::Transaction(format!("join error: {e}")))?
    } else if mainnet {
        zafu_wasm::pq_transparent::build_pq_to_pq_tx_core(
            MainNetwork,
            seed.as_bytes(),
            account,
            &pq_utxos,
            recipient,
            amount_zat,
            fee_override,
            tip,
            branch_id,
        )
    } else {
        zafu_wasm::pq_transparent::build_pq_to_pq_tx_core(
            TestNetwork,
            seed.as_bytes(),
            account,
            &pq_utxos,
            recipient,
            amount_zat,
            fee_override,
            tip,
            branch_id,
        )
    }
    .map_err(Error::Transaction)?;

    if dry_run {
        if json {
            println!(
                "{}",
                serde_json::json!({
                    "dry_run": true,
                    "type": tx_kind,
                    "txid": built.txid,
                    "amount_zat": built.output_zat,
                    "fee_zat": built.fee_zat,
                    "input_count": built.input_count,
                    "tx_hex": built.tx_hex,
                })
            );
        } else {
            println!("dry run — v7 {tx_kind} transaction built and signed, NOT broadcast");
            println!("  txid:      {}", built.txid);
            println!("  amount:    {} zat ({:.8} ZEC)", built.output_zat, built.output_zat as f64 / 1e8);
            println!("  fee:       {} zat ({:.8} ZEC)", built.fee_zat, built.fee_zat as f64 / 1e8);
            println!("  inputs:    {} PQ UTXO(s)", built.input_count);
            println!("  recipient: {}", recipient);
        }
        return Ok(());
    }

    let raw = hex::decode(&built.tx_hex)
        .map_err(|e| Error::Transaction(format!("bad tx_hex: {e}")))?;
    let result = client.send_transaction(raw).await?;
    if result.is_success() {
        let wallet = Wallet::open(&Wallet::default_path())?;
        let _ = wallet.insert_sent_tx(&SentTx {
            txid: result.txid.clone(),
            amount: built.output_zat,
            fee: built.fee_zat,
            recipient: recipient.to_string(),
            tx_type: tx_kind.into(),
            block_height: 0,
            memo: memo.map(str::to_string),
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
                "amount_zat": built.output_zat,
                "fee_zat": built.fee_zat,
                "input_count": built.input_count,
                "type": tx_kind,
                "success": result.is_success(),
                "error_code": result.error_code,
                "error_message": result.error_message,
            })
        );
    } else if result.is_success() {
        println!("txid: {}", result.txid);
    }
    if !result.is_success() {
        return Err(Error::Transaction(format!(
            "broadcast rejected ({}): {}",
            result.error_code, result.error_message
        )));
    }
    Ok(())
}

/// select notes covering target amount (largest first)
pub(crate) fn select_notes(
    notes: &[crate::wallet::WalletNote],
    target: u64,
) -> Result<Vec<crate::wallet::WalletNote>, Error> {
    // This selector serves the orchard-spending paths (bridge, merchant,
    // airgap), so only orchard notes are candidates here. Ironwood value still
    // shows in the balance, so surface the gap explicitly when funds fall
    // short, naming the command that does spend it.
    let ironwood_zat: u64 = notes
        .iter()
        .filter(|n| n.pool == crate::wallet::Pool::Ironwood)
        .map(|n| n.value)
        .sum();
    let mut sorted: Vec<_> = notes
        .iter()
        .filter(|n| n.pool == crate::wallet::Pool::Orchard)
        .cloned()
        .collect();
    // sort by value descending, then by position descending (prefer recent notes
    // to minimize merkle witness replay distance from stale checkpoints)
    sorted.sort_by(|a, b| b.value.cmp(&a.value).then(b.position.cmp(&a.position)));

    let mut selected = Vec::new();
    let mut total = 0u64;
    for note in sorted {
        total += note.value;
        selected.push(note);
        if total >= target {
            return Ok(selected);
        }
    }

    if ironwood_zat > 0 {
        eprintln!(
            "note: {:.8} ZEC held in ironwood notes is not spendable from this \
             path (it spends orchard notes); use `zcli tx send` to spend \
             ironwood value",
            ironwood_zat as f64 / 100_000_000.0
        );
    }
    Err(Error::InsufficientFunds {
        have: total,
        need: target,
    })
}

pub fn parse_amount(s: &str) -> Result<u64, Error> {
    // accept both ZEC (decimal) and zatoshi (integer)
    if s.contains('.') {
        let zec: f64 = s
            .parse()
            .map_err(|_| Error::Transaction(format!("invalid amount: {}", s)))?;
        if zec < 0.0 {
            return Err(Error::Transaction("amount must be positive".into()));
        }
        Ok((zec * 1e8).round() as u64)
    } else {
        let zat: u64 = s
            .parse()
            .map_err(|_| Error::Transaction(format!("invalid amount: {}", s)))?;
        Ok(zat)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_zec_amount() {
        assert_eq!(parse_amount("0.001").unwrap(), 100_000);
        assert_eq!(parse_amount("1.0").unwrap(), 100_000_000);
        assert_eq!(parse_amount("0.00000001").unwrap(), 1);
    }

    #[test]
    fn parse_zatoshi_amount() {
        assert_eq!(parse_amount("100000").unwrap(), 100_000);
        assert_eq!(parse_amount("1").unwrap(), 1);
    }

    fn note(value: u64, pool: crate::wallet::Pool) -> crate::wallet::WalletNote {
        crate::wallet::WalletNote {
            value,
            nullifier: [0u8; 32],
            cmx: [0u8; 32],
            block_height: 0,
            is_change: false,
            recipient: vec![],
            rho: [0u8; 32],
            rseed: [0u8; 32],
            position: 0,
            txid: vec![],
            memo: None,
            pool,
        }
    }

    /// ironwood notes are never selected by the ORCHARD selector — they are
    /// spent by `send_ironwood`, not by the orchard-spending services — even
    /// when they would cover the target.
    #[test]
    fn select_notes_skips_ironwood() {
        use crate::wallet::Pool;
        let notes = vec![note(50_000, Pool::Orchard), note(1_000_000, Pool::Ironwood)];

        // orchard alone covers a small target
        let sel = select_notes(&notes, 40_000).unwrap();
        assert_eq!(sel.len(), 1);
        assert_eq!(sel[0].pool, Pool::Orchard);

        // ironwood value must not count toward spendable funds
        let err = select_notes(&notes, 500_000).unwrap_err();
        match err {
            Error::InsufficientFunds { have, need } => {
                assert_eq!(have, 50_000);
                assert_eq!(need, 500_000);
            }
            other => panic!("expected InsufficientFunds, got {:?}", other),
        }
    }

    /// notes stored before ironwood support (no `pool` field in JSON)
    /// deserialize as orchard and stay spendable.
    #[test]
    fn wallet_note_pool_default_is_orchard() {
        let zeros = vec![0u8; 32];
        let legacy_json = serde_json::json!({
            "value": 123u64,
            "nullifier": zeros,
            "cmx": zeros,
            "block_height": 1u32,
            "is_change": false,
            "recipient": [],
            "rho": zeros,
            "rseed": zeros,
            "position": 7u64,
        });
        let note: crate::wallet::WalletNote = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(note.pool, crate::wallet::Pool::Orchard);
        assert!(select_notes(&[note], 100).is_ok());
    }

    #[test]
    fn client_utxo_to_pq_utxo_reverses_internal_le_back_to_display_be() {
        let mut internal_le = [0u8; 32];
        for (i, b) in internal_le.iter_mut().enumerate() {
            *b = i as u8;
        }
        let u = crate::client::Utxo {
            address: "tutest1example".into(),
            txid: internal_le,
            output_index: 3,
            script: vec![],
            value_zat: 500_000,
            height: 4_750_000,
        };
        let pq = client_utxo_to_pq_utxo(&u, "tutest1example");
        let mut roundtrip = hex::decode(&pq.txid).unwrap();
        roundtrip.reverse();
        assert_eq!(roundtrip.as_slice(), &internal_le);
        assert_eq!(pq.vout, 3);
        assert_eq!(pq.value, 500_000);
        assert_eq!(pq.address.as_deref(), Some("tutest1example"));
    }
}
