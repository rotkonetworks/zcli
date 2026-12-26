use crate::address;
use crate::client::ZidecarClient;
use crate::error::Error;
use crate::key::WalletSeed;
use crate::tx;

const MARGINAL_FEE: u64 = 5_000;
const GRACE_ACTIONS: u64 = 2;
const MIN_ORCHARD_ACTIONS: u64 = 2;

/// Serialized size of one P2PKH `tx_in`: 32 (txid) + 4 (index) + 1 (script len)
/// + 107 (script_sig) + 4 (sequence).
const P2PKH_TX_IN_SIZE: u64 = 148;
/// ZIP-317 divides the transparent byte total by this to get logical actions.
const ZIP317_TX_BYTES_PER_ACTION: u64 = 150;

/// ZIP-317 transparent-side logical actions for `n` P2PKH inputs:
/// `ceil(tx_in_total_size / 150)`.
///
/// NOT `n`: `ceil(148n/150) == n` only while `2n < 150`. At `n == 75` the byte
/// total is exactly `11_100 == 74 * 150`, so the count is 74, and it stays below
/// `n` from there on. Treating it as `n` overpaid one marginal fee per ~75
/// inputs - harmless to consensus (nodes only reject UNDER-payment) but a wallet
/// fingerprint on every large consolidation. Kept numerically identical to
/// `zafu_wasm::zip317_transparent_actions` and to the extension's worker.
fn zip317_transparent_actions(n_t_inputs: usize) -> u64 {
    (n_t_inputs as u64 * P2PKH_TX_IN_SIZE).div_ceil(ZIP317_TX_BYTES_PER_ACTION)
}

/// ZIP-317 fee for shielding: 0 spends, 1 output (padded to MIN=2), plus the
/// transparent input side (see [`zip317_transparent_actions`]).
fn compute_shield_fee(n_t_inputs: usize) -> u64 {
    let logical_actions = MIN_ORCHARD_ACTIONS + zip317_transparent_actions(n_t_inputs);
    MARGINAL_FEE * logical_actions.max(GRACE_ACTIONS)
}


pub async fn shield(
    seed: &WalletSeed,
    endpoint: &str,
    source_index: u32,
    fee_override: Option<u64>,
    mainnet: bool,
    json: bool,
) -> Result<(), Error> {
    let taddr = address::transparent_address_at(seed, source_index, mainnet)?;

    let client = ZidecarClient::connect(endpoint).await?;

    // fetch UTXOs
    let utxos = client.get_address_utxos(vec![taddr.clone()]).await?;
    if utxos.is_empty() {
        return Err(Error::Transaction("no transparent UTXOs to shield".into()));
    }

    let fee = fee_override.unwrap_or_else(|| compute_shield_fee(utxos.len()));
    let total: u64 = utxos.iter().map(|u| u.value_zat).sum();
    if total <= fee {
        return Err(Error::InsufficientFunds {
            have: total,
            need: fee,
        });
    }

    // get current tip for expiry
    let (tip, _) = client.get_tip().await?;
    // consensus branch id from the LIVE chain (auto-tracks network upgrades)
    let branch_id = client.resolve_branch_id().await?;

    // convert to tx builder format
    let tx_utxos: Vec<tx::TransparentUtxo> = utxos
        .iter()
        .map(|u| tx::TransparentUtxo {
            txid: hex::encode(u.txid),
            vout: u.output_index,
            value: u.value_zat,
            script: hex::encode(&u.script),
        })
        .collect();

    // recipient is our own orchard address
    let recipient = tx::self_shielding_address(seed, mainnet)?;

    if !json {
        eprintln!(
            "shielding {:.8} ZEC from transparent index {} ({}) - {} UTXOs, fee {:.8} ZEC",
            (total - fee) as f64 / 1e8,
            source_index,
            taddr,
            tx_utxos.len(),
            fee as f64 / 1e8,
        );
        eprintln!("building transaction (halo 2 proving, this takes a moment)...");
    }

    // Ironwood only: an orchard output created at/after NU6.3 is a stranded
    // note - the one-way turnstile disables orchard outputs - so there is no
    // orchard shielding path left. Ironwood reuses orchard addresses, so the
    // same recipient works, and the builder fails closed if the chain is not
    // yet on NU6.3.
    let tx_bytes = tx::build_ironwood_shielding_tx(
        seed,
        &tx_utxos,
        source_index,
        &recipient,
        fee,
        tip,
        branch_id,
        mainnet,
    )?;

    // broadcast
    let result = client.send_transaction(tx_bytes).await?;

    if json {
        println!(
            "{}",
            serde_json::json!({
                "txid": result.txid,
                "shielded_zat": total - fee,
                "fee_zat": fee,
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

/// Shield NU8 Bonsai post-quantum transparent UTXOs (`tu1...` / `tutest1...`)
/// into this wallet's own shielded Ironwood address via a v7 NU8 transaction.
#[allow(clippy::too_many_arguments)]
pub async fn shield_pq(
    seed: &WalletSeed,
    endpoint: &str,
    account: u32,
    fee_override: Option<u64>,
    dry_run: bool,
    mainnet: bool,
    json: bool,
) -> Result<(), Error> {
    use zcash_protocol::consensus::{MainNetwork, TestNetwork};
    use zcash_protocol::memo::MemoBytes;

    let own = zafu_wasm::pq_transparent::derive_bonsai_address_core(
        seed.as_bytes(),
        account,
        mainnet,
    )
    .map_err(Error::Address)?;

    let client = ZidecarClient::connect(endpoint).await?;
    let branch_id = client.resolve_branch_id().await?;
    if branch_id != zafu_wasm::node_params::NU8_BRANCH_ID {
        return Err(Error::Transaction(format!(
            "refusing to shield PQ UTXOs: the node reports consensus branch id {:#010x}, \
             but v7 PQ shielding requires NU8 ({:#010x}).",
            branch_id,
            zafu_wasm::node_params::NU8_BRANCH_ID
        )));
    }
    let (tip, _) = client.get_tip().await?;
    let utxos = client.get_address_utxos(vec![own.address.clone()]).await?;
    if utxos.is_empty() {
        return Err(Error::Transaction(format!(
            "no PQ transparent UTXOs to shield for {}",
            own.address
        )));
    }

    let pq_utxos: Vec<_> = utxos
        .iter()
        .map(|u| crate::ops::send::client_utxo_to_pq_utxo(u, &own.address))
        .collect();
    let total: u64 = utxos.iter().map(|u| u.value_zat).sum();
    let recipient = tx::self_shielding_address(seed, mainnet)?;

    if !json {
        let est_fee = fee_override
            .unwrap_or_else(|| zafu_wasm::pq_transparent::zip317_pq_shielding_fee(pq_utxos.len()));
        eprintln!(
            "shielding PQ account {} ({}) - {} UTXO(s), total {:.8} ZEC, fee {:.8} ZEC",
            account,
            own.address,
            pq_utxos.len(),
            total as f64 / 1e8,
            est_fee as f64 / 1e8,
        );
        eprintln!("building v7 PQ→Ironwood transaction (halo 2 proving, this takes a moment)...");
    }

    let seed_bytes = *seed.as_bytes();
    let built = tokio::task::spawn_blocking(move || {
        if mainnet {
            zafu_wasm::pq_transparent::build_pq_shielding_tx_with_fee_core(
                MainNetwork,
                &seed_bytes,
                account,
                &pq_utxos,
                recipient,
                fee_override,
                tip,
                branch_id,
                MemoBytes::empty(),
            )
        } else {
            zafu_wasm::pq_transparent::build_pq_shielding_tx_with_fee_core(
                TestNetwork,
                &seed_bytes,
                account,
                &pq_utxos,
                recipient,
                fee_override,
                tip,
                branch_id,
                MemoBytes::empty(),
            )
        }
    })
    .await
    .map_err(|e| Error::Other(format!("spawn_blocking: {e}")))?
    .map_err(Error::Transaction)?;

    if dry_run {
        if json {
            println!(
                "{}",
                serde_json::json!({
                    "dry_run": true,
                    "type": "pq→z",
                    "txid": built.txid,
                    "shielded_zat": built.output_zat,
                    "fee_zat": built.fee_zat,
                    "input_count": built.input_count,
                    "tx_hex": built.tx_hex,
                })
            );
        } else {
            println!("dry run — v7 PQ→Ironwood transaction built and proven, NOT broadcast");
            println!("  txid:     {}", built.txid);
            println!("  shielded: {} zat ({:.8} ZEC)", built.output_zat, built.output_zat as f64 / 1e8);
            println!("  fee:      {} zat ({:.8} ZEC)", built.fee_zat, built.fee_zat as f64 / 1e8);
            println!("  inputs:   {} PQ UTXO(s)", built.input_count);
        }
        return Ok(());
    }

    let raw = hex::decode(&built.tx_hex)
        .map_err(|e| Error::Transaction(format!("bad tx_hex: {e}")))?;
    let result = client.send_transaction(raw).await?;
    if json {
        println!(
            "{}",
            serde_json::json!({
                "txid": result.txid,
                "shielded_zat": built.output_zat,
                "fee_zat": built.fee_zat,
                "input_count": built.input_count,
                "type": "pq→z",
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
mod fee_tests {
    use super::*;

    #[test]
    fn shield_fee_uses_ceil_148n_over_150_not_the_input_count() {
        assert_eq!(compute_shield_fee(0), 10_000);
        assert_eq!(compute_shield_fee(1), 15_000);
        assert_eq!(compute_shield_fee(2), 20_000);
        assert_eq!(compute_shield_fee(10), 60_000);
        // 148 * 74 = 10_952 -> 74 actions; 148 * 75 = 11_100 = 74 * 150 -> also
        // 74 actions. Both price 76 logical actions, not 76 and 77.
        assert_eq!(zip317_transparent_actions(74), 74);
        assert_eq!(zip317_transparent_actions(75), 74);
        assert_eq!(compute_shield_fee(74), 380_000);
        assert_eq!(compute_shield_fee(75), 380_000);
        assert_eq!(compute_shield_fee(76), 385_000);
    }
}
