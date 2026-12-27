//! Stateless FROST (t-of-n) Ironwood → NU8 Bonsai PQ transparent (`tu1...` / `tutest1...`)
//! migration. Never modifies the local wallet DB.
//!
//! Scans Ironwood compact blocks from `--birthday` to tip, builds a proven ZIP 374
//! PCZT v3 paying the destination PQ transparent address, signs every Ironwood
//! SpendAuth action with the supplied `t` FROST shares, finalizes/extracts the v7
//! transaction, and broadcasts (or prints on `--dry-run`).

use std::collections::{BTreeMap, HashSet};

use orchard::keys::{FullViewingKey, Scope};
use zcash_protocol::consensus::{MainNetwork, TestNetwork};

use crate::client::ZidecarClient;
use crate::error::Error;
use crate::key::WalletSeed;
use crate::ops::custody::Vault;
use crate::ops::sync::{try_decrypt, CompactShieldedOutput};
use crate::wallet::{Pool, WalletNote};
use crate::witness;

fn read_hex_or_file(arg: &str, what: &str) -> Result<String, Error> {
    let trimmed = arg.trim();
    if std::path::Path::new(trimmed).is_file() {
        let raw = std::fs::read_to_string(trimmed)
            .map_err(|e| Error::Other(format!("{what} file {trimmed}: {e}")))?;
        Ok(raw.trim().to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn parse_fvk_hex_or_uview(s: &str, mainnet: bool) -> Result<FullViewingKey, Error> {
    use zcash_keys::keys::UnifiedFullViewingKey;

    let trimmed = s.trim();
    if trimmed.starts_with("uview") {
        let ufvk = if mainnet {
            UnifiedFullViewingKey::decode(&MainNetwork, trimmed)
        } else {
            UnifiedFullViewingKey::decode(&TestNetwork, trimmed)
        }
        .map_err(|e| Error::Other(format!("invalid --fvk uview: {e}")))?;
        ufvk.orchard()
            .cloned()
            .ok_or_else(|| Error::Other("UFVK has no Orchard component".into()))
    } else {
        let raw = hex::decode(trimmed)
            .map_err(|e| Error::Other(format!("invalid --fvk hex: {e}")))?;
        let arr: [u8; 96] = raw
            .try_into()
            .map_err(|_| Error::Other("--fvk hex must be 96 bytes".into()))?;
        FullViewingKey::from_bytes(&arr)
            .ok_or_else(|| Error::Other("invalid 96-byte Orchard FVK".into()))
    }
}

fn parse_key_package_or_dealer_bundle(
    raw: &str,
) -> Result<(frost_spend::frost_keys::KeyPackage, Option<String>), Error> {
    let trimmed = raw.trim();

    if let Ok(kp) = frost_spend::orchestrate::from_hex::<frost_spend::frost_keys::KeyPackage>(trimmed)
    {
        return Ok((kp, None));
    }

    if let Ok(signed) =
        frost_spend::orchestrate::from_hex::<frost_spend::message::SignedMessage>(trimmed)
    {
        let (_vk, payload) = signed
            .verify()
            .map_err(|e| Error::Other(format!("invalid dealer bundle signature: {e}")))?;
        let v: serde_json::Value = serde_json::from_slice(payload)
            .map_err(|e| Error::Other(format!("invalid dealer bundle JSON: {e}")))?;
        let kp_hex = v
            .get("key_package")
            .and_then(|x| x.as_str())
            .ok_or_else(|| Error::Other("dealer bundle missing key_package".into()))?;
        let kp = frost_spend::orchestrate::from_hex::<frost_spend::frost_keys::KeyPackage>(kp_hex)
            .map_err(|e| Error::Other(format!("invalid key_package in dealer bundle: {e}")))?;
        let pkp_hex = v
            .get("public_key_package")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        return Ok((kp, pkp_hex));
    }

    if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
        let kp_hex = v
            .get("key_package")
            .and_then(|x| x.as_str())
            .ok_or_else(|| Error::Other("JSON share missing key_package".into()))?;
        let kp = frost_spend::orchestrate::from_hex::<frost_spend::frost_keys::KeyPackage>(kp_hex)
            .map_err(|e| Error::Other(format!("invalid key_package in JSON: {e}")))?;
        let pkp_hex = v
            .get("public_key_package")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        return Ok((kp, pkp_hex));
    }

    Err(Error::Other(
        "could not parse --key-package as KeyPackage hex, dealer SignedMessage hex, or JSON bundle"
            .into(),
    ))
}

fn resolve_vault_inputs(
    vault_args: &[String],
    pkp_arg: Option<&str>,
    fvk_arg: Option<&str>,
    sk_arg: Option<&str>,
    key_package_args: &[String],
    mainnet: bool,
) -> Result<
    (
        frost_spend::frost_keys::PublicKeyPackage,
        FullViewingKey,
        Vec<frost_spend::frost_keys::KeyPackage>,
    ),
    Error,
> {
    let mut pkp_hex: Option<String> = pkp_arg
        .map(|s| read_hex_or_file(s, "--pkp"))
        .transpose()?;
    let mut fvk: Option<FullViewingKey> = fvk_arg
        .map(|s| read_hex_or_file(s, "--fvk"))
        .transpose()?
        .map(|s| parse_fvk_hex_or_uview(&s, mainnet))
        .transpose()?;
    let mut key_packages: Vec<frost_spend::frost_keys::KeyPackage> = Vec::new();
    let mut seen_ids: HashSet<Vec<u8>> = HashSet::new();
    let mut min_required: Option<usize> = None;

    let mut push_kp = |kp: frost_spend::frost_keys::KeyPackage, label: &str| -> Result<(), Error> {
        let id_bytes = kp.identifier().serialize();
        if !seen_ids.insert(id_bytes) {
            return Err(Error::Other(format!("duplicate FROST signer share: {label}")));
        }
        key_packages.push(kp);
        Ok(())
    };

    for varg in vault_args {
        let vault: Vault = if std::path::Path::new(varg).is_file() {
            let raw = std::fs::read(varg)?;
            serde_json::from_slice(&raw)
                .map_err(|e| Error::Other(format!("{varg}: {e}")))?
        } else {
            Vault::load(varg)?
        };
        let expected_net = if mainnet { "main" } else { "test" };
        if vault.network != expected_net {
            return Err(Error::Other(format!(
                "vault {} is a {} vault (pass{} --testnet)",
                vault.label,
                vault.network,
                if mainnet { "" } else { "out" }
            )));
        }
        match &pkp_hex {
            Some(existing) if existing != &vault.public_key_package => {
                return Err(Error::Other(format!(
                    "vault {} public_key_package does not match previous share",
                    vault.label
                )));
            }
            None => pkp_hex = Some(vault.public_key_package.clone()),
            _ => {}
        }
        if fvk.is_none() {
            fvk = Some(parse_fvk_hex_or_uview(&vault.fvk, mainnet)?);
        }
        let kp = frost_spend::orchestrate::from_hex::<frost_spend::frost_keys::KeyPackage>(
            &vault.key_package,
        )
        .map_err(|e| Error::Other(format!("vault {} key_package: {e}", vault.label)))?;
        push_kp(kp, &vault.label)?;
        min_required = Some(
            min_required
                .unwrap_or(vault.min_signers as usize)
                .max(vault.min_signers as usize),
        );
    }

    for kp_arg in key_package_args {
        let raw = read_hex_or_file(kp_arg, "--key-package")?;
        let (kp, bundle_pkp) = parse_key_package_or_dealer_bundle(&raw)?;
        if let Some(b_pkp) = bundle_pkp {
            match &pkp_hex {
                Some(existing) if existing != &b_pkp => {
                    return Err(Error::Other(
                        "dealer bundle public_key_package does not match --pkp / previous share"
                            .into(),
                    ));
                }
                None => pkp_hex = Some(b_pkp),
                _ => {}
            }
        }
        push_kp(kp, kp_arg)?;
    }

    let pkp_hex = pkp_hex.ok_or_else(|| Error::Other("provide --vault or --pkp".into()))?;
    let pkp: frost_spend::frost_keys::PublicKeyPackage =
        frost_spend::orchestrate::from_hex(&pkp_hex)
            .map_err(|e| Error::Other(format!("invalid --pkp: {e}")))?;

    if fvk.is_none() {
        if let Some(sk_s) = sk_arg {
            let sk_hex = read_hex_or_file(sk_s, "--sk")?;
            let sk_bytes: [u8; 32] = hex::decode(sk_hex.trim())
                .map_err(|e| Error::Other(format!("invalid --sk hex: {e}")))?
                .try_into()
                .map_err(|_| Error::Other("--sk must be 32 bytes hex".into()))?;
            fvk = Some(
                frost_spend::keys::derive_fvk_from_sk(sk_bytes, &pkp)
                    .ok_or_else(|| Error::Other("failed to derive FVK from --pkp + --sk".into()))?,
            );
        }
    }
    let fvk = fvk.ok_or_else(|| {
        Error::Other("provide --vault, --fvk, or --sk so Ironwood notes can be scanned".into())
    })?;

    if key_packages.len() < 2 {
        return Err(Error::Other(
            "FROST migration requires at least 2 signer shares (--vault or --key-package)".into(),
        ));
    }
    if let Some(min_req) = min_required {
        if key_packages.len() < min_req {
            return Err(Error::Other(format!(
                "vault requires at least {min_req} shares, only {} provided",
                key_packages.len()
            )));
        }
    }

    Ok((pkp, fvk, key_packages))
}

/// Sign every Ironwood action in a proven PCZT v3 with the supplied FROST shares,
/// finalize, and return the serialized v7 transaction bytes and txid.
pub fn frost_sign_and_extract_v7_pczt(
    retained_pczt: &[u8],
    pkp: &frost_spend::frost_keys::PublicKeyPackage,
    key_packages: &[frost_spend::frost_keys::KeyPackage],
) -> Result<(Vec<u8>, String), Error> {
    let mut pczt = zafu_wasm::pq_transparent::parse_pczt_v3_any_network(retained_pczt)
        .map_err(Error::Transaction)?;
    let to_sign: Vec<(usize, [u8; 32], [u8; 32])> = {
        let review = pczt
            .review_shielded()
            .map_err(|e| Error::Transaction(format!("pczt v3 review_shielded: {e:?}")))?;
        review
            .ironwood
            .iter()
            .enumerate()
            .filter_map(|(idx, act)| act.alpha.map(|alpha| (idx, act.sighash, alpha)))
            .collect()
    };

    for (idx, sighash, alpha) in to_sign {
        let mut nonces_list = Vec::with_capacity(key_packages.len());
        let mut commitments_map: BTreeMap<
            frost_spend::Identifier,
            frost_spend::round1::SigningCommitments,
        > = BTreeMap::new();
        for kp in key_packages {
            let (nonces, commitments) = frost_spend::sign::signer_round1(&mut rand::rngs::OsRng, kp);
            nonces_list.push(nonces);
            commitments_map.insert(*kp.identifier(), commitments);
        }

        let mut shares_map: BTreeMap<
            frost_spend::Identifier,
            frost_spend::round2::SignatureShare,
        > = BTreeMap::new();
        for (kp, nonces) in key_packages.iter().zip(&nonces_list) {
            let share =
                frost_spend::sign::signer_round2(kp, nonces, &sighash, &alpha, &commitments_map)
                    .map_err(|e| Error::Other(format!("frost spend sign round2 (action {idx}): {e}")))?;
            shares_map.insert(*kp.identifier(), share);
        }

        let agg_bytes = frost_spend::sign::coordinator_aggregate(
            pkp,
            &sighash,
            &alpha,
            &commitments_map,
            &shares_map,
        )
        .map_err(|e| Error::Other(format!("frost spend aggregate (action {idx}): {e}")))?;
        pczt.apply_ironwood_signature(idx, agg_bytes)
            .map_err(|e| Error::Transaction(format!("apply_ironwood_signature[{idx}]: {e:?}")))?;
    }

    let finalized = pczt
        .finalize()
        .map_err(|e| Error::Transaction(format!("pczt v3 finalize: {e:?}")))?;
    let tx = finalized
        .extract()
        .map_err(|e| Error::Transaction(format!("pczt v3 extract: {e:?}")))?;
    let txid = tx.txid().to_string();
    let mut raw = Vec::new();
    tx.write(&mut raw)
        .map_err(|e| Error::Transaction(format!("serialize v7 tx: {e}")))?;
    Ok((raw, txid))
}

#[allow(clippy::too_many_arguments)]
pub async fn migrate_pq(
    wallet_seed: Option<&WalletSeed>,
    vault_args: &[String],
    pkp_arg: Option<&str>,
    fvk_arg: Option<&str>,
    sk_arg: Option<&str>,
    key_package_args: &[String],
    to_arg: Option<&str>,
    account: u32,
    amount_arg: Option<&str>,
    birthday_arg: Option<u32>,
    fee_override: Option<u64>,
    dry_run: bool,
    endpoint: &str,
    mainnet: bool,
    json: bool,
) -> Result<(), Error> {
    let (pkp, fvk, key_packages) = resolve_vault_inputs(
        vault_args,
        pkp_arg,
        fvk_arg,
        sk_arg,
        key_package_args,
        mainnet,
    )?;

    let recipient = match to_arg {
        Some(addr) => addr.trim().to_string(),
        None => {
            let seed = wallet_seed.ok_or_else(|| {
                Error::Other("pass --to <tu1.../tutest1...> (or provide a wallet seed)".into())
            })?;
            zafu_wasm::pq_transparent::derive_bonsai_address_core(seed.as_bytes(), account, mainnet)
                .map_err(Error::Address)?
                .address
        }
    };
    zafu_wasm::pq_transparent::parse_pq_recipient(&recipient, mainnet).map_err(Error::Address)?;

    let client = ZidecarClient::connect(endpoint).await?;
    let branch_id = client.resolve_branch_id().await?;
    if branch_id != zafu_wasm::node_params::NU8_BRANCH_ID {
        return Err(Error::Transaction(format!(
            "refusing FROST→PQ migration: node reports branch {:#010x}, NU8 ({:#010x}) required.",
            branch_id,
            zafu_wasm::node_params::NU8_BRANCH_ID
        )));
    }
    let (tip, _) = client.get_tip().await?;
    let start_height = birthday_arg.unwrap_or_else(|| tip.saturating_sub(2_000));
    if start_height == 0 || start_height > tip {
        return Err(Error::Other(format!(
            "invalid --birthday {start_height} for tip {tip}"
        )));
    }

    let ts = client.get_tree_states(start_height.saturating_sub(1)).await?;
    let iw_bytes = hex::decode(ts.ironwood_tree.trim()).unwrap_or_default();
    let mut iw_pos = if iw_bytes.is_empty() {
        0
    } else {
        witness::frontier_tree_size(&iw_bytes)?
    };
    let cached_frontier = if ts.ironwood_tree.is_empty() {
        None
    } else {
        Some((ts.ironwood_tree.clone(), start_height.saturating_sub(1)))
    };

    if !json {
        eprintln!("scanning FROST Ironwood notes from block {start_height} to {tip}...");
    }
    let ivk_ext = fvk.to_ivk(Scope::External).prepare();
    let ivk_int = fvk.to_ivk(Scope::Internal).prepare();
    let mut notes: Vec<WalletNote> = Vec::new();
    let mut spent: HashSet<[u8; 32]> = HashSet::new();

    let batch_size: u32 = 1_000;
    let mut cur = start_height;
    while cur <= tip {
        let end = cur.saturating_add(batch_size - 1).min(tip);
        let blocks = client.get_compact_blocks(cur, end).await?;
        for block in &blocks {
            for action in &block.ironwood_actions {
                if action.ciphertext.len() >= 52 {
                    let mut ct = [0u8; 52];
                    ct.copy_from_slice(&action.ciphertext[..52]);
                    let output = CompactShieldedOutput {
                        epk: action.ephemeral_key,
                        cmx: action.cmx,
                        ciphertext: ct,
                    };
                    if let Some(d) = try_decrypt(&fvk, &ivk_ext, &ivk_int, &action.nullifier, &output)
                    {
                        notes.push(WalletNote {
                            value: d.value,
                            nullifier: d.nullifier,
                            cmx: action.cmx,
                            block_height: block.height,
                            is_change: d.is_change,
                            recipient: d.recipient,
                            rho: d.rho,
                            rseed: d.rseed,
                            position: iw_pos,
                            txid: action.txid.clone(),
                            memo: None,
                            pool: Pool::Ironwood,
                        });
                    }
                }
                spent.insert(action.nullifier);
                iw_pos += 1;
            }
        }
        cur = end.saturating_add(1);
    }

    let mut unspent: Vec<WalletNote> = notes
        .into_iter()
        .filter(|n| !spent.contains(&n.nullifier))
        .collect();
    if unspent.is_empty() {
        return Err(Error::Other(format!(
            "no unspent Ironwood notes found for FROST vault between heights {start_height} and {tip}"
        )));
    }
    unspent.sort_by_key(|n| std::cmp::Reverse(n.value));

    let total_avail: u64 = unspent.iter().map(|n| n.value).sum();
    let (selected, send_amount, fee) = match amount_arg {
        Some(a) => {
            let amt = crate::ops::send::parse_amount(a)?;
            if amt == 0 {
                return Err(Error::Transaction("amount must be > 0".into()));
            }
            let mut sel = Vec::new();
            let mut acc = 0u64;
            for n in unspent {
                acc = acc.saturating_add(n.value);
                sel.push(n);
                let f = fee_override.unwrap_or_else(|| {
                    zafu_wasm::pq_transparent::zip317_ironwood_to_pq_fee(sel.len(), true)
                });
                if acc >= amt.saturating_add(f) {
                    break;
                }
            }
            let has_change = acc > amt.saturating_add(fee_override.unwrap_or(0));
            let f = fee_override.unwrap_or_else(|| {
                zafu_wasm::pq_transparent::zip317_ironwood_to_pq_fee(sel.len(), has_change)
            });
            if acc < amt.saturating_add(f) {
                return Err(Error::InsufficientFunds {
                    have: acc,
                    need: amt.saturating_add(f),
                });
            }
            (sel, amt, f)
        }
        None => {
            let f = fee_override.unwrap_or_else(|| {
                zafu_wasm::pq_transparent::zip317_ironwood_to_pq_fee(unspent.len(), false)
            });
            if total_avail <= f {
                return Err(Error::InsufficientFunds {
                    have: total_avail,
                    need: f,
                });
            }
            let amt = total_avail - f;
            (unspent, amt, f)
        }
    };

    if !json {
        eprintln!(
            "building v7 FROST→PQ migration: {} note(s), {} zat → {}, fee {} zat",
            selected.len(),
            send_amount,
            recipient,
            fee
        );
    }
    let (anchor, paths) = witness::build_witnesses(
        &client,
        &selected,
        tip,
        Pool::Ironwood,
        json,
        cached_frontier,
        start_height.saturating_sub(1),
    )
    .await?;
    let orchard_notes: Vec<orchard::Note> = selected
        .iter()
        .map(|n| n.reconstruct_note())
        .collect::<Result<_, _>>()?;
    let prepared: Vec<(orchard::Note, orchard::tree::MerklePath)> =
        orchard_notes.into_iter().zip(paths).collect();

    let recipient_owned = recipient.clone();
    let pkp_owned = pkp.clone();
    let kps_owned = key_packages.clone();
    let raw_tx = tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, String, u64, u64), Error> {
        let pair = if mainnet {
            zafu_wasm::pq_transparent::build_v7_pq_send_pczt_core(
                MainNetwork,
                &fvk,
                prepared,
                &recipient_owned,
                send_amount,
                fee,
                anchor,
                tip,
                branch_id,
                40,
            )
        } else {
            zafu_wasm::pq_transparent::build_v7_pq_send_pczt_core(
                TestNetwork,
                &fvk,
                prepared,
                &recipient_owned,
                send_amount,
                fee,
                anchor,
                tip,
                branch_id,
                40,
            )
        }
        .map_err(Error::Transaction)?;
        let (tx_bytes, local_txid) =
            frost_sign_and_extract_v7_pczt(&pair.retained_pczt, &pkp_owned, &kps_owned)?;
        Ok((tx_bytes, local_txid, pair.output_zat, pair.fee_zat))
    })
    .await
    .map_err(|e| Error::Transaction(format!("join error: {e}")))??;

    let (tx_bytes, local_txid, out_zat, fee_zat) = raw_tx;
    let tx_hex = hex::encode(&tx_bytes);

    if dry_run {
        if json {
            println!(
                "{}",
                serde_json::json!({
                    "dry_run": true,
                    "type": "frost→pq",
                    "txid": local_txid,
                    "amount_zat": out_zat,
                    "fee_zat": fee_zat,
                    "recipient": recipient,
                    "tx_hex": tx_hex,
                })
            );
        } else {
            println!("dry run — FROST→PQ v7 transaction built, signed, and verified, NOT broadcast");
            println!("  txid:      {local_txid}");
            println!("  amount:    {out_zat} zat ({:.8} ZEC)", out_zat as f64 / 1e8);
            println!("  fee:       {fee_zat} zat ({:.8} ZEC)", fee_zat as f64 / 1e8);
            println!("  recipient: {recipient}");
            println!("  size:      {} bytes", tx_bytes.len());
        }
        return Ok(());
    }

    let result = client.send_transaction(tx_bytes).await?;
    if json {
        println!(
            "{}",
            serde_json::json!({
                "txid": result.txid,
                "amount_zat": out_zat,
                "fee_zat": fee_zat,
                "recipient": recipient,
                "type": "frost→pq",
                "success": result.is_success(),
                "error_code": result.error_code,
                "error_message": result.error_message,
            })
        );
    } else if result.is_success() {
        println!("txid: {}", result.txid);
        println!("migrated {out_zat} zat (fee {fee_zat} zat) → {recipient}");
    }
    if !result.is_success() {
        return Err(Error::Transaction(format!(
            "broadcast rejected ({}): {}",
            result.error_code, result.error_message
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use incrementalmerkletree::Hashable;

    #[test]
    fn frost_2of3_migrates_ironwood_to_pq_v7_tx() {
        let dealer = frost_spend::orchestrate::dealer_keygen(2, 3).unwrap();
        let sk_bytes = [0x44u8; 32];
        let pkp: frost_spend::frost_keys::PublicKeyPackage =
            frost_spend::orchestrate::from_hex(&dealer.public_key_package_hex).unwrap();
        let fvk = frost_spend::keys::derive_fvk_from_sk(sk_bytes, &pkp).unwrap();
        let vault_addr = fvk.address_at(0u64, Scope::External);

        // Build an Ironwood note owned by the FROST vault in a single-leaf tree.
        let note = orchard::Note::from_parts(
            vault_addr,
            orchard::value::NoteValue::from_raw(500_000),
            orchard::note::Rho::from_bytes(&[0x11u8; 32]).unwrap(),
            orchard::note::RandomSeed::from_bytes(
                [0x22u8; 32],
                &orchard::note::Rho::from_bytes(&[0x11u8; 32]).unwrap(),
            )
            .unwrap(),
            orchard::note::NoteVersion::V3,
        )
        .unwrap();
        let path = orchard::tree::MerklePath::from_parts(
            0,
            [orchard::tree::MerkleHashOrchard::empty_root(0.into()); 32],
        );
        let anchor = path.root(note.commitment().into());

        let dest = zafu_wasm::pq_transparent::derive_bonsai_address_core(&[0x55u8; 64], 0, false)
            .unwrap();
        let fee = zafu_wasm::pq_transparent::zip317_ironwood_to_pq_fee(1, false);
        let pair = zafu_wasm::pq_transparent::build_v7_pq_send_pczt_core(
            TestNetwork,
            &fvk,
            vec![(note, path)],
            &dest.address,
            500_000 - fee,
            fee,
            anchor,
            4_750_000,
            zafu_wasm::node_params::NU8_BRANCH_ID,
            40,
        )
        .unwrap();

        let (kp0, bpkp0) = parse_key_package_or_dealer_bundle(&dealer.packages[0]).unwrap();
        let (kp2, bpkp2) = parse_key_package_or_dealer_bundle(&dealer.packages[2]).unwrap();
        assert_eq!(bpkp0.as_deref(), Some(dealer.public_key_package_hex.as_str()));
        assert_eq!(bpkp2.as_deref(), Some(dealer.public_key_package_hex.as_str()));

        let (raw, txid) =
            frost_sign_and_extract_v7_pczt(&pair.retained_pczt, &pkp, &[kp0, kp2]).unwrap();
        assert_eq!(txid.len(), 64);
        assert!(raw.len() > 1000, "unexpected v7 tx len: {}", raw.len());
        assert_eq!(&raw[..4], &[0x07, 0x00, 0x00, 0x80]);
        let expected_commitment = hex::decode(&dest.commitment_hex).unwrap();
        assert!(
            raw.windows(32).any(|w| w == expected_commitment.as_slice()),
            "v7 tx missing destination PQ commitment"
        );
        let expected_value = (500_000 - fee).to_le_bytes();
        assert!(
            raw.windows(8).any(|w| w == expected_value.as_slice()),
            "v7 tx missing expected output value"
        );
    }
}
