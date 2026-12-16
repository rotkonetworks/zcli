//! NU8 post-quantum transparent pool (Bonsai / ZIP 248 v7).
//!
//! Derivation matches Zigner's `bonsai_pq` crate byte-for-byte:
//! SLIP-0010 `m/1009'/2'/{account}'` with curve `"bonsai seed"` and HMAC-SHA512
//! domain labels `ZIGNER-BONSAI-{SK-SEED,SK-PRF,PK-SEED}-V1`.
//!
//! All v7 transactions fail closed unless the node reports `BranchId::Nu8`
//! (`0x42e13092`) and `NodeParams` resolves `BranchId::Nu8` at `target_height`.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

use zcash_address::unified::{pq_lookup, PqReceiver, PqScheme};
use zcash_primitives::transaction::builder::{BuildConfig, Builder, BundlePadding};
use zcash_primitives::transaction::fees::{zip317, FeeRule};
use zcash_primitives::transaction::v7::PqTxOut;
use zcash_primitives::transaction::TxVersion;
use zcash_protocol::consensus::{
    BlockHeight, BranchId, MainNetwork, NetworkType, Parameters, TestNetwork,
};
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis;
use zcash_transparent::builder::TransparentSigningSet;
use zcash_transparent::bundle::OutPoint;
use zcash_transparent::pq::{bonsai, single_key, ParameterSet};

use crate::node_params::{expiry_height, NodeParams, NU8_BRANCH_ID};
use crate::{
    deserialize_u64_or_string, hex_decode, hex_encode, memo_bytes_from_hex, parse_orchard_address,
    prepare_ironwood_spends, MerklePathInfo, Nu63Activated, OsRng10, SpendableNote,
};

const BONSAI_CURVE: &str = "bonsai seed";
const BONSAI_PURPOSE: u32 = 1009;
const BONSAI_ROLE: u32 = 2;
const HARDENED: u32 = 0x8000_0000;
const SEED_PART_LEN: usize = 20;

/// Single-key Bonsai unlock script: `4d 84 1e || sig[7812] || 2a || body[42]` = 7858 bytes.
const BONSAI_UNLOCK_SCRIPT_LEN: usize =
    3 + bonsai::SIGNATURE_BYTES + 1 + (bonsai::PUBLIC_KEY_BYTES + 2);

type HmacSha512 = Hmac<Sha512>;

/// Sapling prover stub: PQ transparent v7 transactions here carry zero Sapling
/// spends or outputs, so Sapling proving is never invoked.
struct NoSaplingProver;

impl sapling::prover::SpendProver for NoSaplingProver {
    type Proof = sapling::bundle::GrothProofBytes;

    fn prepare_circuit(
        _: sapling::ProofGenerationKey,
        _: sapling::Diversifier,
        _: sapling::Rseed,
        _: sapling::value::NoteValue,
        _: jubjub::Fr,
        _: sapling::value::ValueCommitTrapdoor,
        _: bls12_381::Scalar,
        _: sapling::MerklePath,
    ) -> Option<sapling::circuit::Spend> {
        unreachable!("PQ transparent v7 transaction has no Sapling spends")
    }

    fn create_proof<R: rand_core_10::Rng>(
        &self,
        _: sapling::circuit::Spend,
        _: &mut R,
    ) -> Self::Proof {
        unreachable!("PQ transparent v7 transaction has no Sapling spends")
    }

    fn encode_proof(proof: Self::Proof) -> sapling::bundle::GrothProofBytes {
        proof
    }
}

impl sapling::prover::OutputProver for NoSaplingProver {
    type Proof = sapling::bundle::GrothProofBytes;

    fn prepare_circuit(
        _: &sapling::keys::EphemeralSecretKey,
        _: sapling::PaymentAddress,
        _: jubjub::Fr,
        _: sapling::value::NoteValue,
        _: sapling::value::ValueCommitTrapdoor,
    ) -> sapling::circuit::Output {
        unreachable!("PQ transparent v7 transaction has no Sapling outputs")
    }

    fn create_proof<R: rand_core_10::Rng>(
        &self,
        _: sapling::circuit::Output,
        _: &mut R,
    ) -> Self::Proof {
        unreachable!("PQ transparent v7 transaction has no Sapling outputs")
    }

    fn encode_proof(proof: Self::Proof) -> sapling::bundle::GrothProofBytes {
        proof
    }
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> Result<[u8; 64], String> {
    let mut mac = HmacSha512::new_from_slice(key).map_err(|_| "hmac key error".to_string())?;
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn slip10_child(parent: &[u8; 64], index: u32) -> Result<[u8; 64], String> {
    let hardened = index | HARDENED;
    let mut data = [0u8; 37];
    data[0] = 0;
    data[1..33].copy_from_slice(&parent[..32]);
    data[33..].copy_from_slice(&hardened.to_be_bytes());
    let child = hmac_sha512(&parent[32..], &data)?;
    data.zeroize();
    Ok(child)
}

fn hmac20(key: &[u8], label: &[u8]) -> Result<[u8; SEED_PART_LEN], String> {
    let mut full = hmac_sha512(key, label)?;
    let mut out = [0u8; SEED_PART_LEN];
    out.copy_from_slice(&full[..SEED_PART_LEN]);
    full.zeroize();
    Ok(out)
}

/// Derive the 60-byte Bonsai seed (`sk_seed[20] || sk_prf[20] || pk_seed[20]`)
/// for `m/1009'/2'/{account}'`, identical to Zigner's `bonsai_pq::derive_seeds`.
pub fn derive_bonsai_seed60(
    bip39_seed: &[u8],
    account_index: u32,
) -> Result<Zeroizing<[u8; bonsai::SEED_BYTES]>, String> {
    if bip39_seed.len() != 64 {
        return Err("bip39 seed must be 64 bytes".into());
    }
    if account_index >= HARDENED {
        return Err("account index must be below 2^31".into());
    }
    let mut node = hmac_sha512(BONSAI_CURVE.as_bytes(), bip39_seed)?;
    for index in [BONSAI_PURPOSE, BONSAI_ROLE, account_index] {
        let mut child = slip10_child(&node, index)?;
        node.zeroize();
        node.copy_from_slice(&child);
        child.zeroize();
    }
    let sk_seed = hmac20(&node, b"ZIGNER-BONSAI-SK-SEED-V1")?;
    let sk_prf = hmac20(&node, b"ZIGNER-BONSAI-SK-PRF-V1")?;
    let pk_seed = hmac20(&node, b"ZIGNER-BONSAI-PK-SEED-V1")?;
    node.zeroize();

    let mut seed60 = Zeroizing::new([0u8; bonsai::SEED_BYTES]);
    seed60[..20].copy_from_slice(&sk_seed);
    seed60[20..40].copy_from_slice(&sk_prf);
    seed60[40..60].copy_from_slice(&pk_seed);
    Ok(seed60)
}

pub fn bonsai_signing_key(
    bip39_seed: &[u8],
    account_index: u32,
) -> Result<bonsai::SigningKey, String> {
    let seed60 = derive_bonsai_seed60(bip39_seed, account_index)?;
    Ok(bonsai::SigningKey::from_seed(
        bonsai::KeyMode::Regular,
        &seed60,
    ))
}

#[derive(Debug, Clone, Serialize)]
pub struct BonsaiAddressInfo {
    pub address: String,
    pub public_key_hex: String,
    pub commitment_hex: String,
}

pub fn derive_bonsai_address_core(
    bip39_seed: &[u8],
    account_index: u32,
    mainnet: bool,
) -> Result<BonsaiAddressInfo, String> {
    let key = bonsai_signing_key(bip39_seed, account_index)?;
    let pk = key.public_key();
    let commitment = single_key::commitment(ParameterSet::Bonsai, &pk)
        .map_err(|e| format!("bonsai commitment: {e}"))?;
    let network = if mainnet {
        NetworkType::Main
    } else {
        NetworkType::Test
    };
    let address = pq_lookup::encode(network, PqReceiver::new(PqScheme::Bonsai, commitment));
    Ok(BonsaiAddressInfo {
        address,
        public_key_hex: hex_encode(&pk),
        commitment_hex: hex_encode(&commitment),
    })
}

fn seed_from_phrase(seed_phrase: &str) -> Result<Zeroizing<[u8; 64]>, String> {
    let mnemonic = bip39::Mnemonic::parse(seed_phrase)
        .map_err(|_| "the recovery phrase could not be read".to_string())?;
    Ok(Zeroizing::new(mnemonic.to_seed("")))
}

/// Derive a pocket's NU8 Bonsai PQ transparent address (`tu1...` / `tutest1...`).
#[wasm_bindgen]
pub fn derive_bonsai_address(
    seed_phrase: &str,
    account_index: u32,
    mainnet: bool,
) -> Result<JsValue, JsError> {
    let seed = seed_from_phrase(seed_phrase).map_err(|e| JsError::new(&e))?;
    let info =
        derive_bonsai_address_core(&*seed, account_index, mainnet).map_err(|e| JsError::new(&e))?;
    serde_wasm_bindgen::to_value(&info).map_err(|e| JsError::new(&e.to_string()))
}

/// ZIP-317 rev 3 conventional fee for shielding `n_pq_inputs` single-key Bonsai
/// PQ UTXOs into a padded 2-action Ironwood shielded output.
pub fn zip317_pq_shielding_fee(n_pq_inputs: usize) -> u64 {
    let input_size = zcash_primitives::transaction::pq::pq_input_size(BONSAI_UNLOCK_SCRIPT_LEN);
    let rule = zip317::FeeRule::standard();
    let nu8_height = MainNetwork
        .activation_height(zcash_protocol::consensus::NetworkUpgrade::Nu8)
        .unwrap_or(BlockHeight::from(3_685_000));
    rule.fee_required_with_pq(
        &MainNetwork,
        nu8_height,
        [],
        core::iter::repeat_n(input_size, n_pq_inputs),
        [],
        0,
        0,
        0,
        2, // padded 2-action Ironwood output bundle
    )
    .expect("ZIP-317 PQ shielding fee fits Zatoshis")
    .into_u64()
}

/// JS-facing ZIP-317 rev 3 fee (in zatoshi) for shielding `n_pq_inputs` Bonsai PQ UTXOs.
#[wasm_bindgen]
pub fn zip317_pq_shielding_fee_zat(n_pq_inputs: u32) -> u64 {
    zip317_pq_shielding_fee(n_pq_inputs as usize)
}

/// UTXO entry for a PQ transparent input.
#[derive(Debug, Clone, Deserialize)]
pub struct PqTransparentUtxo {
    /// Big-endian display txid hex (32 bytes), as returned by lightwalletd / zidecar.
    pub txid: String,
    /// Global transparent output index (`legacy_output_count + pq_j`).
    pub vout: u32,
    #[serde(deserialize_with = "deserialize_u64_or_string")]
    pub value: u64,
    /// Optional address check: if provided, must match the derived Bonsai address.
    #[serde(default)]
    pub address: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PqTxResult {
    pub tx_hex: String,
    pub txid: String,
    pub fee_zat: u64,
    pub output_zat: u64,
    pub input_count: usize,
}

fn require_nu8_branch<P: Parameters>(
    params: &P,
    target_height: u32,
    expected_branch_id: u32,
) -> Result<(), String> {
    if expected_branch_id != NU8_BRANCH_ID {
        return Err(format!(
            "v7 PQ transparent transactions require NU8 (branch {:#010x}), node reported {:#010x}",
            NU8_BRANCH_ID, expected_branch_id
        ));
    }
    let resolved: u32 = BranchId::for_height(params, BlockHeight::from(target_height)).into();
    if resolved != NU8_BRANCH_ID {
        return Err(format!(
            "NU8 is not active at height {target_height} (resolved branch {resolved:#010x})"
        ));
    }
    Ok(())
}

/// Build and sign a v7 NU8 shielding transaction spending Bonsai PQ transparent
/// UTXOs into a shielded Ironwood address.
#[allow(clippy::too_many_arguments)]
pub fn build_pq_shielding_tx_core<P: Parameters>(
    base_params: P,
    bip39_seed: &[u8],
    account_index: u32,
    utxos: &[PqTransparentUtxo],
    recipient: orchard::Address,
    target_height: u32,
    expected_branch_id: u32,
    memo: MemoBytes,
) -> Result<PqTxResult, String> {
    if utxos.is_empty() {
        return Err("PQ shielding requires at least one UTXO".into());
    }
    let params = NodeParams::new(base_params, expected_branch_id, target_height);
    require_nu8_branch(&params, target_height, expected_branch_id)?;

    let seed60 = derive_bonsai_seed60(bip39_seed, account_index)?;
    let first_key = bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &seed60);
    let pk = first_key.public_key();
    let commitment = single_key::commitment(ParameterSet::Bonsai, &pk)
        .map_err(|e| format!("bonsai commitment: {e}"))?;
    let expected_addr = pq_lookup::encode(
        params.network_type(),
        PqReceiver::new(PqScheme::Bonsai, commitment),
    );

    let mut parsed_inputs = Vec::with_capacity(utxos.len());
    let mut total_in: u64 = 0;
    for (i, u) in utxos.iter().enumerate() {
        if let Some(addr) = &u.address {
            if addr != &expected_addr {
                return Err(format!(
                    "PQ UTXO {i} does not belong to this account's Bonsai address"
                ));
            }
        }
        let mut txid_bytes: [u8; 32] = hex_decode(&u.txid)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| format!("PQ UTXO {i}: invalid txid hex"))?;
        // Display txid is big-endian; OutPoint stores internal little-endian byte order.
        txid_bytes.reverse();
        let value =
            Zatoshis::from_u64(u.value).map_err(|_| format!("PQ UTXO {i}: invalid value"))?;
        total_in = total_in
            .checked_add(u.value)
            .ok_or_else(|| "PQ input total overflows u64".to_string())?;
        parsed_inputs.push((
            OutPoint::new(txid_bytes, u.vout),
            PqTxOut::new(value, ParameterSet::Bonsai, commitment),
        ));
    }

    let fee = zip317_pq_shielding_fee(parsed_inputs.len());
    if total_in <= fee {
        return Err(format!(
            "insufficient PQ transparent funds: total {total_in} zat does not cover fee {fee} zat"
        ));
    }
    let output_zat = total_in - fee;

    type FeError = <zip317::FeeRule as FeeRule>::Error;
    let mut builder = Builder::new(
        params,
        BlockHeight::from(target_height),
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: Some(orchard::tree::Anchor::empty_tree()),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    )
    .with_expiry_height(expiry_height(expected_branch_id, target_height));

    builder
        .propose_version::<FeError>(TxVersion::V7)
        .map_err(|e| format!("propose_version(V7): {e:?}"))?;

    let mut first_key_opt = Some(first_key);
    for (outpoint, coin) in parsed_inputs {
        let sk = first_key_opt
            .take()
            .unwrap_or_else(|| bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &seed60));
        builder
            .add_transparent_pq_input::<FeError>(sk, outpoint, coin)
            .map_err(|e| format!("add_transparent_pq_input: {e:?}"))?;
    }

    let shielded_amount =
        Zatoshis::from_u64(output_zat).map_err(|_| "invalid shielded output value".to_string())?;
    builder
        .add_ironwood_output::<FeError>(None, recipient, shielded_amount, memo)
        .map_err(|e| format!("add_ironwood_output: {e:?}"))?;

    let fee_rule = zip317::FeeRule::standard();
    let built = builder
        .build(
            &TransparentSigningSet::new(),
            &[],
            &[],
            OsRng10,
            &NoSaplingProver,
            &NoSaplingProver,
            &fee_rule,
        )
        .map_err(|e| format!("build v7 PQ shielding tx: {e:?}"))?;

    let tx = built.transaction();
    let mut raw = Vec::new();
    tx.write(&mut raw)
        .map_err(|e| format!("serialize v7 tx: {e}"))?;

    Ok(PqTxResult {
        tx_hex: hex_encode(&raw),
        txid: tx.txid().to_string(),
        fee_zat: fee,
        output_zat,
        input_count: utxos.len(),
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_pq_shielding_tx_from_seed(
    seed: &[u8; 64],
    account_index: u32,
    utxos_json: &str,
    recipient_address: &str,
    target_height: u32,
    expected_branch_id: u32,
    mainnet: bool,
    memo_hex: Option<String>,
) -> Result<JsValue, JsError> {
    let utxos: Vec<PqTransparentUtxo> = serde_json::from_str(utxos_json)
        .map_err(|e| JsError::new(&format!("invalid utxos_json: {e}")))?;
    let recipient =
        parse_orchard_address(recipient_address, mainnet).map_err(|e| JsError::new(&e))?;
    let memo = memo_bytes_from_hex(memo_hex.as_deref())?;

    let res = if mainnet {
        build_pq_shielding_tx_core(
            Nu63Activated {
                inner: MainNetwork,
                nu6_3_from: BlockHeight::from(target_height),
            },
            seed,
            account_index,
            &utxos,
            recipient,
            target_height,
            expected_branch_id,
            memo,
        )
    } else {
        build_pq_shielding_tx_core(
            Nu63Activated {
                inner: TestNetwork,
                nu6_3_from: BlockHeight::from(target_height),
            },
            seed,
            account_index,
            &utxos,
            recipient,
            target_height,
            expected_branch_id,
            memo,
        )
    }
    .map_err(|e| JsError::new(&e))?;

    serde_wasm_bindgen::to_value(&res).map_err(|e| JsError::new(&e.to_string()))
}

/// JS-facing v7 NU8 PQ transparent -> Ironwood shielded transaction builder.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn build_pq_shielding_tx(
    seed_phrase: &str,
    account_index: u32,
    utxos_json: &str,
    recipient_address: &str,
    target_height: u32,
    expected_branch_id: u32,
    mainnet: bool,
    memo_hex: Option<String>,
) -> Result<JsValue, JsError> {
    let seed = seed_from_phrase(seed_phrase).map_err(|e| JsError::new(&e))?;
    build_pq_shielding_tx_from_seed(
        &seed,
        account_index,
        utxos_json,
        recipient_address,
        target_height,
        expected_branch_id,
        mainnet,
        memo_hex,
    )
}

/// Build and sign a v7 NU8 transaction spending shielded Ironwood notes to a
/// PQ transparent address (`tu1...` on mainnet, `tutest1...` on testnet).
#[allow(clippy::too_many_arguments)]
pub fn build_ironwood_to_pq_tx_core<P: Parameters>(
    base_params: P,
    bip39_seed: &[u8],
    account_index: u32,
    prepared: Vec<(orchard::Note, orchard::tree::MerklePath)>,
    recipient_pq_address: &str,
    amount_zat: u64,
    ironwood_anchor: orchard::tree::Anchor,
    target_height: u32,
    expected_branch_id: u32,
) -> Result<PqTxResult, String> {
    if prepared.is_empty() {
        return Err("at least one Ironwood note is required".into());
    }
    let params = NodeParams::new(base_params, expected_branch_id, target_height);
    require_nu8_branch(&params, target_height, expected_branch_id)?;

    let parsed = pq_lookup::parse(recipient_pq_address, params.network_type())
        .map_err(|e| format!("invalid PQ transparent address: {e}"))?;
    let pq_params = ParameterSet::from_address_scheme(parsed.scheme())
        .ok_or_else(|| "unsupported PQ transparent address scheme".to_string())?;
    let commitment = *parsed.commitment();

    let account = zip32::AccountId::try_from(account_index).map_err(|_| "invalid account index")?;
    let sk = orchard::keys::SpendingKey::from_zip32_seed(bip39_seed, 133, account)
        .map_err(|e| format!("spending key derivation failed: {e:?}"))?;
    let fvk = orchard::keys::FullViewingKey::from(&sk);
    let ask = orchard::keys::SpendAuthorizingKey::from(&sk);

    let total_in: u64 = prepared
        .iter()
        .try_fold(0u64, |acc, (n, _)| acc.checked_add(n.value().inner()))
        .ok_or_else(|| "Ironwood input total overflows u64".to_string())?;

    type FeError = <zip317::FeeRule as FeeRule>::Error;
    let fee_rule = zip317::FeeRule::standard();
    let input_count = prepared.len();

    // Ironwood bundle actions: max(spends, outputs, 2); 1 PQ output (42 bytes) = ceil(42/34) = 2 transparent actions.
    // Ask the standard ZIP-317 fee rule directly so we never drift from consensus.
    let fee = fee_rule
        .fee_required_with_pq(
            &params,
            BlockHeight::from(target_height),
            [],
            [],
            [PqTxOut::SERIALIZED_SIZE],
            0,
            0,
            0,
            input_count.max(2),
        )
        .map_err(|e| format!("fee calculation: {e:?}"))?
        .into_u64();

    if total_in < amount_zat.saturating_add(fee) {
        return Err(format!(
            "insufficient Ironwood balance: {total_in} zat < {} zat + {fee} zat fee",
            amount_zat
        ));
    }
    let change_zat = total_in - amount_zat - fee;

    let mut builder = Builder::new(
        params,
        BlockHeight::from(target_height),
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: Some(ironwood_anchor),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    )
    .with_expiry_height(expiry_height(expected_branch_id, target_height));

    builder
        .propose_version::<FeError>(TxVersion::V7)
        .map_err(|e| format!("propose_version(V7): {e:?}"))?;

    for (note, path) in prepared {
        builder
            .add_ironwood_spend::<FeError>(fvk.clone(), note, path)
            .map_err(|e| format!("add_ironwood_spend: {e:?}"))?;
    }

    let pay_amount =
        Zatoshis::from_u64(amount_zat).map_err(|_| "invalid payment amount".to_string())?;
    builder
        .add_transparent_pq_output::<FeError>(pq_params, &commitment, pay_amount)
        .map_err(|e| format!("add_transparent_pq_output: {e:?}"))?;

    if change_zat > 0 {
        let change_addr = fvk.address_at(0u64, orchard::keys::Scope::Internal);
        let internal_ovk = Some(fvk.to_ovk(orchard::keys::Scope::Internal));
        let change_amount =
            Zatoshis::from_u64(change_zat).map_err(|_| "invalid change amount".to_string())?;
        builder
            .add_ironwood_output::<FeError>(
                internal_ovk,
                change_addr,
                change_amount,
                MemoBytes::empty(),
            )
            .map_err(|e| format!("add_ironwood_output (change): {e:?}"))?;
    }

    let built = builder
        .build(
            &TransparentSigningSet::new(),
            &[],
            &[ask],
            OsRng10,
            &NoSaplingProver,
            &NoSaplingProver,
            &fee_rule,
        )
        .map_err(|e| format!("build v7 Ironwood->PQ tx: {e:?}"))?;

    let tx = built.transaction();
    let mut raw = Vec::new();
    tx.write(&mut raw)
        .map_err(|e| format!("serialize v7 tx: {e}"))?;

    Ok(PqTxResult {
        tx_hex: hex_encode(&raw),
        txid: tx.txid().to_string(),
        fee_zat: fee,
        output_zat: amount_zat,
        input_count,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_ironwood_to_pq_tx_from_seed(
    seed: &[u8; 64],
    account_index: u32,
    ironwood_notes_json: &str,
    recipient_pq_address: &str,
    amount: u64,
    ironwood_anchor_hex: &str,
    ironwood_merkle_paths_json: &str,
    target_height: u32,
    expected_branch_id: u32,
    mainnet: bool,
) -> Result<JsValue, JsError> {
    let account =
        zip32::AccountId::try_from(account_index).map_err(|_| JsError::new("invalid account"))?;
    let sk = orchard::keys::SpendingKey::from_zip32_seed(seed, 133, account)
        .map_err(|e| JsError::new(&format!("spending key derivation: {e:?}")))?;
    let fvk = orchard::keys::FullViewingKey::from(&sk);

    let notes: Vec<SpendableNote> = serde_json::from_str(ironwood_notes_json)
        .map_err(|e| JsError::new(&format!("invalid ironwood_notes_json: {e}")))?;
    let merkle_paths: Vec<MerklePathInfo> = serde_json::from_str(ironwood_merkle_paths_json)
        .map_err(|e| JsError::new(&format!("invalid ironwood_merkle_paths_json: {e}")))?;
    let prepared = prepare_ironwood_spends(&fvk, &notes, &merkle_paths)?;

    let anchor_arr: [u8; 32] = hex_decode(ironwood_anchor_hex)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| JsError::new("invalid anchor hex"))?;
    let anchor = Option::from(orchard::tree::Anchor::from_bytes(anchor_arr))
        .ok_or_else(|| JsError::new("invalid anchor"))?;

    let res = if mainnet {
        build_ironwood_to_pq_tx_core(
            Nu63Activated {
                inner: MainNetwork,
                nu6_3_from: BlockHeight::from(target_height),
            },
            seed,
            account_index,
            prepared,
            recipient_pq_address,
            amount,
            anchor,
            target_height,
            expected_branch_id,
        )
    } else {
        build_ironwood_to_pq_tx_core(
            Nu63Activated {
                inner: TestNetwork,
                nu6_3_from: BlockHeight::from(target_height),
            },
            seed,
            account_index,
            prepared,
            recipient_pq_address,
            amount,
            anchor,
            target_height,
            expected_branch_id,
        )
    }
    .map_err(|e| JsError::new(&e))?;

    serde_wasm_bindgen::to_value(&res).map_err(|e| JsError::new(&e.to_string()))
}

/// JS-facing v7 NU8 Ironwood shielded -> PQ transparent (`tu1...` / `tutest1...`) builder.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn build_ironwood_to_pq_tx(
    seed_phrase: &str,
    account_index: u32,
    ironwood_notes_json: &str,
    recipient_pq_address: &str,
    amount: u64,
    ironwood_anchor_hex: &str,
    ironwood_merkle_paths_json: &str,
    target_height: u32,
    expected_branch_id: u32,
    mainnet: bool,
) -> Result<JsValue, JsError> {
    let seed = seed_from_phrase(seed_phrase).map_err(|e| JsError::new(&e))?;
    build_ironwood_to_pq_tx_from_seed(
        &seed,
        account_index,
        ironwood_notes_json,
        recipient_pq_address,
        amount,
        ironwood_anchor_hex,
        ironwood_merkle_paths_json,
        target_height,
        expected_branch_id,
        mainnet,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_primitives::transaction::Transaction;
    use zcash_protocol::consensus::{MainNetwork, TestNetwork};
    use zcash_transparent::pq::output::PqOutput;

    #[test]
    fn bonsai_derivation_matches_zigner_vector() {
        let seed = [0x11u8; 64];
        let seed60 = derive_bonsai_seed60(&seed, 0).unwrap();
        assert_eq!(
            hex_encode(&seed60[..20]),
            "01705436a0a18a035fcabefc1b6fffdff34794fd"
        );
        assert_eq!(
            hex_encode(&seed60[20..40]),
            "454d348f075f4de69a47cd84015aed3731a6b6e3"
        );
        assert_eq!(
            hex_encode(&seed60[40..60]),
            "f7f46512eb4b8139b91ccdf9ccd9baa8da13615b"
        );

        let info_main = derive_bonsai_address_core(&seed, 0, true).unwrap();
        let info_test = derive_bonsai_address_core(&seed, 0, false).unwrap();
        assert!(info_main.address.starts_with("tu1"));
        assert!(info_test.address.starts_with("tutest1"));
        assert_eq!(info_main.public_key_hex, info_test.public_key_hex);
        assert_eq!(info_main.commitment_hex, info_test.commitment_hex);

        let parsed_main = pq_lookup::parse(&info_main.address, NetworkType::Main).unwrap();
        assert_eq!(parsed_main.scheme(), PqScheme::Bonsai);
        assert_eq!(
            hex_encode(parsed_main.commitment()),
            info_main.commitment_hex
        );

        // Distinct accounts derive distinct PQ transparent addresses.
        let info_acct1 = derive_bonsai_address_core(&seed, 1, true).unwrap();
        assert_ne!(info_acct1.address, info_main.address);
    }

    #[test]
    fn pq_shielding_fee_matches_zip317_rev3() {
        // 1 Bonsai input = 7858-byte scriptSig -> pq_input_size(7858) = 7901 bytes ->
        // ceil(7901 / 800) = 10 transparent actions + 2 Ironwood actions = 12 * 5000 = 60_000 zat.
        assert_eq!(zip317_pq_shielding_fee(1), 60_000);
        // 2 Bonsai inputs = 15802 bytes -> ceil(15802 / 800) = 20 + 2 = 22 * 5000 = 110_000 zat.
        assert_eq!(zip317_pq_shielding_fee(2), 110_000);
    }

    #[test]
    fn pq_shielding_refuses_pre_nu8_branch() {
        let seed = [0x11u8; 64];
        let (fvk, _, _) = crate::derive_orchard_keys(&seed, 0).unwrap();
        let recipient = fvk.to_ivk(orchard::keys::Scope::External).address_at(0u64);
        let utxo = PqTransparentUtxo {
            txid: "11".repeat(32),
            vout: 0,
            value: 500_000,
            address: None,
        };
        let err = build_pq_shielding_tx_core(
            MainNetwork,
            &seed,
            0,
            &[utxo],
            recipient,
            3_684_000,
            crate::node_params::NU7_BRANCH_ID,
            MemoBytes::empty(),
        )
        .unwrap_err();
        assert!(err.contains("require NU8"), "unexpected error: {err}");
    }

    #[test]
    fn pq_shielding_roundtrips_valid_v7_nu8_transaction() {
        let seed = [0x11u8; 64];
        let info = derive_bonsai_address_core(&seed, 0, true).unwrap();
        let (fvk, _, _) = crate::derive_orchard_keys(&seed, 0).unwrap();
        let recipient = fvk.to_ivk(orchard::keys::Scope::External).address_at(0u64);

        let utxo = PqTransparentUtxo {
            txid: "aa".repeat(32),
            vout: 1,
            value: 500_000,
            address: Some(info.address.clone()),
        };

        let res = build_pq_shielding_tx_core(
            MainNetwork,
            &seed,
            0,
            &[utxo],
            recipient,
            3_685_000,
            NU8_BRANCH_ID,
            MemoBytes::empty(),
        )
        .unwrap();

        assert_eq!(res.fee_zat, 60_000);
        assert_eq!(res.output_zat, 440_000);
        assert_eq!(res.input_count, 1);

        let raw = hex_decode(&res.tx_hex).unwrap();
        let tx = Transaction::read(&raw[..], BranchId::Nu8).unwrap();
        assert_eq!(tx.version(), TxVersion::V7);
        assert_eq!(tx.txid().to_string(), res.txid);

        let pq_parts = tx.pq_parts().expect("v7 tx carries PQ bundle");
        assert_eq!(pq_parts.inputs().len(), 1);
        assert_eq!(pq_parts.outputs().len(), 0);
        assert_eq!(pq_parts.inputs()[0].prevout().n(), 1);

        // Verify the serialized unlock script authenticates against the PqOutput commitment.
        let pk_bytes = hex_decode(&info.public_key_hex).unwrap();
        let body = single_key::body(ParameterSet::Bonsai, &pk_bytes).unwrap();
        let pq_out = PqOutput::committing_to(ParameterSet::Bonsai, &body).unwrap();
        let spend = pq_out
            .authenticate_spend(&pq_parts.inputs()[0].script_sig().0 .0)
            .unwrap();
        assert_eq!(spend.sig_op_count(), 1);

        // Also check Ironwood bundle received the shielded value.
        let iw = tx.ironwood_bundle().expect("v7 tx carries Ironwood bundle");
        assert_eq!(i64::from(*iw.value_balance()), -440_000);
    }

    #[test]
    fn ironwood_to_pq_roundtrips_valid_v7_nu8_transaction() {
        use incrementalmerkletree::frontier::CommitmentTree;
        use incrementalmerkletree::witness::IncrementalWitness;
        use orchard::note::{Note, RandomSeed, Rho};
        use orchard::tree::MerkleHashOrchard;
        use orchard::value::NoteValue;

        let seed = [0x22u8; 64];
        let dest = derive_bonsai_address_core(&[0x33u8; 64], 0, false).unwrap();

        let account = zip32::AccountId::try_from(0u32).unwrap();
        let sk = orchard::keys::SpendingKey::from_zip32_seed(&seed, 133, account).unwrap();
        let fvk = orchard::keys::FullViewingKey::from(&sk);
        let addr = fvk.address_at(0u64, orchard::keys::Scope::External);

        let rho = Rho::from_bytes(&[7u8; 32]).unwrap();
        let rseed = RandomSeed::from_bytes([8u8; 32], &rho).unwrap();
        let note = Note::from_parts(
            addr,
            NoteValue::from_raw(1_000_000),
            rho,
            rseed,
            orchard::note::NoteVersion::V3,
        )
        .unwrap();
        let cmx = orchard::note::ExtractedNoteCommitment::from(note.commitment());

        let mut tree: CommitmentTree<MerkleHashOrchard, 32> = CommitmentTree::empty();
        tree.append(MerkleHashOrchard::from_cmx(&cmx)).unwrap();
        let witness = IncrementalWitness::from_tree(tree).unwrap();
        let path: orchard::tree::MerklePath = witness.path().unwrap().into();
        let anchor: orchard::tree::Anchor = witness.root().into();

        let res = build_ironwood_to_pq_tx_core(
            TestNetwork,
            &seed,
            0,
            vec![(note, path)],
            &dest.address,
            300_000,
            anchor,
            4_750_000,
            NU8_BRANCH_ID,
        )
        .unwrap();

        // 2 Ironwood actions + 2 transparent output actions (ceil(42/34)) = 4 * 5000 = 20_000 zat.
        assert_eq!(res.fee_zat, 20_000);
        assert_eq!(res.output_zat, 300_000);

        let raw = hex_decode(&res.tx_hex).unwrap();
        let tx = Transaction::read(&raw[..], BranchId::Nu8).unwrap();
        assert_eq!(tx.version(), TxVersion::V7);
        assert_eq!(tx.txid().to_string(), res.txid);

        let pq_parts = tx.pq_parts().expect("v7 tx carries PQ output");
        assert_eq!(pq_parts.inputs().len(), 0);
        assert_eq!(pq_parts.outputs().len(), 1);
        assert_eq!(pq_parts.outputs()[0].value().into_u64(), 300_000);
        assert_eq!(
            hex_encode(pq_parts.outputs()[0].commitment()),
            dest.commitment_hex
        );
    }
}
