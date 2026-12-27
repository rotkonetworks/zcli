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

/// Derive a pocket's NU8 Bonsai PQ transparent address (`tu1...` / `tutest1...`)
/// from a 40-byte Bonsai public key hex string (no seed needed - for Zigner watch-only wallets).
pub fn bonsai_address_from_pubkey_core(
    pubkey_hex: &str,
    mainnet: bool,
) -> Result<BonsaiAddressInfo, String> {
    let raw =
        hex_decode(pubkey_hex.trim()).ok_or_else(|| "invalid bonsai pubkey hex".to_string())?;
    let pk: [u8; bonsai::PUBLIC_KEY_BYTES] = raw.as_slice().try_into().map_err(|_| {
        format!(
            "bonsai public key must be {} bytes",
            bonsai::PUBLIC_KEY_BYTES
        )
    })?;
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

#[wasm_bindgen]
pub fn bonsai_address_from_pubkey(pubkey_hex: &str, mainnet: bool) -> Result<JsValue, JsError> {
    let info =
        bonsai_address_from_pubkey_core(pubkey_hex, mainnet).map_err(|e| JsError::new(&e))?;
    serde_wasm_bindgen::to_value(&info).map_err(|e| JsError::new(&e.to_string()))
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

/// Parse and validate a ZIP-316 Rev 2 PQ transparent address (`tu1...` on mainnet,
/// `tutest1...` on testnet). Rejects wrong-network, legacy transparent, and unified shielded addresses.
pub fn parse_pq_recipient(recipient: &str, mainnet: bool) -> Result<PqReceiver, String> {
    let network = if mainnet {
        NetworkType::Main
    } else {
        NetworkType::Test
    };
    let parsed = pq_lookup::parse(recipient.trim(), network)
        .map_err(|e| format!("invalid PQ transparent address: {e}"))?;
    ParameterSet::from_address_scheme(parsed.scheme())
        .ok_or_else(|| "unsupported PQ transparent address scheme".to_string())?;
    Ok(PqReceiver::new(parsed.scheme(), *parsed.commitment()))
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

/// ZIP-317 rev 3 conventional fee for sending from `n_ironwood_spends` Ironwood notes
/// to a single PQ transparent output (with optional Ironwood change output).
pub fn zip317_ironwood_to_pq_fee(n_ironwood_spends: usize, has_change: bool) -> u64 {
    let rule = zip317::FeeRule::standard();
    let nu8_height = MainNetwork
        .activation_height(zcash_protocol::consensus::NetworkUpgrade::Nu8)
        .unwrap_or(BlockHeight::from(3_685_000));
    let ironwood_actions = n_ironwood_spends.max(usize::from(has_change)).max(2);
    rule.fee_required_with_pq(
        &MainNetwork,
        nu8_height,
        [],
        [],
        [PqTxOut::SERIALIZED_SIZE],
        0,
        0,
        0,
        ironwood_actions,
    )
    .expect("ZIP-317 Ironwood->PQ fee fits Zatoshis")
    .into_u64()
}

/// ZIP-317 rev 3 conventional fee for spending `n_pq_inputs` single-key Bonsai PQ
/// UTXOs to one shielded Ironwood output (padded 2-action bundle) with optional PQ change output.
pub fn zip317_pq_to_ironwood_fee(n_pq_inputs: usize, has_pq_change: bool) -> u64 {
    let input_size = zcash_primitives::transaction::pq::pq_input_size(BONSAI_UNLOCK_SCRIPT_LEN);
    let rule = zip317::FeeRule::standard();
    let nu8_height = MainNetwork
        .activation_height(zcash_protocol::consensus::NetworkUpgrade::Nu8)
        .unwrap_or(BlockHeight::from(3_685_000));
    let out_sizes: &[usize] = if has_pq_change {
        &[PqTxOut::SERIALIZED_SIZE]
    } else {
        &[]
    };
    rule.fee_required_with_pq(
        &MainNetwork,
        nu8_height,
        [],
        core::iter::repeat_n(input_size, n_pq_inputs),
        out_sizes.iter().copied(),
        0,
        0,
        0,
        2, // padded 2-action Ironwood output bundle
    )
    .expect("ZIP-317 PQ->Ironwood fee fits Zatoshis")
    .into_u64()
}

/// ZIP-317 rev 3 conventional fee for spending `n_pq_inputs` single-key Bonsai PQ
/// UTXOs to one PQ output (plus optional PQ change output), zero shielded actions.
pub fn zip317_pq_to_pq_fee(n_pq_inputs: usize, has_change: bool) -> u64 {
    let input_size = zcash_primitives::transaction::pq::pq_input_size(BONSAI_UNLOCK_SCRIPT_LEN);
    let rule = zip317::FeeRule::standard();
    let nu8_height = MainNetwork
        .activation_height(zcash_protocol::consensus::NetworkUpgrade::Nu8)
        .unwrap_or(BlockHeight::from(3_685_000));
    let n_outputs = 1 + usize::from(has_change);
    rule.fee_required_with_pq(
        &MainNetwork,
        nu8_height,
        [],
        core::iter::repeat_n(input_size, n_pq_inputs),
        core::iter::repeat_n(PqTxOut::SERIALIZED_SIZE, n_outputs),
        0,
        0,
        0,
        0,
    )
    .expect("ZIP-317 PQ->PQ fee fits Zatoshis")
    .into_u64()
}

/// JS-facing ZIP-317 rev 3 fee (in zatoshi) for shielding `n_pq_inputs` Bonsai PQ UTXOs.
#[wasm_bindgen]
pub fn zip317_pq_shielding_fee_zat(n_pq_inputs: u32) -> u64 {
    zip317_pq_shielding_fee(n_pq_inputs as usize)
}

/// JS-facing ZIP-317 rev 3 fee (in zatoshi) for PQ->PQ transparent spends.
#[wasm_bindgen]
pub fn zip317_pq_to_pq_fee_zat(n_pq_inputs: u32, has_change: bool) -> u64 {
    zip317_pq_to_pq_fee(n_pq_inputs as usize, has_change)
}

/// JS-facing ZIP-317 rev 3 fee (in zatoshi) for Ironwood->PQ transparent sends.
#[wasm_bindgen]
pub fn zip317_ironwood_to_pq_fee_zat(n_ironwood_spends: u32, has_change: bool) -> u64 {
    zip317_ironwood_to_pq_fee(n_ironwood_spends as usize, has_change)
}

/// JS-facing ZIP-317 rev 3 fee (in zatoshi) for PQ->Ironwood sends.
#[wasm_bindgen]
pub fn zip317_pq_to_ironwood_fee_zat(n_pq_inputs: u32, has_pq_change: bool) -> u64 {
    zip317_pq_to_ironwood_fee(n_pq_inputs as usize, has_pq_change)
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
    build_pq_shielding_tx_with_fee_core(
        base_params,
        bip39_seed,
        account_index,
        utxos,
        recipient,
        None,
        target_height,
        expected_branch_id,
        memo,
    )
}

/// Build and sign a v7 NU8 shielding transaction spending Bonsai PQ transparent
/// UTXOs into a shielded Ironwood address, with optional fee override floored at
/// the ZIP-317 rev 3 conventional fee.
#[allow(clippy::too_many_arguments)]
pub fn build_pq_shielding_tx_with_fee_core<P: Parameters>(
    base_params: P,
    bip39_seed: &[u8],
    account_index: u32,
    utxos: &[PqTransparentUtxo],
    recipient: orchard::Address,
    fee_override: Option<u64>,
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

    let min_fee = zip317_pq_shielding_fee(parsed_inputs.len());
    let fee = match fee_override {
        Some(f) if f < min_fee => {
            return Err(format!(
                "fee override {f} zat is below ZIP-317 PQ shielding minimum {min_fee} zat"
            ));
        }
        Some(f) => f,
        None => min_fee,
    };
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

    let built = if fee > min_fee {
        let fixed_rule = zcash_primitives::transaction::fees::fixed::FeeRule::non_standard(
            Zatoshis::from_u64(fee).map_err(|_| "invalid fee".to_string())?,
        );
        builder
            .build(
                &TransparentSigningSet::new(),
                &[],
                &[],
                OsRng10,
                &NoSaplingProver,
                &NoSaplingProver,
                &fixed_rule,
            )
            .map_err(|e| format!("build v7 PQ shielding tx: {e:?}"))?
    } else {
        let fee_rule = zip317::FeeRule::standard();
        builder
            .build(
                &TransparentSigningSet::new(),
                &[],
                &[],
                OsRng10,
                &NoSaplingProver,
                &NoSaplingProver,
                &fee_rule,
            )
            .map_err(|e| format!("build v7 PQ shielding tx: {e:?}"))?
    };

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
    let account = zip32::AccountId::try_from(account_index).map_err(|_| "invalid account index")?;
    let sk = orchard::keys::SpendingKey::from_zip32_seed(bip39_seed, 133, account)
        .map_err(|e| format!("spending key derivation failed: {e:?}"))?;
    let fvk = orchard::keys::FullViewingKey::from(&sk);
    let ask = orchard::keys::SpendAuthorizingKey::from(&sk);
    build_ironwood_to_pq_tx_with_key_core(
        base_params,
        &fvk,
        &ask,
        prepared,
        recipient_pq_address,
        amount_zat,
        None,
        ironwood_anchor,
        target_height,
        expected_branch_id,
    )
}

/// Build and sign a v7 NU8 transaction spending shielded Ironwood notes using caller-supplied
/// keys (`fvk`, `ask`) — allowing native callers like `zcli` to use network-specific ZIP-32
/// `coin_type` (`1` on testnet, `133` on mainnet) while WASM keeps `133`.
#[allow(clippy::too_many_arguments)]
pub fn build_ironwood_to_pq_tx_with_key_core<P: Parameters>(
    base_params: P,
    fvk: &orchard::keys::FullViewingKey,
    ask: &orchard::keys::SpendAuthorizingKey,
    prepared: Vec<(orchard::Note, orchard::tree::MerklePath)>,
    recipient_pq_address: &str,
    amount_zat: u64,
    fee_override: Option<u64>,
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

    let total_in: u64 = prepared
        .iter()
        .try_fold(0u64, |acc, (n, _)| acc.checked_add(n.value().inner()))
        .ok_or_else(|| "Ironwood input total overflows u64".to_string())?;

    type FeError = <zip317::FeeRule as FeeRule>::Error;
    let fee_rule = zip317::FeeRule::standard();
    let input_count = prepared.len();

    let min_fee = fee_rule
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

    let fee = match fee_override {
        Some(f) if f < min_fee => {
            return Err(format!(
                "fee override {f} zat is below ZIP-317 Ironwood->PQ minimum {min_fee} zat"
            ));
        }
        Some(f) => f,
        None => min_fee,
    };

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

    let built = if fee > min_fee {
        let fixed_rule = zcash_primitives::transaction::fees::fixed::FeeRule::non_standard(
            Zatoshis::from_u64(fee).map_err(|_| "invalid fee".to_string())?,
        );
        builder
            .build(
                &TransparentSigningSet::new(),
                &[],
                core::slice::from_ref(ask),
                OsRng10,
                &NoSaplingProver,
                &NoSaplingProver,
                &fixed_rule,
            )
            .map_err(|e| format!("build v7 Ironwood->PQ tx: {e:?}"))?
    } else {
        builder
            .build(
                &TransparentSigningSet::new(),
                &[],
                core::slice::from_ref(ask),
                OsRng10,
                &NoSaplingProver,
                &NoSaplingProver,
                &fee_rule,
            )
            .map_err(|e| format!("build v7 Ironwood->PQ tx: {e:?}"))?
    };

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

/// Build and sign a v7 NU8 transaction spending Bonsai PQ transparent UTXOs to
/// an arbitrary shielded Ironwood address, with optional PQ change output and memo.
#[allow(clippy::too_many_arguments)]
pub fn build_pq_to_ironwood_tx_core<P: Parameters>(
    base_params: P,
    bip39_seed: &[u8],
    account_index: u32,
    utxos: &[PqTransparentUtxo],
    recipient: orchard::Address,
    amount_zat: u64,
    fee_override: Option<u64>,
    target_height: u32,
    expected_branch_id: u32,
    memo: MemoBytes,
) -> Result<PqTxResult, String> {
    if utxos.is_empty() {
        return Err("PQ->Ironwood send requires at least one UTXO".into());
    }
    if amount_zat == 0 {
        return Err("send amount must be > 0".into());
    }
    let params = NodeParams::new(base_params, expected_branch_id, target_height);
    require_nu8_branch(&params, target_height, expected_branch_id)?;

    let seed60 = derive_bonsai_seed60(bip39_seed, account_index)?;
    let first_key = bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &seed60);
    let pk = first_key.public_key();
    let own_commitment = single_key::commitment(ParameterSet::Bonsai, &pk)
        .map_err(|e| format!("bonsai commitment: {e}"))?;
    let own_addr = pq_lookup::encode(
        params.network_type(),
        PqReceiver::new(PqScheme::Bonsai, own_commitment),
    );

    let mut parsed_inputs = Vec::with_capacity(utxos.len());
    let mut total_in: u64 = 0;
    for (i, u) in utxos.iter().enumerate() {
        if let Some(addr) = &u.address {
            if addr != &own_addr {
                return Err(format!(
                    "PQ UTXO {i} does not belong to this account's Bonsai address"
                ));
            }
        }
        let mut txid_bytes: [u8; 32] = hex_decode(&u.txid)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| format!("PQ UTXO {i}: invalid txid hex"))?;
        txid_bytes.reverse();
        let value =
            Zatoshis::from_u64(u.value).map_err(|_| format!("PQ UTXO {i}: invalid value"))?;
        total_in = total_in
            .checked_add(u.value)
            .ok_or_else(|| "PQ input total overflows u64".to_string())?;
        parsed_inputs.push((
            OutPoint::new(txid_bytes, u.vout),
            PqTxOut::new(value, ParameterSet::Bonsai, own_commitment),
        ));
    }

    let fee_rule = zip317::FeeRule::standard();
    let fee_with_change = zip317_pq_to_ironwood_fee(parsed_inputs.len(), true);
    let fee_no_change = zip317_pq_to_ironwood_fee(parsed_inputs.len(), false);
    let (fee, min_fee_used) = match fee_override {
        Some(f) => {
            let has_change = total_in > amount_zat.saturating_add(f);
            let min_req = if has_change {
                fee_with_change
            } else {
                fee_no_change
            };
            if f < min_req {
                return Err(format!(
                    "fee override {f} zat is below ZIP-317 PQ->Ironwood minimum {min_req} zat"
                ));
            }
            (f, min_req)
        }
        None => {
            if total_in > amount_zat.saturating_add(fee_with_change) {
                (fee_with_change, fee_with_change)
            } else {
                (fee_no_change, fee_no_change)
            }
        }
    };
    if total_in < amount_zat.saturating_add(fee) {
        return Err(format!(
            "insufficient PQ transparent balance: {total_in} zat < {amount_zat} zat + {fee} zat fee"
        ));
    }
    let change_zat = total_in - amount_zat - fee;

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
        Zatoshis::from_u64(amount_zat).map_err(|_| "invalid shielded output value".to_string())?;
    builder
        .add_ironwood_output::<FeError>(None, recipient, shielded_amount, memo)
        .map_err(|e| format!("add_ironwood_output: {e:?}"))?;

    if change_zat > 0 {
        let change_amount =
            Zatoshis::from_u64(change_zat).map_err(|_| "invalid change amount".to_string())?;
        builder
            .add_transparent_pq_output::<FeError>(
                ParameterSet::Bonsai,
                &own_commitment,
                change_amount,
            )
            .map_err(|e| format!("add_transparent_pq_output (change): {e:?}"))?;
    }

    let built = if fee > min_fee_used {
        let fixed_rule = zcash_primitives::transaction::fees::fixed::FeeRule::non_standard(
            Zatoshis::from_u64(fee).map_err(|_| "invalid fee".to_string())?,
        );
        builder
            .build(
                &TransparentSigningSet::new(),
                &[],
                &[],
                OsRng10,
                &NoSaplingProver,
                &NoSaplingProver,
                &fixed_rule,
            )
            .map_err(|e| format!("build v7 PQ->Ironwood tx: {e:?}"))?
    } else {
        builder
            .build(
                &TransparentSigningSet::new(),
                &[],
                &[],
                OsRng10,
                &NoSaplingProver,
                &NoSaplingProver,
                &fee_rule,
            )
            .map_err(|e| format!("build v7 PQ->Ironwood tx: {e:?}"))?
    };

    let tx = built.transaction();
    let mut raw = Vec::new();
    tx.write(&mut raw)
        .map_err(|e| format!("serialize v7 tx: {e}"))?;

    Ok(PqTxResult {
        tx_hex: hex_encode(&raw),
        txid: tx.txid().to_string(),
        fee_zat: fee,
        output_zat: amount_zat,
        input_count: utxos.len(),
    })
}

/// Build an unsigned ZIP 374 PCZT v3 spending Bonsai PQ transparent UTXOs to an
/// arbitrary shielded Ironwood address with optional PQ change output and memo
/// (for cold-storage signing on Zigner).
#[allow(clippy::too_many_arguments)]
pub fn build_pq_to_ironwood_pczt_core<P: Parameters>(
    base_params: P,
    bonsai_pubkey: &[u8; bonsai::PUBLIC_KEY_BYTES],
    utxos: &[PqTransparentUtxo],
    recipient: orchard::Address,
    amount_zat: u64,
    fee_override: Option<u64>,
    target_height: u32,
    expected_branch_id: u32,
    memo: MemoBytes,
) -> Result<V7PcztPair, String> {
    if utxos.is_empty() {
        return Err("PQ->Ironwood PCZT requires at least one UTXO".into());
    }
    if amount_zat == 0 {
        return Err("send amount must be > 0".into());
    }
    let params = NodeParams::new(base_params, expected_branch_id, target_height);
    require_nu8_branch(&params, target_height, expected_branch_id)?;

    let own_commitment = single_key::commitment(ParameterSet::Bonsai, bonsai_pubkey)
        .map_err(|e| format!("bonsai commitment: {e}"))?;
    let expected_addr = pq_lookup::encode(
        params.network_type(),
        PqReceiver::new(PqScheme::Bonsai, own_commitment),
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
        txid_bytes.reverse();
        let value =
            Zatoshis::from_u64(u.value).map_err(|_| format!("PQ UTXO {i}: invalid value"))?;
        total_in = total_in
            .checked_add(u.value)
            .ok_or_else(|| "PQ input total overflows u64".to_string())?;
        parsed_inputs.push((
            OutPoint::new(txid_bytes, u.vout),
            PqTxOut::new(value, ParameterSet::Bonsai, own_commitment),
        ));
    }

    let fee_with_change = zip317_pq_to_ironwood_fee(parsed_inputs.len(), true);
    let fee_no_change = zip317_pq_to_ironwood_fee(parsed_inputs.len(), false);
    let (fee, min_fee_used) = match fee_override {
        Some(f) => {
            let has_change = total_in > amount_zat.saturating_add(f);
            let min_req = if has_change {
                fee_with_change
            } else {
                fee_no_change
            };
            if f < min_req {
                return Err(format!(
                    "fee override {f} zat is below ZIP-317 PQ->Ironwood minimum {min_req} zat"
                ));
            }
            (f, min_req)
        }
        None => {
            if total_in > amount_zat.saturating_add(fee_with_change) {
                (fee_with_change, fee_with_change)
            } else {
                (fee_no_change, fee_no_change)
            }
        }
    };
    if total_in < amount_zat.saturating_add(fee) {
        return Err(format!(
            "insufficient PQ transparent balance: {total_in} zat < {amount_zat} zat + {fee} zat fee"
        ));
    }
    let change_zat = total_in - amount_zat - fee;
    let resolved_expiry = expiry_height(expected_branch_id, target_height);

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
    .with_expiry_height(resolved_expiry);

    builder
        .propose_version::<FeError>(TxVersion::V7)
        .map_err(|e| format!("propose_version(V7): {e:?}"))?;

    for (outpoint, coin) in parsed_inputs {
        builder
            .add_transparent_pq_input_external::<FeError>(bonsai_pubkey, outpoint, coin)
            .map_err(|e| format!("add_transparent_pq_input_external: {e:?}"))?;
    }

    let shielded_amount =
        Zatoshis::from_u64(amount_zat).map_err(|_| "invalid shielded output value".to_string())?;
    builder
        .add_ironwood_output::<FeError>(None, recipient, shielded_amount, memo)
        .map_err(|e| format!("add_ironwood_output: {e:?}"))?;

    if change_zat > 0 {
        let change_amount =
            Zatoshis::from_u64(change_zat).map_err(|_| "invalid change amount".to_string())?;
        builder
            .add_transparent_pq_output::<FeError>(
                ParameterSet::Bonsai,
                &own_commitment,
                change_amount,
            )
            .map_err(|e| format!("add_transparent_pq_output (change): {e:?}"))?;
    }

    let _ = min_fee_used;
    let fixed_rule = zcash_primitives::transaction::fees::fixed::FeeRule::non_standard(
        Zatoshis::from_u64(fee).map_err(|_| "invalid fee".to_string())?,
    );
    let pczt_result = builder
        .build_for_pczt(OsRng10, &fixed_rule)
        .map_err(|e| format!("build_for_pczt(V7 PQ->Ironwood): {e:?}"))?;

    let mut pczt =
        pczt::v3::Pczt::from_parts(pczt_result.pczt_parts, BlockHeight::from(target_height))
            .map_err(|e| format!("pczt::v3::Pczt::from_parts: {e:?}"))?;
    pczt.finalize_io()
        .map_err(|e| format!("pczt v3 finalize_io: {e:?}"))?;

    let action_count = pczt
        .ironwood_bundle()
        .map_err(|e| format!("ironwood_bundle: {e:?}"))?
        .map_or(0, |b| b.actions().len() as u32);
    let device_pczt = pczt.serialize();

    crate::with_proving_key_for(orchard::circuit::OrchardCircuitVersion::PostNu6_3, |pk| {
        pczt.prove(pk)
    })
    .map_err(|e| format!("pczt v3 prove: {e}"))?;
    let retained_pczt = pczt.serialize();

    Ok(V7PcztPair {
        device_pczt,
        retained_pczt,
        action_count,
        fee_zat: fee,
        output_zat: amount_zat,
        input_count: utxos.len(),
        expiry_height: u32::from(resolved_expiry),
    })
}

/// JS-facing v7 NU8 PQ->Ironwood transaction builder (hot wallet; supports PQ change + memo).
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn build_pq_to_ironwood_tx(
    seed_phrase: &str,
    account_index: u32,
    utxos_json: &str,
    recipient_address: &str,
    amount: u64,
    fee_override: Option<u64>,
    target_height: u32,
    expected_branch_id: u32,
    mainnet: bool,
    memo_hex: Option<String>,
) -> Result<JsValue, JsError> {
    let seed = seed_from_phrase(seed_phrase).map_err(|e| JsError::new(&e))?;
    let utxos: Vec<PqTransparentUtxo> = serde_json::from_str(utxos_json)
        .map_err(|e| JsError::new(&format!("invalid utxos_json: {e}")))?;
    let recipient =
        parse_orchard_address(recipient_address, mainnet).map_err(|e| JsError::new(&e))?;
    let memo_arr = crate::decode_memo_hex(memo_hex.as_deref())?;
    let memo =
        MemoBytes::from_bytes(&memo_arr).map_err(|e| JsError::new(&format!("memo: {e:?}")))?;
    let res = if mainnet {
        build_pq_to_ironwood_tx_core(
            MainNetwork,
            &*seed,
            account_index,
            &utxos,
            recipient,
            amount,
            fee_override,
            target_height,
            expected_branch_id,
            memo,
        )
    } else {
        build_pq_to_ironwood_tx_core(
            TestNetwork,
            &*seed,
            account_index,
            &utxos,
            recipient,
            amount,
            fee_override,
            target_height,
            expected_branch_id,
            memo,
        )
    }
    .map_err(|e| JsError::new(&e))?;
    serde_wasm_bindgen::to_value(&res).map_err(|e| JsError::new(&e.to_string()))
}

/// JS-facing unsigned v7 NU8 PQ->Ironwood PCZT v3 builder (for Zigner cold storage).
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn build_pq_to_ironwood_pczt(
    bonsai_pubkey_hex: &str,
    utxos_json: &str,
    recipient_address: &str,
    amount: u64,
    fee_override: Option<u64>,
    target_height: u32,
    expected_branch_id: u32,
    mainnet: bool,
    memo_hex: Option<String>,
) -> Result<JsValue, JsError> {
    let raw_pk = hex_decode(bonsai_pubkey_hex.trim())
        .ok_or_else(|| JsError::new("invalid bonsai_pubkey_hex"))?;
    let pk: [u8; bonsai::PUBLIC_KEY_BYTES] = raw_pk
        .as_slice()
        .try_into()
        .map_err(|_| JsError::new("bonsai_pubkey_hex must be 40 bytes"))?;
    let utxos: Vec<PqTransparentUtxo> = serde_json::from_str(utxos_json)
        .map_err(|e| JsError::new(&format!("invalid utxos_json: {e}")))?;
    let recipient =
        parse_orchard_address(recipient_address, mainnet).map_err(|e| JsError::new(&e))?;
    let memo_arr = crate::decode_memo_hex(memo_hex.as_deref())?;
    let memo =
        MemoBytes::from_bytes(&memo_arr).map_err(|e| JsError::new(&format!("memo: {e:?}")))?;
    let pair = if mainnet {
        build_pq_to_ironwood_pczt_core(
            MainNetwork,
            &pk,
            &utxos,
            recipient,
            amount,
            fee_override,
            target_height,
            expected_branch_id,
            memo,
        )
    } else {
        build_pq_to_ironwood_pczt_core(
            TestNetwork,
            &pk,
            &utxos,
            recipient,
            amount,
            fee_override,
            target_height,
            expected_branch_id,
            memo,
        )
    }
    .map_err(|e| JsError::new(&e))?;

    #[derive(Serialize)]
    struct Out {
        pczt_hex: String,
        retained_pczt_hex: String,
        fee: u64,
        output_zat: u64,
        input_count: usize,
        expiry_height: u32,
    }
    serde_wasm_bindgen::to_value(&Out {
        pczt_hex: hex_encode(&pair.device_pczt),
        retained_pczt_hex: hex_encode(&pair.retained_pczt),
        fee: pair.fee_zat,
        output_zat: pair.output_zat,
        input_count: pair.input_count,
        expiry_height: pair.expiry_height,
    })
    .map_err(|e| JsError::new(&format!("serialization failed: {e}")))
}

/// Build and sign a v7 NU8 PQ-to-PQ transparent transaction spending Bonsai PQ
/// UTXOs directly to another PQ transparent address (`tu1...` / `tutest1...`),
/// returning any change back to the sender's own Bonsai commitment.
#[allow(clippy::too_many_arguments)]
pub fn build_pq_to_pq_tx_core<P: Parameters>(
    base_params: P,
    bip39_seed: &[u8],
    account_index: u32,
    utxos: &[PqTransparentUtxo],
    recipient_pq_address: &str,
    amount_zat: u64,
    fee_override: Option<u64>,
    target_height: u32,
    expected_branch_id: u32,
) -> Result<PqTxResult, String> {
    if utxos.is_empty() {
        return Err("PQ->PQ send requires at least one UTXO".into());
    }
    if amount_zat == 0 {
        return Err("send amount must be > 0".into());
    }
    let params = NodeParams::new(base_params, expected_branch_id, target_height);
    require_nu8_branch(&params, target_height, expected_branch_id)?;

    let parsed_dest = pq_lookup::parse(recipient_pq_address.trim(), params.network_type())
        .map_err(|e| format!("invalid PQ recipient address: {e}"))?;
    let dest_params = ParameterSet::from_address_scheme(parsed_dest.scheme())
        .ok_or_else(|| "unsupported PQ recipient scheme".to_string())?;
    let dest_commitment = *parsed_dest.commitment();

    let seed60 = derive_bonsai_seed60(bip39_seed, account_index)?;
    let first_key = bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, &seed60);
    let pk = first_key.public_key();
    let own_commitment = single_key::commitment(ParameterSet::Bonsai, &pk)
        .map_err(|e| format!("bonsai commitment: {e}"))?;
    let own_addr = pq_lookup::encode(
        params.network_type(),
        PqReceiver::new(PqScheme::Bonsai, own_commitment),
    );

    let mut parsed_inputs = Vec::with_capacity(utxos.len());
    let mut total_in: u64 = 0;
    for (i, u) in utxos.iter().enumerate() {
        if let Some(addr) = &u.address {
            if addr != &own_addr {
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
            PqTxOut::new(value, ParameterSet::Bonsai, own_commitment),
        ));
    }

    let fee_rule = zip317::FeeRule::standard();
    let input_size = zcash_primitives::transaction::pq::pq_input_size(BONSAI_UNLOCK_SCRIPT_LEN);
    let calc_min_fee = |has_change: bool| -> Result<u64, String> {
        let n_out = 1 + usize::from(has_change);
        fee_rule
            .fee_required_with_pq(
                &params,
                BlockHeight::from(target_height),
                [],
                core::iter::repeat_n(input_size, parsed_inputs.len()),
                core::iter::repeat_n(PqTxOut::SERIALIZED_SIZE, n_out),
                0,
                0,
                0,
                0,
            )
            .map_err(|e| format!("fee calculation: {e:?}"))
            .map(Zatoshis::into_u64)
    };
    let fee_no_change = calc_min_fee(false)?;
    let fee_with_change = calc_min_fee(true)?;
    let (fee, min_fee_used) = match fee_override {
        Some(f) => {
            let has_change = total_in > amount_zat.saturating_add(f);
            let min_req = if has_change {
                fee_with_change
            } else {
                fee_no_change
            };
            if f < min_req {
                return Err(format!(
                    "fee override {f} zat is below ZIP-317 PQ->PQ minimum {min_req} zat"
                ));
            }
            (f, min_req)
        }
        None => {
            if total_in > amount_zat.saturating_add(fee_with_change) {
                (fee_with_change, fee_with_change)
            } else {
                (fee_no_change, fee_no_change)
            }
        }
    };
    if total_in < amount_zat.saturating_add(fee) {
        return Err(format!(
            "insufficient PQ transparent balance: {total_in} zat < {amount_zat} zat + {fee} zat fee"
        ));
    }
    let change_zat = total_in - amount_zat - fee;

    type FeError = <zip317::FeeRule as FeeRule>::Error;
    let mut builder = Builder::new(
        params,
        BlockHeight::from(target_height),
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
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

    let pay_amount =
        Zatoshis::from_u64(amount_zat).map_err(|_| "invalid payment amount".to_string())?;
    builder
        .add_transparent_pq_output::<FeError>(dest_params, &dest_commitment, pay_amount)
        .map_err(|e| format!("add_transparent_pq_output: {e:?}"))?;

    if change_zat > 0 {
        let change_amount =
            Zatoshis::from_u64(change_zat).map_err(|_| "invalid change amount".to_string())?;
        builder
            .add_transparent_pq_output::<FeError>(
                ParameterSet::Bonsai,
                &own_commitment,
                change_amount,
            )
            .map_err(|e| format!("add_transparent_pq_output (change): {e:?}"))?;
    }

    let built = if fee > min_fee_used {
        let fixed_rule = zcash_primitives::transaction::fees::fixed::FeeRule::non_standard(
            Zatoshis::from_u64(fee).map_err(|_| "invalid fee".to_string())?,
        );
        builder
            .build(
                &TransparentSigningSet::new(),
                &[],
                &[],
                OsRng10,
                &NoSaplingProver,
                &NoSaplingProver,
                &fixed_rule,
            )
            .map_err(|e| format!("build v7 PQ->PQ tx: {e:?}"))?
    } else {
        builder
            .build(
                &TransparentSigningSet::new(),
                &[],
                &[],
                OsRng10,
                &NoSaplingProver,
                &NoSaplingProver,
                &fee_rule,
            )
            .map_err(|e| format!("build v7 PQ->PQ tx: {e:?}"))?
    };

    let tx = built.transaction();
    let mut raw = Vec::new();
    tx.write(&mut raw)
        .map_err(|e| format!("serialize v7 tx: {e}"))?;

    Ok(PqTxResult {
        tx_hex: hex_encode(&raw),
        txid: tx.txid().to_string(),
        fee_zat: fee,
        output_zat: amount_zat,
        input_count: utxos.len(),
    })
}

/// Build and sign a v7 NU8 PQ-to-PQ transparent transaction from raw 64-byte BIP-39 seed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_pq_to_pq_tx_from_seed(
    seed: &[u8; 64],
    account_index: u32,
    utxos_json: &str,
    recipient_pq_address: &str,
    amount: u64,
    fee_override: Option<u64>,
    target_height: u32,
    expected_branch_id: u32,
    mainnet: bool,
) -> Result<JsValue, JsError> {
    let utxos: Vec<PqTransparentUtxo> = serde_json::from_str(utxos_json)
        .map_err(|e| JsError::new(&format!("invalid utxos_json: {e}")))?;
    let res = if mainnet {
        build_pq_to_pq_tx_core(
            MainNetwork,
            seed,
            account_index,
            &utxos,
            recipient_pq_address,
            amount,
            fee_override,
            target_height,
            expected_branch_id,
        )
    } else {
        build_pq_to_pq_tx_core(
            TestNetwork,
            seed,
            account_index,
            &utxos,
            recipient_pq_address,
            amount,
            fee_override,
            target_height,
            expected_branch_id,
        )
    }
    .map_err(|e| JsError::new(&e))?;
    serde_wasm_bindgen::to_value(&res).map_err(|e| JsError::new(&e.to_string()))
}

/// JS-facing v7 NU8 PQ-to-PQ transparent transaction builder (hot wallet).
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn build_pq_to_pq_tx(
    seed_phrase: &str,
    account_index: u32,
    utxos_json: &str,
    recipient_pq_address: &str,
    amount: u64,
    fee_override: Option<u64>,
    target_height: u32,
    expected_branch_id: u32,
    mainnet: bool,
) -> Result<JsValue, JsError> {
    let seed = seed_from_phrase(seed_phrase).map_err(|e| JsError::new(&e))?;
    build_pq_to_pq_tx_from_seed(
        &seed,
        account_index,
        utxos_json,
        recipient_pq_address,
        amount,
        fee_override,
        target_height,
        expected_branch_id,
        mainnet,
    )
}

/// Build an unsigned ZIP 374 PCZT v3 spending Bonsai PQ transparent UTXOs directly
/// to another PQ transparent address (`tu1...` / `tutest1...`), returning any change
/// to the sender's own Bonsai commitment — for cold storage signing on Zigner.
/// Zero Halo 2 proving required (no shielded bundle).
#[allow(clippy::too_many_arguments)]
pub fn build_pq_to_pq_pczt_core<P: Parameters>(
    base_params: P,
    bonsai_pubkey: &[u8; bonsai::PUBLIC_KEY_BYTES],
    utxos: &[PqTransparentUtxo],
    recipient_pq_address: &str,
    amount_zat: u64,
    fee_override: Option<u64>,
    target_height: u32,
    expected_branch_id: u32,
) -> Result<V7PcztPair, String> {
    if utxos.is_empty() {
        return Err("PQ->PQ PCZT requires at least one UTXO".into());
    }
    if amount_zat == 0 {
        return Err("send amount must be > 0".into());
    }
    let params = NodeParams::new(base_params, expected_branch_id, target_height);
    require_nu8_branch(&params, target_height, expected_branch_id)?;

    let parsed_dest = pq_lookup::parse(recipient_pq_address.trim(), params.network_type())
        .map_err(|e| format!("invalid PQ recipient address: {e}"))?;
    let dest_params = ParameterSet::from_address_scheme(parsed_dest.scheme())
        .ok_or_else(|| "unsupported PQ recipient scheme".to_string())?;
    let dest_commitment = *parsed_dest.commitment();

    let own_commitment = single_key::commitment(ParameterSet::Bonsai, bonsai_pubkey)
        .map_err(|e| format!("bonsai commitment: {e}"))?;
    let own_addr = pq_lookup::encode(
        params.network_type(),
        PqReceiver::new(PqScheme::Bonsai, own_commitment),
    );

    let mut parsed_inputs = Vec::with_capacity(utxos.len());
    let mut total_in: u64 = 0;
    for (i, u) in utxos.iter().enumerate() {
        if let Some(addr) = &u.address {
            if addr != &own_addr {
                return Err(format!(
                    "PQ UTXO {i} does not belong to this account's Bonsai address"
                ));
            }
        }
        let mut txid_bytes: [u8; 32] = hex_decode(&u.txid)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| format!("PQ UTXO {i}: invalid txid hex"))?;
        txid_bytes.reverse();
        let value =
            Zatoshis::from_u64(u.value).map_err(|_| format!("PQ UTXO {i}: invalid value"))?;
        total_in = total_in
            .checked_add(u.value)
            .ok_or_else(|| "PQ input total overflows u64".to_string())?;
        parsed_inputs.push((
            OutPoint::new(txid_bytes, u.vout),
            PqTxOut::new(value, ParameterSet::Bonsai, own_commitment),
        ));
    }

    let fee_rule = zip317::FeeRule::standard();
    let input_size = zcash_primitives::transaction::pq::pq_input_size(BONSAI_UNLOCK_SCRIPT_LEN);
    let calc_min_fee = |has_change: bool| -> Result<u64, String> {
        let n_out = 1 + usize::from(has_change);
        fee_rule
            .fee_required_with_pq(
                &params,
                BlockHeight::from(target_height),
                [],
                core::iter::repeat_n(input_size, parsed_inputs.len()),
                core::iter::repeat_n(PqTxOut::SERIALIZED_SIZE, n_out),
                0,
                0,
                0,
                0,
            )
            .map_err(|e| format!("fee calculation: {e:?}"))
            .map(Zatoshis::into_u64)
    };
    let fee_no_change = calc_min_fee(false)?;
    let fee_with_change = calc_min_fee(true)?;
    let fee = match fee_override {
        Some(f) => {
            let has_change = total_in > amount_zat.saturating_add(f);
            let min_req = if has_change {
                fee_with_change
            } else {
                fee_no_change
            };
            if f < min_req {
                return Err(format!(
                    "fee override {f} zat is below ZIP-317 PQ->PQ minimum {min_req} zat"
                ));
            }
            f
        }
        None => {
            if total_in > amount_zat.saturating_add(fee_with_change) {
                fee_with_change
            } else {
                fee_no_change
            }
        }
    };
    if total_in < amount_zat.saturating_add(fee) {
        return Err(format!(
            "insufficient PQ transparent balance: {total_in} zat < {amount_zat} zat + {fee} zat fee"
        ));
    }
    let change_zat = total_in - amount_zat - fee;
    let resolved_expiry = expiry_height(expected_branch_id, target_height);

    type FeError = <zip317::FeeRule as FeeRule>::Error;
    let mut builder = Builder::new(
        params,
        BlockHeight::from(target_height),
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    )
    .with_expiry_height(resolved_expiry);

    builder
        .propose_version::<FeError>(TxVersion::V7)
        .map_err(|e| format!("propose_version(V7): {e:?}"))?;

    for (outpoint, coin) in parsed_inputs {
        builder
            .add_transparent_pq_input_external::<FeError>(bonsai_pubkey, outpoint, coin)
            .map_err(|e| format!("add_transparent_pq_input_external: {e:?}"))?;
    }

    let pay_amount =
        Zatoshis::from_u64(amount_zat).map_err(|_| "invalid payment amount".to_string())?;
    builder
        .add_transparent_pq_output::<FeError>(dest_params, &dest_commitment, pay_amount)
        .map_err(|e| format!("add_transparent_pq_output: {e:?}"))?;

    if change_zat > 0 {
        let change_amount =
            Zatoshis::from_u64(change_zat).map_err(|_| "invalid change amount".to_string())?;
        builder
            .add_transparent_pq_output::<FeError>(
                ParameterSet::Bonsai,
                &own_commitment,
                change_amount,
            )
            .map_err(|e| format!("add_transparent_pq_output (change): {e:?}"))?;
    }

    let fixed_fee = zcash_primitives::transaction::fees::fixed::FeeRule::non_standard(
        Zatoshis::from_u64(fee).map_err(|_| "invalid fee".to_string())?,
    );
    let pczt_result = builder
        .build_for_pczt(OsRng10, &fixed_fee)
        .map_err(|e| format!("build_for_pczt(V7 PQ->PQ): {e:?}"))?;
    let mut pczt =
        pczt::v3::Pczt::from_parts(pczt_result.pczt_parts, BlockHeight::from(target_height))
            .map_err(|e| format!("pczt::v3::Pczt::from_parts: {e:?}"))?;
    pczt.finalize_io()
        .map_err(|e| format!("pczt v3 finalize_io: {e:?}"))?;

    let device_pczt = pczt.serialize();
    let retained_pczt = device_pczt.clone();

    Ok(V7PcztPair {
        device_pczt,
        retained_pczt,
        action_count: utxos.len() as u32,
        fee_zat: fee,
        output_zat: amount_zat,
        input_count: utxos.len(),
        expiry_height: u32::from(resolved_expiry),
    })
}

/// JS-facing unsigned v7 NU8 PQ->PQ cold-storage PCZT v3 builder (for Zigner).
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn build_pq_to_pq_pczt(
    bonsai_pubkey_hex: &str,
    utxos_json: &str,
    recipient_pq_address: &str,
    amount: u64,
    fee_override: Option<u64>,
    target_height: u32,
    expected_branch_id: u32,
    mainnet: bool,
) -> Result<JsValue, JsError> {
    let raw_pk = hex_decode(bonsai_pubkey_hex.trim())
        .ok_or_else(|| JsError::new("invalid bonsai_pubkey_hex"))?;
    let pk: [u8; bonsai::PUBLIC_KEY_BYTES] = raw_pk
        .as_slice()
        .try_into()
        .map_err(|_| JsError::new("bonsai_pubkey_hex must be 40 bytes"))?;
    let utxos: Vec<PqTransparentUtxo> = serde_json::from_str(utxos_json)
        .map_err(|e| JsError::new(&format!("invalid utxos_json: {e}")))?;
    let pair = if mainnet {
        build_pq_to_pq_pczt_core(
            MainNetwork,
            &pk,
            &utxos,
            recipient_pq_address,
            amount,
            fee_override,
            target_height,
            expected_branch_id,
        )
    } else {
        build_pq_to_pq_pczt_core(
            TestNetwork,
            &pk,
            &utxos,
            recipient_pq_address,
            amount,
            fee_override,
            target_height,
            expected_branch_id,
        )
    }
    .map_err(|e| JsError::new(&e))?;

    #[derive(Serialize)]
    struct Out {
        pczt_hex: String,
        retained_pczt_hex: String,
        fee: u64,
        output_zat: u64,
        input_count: usize,
        expiry_height: u32,
    }
    serde_wasm_bindgen::to_value(&Out {
        pczt_hex: hex_encode(&pair.device_pczt),
        retained_pczt_hex: hex_encode(&pair.retained_pczt),
        fee: pair.fee_zat,
        output_zat: pair.output_zat,
        input_count: pair.input_count,
        expiry_height: pair.expiry_height,
    })
    .map_err(|e| JsError::new(&format!("serialization failed: {e}")))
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

/// True when `bytes` carries a ZIP 374 PCZT v3 header (`PCZT\x03\x00\x00\x00`).
pub fn is_pczt_v3(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && &bytes[..8] == b"PCZT\x03\x00\x00\x00"
}

/// Parse a ZIP 374 PCZT v3 by matching its `coin_type` against Mainnet then Testnet.
pub fn parse_pczt_v3_any_network(bytes: &[u8]) -> Result<pczt::v3::Pczt, String> {
    match pczt::v3::Pczt::parse_on_device(bytes, NetworkType::Main) {
        Ok(p) => Ok(p),
        Err(pczt::v3::Error::WrongNetwork) => {
            pczt::v3::Pczt::parse_on_device(bytes, NetworkType::Test)
                .map_err(|e| format!("pczt v3 parse failed: {e:?}"))
        }
        Err(e) => Err(format!("pczt v3 parse failed: {e:?}")),
    }
}

/// Apply compact spend-auth signature contributions to a ZIP 374 PCZT v3.
pub fn apply_v7_pczt_signatures(
    pczt_bytes: &[u8],
    contributions: &[serde_json::Value],
) -> Result<Vec<u8>, String> {
    let mut pczt = parse_pczt_v3_any_network(pczt_bytes)?;
    for (i, contrib) in contributions.iter().enumerate() {
        let pool = contrib
            .get("pool")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("contribution[{i}]: missing pool"))?;
        let action_index: usize = contrib
            .get("action_index")
            .and_then(|v| v.as_u64())
            .map(|v| v as usize)
            .ok_or_else(|| format!("contribution[{i}]: missing action_index"))?;
        let signature_hex = contrib
            .get("signature_hex")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("contribution[{i}]: missing signature_hex"))?;
        let raw = hex_decode(signature_hex)
            .ok_or_else(|| format!("contribution[{i}]: invalid signature hex"))?;
        let arr: [u8; 64] = raw
            .as_slice()
            .try_into()
            .map_err(|_| format!("contribution[{i}]: signature must be 64 bytes"))?;
        match pool {
            "orchard" => pczt
                .apply_orchard_signature(action_index, arr)
                .map_err(|e| format!("apply_orchard_signature[{action_index}]: {e:?}"))?,
            "ironwood" => pczt
                .apply_ironwood_signature(action_index, arr)
                .map_err(|e| format!("apply_ironwood_signature[{action_index}]: {e:?}"))?,
            _ => return Err(format!("contribution[{i}]: unknown pool '{pool}'")),
        }
    }
    Ok(pczt.serialize())
}

/// Finalize and extract a broadcast-ready V7 transaction from a signed ZIP 374 PCZT v3.
pub fn extract_v7_pczt_bytes(pczt_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let pczt = parse_pczt_v3_any_network(pczt_bytes)?;
    let finalized = pczt
        .finalize()
        .map_err(|e| format!("pczt v3 finalize failed: {e:?}"))?;
    let tx = finalized
        .extract()
        .map_err(|e| format!("pczt v3 extract failed: {e:?}"))?;
    let mut raw = Vec::new();
    tx.write(&mut raw)
        .map_err(|e| format!("v7 tx serialize failed: {e}"))?;
    Ok(raw)
}

/// Combine a wallet-retained proven PCZT v3 with a cold-signed PCZT v3 (e.g.
/// Zigner's Bonsai PQ or Ironwood signatures), finalize, and extract V7 tx bytes.
pub fn combine_and_extract_v7_pczt_bytes(
    retained_bytes: &[u8],
    signed_bytes: &[u8],
) -> Result<Vec<u8>, String> {
    let retained = parse_pczt_v3_any_network(retained_bytes)?;
    let signed = parse_pczt_v3_any_network(signed_bytes)?;
    let combined = retained
        .combine(signed)
        .map_err(|e| format!("pczt v3 combine failed: {e:?}"))?;
    let finalized = combined
        .finalize()
        .map_err(|e| format!("pczt v3 finalize failed: {e:?}"))?;
    let tx = finalized
        .extract()
        .map_err(|e| format!("pczt v3 extract failed: {e:?}"))?;
    let mut raw = Vec::new();
    tx.write(&mut raw)
        .map_err(|e| format!("v7 tx serialize failed: {e}"))?;
    Ok(raw)
}

#[wasm_bindgen]
pub fn combine_and_extract_v7_pczt(
    retained_hex: &str,
    signed_hex: &str,
) -> Result<String, JsError> {
    let retained =
        hex_decode(retained_hex).ok_or_else(|| JsError::new("invalid retained pczt hex"))?;
    let signed = hex_decode(signed_hex).ok_or_else(|| JsError::new("invalid signed pczt hex"))?;
    let tx_bytes =
        combine_and_extract_v7_pczt_bytes(&retained, &signed).map_err(|e| JsError::new(&e))?;
    Ok(hex_encode(&tx_bytes))
}

pub struct V7PcztPair {
    /// Unproven PCZT v3 for the cold signer (small QR payload; full effects + reviewable outputs).
    pub device_pczt: Vec<u8>,
    /// Proven PCZT v3 retained by the wallet for signature merge/combine and extraction.
    pub retained_pczt: Vec<u8>,
    pub action_count: u32,
    pub fee_zat: u64,
    pub output_zat: u64,
    pub input_count: usize,
    pub expiry_height: u32,
}

/// Build an unsigned ZIP 374 PCZT v3 spending shielded Ironwood notes to a
/// PQ transparent address (`tu1...` / `tutest1...`), for cold signing (Zigner).
#[allow(clippy::too_many_arguments)]
pub fn build_v7_pq_send_pczt_core<P: Parameters>(
    base_params: P,
    fvk: &orchard::keys::FullViewingKey,
    prepared: Vec<(orchard::Note, orchard::tree::MerklePath)>,
    recipient_pq_address: &str,
    amount_zat: u64,
    fee_zat: u64,
    ironwood_anchor: orchard::tree::Anchor,
    target_height: u32,
    expected_branch_id: u32,
    expiry_delta: u32,
) -> Result<V7PcztPair, String> {
    if prepared.is_empty() {
        return Err("at least one Ironwood note is required".into());
    }
    let params = NodeParams::new(base_params, expected_branch_id, target_height);
    require_nu8_branch(&params, target_height, expected_branch_id)?;

    let resolved_expiry = crate::resolve_pczt_expiry_height(target_height, Some(expiry_delta))?;
    let parsed = pq_lookup::parse(recipient_pq_address, params.network_type())
        .map_err(|e| format!("invalid PQ transparent address: {e}"))?;
    let pq_params = ParameterSet::from_address_scheme(parsed.scheme())
        .ok_or_else(|| "unsupported PQ transparent address scheme".to_string())?;
    let commitment = *parsed.commitment();

    let total_in: u64 = prepared
        .iter()
        .try_fold(0u64, |acc, (n, _)| acc.checked_add(n.value().inner()))
        .ok_or_else(|| "Ironwood input total overflows u64".to_string())?;

    type FeError = <zip317::FeeRule as FeeRule>::Error;
    let fee_rule = zip317::FeeRule::standard();
    let input_count = prepared.len();
    let min_fee = fee_rule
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
    let fee = fee_zat.max(min_fee);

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
    .with_expiry_height(BlockHeight::from(resolved_expiry));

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

    let fixed_fee = zcash_primitives::transaction::fees::fixed::FeeRule::non_standard(
        Zatoshis::from_u64(fee).map_err(|_| "invalid fee".to_string())?,
    );
    let pczt_result = builder
        .build_for_pczt(OsRng10, &fixed_fee)
        .map_err(|e| format!("build_for_pczt(V7): {e:?}"))?;
    let mut pczt =
        pczt::v3::Pczt::from_parts(pczt_result.pczt_parts, BlockHeight::from(target_height))
            .map_err(|e| format!("pczt::v3::Pczt::from_parts: {e:?}"))?;
    pczt.finalize_io()
        .map_err(|e| format!("pczt v3 finalize_io: {e:?}"))?;

    let action_count = pczt
        .ironwood_bundle()
        .map_err(|e| format!("ironwood_bundle: {e:?}"))?
        .map_or(0, |b| b.actions().len() as u32);
    let device_pczt = pczt.serialize();

    crate::with_proving_key_for(orchard::circuit::OrchardCircuitVersion::PostNu6_3, |pk| {
        pczt.prove(pk)
    })
    .map_err(|e| format!("pczt v3 prove: {e}"))?;
    let retained_pczt = pczt.serialize();

    Ok(V7PcztPair {
        device_pczt,
        retained_pczt,
        action_count,
        fee_zat: fee,
        output_zat: amount_zat,
        input_count,
        expiry_height: resolved_expiry,
    })
}

/// JS wrapper matching `ironwood_send_pczt_js`'s exact output shape when
/// `build_ironwood_send_pczt` targets a `tu1...` / `tutest1...` PQ address.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_v7_pq_send_pczt_js(
    ufvk_str: &str,
    ironwood_notes_json: &str,
    recipient_pq_address: &str,
    amount: u64,
    fee: u64,
    ironwood_anchor_hex: &str,
    ironwood_merkle_paths_json: &str,
    target_height: u32,
    expected_branch_id: u32,
    mainnet: bool,
    expiry_delta: Option<u32>,
) -> Result<JsValue, JsError> {
    use zcash_keys::keys::UnifiedFullViewingKey;

    let expiry_delta = expiry_delta
        .unwrap_or_else(|| crate::node_params::default_expiry_delta(expected_branch_id));
    let fvk = {
        let ufvk = if mainnet {
            UnifiedFullViewingKey::decode(&MainNetwork, ufvk_str)
        } else {
            UnifiedFullViewingKey::decode(&TestNetwork, ufvk_str)
        }
        .map_err(|e| JsError::new(&format!("invalid UFVK: {e}")))?;
        ufvk.orchard()
            .ok_or_else(|| JsError::new("UFVK has no orchard component"))?
            .clone()
    };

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

    let pair = if mainnet {
        build_v7_pq_send_pczt_core(
            Nu63Activated {
                inner: MainNetwork,
                nu6_3_from: BlockHeight::from(target_height),
            },
            &fvk,
            prepared,
            recipient_pq_address,
            amount,
            fee,
            anchor,
            target_height,
            expected_branch_id,
            expiry_delta,
        )
    } else {
        build_v7_pq_send_pczt_core(
            Nu63Activated {
                inner: TestNetwork,
                nu6_3_from: BlockHeight::from(target_height),
            },
            &fvk,
            prepared,
            recipient_pq_address,
            amount,
            fee,
            anchor,
            target_height,
            expected_branch_id,
            expiry_delta,
        )
    }
    .map_err(|e| JsError::new(&e))?;

    #[derive(Serialize)]
    struct SummaryOut {
        orchard_actions: usize,
        ironwood_actions: usize,
        transparent_inputs: usize,
        outputs: Vec<(String, u64)>,
        fee_zat: Option<u64>,
    }

    #[derive(Serialize)]
    struct Out {
        pczt_hex: String,
        retained_pczt_hex: String,
        summary: SummaryOut,
        action_count: u32,
        sighash: String,
        alphas: Vec<String>,
        spend_indices: Vec<u32>,
        expiry_height: u32,
    }

    serde_wasm_bindgen::to_value(&Out {
        pczt_hex: hex_encode(&pair.device_pczt),
        retained_pczt_hex: hex_encode(&pair.retained_pczt),
        summary: SummaryOut {
            orchard_actions: 0,
            ironwood_actions: pair.action_count as usize,
            transparent_inputs: 0,
            outputs: vec![(recipient_pq_address.to_string(), pair.output_zat)],
            fee_zat: Some(pair.fee_zat),
        },
        action_count: pair.action_count,
        sighash: String::new(),
        alphas: Vec::new(),
        spend_indices: Vec::new(),
        expiry_height: pair.expiry_height,
    })
    .map_err(|e| JsError::new(&format!("serialization failed: {e}")))
}

/// Build an unsigned ZIP 374 PCZT v3 shielding Bonsai PQ transparent UTXOs into
/// a shielded Ironwood address, for cold signing on Zigner.
#[allow(clippy::too_many_arguments)]
pub fn build_pq_shielding_pczt_core<P: Parameters>(
    base_params: P,
    bonsai_pubkey: &[u8; bonsai::PUBLIC_KEY_BYTES],
    utxos: &[PqTransparentUtxo],
    recipient: orchard::Address,
    target_height: u32,
    expected_branch_id: u32,
    memo: MemoBytes,
) -> Result<V7PcztPair, String> {
    if utxos.is_empty() {
        return Err("PQ shielding requires at least one UTXO".into());
    }
    let params = NodeParams::new(base_params, expected_branch_id, target_height);
    require_nu8_branch(&params, target_height, expected_branch_id)?;

    let commitment = single_key::commitment(ParameterSet::Bonsai, bonsai_pubkey)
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
    let resolved_expiry = expiry_height(expected_branch_id, target_height);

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
    .with_expiry_height(resolved_expiry);

    builder
        .propose_version::<FeError>(TxVersion::V7)
        .map_err(|e| format!("propose_version(V7): {e:?}"))?;

    for (outpoint, coin) in parsed_inputs {
        builder
            .add_transparent_pq_input_external::<FeError>(bonsai_pubkey, outpoint, coin)
            .map_err(|e| format!("add_transparent_pq_input_external: {e:?}"))?;
    }

    let shielded_amount =
        Zatoshis::from_u64(output_zat).map_err(|_| "invalid shielded output value".to_string())?;
    builder
        .add_ironwood_output::<FeError>(None, recipient, shielded_amount, memo)
        .map_err(|e| format!("add_ironwood_output: {e:?}"))?;

    let fee_rule = zip317::FeeRule::standard();
    let pczt_result = builder
        .build_for_pczt(OsRng10, &fee_rule)
        .map_err(|e| format!("build_for_pczt(V7 shield): {e:?}"))?;
    let mut pczt =
        pczt::v3::Pczt::from_parts(pczt_result.pczt_parts, BlockHeight::from(target_height))
            .map_err(|e| format!("pczt::v3::Pczt::from_parts: {e:?}"))?;
    pczt.finalize_io()
        .map_err(|e| format!("pczt v3 finalize_io: {e:?}"))?;

    let action_count = pczt
        .ironwood_bundle()
        .map_err(|e| format!("ironwood_bundle: {e:?}"))?
        .map_or(0, |b| b.actions().len() as u32);
    let device_pczt = pczt.serialize();

    crate::with_proving_key_for(orchard::circuit::OrchardCircuitVersion::PostNu6_3, |pk| {
        pczt.prove(pk)
    })
    .map_err(|e| format!("pczt v3 prove: {e}"))?;
    let retained_pczt = pczt.serialize();

    Ok(V7PcztPair {
        device_pczt,
        retained_pczt,
        action_count,
        fee_zat: fee,
        output_zat,
        input_count: utxos.len(),
        expiry_height: u32::from(resolved_expiry),
    })
}

/// JS-facing unsigned v7 NU8 PQ transparent -> Ironwood shielding PCZT v3 builder (for Zigner).
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn build_pq_shielding_pczt(
    bonsai_pubkey_hex: &str,
    utxos_json: &str,
    recipient_address: &str,
    target_height: u32,
    expected_branch_id: u32,
    mainnet: bool,
    memo_hex: Option<String>,
) -> Result<JsValue, JsError> {
    let raw_pk = hex_decode(bonsai_pubkey_hex.trim())
        .ok_or_else(|| JsError::new("invalid bonsai_pubkey_hex"))?;
    let pk: [u8; bonsai::PUBLIC_KEY_BYTES] = raw_pk
        .as_slice()
        .try_into()
        .map_err(|_| JsError::new("bonsai_pubkey_hex must be 40 bytes"))?;
    let utxos: Vec<PqTransparentUtxo> = serde_json::from_str(utxos_json)
        .map_err(|e| JsError::new(&format!("invalid utxos_json: {e}")))?;
    let recipient =
        parse_orchard_address(recipient_address, mainnet).map_err(|e| JsError::new(&e))?;
    let memo_arr = crate::decode_memo_hex(memo_hex.as_deref())?;
    let memo =
        MemoBytes::from_bytes(&memo_arr).map_err(|e| JsError::new(&format!("memo: {e:?}")))?;

    let pair = if mainnet {
        build_pq_shielding_pczt_core(
            Nu63Activated {
                inner: MainNetwork,
                nu6_3_from: BlockHeight::from(target_height),
            },
            &pk,
            &utxos,
            recipient,
            target_height,
            expected_branch_id,
            memo,
        )
    } else {
        build_pq_shielding_pczt_core(
            Nu63Activated {
                inner: TestNetwork,
                nu6_3_from: BlockHeight::from(target_height),
            },
            &pk,
            &utxos,
            recipient,
            target_height,
            expected_branch_id,
            memo,
        )
    }
    .map_err(|e| JsError::new(&e))?;

    #[derive(Serialize)]
    struct Out {
        unsigned_tx_hex: String,
        retained_pczt_hex: String,
        fee: u64,
        net_amount: u64,
        input_count: usize,
        expiry_height: u32,
    }
    serde_wasm_bindgen::to_value(&Out {
        unsigned_tx_hex: hex_encode(&pair.device_pczt),
        retained_pczt_hex: hex_encode(&pair.retained_pczt),
        fee: pair.fee_zat,
        net_amount: pair.output_zat,
        input_count: pair.input_count,
        expiry_height: pair.expiry_height,
    })
    .map_err(|e| JsError::new(&format!("serialization failed: {e}")))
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

    #[test]
    fn bonsai_address_from_pubkey_matches_seed_derivation() {
        let seed = [0x11u8; 64];
        for mainnet in [true, false] {
            let from_seed = derive_bonsai_address_core(&seed, 0, mainnet).unwrap();
            let from_pk =
                bonsai_address_from_pubkey_core(&from_seed.public_key_hex, mainnet).unwrap();
            assert_eq!(from_pk.address, from_seed.address);
            assert_eq!(from_pk.commitment_hex, from_seed.commitment_hex);
            assert_eq!(from_pk.public_key_hex, from_seed.public_key_hex);
        }
    }

    #[test]
    fn v7_pq_send_pczt_roundtrips_compact_and_full() {
        use incrementalmerkletree::frontier::CommitmentTree;
        use incrementalmerkletree::witness::IncrementalWitness;
        use orchard::note::{Note, RandomSeed, Rho};
        use orchard::tree::MerkleHashOrchard;
        use orchard::value::NoteValue;

        let seed = [0x22u8; 64];
        let dest = derive_bonsai_address_core(&[0x33u8; 64], 0, false).unwrap();
        let account = zip32::AccountId::try_from(0u32).unwrap();
        // Testnet coin_type = 1
        let sk = orchard::keys::SpendingKey::from_zip32_seed(&seed, 1, account).unwrap();
        let fvk = orchard::keys::FullViewingKey::from(&sk);
        let ask = orchard::keys::SpendAuthorizingKey::from(&sk);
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

        let pair = build_v7_pq_send_pczt_core(
            TestNetwork,
            &fvk,
            vec![(note, path)],
            &dest.address,
            300_000,
            20_000,
            anchor,
            4_750_000,
            NU8_BRANCH_ID,
            40,
        )
        .unwrap();
        assert!(is_pczt_v3(&pair.device_pczt));
        assert!(is_pczt_v3(&pair.retained_pczt));

        // Simulate Zigner: parse unproven device copy, verify review_shielded, sign Ironwood.
        let mut dev = parse_pczt_v3_any_network(&pair.device_pczt).unwrap();
        dev.review_shielded().unwrap();
        let signed_count = dev.sign_ironwood(&ask).unwrap();
        assert!(signed_count >= 1);

        // Path 1: Full PCZT v3 combine + extract
        let raw_full =
            combine_and_extract_v7_pczt_bytes(&pair.retained_pczt, &dev.serialize()).unwrap();
        let tx_full = Transaction::read(&raw_full[..], BranchId::Nu8).unwrap();
        assert_eq!(tx_full.version(), TxVersion::V7);
        assert_eq!(
            tx_full.pq_parts().unwrap().outputs()[0].value().into_u64(),
            300_000
        );

        // Path 2: Compact signatures-only apply + extract
        let iw = dev.ironwood_bundle().unwrap().unwrap();
        let contribs: Vec<serde_json::Value> = iw
            .actions()
            .iter()
            .enumerate()
            .filter_map(|(idx, a)| {
                a.spend().spend_auth_sig().as_ref().map(|sig| {
                    let sig_bytes: [u8; 64] = sig.into();
                    serde_json::json!({
                        "pool": "ironwood",
                        "action_index": idx,
                        "signature_hex": hex_encode(&sig_bytes),
                    })
                })
            })
            .collect();
        let merged = apply_v7_pczt_signatures(&pair.retained_pczt, &contribs).unwrap();
        let raw_compact = extract_v7_pczt_bytes(&merged).unwrap();
        let tx_compact = Transaction::read(&raw_compact[..], BranchId::Nu8).unwrap();
        assert_eq!(tx_compact.version(), TxVersion::V7);
        assert_eq!(tx_compact.txid(), tx_full.txid());
    }

    #[test]
    fn v7_pq_shielding_pczt_roundtrips_cold_bonsai_sign() {
        use zcash_transparent::pq::output::PqOutput;

        let seed = [0x11u8; 64];
        let info = derive_bonsai_address_core(&seed, 0, false).unwrap();
        let pk: [u8; bonsai::PUBLIC_KEY_BYTES] = hex_decode(&info.public_key_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let sk = orchard::keys::SpendingKey::from_zip32_seed(
            &seed,
            1,
            zip32::AccountId::try_from(0u32).unwrap(),
        )
        .unwrap();
        let recipient = orchard::keys::FullViewingKey::from(&sk)
            .address_at(0u64, orchard::keys::Scope::External);

        let utxos = vec![PqTransparentUtxo {
            txid: "aa".repeat(32),
            vout: 0,
            value: 500_000,
            address: Some(info.address.clone()),
        }];

        let pair = build_pq_shielding_pczt_core(
            TestNetwork,
            &pk,
            &utxos,
            recipient,
            4_750_000,
            NU8_BRANCH_ID,
            MemoBytes::empty(),
        )
        .unwrap();
        assert_eq!(pair.fee_zat, 60_000);
        assert_eq!(pair.output_zat, 440_000);

        // Simulate Zigner: parse unproven device copy, verify review_shielded, sign with Bonsai key.
        let mut dev = parse_pczt_v3_any_network(&pair.device_pczt).unwrap();
        dev.review_shielded().unwrap();
        let bonsai_sk = bonsai_signing_key(&seed, 0).unwrap();
        dev.sign_bonsai(|req| -> Result<Option<Vec<u8>>, String> {
            assert_eq!(req.public_key(), &pk);
            let sig = bonsai_sk
                .sign(req.digest(), req.signing_context())
                .map_err(|e| format!("{e:?}"))?;
            Ok(Some(sig.to_vec()))
        })
        .unwrap();

        let raw = combine_and_extract_v7_pczt_bytes(&pair.retained_pczt, &dev.serialize()).unwrap();
        let tx = Transaction::read(&raw[..], BranchId::Nu8).unwrap();
        assert_eq!(tx.version(), TxVersion::V7);
        let pq_parts = tx.pq_parts().expect("v7 tx carries PQ input");
        assert_eq!(pq_parts.inputs().len(), 1);
        let body = single_key::body(ParameterSet::Bonsai, &pk).unwrap();
        let pq_out = PqOutput::committing_to(ParameterSet::Bonsai, &body).unwrap();
        let spend = pq_out
            .authenticate_spend(&pq_parts.inputs()[0].script_sig().0 .0)
            .unwrap();
        assert_eq!(spend.sig_op_count(), 1);
    }

    #[test]
    fn parse_pq_recipient_validates_network_and_rejects_non_pq() {
        let main = derive_bonsai_address_core(&[0x41u8; 64], 0, true).unwrap();
        let test = derive_bonsai_address_core(&[0x41u8; 64], 0, false).unwrap();
        assert!(parse_pq_recipient(&main.address, true).is_ok());
        assert!(parse_pq_recipient(&test.address, false).is_ok());
        // Cross-network must fail.
        assert!(parse_pq_recipient(&main.address, false).is_err());
        assert!(parse_pq_recipient(&test.address, true).is_err());
        // Legacy / shielded / garbage must fail.
        assert!(parse_pq_recipient("t1Hsc10ucQ6f8dZ1N8B1p7vS6G2R3Z4a5b6", true).is_err());
        assert!(parse_pq_recipient("u1invalid", true).is_err());
        assert!(parse_pq_recipient("", false).is_err());
    }

    #[test]
    fn pq_to_pq_roundtrips_with_change_exact_sweep_and_guards() {
        use zcash_transparent::pq::output::PqOutput;

        let sender_seed = [0x51u8; 64];
        let dest_seed = [0x52u8; 64];
        let sender = derive_bonsai_address_core(&sender_seed, 0, false).unwrap();
        let dest = derive_bonsai_address_core(&dest_seed, 0, false).unwrap();
        let sender_pk: [u8; bonsai::PUBLIC_KEY_BYTES] = hex_decode(&sender.public_key_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let utxos = vec![PqTransparentUtxo {
            txid: "bb".repeat(32),
            vout: 2,
            value: 1_000_000,
            address: Some(sender.address.clone()),
        }];

        // Pre-NU8 branch must fail closed.
        assert!(build_pq_to_pq_tx_core(
            TestNetwork,
            &sender_seed,
            0,
            &utxos,
            &dest.address,
            300_000,
            None,
            4_750_000,
            crate::node_params::NU7_BRANCH_ID,
        )
        .is_err());

        // Fee floor rejection.
        let fee_change = zip317_pq_to_pq_fee(1, true);
        assert!(build_pq_to_pq_tx_core(
            TestNetwork,
            &sender_seed,
            0,
            &utxos,
            &dest.address,
            300_000,
            Some(fee_change - 1),
            4_750_000,
            NU8_BRANCH_ID,
        )
        .is_err());

        // Send with change back to sender's Bonsai commitment.
        let res_change = build_pq_to_pq_tx_core(
            TestNetwork,
            &sender_seed,
            0,
            &utxos,
            &dest.address,
            300_000,
            None,
            4_750_000,
            NU8_BRANCH_ID,
        )
        .unwrap();
        assert_eq!(res_change.fee_zat, fee_change);
        let raw = hex_decode(&res_change.tx_hex).unwrap();
        let tx = Transaction::read(&raw[..], BranchId::Nu8).unwrap();
        assert_eq!(tx.version(), TxVersion::V7);
        let pq_parts = tx.pq_parts().expect("v7 pq parts");
        assert_eq!(pq_parts.inputs().len(), 1);
        assert_eq!(pq_parts.outputs().len(), 2);
        assert_eq!(pq_parts.outputs()[0].value().into_u64(), 300_000);
        assert_eq!(hex_encode(pq_parts.outputs()[0].commitment()), dest.commitment_hex);
        assert_eq!(pq_parts.outputs()[1].value().into_u64(), 1_000_000 - 300_000 - fee_change);
        assert_eq!(hex_encode(pq_parts.outputs()[1].commitment()), sender.commitment_hex);
        let body = single_key::body(ParameterSet::Bonsai, &sender_pk).unwrap();
        let pq_out = PqOutput::committing_to(ParameterSet::Bonsai, &body).unwrap();
        assert_eq!(
            pq_out
                .authenticate_spend(&pq_parts.inputs()[0].script_sig().0 .0)
                .unwrap()
                .sig_op_count(),
            1
        );

        // Exact sweep without change output.
        let fee_sweep = zip317_pq_to_pq_fee(1, false);
        let res_sweep = build_pq_to_pq_tx_core(
            TestNetwork,
            &sender_seed,
            0,
            &utxos,
            &dest.address,
            1_000_000 - fee_sweep,
            None,
            4_750_000,
            NU8_BRANCH_ID,
        )
        .unwrap();
        assert_eq!(res_sweep.fee_zat, fee_sweep);
        let raw_s = hex_decode(&res_sweep.tx_hex).unwrap();
        let tx_s = Transaction::read(&raw_s[..], BranchId::Nu8).unwrap();
        assert_eq!(tx_s.pq_parts().unwrap().outputs().len(), 1);
        assert_eq!(
            tx_s.pq_parts().unwrap().outputs()[0].value().into_u64(),
            1_000_000 - fee_sweep
        );
    }

    #[test]
    fn ironwood_to_pq_with_key_supports_testnet_coin_type_1() {
        use incrementalmerkletree::frontier::CommitmentTree;
        use incrementalmerkletree::witness::IncrementalWitness;
        use orchard::note::{Note, RandomSeed, Rho};
        use orchard::tree::MerkleHashOrchard;
        use orchard::value::NoteValue;

        let seed = [0x61u8; 64];
        let dest = derive_bonsai_address_core(&[0x62u8; 64], 0, false).unwrap();
        let sk = orchard::keys::SpendingKey::from_zip32_seed(
            &seed,
            1, // testnet coin_type = 1 (zcli default)
            zip32::AccountId::try_from(0u32).unwrap(),
        )
        .unwrap();
        let fvk = orchard::keys::FullViewingKey::from(&sk);
        let ask = orchard::keys::SpendAuthorizingKey::from(&sk);
        let addr = fvk.address_at(0u64, orchard::keys::Scope::External);

        let rho = Rho::from_bytes(&[9u8; 32]).unwrap();
        let rseed = RandomSeed::from_bytes([10u8; 32], &rho).unwrap();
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

        let res = build_ironwood_to_pq_tx_with_key_core(
            TestNetwork,
            &fvk,
            &ask,
            vec![(note, path)],
            &dest.address,
            250_000,
            None,
            anchor,
            4_750_000,
            NU8_BRANCH_ID,
        )
        .unwrap();
        assert_eq!(res.fee_zat, zip317_ironwood_to_pq_fee(1, true));
        let raw = hex_decode(&res.tx_hex).unwrap();
        let tx = Transaction::read(&raw[..], BranchId::Nu8).unwrap();
        assert_eq!(tx.version(), TxVersion::V7);
        assert_eq!(tx.pq_parts().unwrap().outputs().len(), 1);
        assert_eq!(tx.pq_parts().unwrap().outputs()[0].value().into_u64(), 250_000);
    }

    #[test]
    fn pq_to_ironwood_roundtrips_with_pq_change_and_exact_sweep() {
        use zcash_transparent::pq::output::PqOutput;

        let sender_seed = [0x81u8; 64];
        let dest_seed = [0x82u8; 64];
        let sender = derive_bonsai_address_core(&sender_seed, 0, false).unwrap();
        let dest_sk = orchard::keys::SpendingKey::from_zip32_seed(
            &dest_seed,
            1,
            zip32::AccountId::ZERO,
        )
        .unwrap();
        let dest_fvk = orchard::keys::FullViewingKey::from(&dest_sk);
        let dest_addr = dest_fvk.address_at(0u64, orchard::keys::Scope::External);
        let sender_pk: [u8; bonsai::PUBLIC_KEY_BYTES] = hex_decode(&sender.public_key_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let body = single_key::body(ParameterSet::Bonsai, &sender_pk).unwrap();
        let pq_out = PqOutput::committing_to(ParameterSet::Bonsai, &body).unwrap();

        // 1. Send with PQ change + memo
        let utxos = vec![PqTransparentUtxo {
            txid: "dd".repeat(32),
            vout: 0,
            value: 1_000_000,
            address: Some(sender.address.clone()),
        }];
        let mut memo_raw = [0u8; 512];
        memo_raw[..5].copy_from_slice(b"hello");
        let memo = MemoBytes::from_bytes(&memo_raw).unwrap();
        let res = build_pq_to_ironwood_tx_core(
            TestNetwork,
            &sender_seed,
            0,
            &utxos,
            dest_addr,
            300_000,
            None,
            4_750_000,
            NU8_BRANCH_ID,
            memo,
        )
        .unwrap();
        let expected_fee = zip317_pq_to_ironwood_fee(1, true);
        assert_eq!(res.fee_zat, expected_fee);
        let raw = hex_decode(&res.tx_hex).unwrap();
        let tx = Transaction::read(&raw[..], BranchId::Nu8).unwrap();
        assert_eq!(tx.version(), TxVersion::V7);
        assert!(tx.ironwood_bundle().is_some());
        let pq_parts = tx.pq_parts().unwrap();
        assert_eq!(pq_parts.inputs().len(), 1);
        assert_eq!(pq_parts.outputs().len(), 1);
        assert_eq!(
            pq_parts.outputs()[0].value().into_u64(),
            1_000_000 - 300_000 - expected_fee
        );
        assert_eq!(
            pq_out
                .authenticate_spend(&pq_parts.inputs()[0].script_sig().0 .0)
                .unwrap()
                .sig_op_count(),
            1
        );

        // 2. Exact sweep (no PQ change output)
        let fee_no_change = zip317_pq_to_ironwood_fee(1, false);
        let sweep = build_pq_to_ironwood_tx_core(
            TestNetwork,
            &sender_seed,
            0,
            &utxos,
            dest_addr,
            1_000_000 - fee_no_change,
            None,
            4_750_000,
            NU8_BRANCH_ID,
            MemoBytes::empty(),
        )
        .unwrap();
        assert_eq!(sweep.fee_zat, fee_no_change);
        let sweep_raw = hex_decode(&sweep.tx_hex).unwrap();
        let sweep_tx = Transaction::read(&sweep_raw[..], BranchId::Nu8).unwrap();
        assert_eq!(sweep_tx.pq_parts().unwrap().outputs().len(), 0);
        assert!(sweep_tx.ironwood_bundle().is_some());
    }

    #[test]
    fn v7_pq_to_pq_pczt_roundtrips_cold_bonsai_sign() {
        use zcash_transparent::pq::output::PqOutput;

        let sender_seed = [0x71u8; 64];
        let dest_seed = [0x72u8; 64];
        let sender = derive_bonsai_address_core(&sender_seed, 0, false).unwrap();
        let dest = derive_bonsai_address_core(&dest_seed, 0, false).unwrap();
        let sender_pk: [u8; bonsai::PUBLIC_KEY_BYTES] = hex_decode(&sender.public_key_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let utxos = vec![PqTransparentUtxo {
            txid: "cc".repeat(32),
            vout: 1,
            value: 1_000_000,
            address: Some(sender.address.clone()),
        }];

        let pair = build_pq_to_pq_pczt_core(
            TestNetwork,
            &sender_pk,
            &utxos,
            &dest.address,
            300_000,
            None,
            4_750_000,
            NU8_BRANCH_ID,
        )
        .unwrap();
        assert!(is_pczt_v3(&pair.device_pczt));
        let expected_fee = zip317_pq_to_pq_fee(1, true);
        assert_eq!(pair.fee_zat, expected_fee);
        assert_eq!(pair.output_zat, 300_000);

        // Simulate Zigner cold signer signing the pure PQ->PQ PCZT v3.
        let mut dev = parse_pczt_v3_any_network(&pair.device_pczt).unwrap();
        let review = dev.review_shielded().unwrap();
        assert!(review.orchard.is_empty());
        assert!(review.ironwood.is_empty());
        let bonsai_sk = bonsai_signing_key(&sender_seed, 0).unwrap();
        dev.sign_bonsai(|req| -> Result<Option<Vec<u8>>, String> {
            assert_eq!(req.public_key(), &sender_pk);
            let sig = bonsai_sk
                .sign(req.digest(), req.signing_context())
                .map_err(|e| format!("{e:?}"))?;
            Ok(Some(sig.to_vec()))
        })
        .unwrap();

        let raw = combine_and_extract_v7_pczt_bytes(&pair.retained_pczt, &dev.serialize()).unwrap();
        let tx = Transaction::read(&raw[..], BranchId::Nu8).unwrap();
        assert_eq!(tx.version(), TxVersion::V7);
        let pq_parts = tx.pq_parts().expect("v7 pq parts");
        assert_eq!(pq_parts.inputs().len(), 1);
        assert_eq!(pq_parts.outputs().len(), 2);
        assert_eq!(pq_parts.outputs()[0].value().into_u64(), 300_000);
        assert_eq!(hex_encode(pq_parts.outputs()[0].commitment()), dest.commitment_hex);
        assert_eq!(
            pq_parts.outputs()[1].value().into_u64(),
            1_000_000 - 300_000 - expected_fee
        );
        assert_eq!(hex_encode(pq_parts.outputs()[1].commitment()), sender.commitment_hex);
        let body = single_key::body(ParameterSet::Bonsai, &sender_pk).unwrap();
        let pq_out = PqOutput::committing_to(ParameterSet::Bonsai, &body).unwrap();
        assert_eq!(
            pq_out
                .authenticate_spend(&pq_parts.inputs()[0].script_sig().0 .0)
                .unwrap()
                .sig_op_count(),
            1
        );
    }

    #[test]
    fn v7_pq_to_ironwood_pczt_roundtrips_cold_bonsai_sign() {
        use zcash_transparent::pq::output::PqOutput;

        let sender_seed = [0x81u8; 64];
        let dest_seed = [0x82u8; 64];
        let sender = derive_bonsai_address_core(&sender_seed, 0, false).unwrap();
        let sender_pk: [u8; bonsai::PUBLIC_KEY_BYTES] = hex_decode(&sender.public_key_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let sk = orchard::keys::SpendingKey::from_zip32_seed(
            &dest_seed,
            1,
            zip32::AccountId::ZERO,
        )
        .unwrap();
        let dest_fvk = orchard::keys::FullViewingKey::from(&sk);
        let dest_addr = dest_fvk.address_at(0u64, orchard::keys::Scope::External);
        let utxos = vec![PqTransparentUtxo {
            txid: "dd".repeat(32),
            vout: 0,
            value: 1_000_000,
            address: Some(sender.address.clone()),
        }];

        let pair = build_pq_to_ironwood_pczt_core(
            TestNetwork,
            &sender_pk,
            &utxos,
            dest_addr,
            300_000,
            None,
            4_750_000,
            NU8_BRANCH_ID,
            MemoBytes::empty(),
        )
        .unwrap();
        assert!(is_pczt_v3(&pair.device_pczt));
        let expected_fee = zip317_pq_to_ironwood_fee(1, true);
        assert_eq!(pair.fee_zat, expected_fee);

        let mut dev = parse_pczt_v3_any_network(&pair.device_pczt).unwrap();
        let bonsai_sk = bonsai_signing_key(&sender_seed, 0).unwrap();
        dev.sign_bonsai(|req| -> Result<Option<Vec<u8>>, String> {
            let sig = bonsai_sk
                .sign(req.digest(), req.signing_context())
                .map_err(|e| format!("{e:?}"))?;
            Ok(Some(sig.to_vec()))
        })
        .unwrap();

        let raw = combine_and_extract_v7_pczt_bytes(&pair.retained_pczt, &dev.serialize()).unwrap();
        let tx = Transaction::read(&raw[..], BranchId::Nu8).unwrap();
        assert_eq!(tx.version(), TxVersion::V7);
        let pq_parts = tx.pq_parts().expect("v7 pq parts");
        assert_eq!(pq_parts.inputs().len(), 1);
        assert_eq!(pq_parts.outputs().len(), 1);
        assert_eq!(
            pq_parts.outputs()[0].value().into_u64(),
            1_000_000 - 300_000 - expected_fee
        );
        assert_eq!(hex_encode(pq_parts.outputs()[0].commitment()), sender.commitment_hex);
        assert!(tx.ironwood_bundle().is_some());
        let body = single_key::body(ParameterSet::Bonsai, &sender_pk).unwrap();
        let pq_out = PqOutput::committing_to(ParameterSet::Bonsai, &body).unwrap();
        assert_eq!(
            pq_out
                .authenticate_spend(&pq_parts.inputs()[0].script_sig().0 .0)
                .unwrap()
                .sig_op_count(),
            1
        );
    }
}
