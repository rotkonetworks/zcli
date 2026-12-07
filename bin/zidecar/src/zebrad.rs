//! zebrad RPC client with tower retry + timeout

use crate::error::{Result, ZidecarError};
use reqwest::Client;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tower::{buffer::Buffer, retry, Service, ServiceBuilder, ServiceExt};
use tracing::warn;

/// JSON-RPC request to zebrad
#[derive(Clone, Debug)]
pub struct ZebradRequest {
    pub method: String,
    pub params: Vec<Value>,
}

/// inner service: bare reqwest calls to zebrad JSON-RPC
#[derive(Clone)]
struct ZebradInner {
    url: String,
    client: Client, // reqwest Client with built-in 30s timeout
}

impl Service<ZebradRequest> for ZebradInner {
    type Response = Value;
    type Error = ZidecarError;
    type Future = Pin<Box<dyn Future<Output = std::result::Result<Value, ZidecarError>> + Send>>;

    /// Always ready — `reqwest::Client` has no `poll_ready` signal to
    /// propagate, and each `call` is independent (no shared connection-pool
    /// permits exposed by reqwest 0.11). Real backpressure on this stack
    /// comes from the outer `Buffer` wrapping `Retry<Self>` in
    /// `ZebradClient::new`: the Buffer's bounded mpsc returns `Pending` from
    /// its own `poll_ready` once the queue saturates, which is what every
    /// tonic handler sees when it does `service.clone().ready().await`. The
    /// gRPC `ConcurrencyLimitLayer` on the server side caps the upstream
    /// fan-out further so the Buffer queue is rarely the bottleneck in
    /// practice. Documented after the Zaino-vs-zidecar architecture review
    /// flagged this as a design-smell to address — keeping the always-Ready
    /// behavior is the right call given the layers above; moving real
    /// backpressure here would require linking `zebra-state` directly,
    /// which only Zaino does (and only when co-located with zebrad).
    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: ZebradRequest) -> Self::Future {
        let url = self.url.clone();
        let client = self.client.clone();
        Box::pin(async move {
            let payload = json!({
                "jsonrpc": "2.0",
                "id": "zidecar",
                "method": req.method,
                "params": req.params,
            });

            let response = client
                .post(&url)
                .json(&payload)
                .send()
                .await
                .map_err(ZidecarError::ZebradTransport)?;

            let json: RpcResponse = response
                .json()
                .await
                .map_err(ZidecarError::ZebradTransport)?;

            if let Some(error) = json.error {
                return Err(ZidecarError::ZebradRpc(format!(
                    "RPC error {}: {}",
                    error.code, error.message
                )));
            }

            json.result
                .ok_or_else(|| ZidecarError::ZebradRpc("no result in response".into()))
        })
    }
}

/// retry policy: retry transient errors up to 3 times with exponential backoff
#[derive(Clone)]
struct ZebradRetryPolicy {
    max_retries: usize,
}

/// Non-idempotent JSON-RPC methods that MUST NOT be retried — replaying these
/// would re-submit transactions or otherwise duplicate state-mutating effects
/// on the upstream node.
const NON_IDEMPOTENT_METHODS: &[&str] = &["sendrawtransaction", "submitblock"];

impl retry::Policy<ZebradRequest, Value, ZidecarError> for ZebradRetryPolicy {
    type Future = Pin<Box<dyn Future<Output = Self> + Send>>;

    fn retry(
        &self,
        req: &ZebradRequest,
        result: std::result::Result<&Value, &ZidecarError>,
    ) -> Option<Self::Future> {
        if NON_IDEMPOTENT_METHODS.contains(&req.method.as_str()) {
            return None;
        }
        match result {
            Ok(_) => None,
            Err(err) if err.is_transient() && self.max_retries > 0 => {
                let remaining = self.max_retries - 1;
                let attempt = 3 - self.max_retries;
                let backoff = Duration::from_millis(100 * (1 << attempt));
                warn!(
                    "zebrad transient error, retrying in {:?} ({} left): {}",
                    backoff, remaining, err
                );
                Some(Box::pin(async move {
                    tokio::time::sleep(backoff).await;
                    ZebradRetryPolicy {
                        max_retries: remaining,
                    }
                }))
            }
            Err(_) => None,
        }
    }

    fn clone_request(&self, req: &ZebradRequest) -> Option<ZebradRequest> {
        Some(req.clone())
    }
}

type ZebradService = Buffer<retry::Retry<ZebradRetryPolicy, ZebradInner>, ZebradRequest>;

#[derive(Clone)]
pub struct ZebradClient {
    service: ZebradService,
}

impl ZebradClient {
    pub fn new(url: &str) -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            // HTTP/1.1 needs one connection per in-flight request; the default
            // idle-pool sizing would otherwise churn connections under the
            // state sync's fan-out.
            .pool_max_idle_per_host(256)
            .build()
            .expect("failed to build reqwest client");

        let inner = ZebradInner {
            url: url.to_string(),
            client,
        };

        // Buffer depth caps in-flight zebrad requests for the whole process.
        // At 32 it throttled the state sync below zebra's capacity; pushed to
        // 512 it overwhelmed zebra into returning truncated response bodies.
        // 64 leaves headroom over the sync's 32-way fan-out for live client
        // traffic without driving the node past what it can serve.
        let service = ServiceBuilder::new()
            .buffer(64)
            .retry(ZebradRetryPolicy { max_retries: 3 })
            .service(inner);

        Self { service }
    }

    async fn call(&self, method: &str, params: Vec<Value>) -> Result<Value> {
        let req = ZebradRequest {
            method: method.to_string(),
            params,
        };
        self.service
            .clone()
            .ready()
            .await
            .map_err(unbox_error)?
            .call(req)
            .await
            .map_err(unbox_error)
    }

    /// Node build info (getinfo). Used to surface the backing zebrad
    /// version through GetLightdInfo so operators can query it remotely.
    pub async fn get_node_info(&self) -> Result<NodeInfo> {
        let result = self.call("getinfo", vec![]).await?;
        serde_json::from_value(result).map_err(|e| ZidecarError::ZebradRpc(e.to_string()))
    }

    pub async fn get_blockchain_info(&self) -> Result<BlockchainInfo> {
        let result = self.call("getblockchaininfo", vec![]).await?;
        serde_json::from_value(result).map_err(|e| ZidecarError::ZebradRpc(e.to_string()))
    }

    pub async fn get_block_hash(&self, height: u32) -> Result<String> {
        let result = self.call("getblockhash", vec![json!(height)]).await?;
        serde_json::from_value(result).map_err(|e| ZidecarError::ZebradRpc(e.to_string()))
    }

    pub async fn get_block(&self, hash: &str, verbosity: u8) -> Result<Block> {
        let result = self
            .call("getblock", vec![json!(hash), json!(verbosity)])
            .await?;
        serde_json::from_value(result).map_err(|e| ZidecarError::ZebradRpc(e.to_string()))
    }

    /// Verbose block (getblock <hash> 2): full transaction objects including
    /// sapling spend / orchard action detail. Restored after a staging merge
    /// dropped it while epoch.rs still depends on it for nullifier extraction.
    pub async fn get_block_verbose(&self, hash: &str) -> Result<BlockVerbose> {
        let result = self.call("getblock", vec![json!(hash), json!(2)]).await?;
        serde_json::from_value(result).map_err(|e| ZidecarError::ZebradRpc(e.to_string()))
    }

    /// Verbose block by *height* (getblock <height> 2).
    ///
    /// zebra's getblock accepts a hash_or_height, so the state sync does not
    /// need the getblockhash round-trip it used to make first. On a full
    /// re-index that halves the RPC count outright.
    pub async fn get_block_verbose_at(&self, height: u32) -> Result<BlockVerbose> {
        let result = self
            .call("getblock", vec![json!(height.to_string()), json!(2)])
            .await?;
        serde_json::from_value(result).map_err(|e| ZidecarError::ZebradRpc(e.to_string()))
    }

    /// Raw block hex (getblock <hash> 0); used to extract canonical header bytes.
    pub async fn get_block_raw(&self, hash: &str) -> Result<String> {
        let result = self.call("getblock", vec![json!(hash), json!(0)]).await?;
        serde_json::from_value(result).map_err(|e| ZidecarError::ZebradRpc(e.to_string()))
    }

    /// Serialized block header (getblockheader <hash> false): the 1487 bytes
    /// miners hashed, for FlyClient proofs and the history tree's leaves.
    pub async fn get_block_header_raw(&self, hash: &str) -> Result<Vec<u8>> {
        let result = self
            .call("getblockheader", vec![json!(hash), json!(false)])
            .await?;
        let hex_str: String =
            serde_json::from_value(result).map_err(|e| ZidecarError::ZebradRpc(e.to_string()))?;
        hex::decode(hex_str).map_err(|e| ZidecarError::ZebradRpc(format!("header hex: {e}")))
    }

    pub async fn get_block_header(&self, hash: &str) -> Result<BlockHeader> {
        let block = self.get_block(hash, 1).await?;
        Ok(BlockHeader {
            height: block.height,
            hash: block.hash,
            prev_hash: block.previousblockhash.unwrap_or_default(),
            timestamp: block.time,
            merkle_root: block.merkleroot,
            bits: block.bits,
            difficulty: block.difficulty,
        })
    }

    pub async fn get_raw_transaction(&self, txid: &str) -> Result<RawTransaction> {
        let result = self
            .call("getrawtransaction", vec![json!(txid), json!(1)])
            .await?;
        serde_json::from_value(result).map_err(|e| ZidecarError::ZebradRpc(e.to_string()))
    }

    /// send raw transaction hex to the network
    pub async fn send_raw_transaction(&self, tx_hex: &str) -> Result<String> {
        let result = self.call("sendrawtransaction", vec![json!(tx_hex)]).await?;
        serde_json::from_value(result).map_err(|e| ZidecarError::ZebradRpc(e.to_string()))
    }

    /// get tree state at a given block height or hash
    pub async fn get_tree_state(&self, height_or_hash: &str) -> Result<TreeState> {
        let result = self
            .call("z_gettreestate", vec![json!(height_or_hash)])
            .await?;
        serde_json::from_value(result).map_err(|e| ZidecarError::ZebradRpc(e.to_string()))
    }

    /// get transparent UTXOs for addresses
    pub async fn get_address_utxos(&self, addresses: &[String]) -> Result<Vec<AddressUtxo>> {
        let result = self
            .call("getaddressutxos", vec![json!({"addresses": addresses})])
            .await?;
        serde_json::from_value(result).map_err(|e| ZidecarError::ZebradRpc(e.to_string()))
    }

    /// get transaction IDs for transparent addresses
    pub async fn get_address_txids(
        &self,
        addresses: &[String],
        start: u32,
        end: u32,
    ) -> Result<Vec<String>> {
        let result = self
            .call(
                "getaddresstxids",
                vec![json!({
                    "addresses": addresses,
                    "start": start,
                    "end": end
                })],
            )
            .await?;
        serde_json::from_value(result).map_err(|e| ZidecarError::ZebradRpc(e.to_string()))
    }

    /// get raw mempool transaction IDs
    pub async fn get_raw_mempool(&self) -> Result<Vec<String>> {
        let result = self.call("getrawmempool", vec![]).await?;
        serde_json::from_value(result).map_err(|e| ZidecarError::ZebradRpc(e.to_string()))
    }

    /// aggregate balance and received total for a list of transparent addresses
    pub async fn get_address_balance(&self, addresses: &[String]) -> Result<AddressBalance> {
        let result = self
            .call("getaddressbalance", vec![json!({"addresses": addresses})])
            .await?;
        serde_json::from_value(result).map_err(|e| ZidecarError::ZebradRpc(e.to_string()))
    }

    /// get subtrees by index for sapling/orchard commitment trees
    /// returns precomputed subtree roots for efficient witness reconstruction
    pub async fn get_subtrees_by_index(
        &self,
        pool: &str,
        start_index: u32,
        limit: Option<u32>,
    ) -> Result<SubtreeResponse> {
        let mut params = vec![json!(pool), json!(start_index)];
        if let Some(l) = limit {
            params.push(json!(l));
        }
        let result = self.call("z_getsubtreesbyindex", params).await?;
        serde_json::from_value(result).map_err(|e| ZidecarError::ZebradRpc(e.to_string()))
    }
}

/// recover the original ZidecarError from Buffer's Box<dyn Error> wrapper
fn unbox_error(boxed: Box<dyn std::error::Error + Send + Sync>) -> ZidecarError {
    // try downcast to our concrete type first
    match boxed.downcast::<ZidecarError>() {
        Ok(e) => *e,
        Err(other) => ZidecarError::ZebradRpc(other.to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct RpcResponse {
    result: Option<Value>,
    error: Option<RpcError>,
}

#[derive(Debug, Deserialize)]
struct RpcError {
    code: i32,
    message: String,
}

/// subset of zebrad's getinfo response
#[derive(Debug, Deserialize)]
pub struct NodeInfo {
    #[serde(default)]
    pub build: String,
    #[serde(default)]
    pub subversion: String,
}

#[derive(Debug, Deserialize)]
pub struct BlockchainInfo {
    pub chain: String,
    pub blocks: u32,
    pub bestblockhash: String,
    pub difficulty: f64,
    #[serde(default)]
    pub consensus: Option<ConsensusInfo>,
    /// Every network upgrade the node knows, keyed by branch id in big-endian
    /// hex ("c2d6d0b4" is NU5), active or scheduled.
    #[serde(default)]
    pub upgrades: std::collections::HashMap<String, UpgradeInfo>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct UpgradeInfo {
    #[serde(default)]
    pub name: String,
    #[serde(rename = "activationheight")]
    pub activation_height: u32,
}

impl BlockchainInfo {
    /// `(activation height, branch id)` for every upgrade the node reports.
    pub fn upgrade_schedule(&self) -> Vec<(u32, u32)> {
        self.upgrades
            .iter()
            .filter_map(|(id, u)| {
                u32::from_str_radix(id, 16)
                    .ok()
                    .map(|b| (u.activation_height, b))
            })
            .collect()
    }

    /// Next pending network upgrade `(name, activation_height)` strictly above
    /// `current_height`, matching lightwallet-protocol `LightdInfo.upgradeName`
    /// and `upgradeHeight`. Returns `None` when no future upgrade is scheduled.
    pub fn next_pending_upgrade(&self, current_height: u64) -> Option<(String, u64)> {
        self.upgrades
            .values()
            .filter(|u| (u.activation_height as u64) > current_height && !u.name.is_empty())
            .min_by_key(|u| u.activation_height)
            .map(|u| (u.name.clone(), u.activation_height as u64))
    }
}

#[derive(Debug, Deserialize)]
pub struct ConsensusInfo {
    pub chaintip: String,
    #[serde(default)]
    pub nextblock: Option<String>,
}

impl ConsensusInfo {
    /// The branch id a transaction built now must bind: the NEXT block's, which
    /// is where it gets mined. At an upgrade boundary the tip's branch is one
    /// upgrade behind, and a transaction bound to it is rejected. Nodes that do
    /// not report `nextblock` fall back to the tip's.
    pub fn branch_for_new_tx(&self) -> &str {
        self.nextblock
            .as_deref()
            .filter(|b| !b.is_empty())
            .unwrap_or(&self.chaintip)
    }
}

#[derive(Debug, Deserialize)]
pub struct Block {
    pub hash: String,
    pub height: u32,
    pub version: u32,
    pub merkleroot: String,
    pub time: u64,
    pub nonce: String,
    pub bits: String,
    pub difficulty: f64,
    pub previousblockhash: Option<String>,
    pub nextblockhash: Option<String>,
    pub tx: Vec<String>,
}

/// Block fetched with verbosity=2 — transactions inlined as full objects
/// so we avoid one getrawtransaction RPC per tx.
#[derive(Debug, Deserialize)]
pub struct BlockVerbose {
    pub hash: String,
    pub height: u32,
    pub tx: Vec<RawTransaction>,
    /// Sapling note commitment tree root after this block. Zebra prints it
    /// byte-reversed (display order).
    #[serde(default)]
    pub finalsaplingroot: Option<String>,
}

/// Sapling shielded spend
#[derive(Debug, Deserialize, Clone)]
pub struct SaplingSpend {
    pub cv: String,
    pub anchor: String,
    pub nullifier: String,
    pub rk: String,
    #[serde(rename = "proof")]
    pub zkproof: String,
    #[serde(rename = "spendAuthSig")]
    pub spend_auth_sig: String,
}

impl SaplingSpend {
    /// Parse nullifier hex string to bytes
    pub fn nullifier_bytes(&self) -> Option<[u8; 32]> {
        hex::decode(&self.nullifier)
            .ok()
            .and_then(|b| b.try_into().ok())
    }
}

/// Orchard bundle from transaction
#[derive(Debug, Deserialize)]
pub struct OrchardBundle {
    #[serde(default)]
    pub actions: Vec<OrchardAction>,
}

#[derive(Debug, Clone)]
pub struct BlockHeader {
    pub height: u32,
    pub hash: String,
    pub prev_hash: String,
    pub timestamp: u64,
    pub merkle_root: String,
    /// nBits - compact difficulty target
    pub bits: String,
    /// computed difficulty from bits
    pub difficulty: f64,
}

#[derive(Debug, Deserialize)]
pub struct RawTransaction {
    pub txid: String,
    pub version: u32,
    pub hex: String,
    /// Block height (only present if confirmed)
    #[serde(default)]
    pub height: Option<u32>,
    #[serde(default, rename = "vShieldedSpend")]
    pub sapling_spends: Option<Vec<SaplingSpend>>,
    #[serde(default, rename = "vShieldedOutput")]
    pub sapling_outputs: Option<Vec<SaplingOutput>>,
    #[serde(default)]
    pub orchard: Option<OrchardData>,
    /// Ironwood bundle (v6 transactions, NU6.3+). Zebra reuses the
    /// Orchard-shaped JSON object for it, so the same struct deserializes both.
    #[serde(default)]
    pub ironwood: Option<OrchardData>,
    /// ZIP-244 auth digest, display order; absent for pre-v5 transactions.
    #[serde(default)]
    pub authdigest: Option<String>,
}

/// Sapling shielded output (vShieldedOutput entry)
#[derive(Debug, Deserialize, Clone)]
pub struct SaplingOutput {
    pub cv: String,
    pub cmu: String,
    #[serde(rename = "ephemeralKey")]
    pub ephemeral_key: String,
    #[serde(rename = "encCiphertext")]
    pub enc_ciphertext: String,
    #[serde(rename = "outCiphertext")]
    pub out_ciphertext: String,
    #[serde(default, rename = "proof")]
    pub zkproof: String,
}

#[derive(Debug, Deserialize)]
pub struct OrchardData {
    #[serde(default)]
    pub actions: Vec<OrchardAction>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct OrchardAction {
    pub cv: String,
    pub nullifier: String,
    pub rk: String,
    pub cmx: String,
    #[serde(rename = "ephemeralKey")]
    pub ephemeral_key: String,
    #[serde(rename = "encCiphertext")]
    pub enc_ciphertext: String,
    #[serde(rename = "outCiphertext")]
    pub out_ciphertext: String,
}

impl OrchardAction {
    /// Parse nullifier hex string to bytes
    pub fn nullifier_bytes(&self) -> Option<[u8; 32]> {
        hex::decode(&self.nullifier)
            .ok()
            .and_then(|b| b.try_into().ok())
    }

    /// Parse cmx hex string to bytes
    pub fn cmx_bytes(&self) -> Option<[u8; 32]> {
        hex::decode(&self.cmx).ok().and_then(|b| b.try_into().ok())
    }
}

/// tree state from z_gettreestate RPC
#[derive(Debug, Deserialize)]
pub struct TreeState {
    pub height: u32,
    pub hash: String,
    pub time: u64,
    pub sapling: TreeCommitment,
    pub orchard: TreeCommitment,
    /// Ironwood commitment tree (zebrad 6.0+, populated from NU6.3 activation).
    #[serde(default)]
    pub ironwood: Option<TreeCommitment>,
}

#[derive(Debug, Deserialize)]
pub struct TreeCommitment {
    #[serde(rename = "commitments")]
    pub commitments: TreeCommitmentData,
}

#[derive(Debug, Deserialize)]
pub struct TreeCommitmentData {
    #[serde(default, rename = "finalState")]
    pub final_state: String,
    #[serde(default, rename = "finalStateSize")]
    pub final_state_size: Option<u32>,
}

/// transparent UTXO from getaddressutxos
#[derive(Debug, Deserialize)]
pub struct AddressUtxo {
    pub address: String,
    pub txid: String,
    #[serde(rename = "outputIndex")]
    pub output_index: u32,
    pub script: String,
    pub satoshis: u64,
    pub height: u32,
}

/// aggregate balance from getaddressbalance
#[derive(Debug, Deserialize)]
pub struct AddressBalance {
    pub balance: i64,
    #[serde(default)]
    pub received: u64,
}

/// response from z_getsubtreesbyindex
#[derive(Debug, Deserialize)]
pub struct SubtreeResponse {
    pub pool: String,
    #[serde(rename = "start_index")]
    pub start_index: u32,
    pub subtrees: Vec<Subtree>,
}

/// individual subtree from z_getsubtreesbyindex
/// each subtree covers 2^16 = 65536 leaves
#[derive(Debug, Deserialize, Clone)]
pub struct Subtree {
    /// merkle root of this subtree (hex)
    pub root: String,
    /// block height where subtree was completed
    #[serde(rename = "end_height")]
    pub end_height: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn consensus(json: &str) -> ConsensusInfo {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn new_tx_binds_the_next_blocks_branch_across_an_upgrade() {
        // tip on NU6.3, next block activates NU7
        let c = consensus(r#"{"chaintip":"37a5165b","nextblock":"77190ad9"}"#);
        assert_eq!(c.branch_for_new_tx(), "77190ad9");
    }

    #[test]
    fn new_tx_falls_back_to_the_tips_branch() {
        assert_eq!(consensus(r#"{"chaintip":"37a5165b"}"#).branch_for_new_tx(), "37a5165b");
        assert_eq!(
            consensus(r#"{"chaintip":"37a5165b","nextblock":""}"#).branch_for_new_tx(),
            "37a5165b"
        );
    }

    #[test]
    fn next_pending_upgrade_picks_earliest_future_upgrade() {
        let info: BlockchainInfo = serde_json::from_str(
            r#"{
                "chain": "main",
                "blocks": 3600000,
                "headers": 3600000,
                "bestblockhash": "00",
                "difficulty": 1.0,
                "upgrades": {
                    "77190ad9": {"name": "NU7", "activationheight": 3543405},
                    "42e13092": {"name": "NU8", "activationheight": 3700000}
                }
            }"#,
        )
        .unwrap();
        assert_eq!(
            info.next_pending_upgrade(3_600_000),
            Some(("NU8".to_string(), 3_700_000))
        );
        assert_eq!(info.next_pending_upgrade(3_700_000), None);
    }

    #[tokio::test]
    #[ignore] // requires zebrad running
    async fn test_zebrad_connection() {
        let client = ZebradClient::new("http://127.0.0.1:8232");
        let info = client.get_blockchain_info().await.unwrap();
        assert!(!info.chain.is_empty());
    }
}
