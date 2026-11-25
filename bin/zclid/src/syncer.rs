//! background sync worker — keeps wallet synced and monitors mempool

use crate::{proto, SharedState, MAX_PENDING_EVENTS};
use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn};
use zecli::client::ZidecarClient;
use zecli::store::WalletStore;
use zecli::wallet::Wallet;

/// Ceiling on the retry delay after failed syncs. A wallet whose stored actions
/// commitment cannot be verified fails after a full rescan every time; without a
/// ceiling the daemon turns that into a continuous loop.
const MAX_BACKOFF_SECS: u64 = 600;

/// a `Sync` RPC waiting for the next pass to finish
pub type SyncWaiter = oneshot::Sender<proto::SyncResponse>;

pub struct Syncer {
    pub fvk: orchard::keys::FullViewingKey,
    pub endpoint: String,
    pub verify_endpoints: String,
    pub mainnet: bool,
    pub store: WalletStore,
    pub state: SharedState,
    pub sync_interval: u64,
    pub mempool_interval: u64,
    pub requests: mpsc::Receiver<SyncWaiter>,
}

impl Syncer {
    pub async fn run(mut self) {
        info!("starting initial sync...");
        // Initial sync BEFORE the mempool task: it is usually the long catch-up,
        // and mempool spend detection against a wallet that isn't caught up is
        // noise.
        let first = self.do_sync().await;

        let state = self.state.clone();
        let endpoint = self.endpoint.clone();
        let store = self.store.clone();
        let interval = self.mempool_interval.max(1);

        tokio::spawn(async move {
            loop {
                tokio::time::sleep(tokio::time::Duration::from_secs(interval)).await;
                scan_mempool(&endpoint, &store, &state).await;
            }
        });

        // A failed sync costs a full rescan of everything from the stored height,
        // which on a dense chain is minutes: retrying on the fixed interval hammers
        // the server. Back off instead, and keep the first failure's message - it
        // is the one that names the repair.
        let base = self.sync_interval.max(1);
        let mut failures: u32 = if first.error.is_empty() { 0 } else { 1 };

        loop {
            let delay = retry_delay(base, failures);
            if failures > 0 {
                warn!(
                    "sync failed {} time(s) without completing; retrying in {}s",
                    failures, delay
                );
            }
            let mut waiters = Vec::new();
            tokio::select! {
                _ = tokio::time::sleep(tokio::time::Duration::from_secs(delay)) => {}
                Some(w) = self.requests.recv() => waiters.push(w),
            }
            while let Ok(w) = self.requests.try_recv() {
                waiters.push(w);
            }

            let res = self.do_sync().await;
            if res.error.is_empty() {
                failures = 0;
            } else {
                failures += 1;
            }
            for w in waiters {
                let _ = w.send(res.clone());
            }
        }
    }

    /// One sync pass against the daemon's store.
    async fn do_sync(&self) -> proto::SyncResponse {
        {
            self.state.write().await.syncing = true;
        }

        let result = zecli::ops::sync::sync_with_store(
            &self.store,
            &self.fvk,
            &self.endpoint,
            &self.verify_endpoints,
            self.mainnet,
            true,
        )
        .await;

        let (notes_found, error) = match result {
            Ok(found) => {
                if found > 0 {
                    info!("sync: {} new notes", found);
                }
                (found, String::new())
            }
            Err(e) => {
                warn!("sync failed: {}", e);
                (0, e.to_string())
            }
        };

        let synced_to = self.store.snapshot().sync_height;
        {
            let mut s = self.state.write().await;
            s.synced_to = synced_to;
            s.syncing = false;
        }
        tracing::debug!("wallet db opens so far: {}", Wallet::open_count());

        if let Ok(client) = ZidecarClient::connect(&self.endpoint).await {
            if let Ok((tip, _)) = client.get_tip().await {
                self.state.write().await.chain_tip = tip;
            }
        }

        proto::SyncResponse {
            notes_found,
            synced_to,
            error,
        }
    }
}

/// Mempool spend detection against the published snapshot: no db access.
async fn scan_mempool(endpoint: &str, store: &WalletStore, state: &SharedState) {
    let client = match ZidecarClient::connect(endpoint).await {
        Ok(c) => c,
        Err(_) => return,
    };

    let blocks = match client.get_mempool_stream().await {
        Ok(b) => b,
        Err(_) => return,
    };

    let total_actions: usize = blocks.iter().map(|b| b.actions.len()).sum();
    let snapshot = store.snapshot();

    let mut events = Vec::new();
    'blocks: for block in &blocks {
        for action in block.actions.iter().chain(block.ironwood_actions.iter()) {
            if snapshot.nullifiers.contains(&action.nullifier) {
                if events.len() >= MAX_PENDING_EVENTS {
                    break 'blocks;
                }
                events.push(proto::PendingEvent {
                    kind: proto::pending_event::Kind::Spend as i32,
                    value_zat: 0,
                    txid: block.hash.clone(),
                    nullifier: action.nullifier.to_vec(),
                });
            }
        }
    }

    let mut s = state.write().await;
    s.mempool_txs_seen = blocks.len() as u32;
    s.mempool_actions_scanned = total_actions as u32;
    s.pending_events = events;
}

/// Delay before the next sync attempt: the configured interval while healthy,
/// doubling per consecutive failure up to [`MAX_BACKOFF_SECS`]. A wallet that
/// cannot verify its stored actions commitment fails *after* a full rescan every
/// time, so without the cap the daemon retries back to back and holds the wallet
/// lock almost continuously.
fn retry_delay(base: u64, failures: u32) -> u64 {
    if failures == 0 {
        return base;
    }
    base.saturating_mul(1u64 << failures.min(5))
        .min(MAX_BACKOFF_SECS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_delay_doubles_per_failure_then_caps() {
        assert_eq!(retry_delay(30, 0), 30);
        assert_eq!(retry_delay(30, 1), 60);
        assert_eq!(retry_delay(30, 2), 120);
        assert_eq!(retry_delay(30, 3), 240);
        assert_eq!(retry_delay(30, 4), 480);
        // 30 << 5 = 960, above the ceiling
        assert_eq!(retry_delay(30, 5), MAX_BACKOFF_SECS);
        assert_eq!(retry_delay(30, u32::MAX), MAX_BACKOFF_SECS);
    }
}
