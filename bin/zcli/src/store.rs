//! Single owner of the wallet db.
//!
//! One dedicated OS thread opens the sled db once and serves every read and
//! write over a bounded channel, so no async task ever blocks on sled and no
//! code path reopens it. Readers that only need balance / notes / nullifiers
//! use the last published [`Snapshot`] without touching the thread at all.

use std::collections::HashSet;
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot, watch};

use crate::error::Error;
use crate::wallet::{Pool, Wallet, WalletNote};

/// queued commands before senders wait
const QUEUE_DEPTH: usize = 64;

type Job = Box<dyn FnOnce(&Wallet) + Send>;

/// what a sync needs to know before it starts
#[derive(Debug, Clone, Copy, Default)]
pub struct StartState {
    pub sync_height: u32,
    pub birth_height: u32,
    pub orchard_position: u64,
    pub ironwood_position: u64,
}

/// read-only view of the wallet, republished after every write the store makes
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub sync_height: u32,
    /// sum of unspent notes
    pub balance: u64,
    /// unspent notes
    pub notes: Vec<WalletNote>,
    /// nullifiers of the unspent notes, for mempool spend detection
    pub nullifiers: HashSet<[u8; 32]>,
}

/// everything one sync pass learned, written in one store command
#[derive(Debug, Clone, Default)]
pub struct ScanBatch {
    pub notes: Vec<WalletNote>,
    pub spent: Vec<[u8; 32]>,
    pub height: u32,
    pub orchard_position: u64,
    pub ironwood_position: u64,
    pub frontiers: Vec<(Pool, String)>,
}

/// cheap, cloneable handle to the store thread
#[derive(Clone)]
pub struct WalletStore {
    tx: mpsc::Sender<Job>,
    snapshot: watch::Receiver<Arc<Snapshot>>,
    publish: Arc<watch::Sender<Arc<Snapshot>>>,
    path: Arc<str>,
}

impl WalletStore {
    /// Open the db at `path` on a new store thread. Fails fast on a lock held
    /// by zclid (see [`Wallet::open`]).
    pub async fn open(path: &str) -> Result<Self, Error> {
        Self::spawn(path, Wallet::open).await
    }

    /// Like [`open`](Self::open) but always waits out the lock-retry budget;
    /// for the daemon's single open.
    pub async fn open_waiting(path: &str) -> Result<Self, Error> {
        Self::spawn(path, Wallet::open_waiting).await
    }

    async fn spawn(path: &str, opener: fn(&str) -> Result<Wallet, Error>) -> Result<Self, Error> {
        let (tx, mut rx) = mpsc::channel::<Job>(QUEUE_DEPTH);
        let (ready_tx, ready_rx) = oneshot::channel::<Result<Snapshot, Error>>();
        let owned = path.to_string();
        std::thread::Builder::new()
            .name("wallet-store".into())
            .spawn(move || {
                let wallet = match opener(&owned) {
                    Ok(w) => w,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                if ready_tx.send(read_snapshot(&wallet)).is_err() {
                    return;
                }
                while let Some(job) = rx.blocking_recv() {
                    job(&wallet);
                }
                wallet.flush();
            })
            .map_err(|e| Error::Wallet(format!("spawn store thread: {}", e)))?;

        let first = ready_rx
            .await
            .map_err(|_| Error::Wallet("store thread exited during open".into()))??;
        let (publish, snapshot) = watch::channel(Arc::new(first));
        Ok(Self {
            tx,
            snapshot,
            publish: Arc::new(publish),
            path: path.into(),
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    /// Run `f` on the store thread and wait for its result.
    pub async fn call<R, F>(&self, f: F) -> Result<R, Error>
    where
        F: FnOnce(&Wallet) -> Result<R, Error> + Send + 'static,
        R: Send + 'static,
    {
        let (reply, rx) = oneshot::channel();
        let job: Job = Box::new(move |w| {
            let _ = reply.send(f(w));
        });
        self.tx
            .send(job)
            .await
            .map_err(|_| Error::Wallet("wallet store stopped".into()))?;
        rx.await
            .map_err(|_| Error::Wallet("wallet store dropped a request".into()))?
    }

    /// latest published snapshot; never touches the db
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot.borrow().clone()
    }

    /// re-read the snapshot from the db and publish it
    pub async fn refresh(&self) -> Result<Arc<Snapshot>, Error> {
        let snap = Arc::new(self.call(read_snapshot).await?);
        self.publish.send_replace(snap.clone());
        Ok(snap)
    }

    pub async fn start_state(&self) -> Result<StartState, Error> {
        self.call(|w| {
            Ok(StartState {
                sync_height: w.sync_height()?,
                birth_height: w.birth_height()?,
                orchard_position: w.orchard_position()?,
                ironwood_position: w.ironwood_position()?,
            })
        })
        .await
    }

    pub async fn sync_height(&self) -> Result<u32, Error> {
        self.call(|w| w.sync_height()).await
    }

    pub async fn set_orchard_position(&self, pos: u64) -> Result<(), Error> {
        self.call(move |w| w.set_orchard_position(pos)).await
    }

    pub async fn set_ironwood_position(&self, pos: u64) -> Result<(), Error> {
        self.call(move |w| w.set_ironwood_position(pos)).await
    }

    /// cached frontier for `pool` plus the sync height, for witness building
    pub async fn frontier(&self, pool: Pool) -> Result<(Option<(String, u32)>, u32), Error> {
        self.call(move |w| Ok((w.tree_frontier(pool)?, w.sync_height()?)))
            .await
    }

    pub async fn all_received_notes(&self) -> Result<Vec<(WalletNote, bool)>, Error> {
        self.call(|w| {
            let notes = w.all_received_notes()?;
            Ok(notes
                .into_iter()
                .map(|n| {
                    let spent = w.is_spent(&n.nullifier).unwrap_or(false);
                    (n, spent)
                })
                .collect())
        })
        .await
    }

    /// Persist a scan: notes, spends, sync point and frontiers, then publish
    /// the new snapshot. Frontier failures are reported, not fatal, matching
    /// the pre-actor behaviour (the cache is an optimisation).
    pub async fn commit(&self, batch: ScanBatch) -> Result<Arc<Snapshot>, Error> {
        let snap = self
            .call(move |w| {
                for note in &batch.notes {
                    w.insert_note(note)?;
                }
                // The scan reports every nullifier it saw on chain; only ours
                // are ever read back, and storing the rest grew the db with
                // the chain.
                for nf in &batch.spent {
                    if w.has_note(nf)? {
                        w.mark_spent(nf).ok();
                    }
                }
                w.commit_sync_point(
                    batch.height,
                    batch.orchard_position,
                    batch.ironwood_position,
                )?;
                for (pool, hex) in &batch.frontiers {
                    if let Err(e) = w.set_tree_frontier(*pool, hex, batch.height) {
                        eprintln!("warning: failed to cache {} tree frontier: {}", pool.name(), e);
                    }
                }
                read_snapshot(w)
            })
            .await?;
        let snap = Arc::new(snap);
        self.publish.send_replace(snap.clone());
        Ok(snap)
    }

    /// attach a fetched memo to a stored note
    pub async fn put_memo(&self, nullifier: [u8; 32], memo: String) -> Result<(), Error> {
        self.call(move |w| {
            let mut note = w.get_note(&nullifier)?;
            note.memo = Some(memo);
            w.insert_note(&note)
        })
        .await
    }
}

fn read_snapshot(w: &Wallet) -> Result<Snapshot, Error> {
    let (balance, notes) = w.shielded_balance()?;
    let nullifiers = notes.iter().map(|n| n.nullifier).collect();
    Ok(Snapshot {
        sync_height: w.sync_height()?,
        balance,
        notes,
        nullifiers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(i: u8, value: u64) -> WalletNote {
        WalletNote {
            value,
            nullifier: [i; 32],
            cmx: [i; 32],
            block_height: 100 + i as u32,
            is_change: false,
            recipient: vec![0; 43],
            rho: [0; 32],
            rseed: [0; 32],
            position: i as u64,
            txid: vec![],
            memo: None,
            pool: Pool::Orchard,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_callers_share_one_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet");
        let store = WalletStore::open(path.to_str().unwrap()).await.unwrap();

        let mut tasks = Vec::new();
        for i in 1..=50u8 {
            let s = store.clone();
            tasks.push(tokio::spawn(async move {
                s.call(move |w| w.insert_note(&note(i, i as u64 * 1000)))
                    .await
                    .unwrap();
                let _ = s.snapshot();
                s.sync_height().await.unwrap()
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let snap = store
            .commit(ScanBatch {
                spent: vec![[1; 32], [2; 32], [0xee; 32]],
                height: 500,
                orchard_position: 60,
                ..Default::default()
            })
            .await
            .unwrap();

        assert_eq!(snap.notes.len(), 48);
        assert_eq!(snap.sync_height, 500);
        let expected: u64 = (3..=50u64).map(|i| i * 1000).sum();
        assert_eq!(snap.balance, expected);
        assert!(!snap.nullifiers.contains(&[1; 32]));
        let stored_spends = store
            .call(|w| w.is_spent(&[0xee; 32]))
            .await
            .unwrap();
        assert!(!stored_spends, "foreign nullifiers are not stored");
        assert_eq!(store.snapshot().balance, expected);
        // the store holds the lock for its whole life
        assert!(Wallet::try_open(path.to_str().unwrap()).is_err());
        drop(store);
        // and releases it when the last handle goes
        let mut reopened = None;
        for _ in 0..50 {
            if let Ok(w) = Wallet::try_open(path.to_str().unwrap()) {
                reopened = Some(w);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let w = reopened.expect("lock released after store dropped");
        assert_eq!(w.sync_height().unwrap(), 500);
    }

    #[tokio::test]
    async fn open_reports_a_held_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet");
        let _daemon = std::os::unix::net::UnixListener::bind(dir.path().join("zclid.sock")).unwrap();
        let _held = WalletStore::open(path.to_str().unwrap()).await.unwrap();
        let t = std::time::Instant::now();
        let err = WalletStore::open(path.to_str().unwrap()).await.err().unwrap();
        assert!(err.to_string().contains("held by zclid"), "{}", err);
        assert!(t.elapsed() < std::time::Duration::from_secs(2));
    }

    #[tokio::test]
    async fn memo_and_frontier_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let store = WalletStore::open(dir.path().join("w").to_str().unwrap())
            .await
            .unwrap();
        store
            .commit(ScanBatch {
                notes: vec![note(9, 5)],
                height: 42,
                frontiers: vec![(Pool::Orchard, "00".into())],
                ..Default::default()
            })
            .await
            .unwrap();
        store.put_memo([9; 32], "hi".into()).await.unwrap();
        let notes = store.all_received_notes().await.unwrap();
        assert_eq!(notes[0].0.memo.as_deref(), Some("hi"));
        let (f, h) = store.frontier(Pool::Orchard).await.unwrap();
        assert_eq!(f, Some(("00".into(), 42)));
        assert_eq!(h, 42);
    }
}
