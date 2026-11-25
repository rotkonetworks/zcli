//! Offline wallet compaction.
//!
//! sled 0.34 never gives log space back, so a long-lived wallet grows to GBs
//! for a few MB of data. This copies every tree into a fresh db with
//! `export`/`import`, proves the copy is equivalent (per-tree entry count and
//! content hash, plus the wallet-level facts), and swaps it in atomically,
//! keeping the old db as a backup. Nothing is touched if any check fails.

use std::path::{Path, PathBuf};

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};

use crate::error::Error;
use crate::wallet::{Pool, Wallet};

const NULLIFIERS_TREE: &[u8] = b"nullifiers";
const NOTES_TREE: &[u8] = b"notes";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeDigest {
    pub name: String,
    pub entries: u64,
    pub hash: [u8; 32],
}

/// wallet-level facts that must survive compaction unchanged
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletFacts {
    pub sync_height: u32,
    pub birth_height: u32,
    pub orchard_position: u64,
    pub ironwood_position: u64,
    pub orchard_frontier: Option<(String, u32)>,
    pub ironwood_frontier: Option<(String, u32)>,
    pub balance: u64,
    pub unspent: Vec<[u8; 32]>,
    pub received: usize,
    pub spent_of_ours: usize,
    pub sent_txs: usize,
}

#[derive(Debug)]
pub struct CompactReport {
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub backup: PathBuf,
    pub trees: Vec<TreeDigest>,
    pub pruned_nullifiers: u64,
    pub facts: WalletFacts,
}

/// Compact the wallet db at `path` in place.
///
/// With `prune_foreign_nullifiers`, entries of the `nullifiers` tree that
/// belong to no stored note are dropped (older syncs stored every nullifier
/// seen on chain; only our own are ever read). Every other tree, and every
/// nullifier of ours, must still match exactly.
pub fn compact(path: &str, prune_foreign_nullifiers: bool) -> Result<CompactReport, Error> {
    let src_path = Path::new(path);
    if !src_path.is_dir() {
        return Err(Error::Wallet(format!("no wallet db at {}", path)));
    }
    refuse_if_daemon(src_path)?;

    let src = match Wallet::try_open(path) {
        Ok(w) => w,
        Err(Error::Wallet(m)) if m.contains("could not acquire lock") => {
            return Err(Error::Wallet(format!(
                "wallet db {} is locked by another process (zclid or zcli); stop it first",
                path
            )))
        }
        Err(e) => return Err(e),
    };

    let ts = utc_stamp();
    let tmp = sibling(src_path, &format!("compact-tmp-{}", ts));
    let backup = sibling(src_path, &format!("bak-compact-{}", ts));
    if tmp.exists() || backup.exists() {
        return Err(Error::Wallet(format!(
            "{} or {} already exists",
            tmp.display(),
            backup.display()
        )));
    }

    let bytes_before = dir_size(src_path);
    let facts_before = facts(&src)?;
    let (expected, pruned) = digest_db(src.db(), prune_foreign_nullifiers)?;

    let dst_db = sled::Config::new()
        .path(&tmp)
        .create_new(true)
        .open()
        .map_err(|e| Error::Wallet(format!("create {}: {}", tmp.display(), e)))?;

    let result = (|| {
        copy_db(src.db(), &dst_db, prune_foreign_nullifiers)?;
        dst_db
            .flush()
            .map_err(|e| Error::Wallet(format!("flush copy: {}", e)))?;
        let (got, _) = digest_db(&dst_db, false)?;
        compare_digests(&expected, &got)?;
        Ok::<_, Error>(())
    })();
    drop(dst_db);
    if let Err(e) = result {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(e);
    }

    let dst = Wallet::try_open(tmp.to_str().unwrap_or_default())?;
    let facts_after = facts(&dst)?;
    drop(dst);
    if facts_before != facts_after {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(Error::Wallet(format!(
            "compacted copy differs: before {:?} after {:?}",
            facts_before, facts_after
        )));
    }
    drop(src);

    // the fresh dir was made under the umask; keep the wallet's own mode
    let mode = std::fs::metadata(src_path)
        .map_err(|e| Error::Wallet(format!("stat {}: {}", path, e)))?
        .permissions();
    std::fs::set_permissions(&tmp, mode)
        .map_err(|e| Error::Wallet(format!("chmod {}: {}", tmp.display(), e)))?;

    exchange(src_path, &tmp)?;
    std::fs::rename(&tmp, &backup)
        .map_err(|e| Error::Wallet(format!("rename old db to backup: {}", e)))?;
    sync_dir(src_path.parent().unwrap_or(Path::new(".")))?;

    // the swapped-in db must still be the copy we verified
    let live = Wallet::try_open(path)?;
    let (live_digest, _) = digest_db(live.db(), false)?;
    compare_digests(&expected, &live_digest)?;
    drop(live);

    Ok(CompactReport {
        bytes_before,
        bytes_after: dir_size(src_path),
        backup,
        trees: expected,
        pruned_nullifiers: pruned,
        facts: facts_after,
    })
}

fn refuse_if_daemon(db: &Path) -> Result<(), Error> {
    let sock = db
        .parent()
        .map(|d| d.join("zclid.sock"))
        .unwrap_or_default();
    if std::os::unix::net::UnixStream::connect(&sock).is_ok() {
        return Err(Error::Wallet(format!(
            "zclid is running ({} answers); stop it first: systemctl --user stop zclid",
            sock.display()
        )));
    }
    Ok(())
}

fn facts(w: &Wallet) -> Result<WalletFacts, Error> {
    let (balance, unspent) = w.shielded_balance()?;
    let mut unspent: Vec<[u8; 32]> = unspent.iter().map(|n| n.nullifier).collect();
    unspent.sort();
    let received = w.all_received_notes()?;
    let spent_of_ours = received
        .iter()
        .filter(|n| w.is_spent(&n.nullifier).unwrap_or(false))
        .count();
    Ok(WalletFacts {
        sync_height: w.sync_height()?,
        birth_height: w.birth_height()?,
        orchard_position: w.orchard_position()?,
        ironwood_position: w.ironwood_position()?,
        orchard_frontier: w.tree_frontier(Pool::Orchard)?,
        ironwood_frontier: w.tree_frontier(Pool::Ironwood)?,
        balance,
        unspent,
        received: received.len(),
        spent_of_ours,
        sent_txs: w.all_sent_txs()?.len(),
    })
}

fn is_ours(db: &sled::Db, nf: &[u8]) -> Result<bool, Error> {
    db.open_tree(NOTES_TREE)
        .and_then(|t| t.contains_key(nf))
        .map_err(|e| Error::Wallet(format!("read notes: {}", e)))
}

/// per-tree entry count + BLAKE2b-256 over length-prefixed (key, value)
/// pairs in key order; the nullifiers tree optionally restricted to ours
fn digest_db(db: &sled::Db, only_our_nullifiers: bool) -> Result<(Vec<TreeDigest>, u64), Error> {
    let mut names = db.tree_names();
    names.sort();
    let mut out = Vec::with_capacity(names.len());
    let mut pruned = 0u64;
    for name in names {
        let tree = db
            .open_tree(&name)
            .map_err(|e| Error::Wallet(format!("open tree: {}", e)))?;
        let filter = only_our_nullifiers && &*name == NULLIFIERS_TREE;
        let mut h = Blake2b::<U32>::new();
        let mut entries = 0u64;
        for kv in tree.iter() {
            let (k, v) = kv.map_err(|e| Error::Wallet(format!("read tree: {}", e)))?;
            if filter && !is_ours(db, &k)? {
                pruned += 1;
                continue;
            }
            h.update((k.len() as u64).to_le_bytes());
            h.update(&k);
            h.update((v.len() as u64).to_le_bytes());
            h.update(&v);
            entries += 1;
        }
        out.push(TreeDigest {
            name: String::from_utf8_lossy(&name).into_owned(),
            entries,
            hash: h.finalize().into(),
        });
    }
    Ok((out, pruned))
}

fn copy_db(src: &sled::Db, dst: &sled::Db, only_our_nullifiers: bool) -> Result<(), Error> {
    type Entries = Box<dyn Iterator<Item = Vec<Vec<u8>>>>;
    let notes = src
        .open_tree(NOTES_TREE)
        .map_err(|e| Error::Wallet(format!("open notes: {}", e)))?;
    let export: Vec<(Vec<u8>, Vec<u8>, Entries)> = src
        .export()
        .into_iter()
        .map(|(kind, name, it)| {
            let it: Entries = if only_our_nullifiers && name == NULLIFIERS_TREE {
                let notes = notes.clone();
                Box::new(it.filter(move |kv| {
                    kv.first()
                        .map(|k| notes.contains_key(k).unwrap_or(true))
                        .unwrap_or(true)
                }))
            } else {
                Box::new(it)
            };
            (kind, name, it)
        })
        .collect();
    dst.import(export);
    Ok(())
}

fn compare_digests(want: &[TreeDigest], got: &[TreeDigest]) -> Result<(), Error> {
    // an empty tree may or may not be materialised by import; compare the rest
    let nonempty = |v: &[TreeDigest]| -> Vec<TreeDigest> {
        v.iter().filter(|t| t.entries > 0).cloned().collect()
    };
    let (w, g) = (nonempty(want), nonempty(got));
    if w != g {
        return Err(Error::Wallet(format!(
            "compacted copy does not match: expected {:?}, got {:?}",
            summary(&w),
            summary(&g)
        )));
    }
    Ok(())
}

fn summary(v: &[TreeDigest]) -> Vec<String> {
    v.iter()
        .map(|t| format!("{}:{}:{}", t.name, t.entries, hex::encode(&t.hash[..6])))
        .collect()
}

fn sibling(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(format!(".{}", suffix));
    PathBuf::from(s)
}

/// swap two directory entries in one step (renameat2 RENAME_EXCHANGE)
fn exchange(a: &Path, b: &Path) -> Result<(), Error> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let ca = CString::new(a.as_os_str().as_bytes())
        .map_err(|_| Error::Wallet("path has a NUL byte".into()))?;
    let cb = CString::new(b.as_os_str().as_bytes())
        .map_err(|_| Error::Wallet("path has a NUL byte".into()))?;
    let rc = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            ca.as_ptr(),
            libc::AT_FDCWD,
            cb.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if rc != 0 {
        return Err(Error::Wallet(format!(
            "swap {} <-> {}: {}",
            a.display(),
            b.display(),
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), Error> {
    std::fs::File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|e| Error::Wallet(format!("fsync {}: {}", dir.display(), e)))
}

pub fn dir_size(p: &Path) -> u64 {
    let mut total = 0;
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            match e.metadata() {
                Ok(m) if m.is_dir() => total += dir_size(&e.path()),
                Ok(m) => total += m.len(),
                Err(_) => {}
            }
        }
    }
    total
}

/// YYYYMMDDTHHMMSSZ
pub fn utc_stamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // civil-from-days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::{SentTx, WalletNote};

    fn note(i: u8, value: u64) -> WalletNote {
        WalletNote {
            value,
            nullifier: [i; 32],
            cmx: [i; 32],
            block_height: 1000 + i as u32,
            is_change: i % 2 == 0,
            recipient: vec![i; 43],
            rho: [i; 32],
            rseed: [i; 32],
            position: i as u64 * 7,
            txid: vec![i; 32],
            memo: Some(format!("memo {}", i)),
            pool: if i % 3 == 0 { Pool::Ironwood } else { Pool::Orchard },
        }
    }

    /// a wallet with churn: many rewrites so the old db carries dead log space
    fn populate(path: &str) {
        let w = Wallet::try_open(path).unwrap();
        for round in 0..20u32 {
            for i in 1..=30u8 {
                w.insert_note(&note(i, i as u64 * 10_000 + round as u64)).unwrap();
            }
            w.set_tree_frontier(Pool::Orchard, &"ab".repeat(500), 2_000 + round)
                .unwrap();
        }
        for i in 1..=30u8 {
            w.insert_note(&note(i, i as u64 * 10_000)).unwrap();
        }
        for i in 1..=10u8 {
            w.mark_spent(&[i; 32]).unwrap();
        }
        // foreign nullifiers, as old syncs stored them
        for i in 0..500u32 {
            let mut nf = [0xf0u8; 32];
            nf[..4].copy_from_slice(&i.to_le_bytes());
            w.mark_spent(&nf).unwrap();
        }
        w.set_tree_frontier(Pool::Ironwood, "cd", 2_019).unwrap();
        w.commit_sync_point(2_019, 4_242, 17).unwrap();
        w.set_birth_height(900).unwrap();
        w.insert_sent_tx(&SentTx {
            txid: "aa".into(),
            amount: 5,
            fee: 1,
            recipient: "u1x".into(),
            tx_type: "z→z".into(),
            block_height: 2_000,
            memo: None,
            timestamp: 1,
        })
        .unwrap();
        w.flush();
    }

    #[test]
    fn compaction_is_exact_and_keeps_a_backup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet");
        let path_s = path.to_str().unwrap();
        populate(path_s);

        let before = {
            let w = Wallet::try_open(path_s).unwrap();
            (facts(&w).unwrap(), digest_db(w.db(), false).unwrap().0)
        };

        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let report = compact(path_s, false).unwrap();
        assert!(report.backup.is_dir());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "compacted db keeps the wallet's mode");
        assert_eq!(report.pruned_nullifiers, 0);
        assert_eq!(report.facts, before.0);

        let w = Wallet::try_open(path_s).unwrap();
        assert_eq!(facts(&w).unwrap(), before.0);
        compare_digests(&before.1, &digest_db(w.db(), false).unwrap().0).unwrap();
        assert_eq!(w.sync_height().unwrap(), 2_019);
        assert_eq!(w.shielded_balance().unwrap().1.len(), 20);
        let nf_tree = report.trees.iter().find(|t| t.name == "nullifiers").unwrap();
        assert_eq!(nf_tree.entries, 510);

        // the backup is the untouched original
        let old = Wallet::try_open(report.backup.to_str().unwrap()).unwrap();
        compare_digests(&before.1, &digest_db(old.db(), false).unwrap().0).unwrap();
    }

    #[test]
    fn pruning_keeps_our_spends_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet");
        let path_s = path.to_str().unwrap();
        populate(path_s);
        let before = facts(&Wallet::try_open(path_s).unwrap()).unwrap();

        let report = compact(path_s, true).unwrap();
        assert_eq!(report.pruned_nullifiers, 500);
        let w = Wallet::try_open(path_s).unwrap();
        assert_eq!(facts(&w).unwrap(), before);
        let nf_tree = report.trees.iter().find(|t| t.name == "nullifiers").unwrap();
        assert_eq!(nf_tree.entries, 10);
    }

    #[test]
    fn refuses_while_the_db_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet");
        let path_s = path.to_str().unwrap();
        populate(path_s);
        let held = Wallet::try_open(path_s).unwrap();
        let err = compact(path_s, false).unwrap_err();
        assert!(err.to_string().contains("locked"), "{}", err);
        drop(held);
        // nothing was created beside it
        let extra: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name() != "wallet")
            .collect();
        assert!(extra.is_empty());
    }

    #[test]
    fn refuses_while_a_daemon_answers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet");
        populate(path.to_str().unwrap());
        let _l = std::os::unix::net::UnixListener::bind(dir.path().join("zclid.sock")).unwrap();
        let err = compact(path.to_str().unwrap(), false).unwrap_err();
        assert!(err.to_string().contains("zclid is running"), "{}", err);
    }

    #[test]
    fn stamp_shape() {
        let s = utc_stamp();
        assert_eq!(s.len(), 16);
        assert!(s.starts_with("20") && s.ends_with('Z'));
    }
}
