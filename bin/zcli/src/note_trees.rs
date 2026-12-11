// Per-pool note commitment trees, kept current by sync, so a spend reads its
// witnesses from local state instead of replaying the chain from the note.
//
// Before this, the wallet stored one frontier at the sync height. A frontier
// can extend a tree but cannot witness a leaf already inside it, so every spend
// replayed every block from the spent note's height to the anchor: a wallet
// whose notes were weeks old (a mining payout wallet, a faucet) took minutes
// per send. Now sync appends every block's commitments to a ShardTree
// (`zafu_wasm::note_tree::NoteTreeCore`, the same tree Zafu keeps in the
// browser), with our own notes marked, and checkpoints the recent blocks. A
// spend asks the tree for paths at a checkpoint and checks the root against
// the network's tree state at that height.
//
// The tree is an optimisation, never the source of truth: if it is missing,
// stale, or disagrees with anything, it is dropped or skipped and the old
// replay path builds the witnesses. A tree error never fails a sync.

use orchard::tree::{Anchor, MerklePath};
use zafu_wasm::note_tree::NoteTreeCore;

use crate::client::ZidecarClient;
use crate::error::Error;
use crate::wallet::{Pool, Wallet, WalletNote};
use crate::witness::{
    actions_for_pool, deserialize_tree, retry_compact_blocks, tree_state_for_pool,
};

/// Checkpoints kept per tree. Sync checkpoints every block in the last
/// `RECENT_CHECKPOINTS` before the tip (plus the end of each batch), so an
/// anchor a few blocks below the tip always has one.
pub const MAX_CHECKPOINTS: usize = 100;
pub const RECENT_CHECKPOINTS: u32 = 60;
/// Blocks per request when a tree is built from a note's height.
const CATCHUP_BATCH: u32 = 1000;

pub const POOLS: [Pool; 2] = [Pool::Orchard, Pool::Ironwood];

fn other(e: String) -> Error {
    Error::Other(e)
}

/// Load `pool`'s stored tree. None if none is stored.
pub fn load(wallet: &Wallet, pool: Pool) -> Result<Option<NoteTreeCore>, Error> {
    let rows = wallet.note_tree_rows(pool)?;
    let Some(checkpoints) = rows.checkpoints else {
        return Ok(None);
    };
    let mut t = NoteTreeCore::new(MAX_CHECKPOINTS);
    for (idx, bytes) in &rows.shards {
        t.load_shard(*idx, bytes).map_err(other)?;
    }
    if let Some(cap) = &rows.cap {
        t.load_cap(cap).map_err(other)?;
    }
    t.load_checkpoints(&checkpoints).map_err(other)?;
    if t.latest_checkpoint().is_none() {
        return Ok(None);
    }
    Ok(Some(t))
}

/// Persist what changed in `t` since it was loaded or last saved.
pub fn save(wallet: &Wallet, pool: Pool, t: &mut NoteTreeCore) -> Result<(), Error> {
    let c = t.take_changes();
    wallet.write_note_tree(
        pool,
        c.rewrite,
        &c.shards,
        c.cap.as_deref(),
        c.checkpoints.as_deref(),
    )
}

/// One block in `NoteTreeCore::append_blocks` encoding:
/// `[u32 height LE][u32 n LE][n x 32-byte cmx]`.
pub fn encode_block<'a>(
    out: &mut Vec<u8>,
    height: u32,
    cmxs: impl ExactSizeIterator<Item = &'a [u8; 32]>,
) {
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&(cmxs.len() as u32).to_le_bytes());
    for c in cmxs {
        out.extend_from_slice(c);
    }
}

/// Unspent notes of `pool` that sit inside the tree (position below `size`).
fn unspent_in_tree(wallet: &Wallet, pool: Pool, size: u64) -> Result<Vec<WalletNote>, Error> {
    let (_, unspent) = wallet.shielded_balance()?;
    Ok(unspent
        .into_iter()
        .filter(|n| n.pool == pool && n.position < size)
        .collect())
}

/// A tree ready for sync to append blocks `want + 1 ..`, i.e. ending at a
/// checkpoint at `want` (the last block already scanned, or the block before
/// the first one to scan) with `size` leaves, and holding a witness for every
/// unspent note of the pool below `size`.
///
/// Uses the stored tree when it fits (rolling back to `want` if a previous
/// run stored a newer checkpoint than its sync point). Otherwise builds one:
/// from the tree state just below the oldest unspent note, appending blocks up
/// to `want`. That costs one replay per wallet, the same work a single spend
/// used to cost every time. Returns None (after a warning) when no tree can be
/// built; sync then carries on without one.
pub async fn prepare(
    client: &ZidecarClient,
    wallet: &Wallet,
    pool: Pool,
    want: u32,
    size: u64,
    json: bool,
) -> Option<NoteTreeCore> {
    match prepare_inner(client, wallet, pool, want, size, json).await {
        Ok(t) => Some(t),
        Err(e) => {
            if !json {
                eprintln!(
                    "note tree ({}): {e}; spends will replay blocks for witnesses",
                    pool.name()
                );
            }
            let _ = wallet.clear_note_tree(pool);
            None
        }
    }
}

async fn prepare_inner(
    client: &ZidecarClient,
    wallet: &Wallet,
    pool: Pool,
    want: u32,
    size: u64,
    json: bool,
) -> Result<NoteTreeCore, Error> {
    let ours = unspent_in_tree(wallet, pool, size)?;

    if let Some(mut t) = load(wallet, pool)? {
        let at_want = t.latest_checkpoint() == Some(want)
            || (t.checkpoint_at_or_below(want) == Some(want) && t.truncate(want).map_err(other)?);
        if at_want
            && t.next_position() == Some(size)
            && ours.iter().all(|n| t.is_marked(n.position))
        {
            return Ok(t);
        }
        if !json {
            eprintln!(
                "note tree ({}): stored tree does not match the wallet at height {want}; rebuilding",
                pool.name()
            );
        }
        wallet.clear_note_tree(pool)?;
    }

    // Seed just below the oldest note we must be able to witness, or at `want`.
    let seed_at = ours
        .iter()
        .map(|n| n.block_height.saturating_sub(1))
        .min()
        .unwrap_or(want)
        .min(want);
    let mut t = NoteTreeCore::new(MAX_CHECKPOINTS);
    let hex = tree_state_for_pool(client, pool, seed_at).await?;
    // An empty frontier seeds an empty tree (ironwood before activation). A
    // server that predates ironwood also answers empty; then the tree's size
    // disagrees with the wallet's count below and the tree is refused.
    let bytes = hex::decode(&hex).map_err(|e| Error::Other(format!("tree state hex: {e}")))?;
    t.insert_frontier(&bytes, seed_at).map_err(other)?;

    if seed_at < want && !json {
        eprintln!(
            "note tree ({}): building from block {} to {} ({} blocks, once per wallet)",
            pool.name(),
            seed_at + 1,
            want,
            want - seed_at
        );
    }
    let marks: Vec<u64> = ours.iter().map(|n| n.position).collect();
    let mut from = seed_at + 1;
    while from <= want {
        let to = (from + CATCHUP_BATCH - 1).min(want);
        let blocks = retry_compact_blocks(client, from, to).await?;
        let mut expect = from;
        let mut buf = Vec::new();
        for b in &blocks {
            if b.height != expect {
                return Err(Error::Other(format!(
                    "server skipped blocks: expected {expect}, got {}",
                    b.height
                )));
            }
            expect += 1;
            encode_block(
                &mut buf,
                b.height,
                actions_for_pool(b, pool).iter().map(|a| &a.cmx),
            );
        }
        if expect != to + 1 {
            return Err(Error::Other(format!(
                "server returned blocks up to {} of {from}..{to}",
                expect - 1
            )));
        }
        let start = t
            .next_position()
            .ok_or_else(|| other("tree lost its checkpoint".into()))?;
        let end = start + count_leaves(&buf);
        let batch_marks: Vec<u32> = marks
            .iter()
            .filter(|&&p| p >= start && p < end)
            .map(|&p| p as u32)
            .collect();
        t.append_blocks(start, &buf, &batch_marks, want)
            .map_err(other)?;
        from = to + 1;
    }

    if t.latest_checkpoint() != Some(want) {
        return Err(Error::Other(format!(
            "built tree ends at {:?}, not {want}",
            t.latest_checkpoint()
        )));
    }
    if t.next_position() != Some(size) {
        return Err(Error::Other(format!(
            "built tree has {:?} leaves at {want}; the wallet counts {size}",
            t.next_position()
        )));
    }
    if let Some(n) = ours.iter().find(|n| !t.is_marked(n.position)) {
        return Err(Error::Other(format!(
            "note at position {} (height {}) is not witnessable in the built tree",
            n.position, n.block_height
        )));
    }
    save(wallet, pool, &mut t)?;
    Ok(t)
}

/// Leaves in an `append_blocks` buffer.
pub fn count_leaves(buf: &[u8]) -> u64 {
    let mut pos = 0usize;
    let mut n = 0u64;
    while pos + 8 <= buf.len() {
        let k = u32::from_le_bytes(buf[pos + 4..pos + 8].try_into().unwrap()) as u64;
        n += k;
        pos += 8 + 32 * k as usize;
    }
    n
}

/// Witnesses for `notes` (all in `pool`) from the stored tree, at the newest
/// checkpoint at or below `anchor_height`, checked against the network's root
/// there. Ok(None) when the tree cannot serve them (none stored, a note not in
/// it, no checkpoint low enough): the caller replays instead.
pub async fn witnesses(
    client: &ZidecarClient,
    notes: &[WalletNote],
    anchor_height: u32,
    pool: Pool,
    json: bool,
) -> Result<Option<(Anchor, Vec<MerklePath>)>, Error> {
    // The wallet is a sled db with an exclusive lock: open it only long enough
    // to load the tree. A caller that holds it open gets the replay path.
    let tree = match Wallet::open(&Wallet::default_path()) {
        Ok(w) => load(&w, pool)?,
        Err(_) => return Ok(None),
    };
    let Some(t) = tree else { return Ok(None) };
    let Some(h) = t.checkpoint_at_or_below(anchor_height) else {
        return Ok(None);
    };
    let size = t.size_at(h).unwrap_or(0);
    if notes
        .iter()
        .any(|n| n.pool != pool || n.position >= size || !t.is_marked(n.position))
    {
        return Ok(None);
    }
    let mut paths = Vec::with_capacity(notes.len());
    let mut root = None;
    for n in notes {
        let (p, r) = t.merkle_path(n.position, h).map_err(other)?;
        paths.push(p);
        root = Some(r);
    }
    let Some(root) = root else { return Ok(None) };

    // Same check the replay makes: our root must be the network's at `h`.
    let net_hex = tree_state_for_pool(client, pool, h).await?;
    let net_bytes =
        hex::decode(&net_hex).map_err(|e| Error::Other(format!("tree state hex: {e}")))?;
    let net_root = deserialize_tree(&net_bytes)?.root().to_bytes();
    if net_root != root {
        return Err(Error::Other(format!(
            "{} note tree root at {h} differs from the network's (ours={}, network={})",
            pool.name(),
            hex::encode(root),
            hex::encode(net_root)
        )));
    }
    let anchor: Option<Anchor> = Anchor::from_bytes(root).into();
    let anchor = anchor.ok_or_else(|| other("tree root is not a valid anchor".into()))?;
    if !json {
        eprintln!(
            "witnesses from the local {} note tree at height {h}",
            pool.name()
        );
    }
    Ok(Some((anchor, paths)))
}

/// Append one scanned batch to `tree`. `start` is the pool's position before
/// the batch; `new_notes` are the notes the batch found (any pool). A failure
/// drops the tree for the rest of this sync; the next sync rebuilds it.
pub fn append_batch(
    tree: &mut Option<NoteTreeCore>,
    pool: Pool,
    start: u64,
    buf: &[u8],
    new_notes: &[WalletNote],
    checkpoint_from: u32,
    json: bool,
) {
    let Some(t) = tree.as_mut() else { return };
    if buf.is_empty() {
        return;
    }
    let marks: Vec<u32> = new_notes
        .iter()
        .filter(|n| n.pool == pool)
        .map(|n| n.position as u32)
        .collect();
    if let Err(e) = t.append_blocks(start, buf, &marks, checkpoint_from) {
        if !json {
            eprintln!(
                "note tree ({}): {e}; dropping it, the next sync rebuilds it",
                pool.name()
            );
        }
        *tree = None;
    }
}

/// End of a sync: persist the tree, or forget a stored one that was dropped.
pub fn save_or_clear(wallet: &Wallet, pool: Pool, tree: Option<&mut NoteTreeCore>, json: bool) {
    let res = match tree {
        Some(t) => save(wallet, pool, t),
        None => wallet.clear_note_tree(pool),
    };
    if let Err(e) = res {
        if !json {
            eprintln!("note tree ({}): could not store it: {e}", pool.name());
        }
        let _ = wallet.clear_note_tree(pool);
    }
}
