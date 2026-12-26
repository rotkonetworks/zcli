// `zcli service faucet`: a testnet faucet paid from this wallet.
//
// One process owns the wallet. A worker task syncs every `sync_interval`
// seconds and pays queued claims one at a time; HTTP handlers only read and
// queue, so they never contend for the wallet's sled lock. Spends come from the
// note tree (see note_trees), a few seconds each.
//
// Two kinds of claim share the queue:
// - public: anyone, one payout per address and per IP (v6: per /64) in the
//   window, a daily cap across all public claims. Same API the valar faucet
//   served (/api/status, /api/claim, /api/claim/{id}), so its clients keep
//   working.
// - drip: a trusted backend (hermesd, for paying customers) with a bearer
//   token asks for an amount to an address on behalf of an account; each
//   account has its own daily allowance and drips have their own daily pot, so
//   public claims can never drain what customers get.
//
// A note a broadcast spent stays listed as unspent until a sync sees the spend
// mined. Its nullifier is held in `inflight` and excluded from selection until
// then (or until the transaction can no longer be mined), so back-to-back
// payouts never pick the same note.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Notify;

use crate::error::Error;
use crate::key::WalletSeed;
use crate::wallet::Wallet;

const ZAT: u64 = 100_000_000;
/// A sent transaction not mined this many blocks after broadcast has expired
/// (zcli's expiry delta is 40); its notes are selectable again.
const INFLIGHT_BLOCKS: u32 = 60;
/// Public claims are refused when the last good sync is older than this.
const STALE_SYNC_SECS: u64 = 600;
const DAY: u64 = 86_400;

#[derive(Clone, Debug)]
pub struct FaucetConfig {
    pub listen: SocketAddr,
    pub state_path: PathBuf,
    pub endpoint: String,
    pub verify_endpoints: String,
    pub mainnet: bool,
    pub sync_interval_secs: u64,
    pub trust_proxy: bool,
    pub explorer_tx_url: String,
    pub memo: String,
    // public
    pub payout_zat: u64,
    pub ip_limit_zat: u64,
    pub window_secs: u64,
    pub address_cooldown_secs: u64,
    pub public_daily_cap_zat: u64,
    pub max_queue: usize,
    // drip
    pub drip_token: Option<String>,
    pub drip_default_zat: u64,
    pub drip_account_daily_zat: u64,
    pub drip_daily_cap_zat: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Claim {
    id: String,
    kind: Kind,
    address: String,
    amount_zat: u64,
    #[serde(default)]
    account: Option<String>,
    /// rate-limit key: the IP, or its /64 for v6
    #[serde(default)]
    ip: Option<String>,
    status: Status,
    #[serde(default)]
    txid: Option<String>,
    #[serde(default)]
    error: Option<String>,
    created: u64,
    updated: u64,
    #[serde(default)]
    attempts: u32,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Public,
    Drip,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Status {
    Queued,
    Sending,
    Sent,
    Failed,
    /// was `sending` when the process stopped: it may or may not have been
    /// broadcast, so it is never retried automatically
    Review,
}

#[derive(Serialize, Deserialize, Default)]
struct Persisted {
    claims: Vec<Claim>,
}

#[derive(Default)]
struct Live {
    synced_at: u64,
    height: u32,
    /// unspent minus notes held by in-flight sends
    spendable_zat: u64,
    inflight_zat: u64,
    last_error: Option<String>,
}

struct Inner {
    cfg: FaucetConfig,
    data: Persisted,
    live: Live,
    /// nullifier -> height at broadcast
    inflight: HashMap<[u8; 32], u32>,
}

type Shared = Arc<(Mutex<Inner>, Notify)>;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn taz(zat: u64) -> String {
    let s = format!("{}.{:08}", zat / ZAT, zat % ZAT);
    let s = s.trim_end_matches('0');
    s.trim_end_matches('.').to_string()
}

/// "0.1", "1", "2.5" (TAZ) to zatoshis
pub fn parse_taz(s: &str) -> Option<u64> {
    let s = s.trim();
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    if whole.is_empty() && frac.is_empty() || frac.len() > 8 {
        return None;
    }
    if !whole.chars().all(|c| c.is_ascii_digit()) || !frac.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let w: u64 = if whole.is_empty() { 0 } else { whole.parse().ok()? };
    let f: u64 = format!("{frac:0<8}").parse().ok()?;
    w.checked_mul(ZAT)?.checked_add(f)
}

fn mask(addr: &str) -> String {
    if addr.len() <= 18 {
        return addr.to_string();
    }
    format!("{}…{}", &addr[..10], &addr[addr.len() - 6..])
}

fn ip_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
    }
}

fn new_id() -> String {
    let b: [u8; 12] = rand::random();
    hex::encode(b)
}

fn err(code: StatusCode, error: &str, message: &str) -> Response {
    (code, Json(json!({"error": error, "message": message}))).into_response()
}

impl Inner {
    fn save(&self) {
        let path = &self.cfg.state_path;
        let tmp = path.with_extension("tmp");
        match serde_json::to_vec(&self.data) {
            Ok(bytes) => {
                if std::fs::write(&tmp, bytes).and_then(|_| std::fs::rename(&tmp, path)).is_err() {
                    eprintln!("faucet: could not write {}", path.display());
                }
            }
            Err(e) => eprintln!("faucet: serialize state: {e}"),
        }
    }

    /// Not failed, created in the last `secs`.
    fn counting(&self, secs: u64) -> impl Iterator<Item = &Claim> {
        let since = now().saturating_sub(secs);
        self.data
            .claims
            .iter()
            .filter(move |c| c.created >= since && c.status != Status::Failed)
    }

    fn sum(&self, secs: u64, f: impl Fn(&Claim) -> bool) -> u64 {
        self.counting(secs).filter(|c| f(c)).map(|c| c.amount_zat).sum()
    }

    fn queue_depth(&self) -> usize {
        self.data
            .claims
            .iter()
            .filter(|c| matches!(c.status, Status::Queued | Status::Sending))
            .count()
    }

    /// queued amounts not yet sent, which the spendable balance must cover
    fn queued_zat(&self) -> u64 {
        self.data
            .claims
            .iter()
            .filter(|c| matches!(c.status, Status::Queued | Status::Sending))
            .map(|c| c.amount_zat)
            .sum()
    }

    fn unavailable(&self) -> Option<&'static str> {
        if self.live.synced_at == 0 {
            return Some("wallet syncing");
        }
        if now().saturating_sub(self.live.synced_at) > STALE_SYNC_SECS {
            return Some("wallet not synced recently");
        }
        if self.live.spendable_zat < self.queued_zat() + self.cfg.payout_zat {
            return Some("faucet balance too low");
        }
        None
    }

    fn status_json(&self) -> Value {
        let cfg = &self.cfg;
        let reason = self.unavailable();
        let public_used = self.sum(DAY, |c| c.kind == Kind::Public);
        let drip_used = self.sum(DAY, |c| c.kind == Kind::Drip);
        let sent: Vec<&Claim> = self
            .data
            .claims
            .iter()
            .filter(|c| c.status == Status::Sent)
            .collect();
        let recent: Vec<Value> = sent
            .iter()
            .rev()
            .filter(|c| c.kind == Kind::Public)
            .take(5)
            .map(|c| {
                json!({
                    "address": mask(&c.address),
                    "txid": c.txid,
                    "amount": taz(c.amount_zat),
                    "time": c.updated,
                })
            })
            .collect();
        json!({
            "network": if cfg.mainnet { "mainnet" } else { "testnet" },
            "ready": reason.is_none(),
            "reason": reason,
            "payout": taz(cfg.payout_zat),
            "ipLimit": taz(cfg.ip_limit_zat),
            "windowSeconds": cfg.window_secs,
            "addressCooldownSeconds": cfg.address_cooldown_secs,
            "balance": taz(self.live.spendable_zat),
            "pendingBalance": taz(self.live.inflight_zat),
            "unshieldedBalance": "0",
            "walletSynced": self.live.synced_at > 0,
            "chainHeight": self.live.height,
            "paidCount": sent.len(),
            "paidAmount": taz(sent.iter().map(|c| c.amount_zat).sum()),
            "capRemaining": taz(cfg.public_daily_cap_zat.saturating_sub(public_used)),
            "dripCapRemaining": taz(cfg.drip_daily_cap_zat.saturating_sub(drip_used)),
            "queueDepth": self.queue_depth(),
            "explorerTxUrl": cfg.explorer_tx_url,
            "recent": recent,
            "updatedAt": self.live.synced_at,
        })
    }

    fn claim_json(&self, c: &Claim) -> Value {
        json!({
            "id": c.id,
            "status": c.status,
            "address": mask(&c.address),
            "amount": taz(c.amount_zat),
            "txid": c.txid,
            "explorerUrl": c.txid.as_ref().map(|t| self.cfg.explorer_tx_url.replace("{txid}", t)),
            "error": c.error,
            "created": c.created,
            "updated": c.updated,
        })
    }
}

fn valid_address(addr: &str, mainnet: bool) -> bool {
    addr.len() <= 512
        && (zafu_wasm::parse_ironwood_recipient(addr, mainnet).is_ok()
            || zafu_wasm::pq_transparent::parse_pq_recipient(addr, mainnet).is_ok())
}

// ── HTTP ──

async fn status(State(s): State<Shared>) -> Json<Value> {
    Json(s.0.lock().unwrap().status_json())
}

#[derive(Deserialize)]
struct ClaimReq {
    address: String,
}

fn client_ip(s: &Inner, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
    if s.cfg.trust_proxy && peer.ip().is_loopback() {
        if let Some(ip) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<IpAddr>().ok())
        {
            return ip;
        }
    }
    peer.ip()
}

async fn claim(
    State(s): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<ClaimReq>,
) -> Response {
    let mut g = s.0.lock().unwrap();
    let address = req.address.trim().to_string();
    if !valid_address(&address, g.cfg.mainnet) {
        return err(
            StatusCode::BAD_REQUEST,
            "invalid_address",
            "That is not a Zcash testnet address (utest1…, ztestsapling… or tm…).",
        );
    }
    if let Some(reason) = g.unavailable() {
        return err(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            &format!("The faucet cannot pay right now ({reason}). Please try again in a few minutes."),
        );
    }
    if g.queue_depth() >= g.cfg.max_queue {
        return err(StatusCode::SERVICE_UNAVAILABLE, "busy", "The payout queue is full. Try again shortly.");
    }
    let ip = ip_key(client_ip(&g, peer, &headers));
    let cfg = g.cfg.clone();
    let limited = |retry: u64, msg: &str| {
        let mut r = err(StatusCode::TOO_MANY_REQUESTS, "rate_limited", msg);
        if let Ok(v) = HeaderValue::from_str(&retry.max(1).to_string()) {
            r.headers_mut().insert("retry-after", v);
        }
        r
    };
    let next_free = |secs: u64, f: &dyn Fn(&Claim) -> bool| {
        g.counting(secs)
            .filter(|c| f(c))
            .map(|c| c.created + secs)
            .min()
            .unwrap_or(0)
            .saturating_sub(now())
    };
    if g.counting(cfg.address_cooldown_secs)
        .any(|c| c.kind == Kind::Public && c.address == address)
    {
        let wait = next_free(cfg.address_cooldown_secs, &|c| c.kind == Kind::Public && c.address == address);
        return limited(wait, "This address already received TAZ recently.");
    }
    if g.sum(cfg.window_secs, |c| c.kind == Kind::Public && c.ip.as_deref() == Some(&ip)) + cfg.payout_zat
        > cfg.ip_limit_zat
    {
        let wait = next_free(cfg.window_secs, &|c| c.kind == Kind::Public && c.ip.as_deref() == Some(&ip));
        return limited(wait, "You already claimed TAZ recently from this network.");
    }
    if g.sum(DAY, |c| c.kind == Kind::Public) + cfg.payout_zat > cfg.public_daily_cap_zat {
        let wait = next_free(DAY, &|c| c.kind == Kind::Public);
        return limited(wait, "Today's faucet budget is used up. Try again later.");
    }
    let t = now();
    let c = Claim {
        id: new_id(),
        kind: Kind::Public,
        address,
        amount_zat: cfg.payout_zat,
        account: None,
        ip: Some(ip),
        status: Status::Queued,
        txid: None,
        error: None,
        created: t,
        updated: t,
        attempts: 0,
    };
    let body = json!({"id": c.id, "status": c.status});
    g.data.claims.push(c);
    g.save();
    drop(g);
    s.1.notify_one();
    (StatusCode::ACCEPTED, Json(body)).into_response()
}

async fn claim_status(State(s): State<Shared>, Path(id): Path<String>) -> Response {
    let g = s.0.lock().unwrap();
    match g.data.claims.iter().find(|c| c.id == id) {
        Some(c) => Json(g.claim_json(c)).into_response(),
        None => err(StatusCode::NOT_FOUND, "not_found", "No such claim."),
    }
}

#[derive(Deserialize)]
struct DripReq {
    address: String,
    account: String,
    /// TAZ, e.g. "1" or "0.5"; the configured default when absent
    #[serde(default)]
    amount: Option<String>,
}

fn drip_authorized(cfg: &FaucetConfig, headers: &HeaderMap) -> bool {
    let Some(token) = cfg.drip_token.as_deref() else {
        return false;
    };
    let Some(got) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return false;
    };
    // constant time over the token length
    got.len() == token.len()
        && got
            .bytes()
            .zip(token.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

fn drip_account_json(g: &Inner, account: &str) -> Value {
    let used = g.sum(DAY, |c| c.kind == Kind::Drip && c.account.as_deref() == Some(account));
    let pot = g.sum(DAY, |c| c.kind == Kind::Drip);
    let remaining = g
        .cfg
        .drip_account_daily_zat
        .saturating_sub(used)
        .min(g.cfg.drip_daily_cap_zat.saturating_sub(pot));
    json!({
        "account": account,
        "usedToday": taz(used),
        "remainingToday": taz(remaining),
        "dailyAllowance": taz(g.cfg.drip_account_daily_zat),
        "defaultAmount": taz(g.cfg.drip_default_zat),
    })
}

async fn drip(State(s): State<Shared>, headers: HeaderMap, Json(req): Json<DripReq>) -> Response {
    let mut g = s.0.lock().unwrap();
    if !drip_authorized(&g.cfg, &headers) {
        return err(StatusCode::UNAUTHORIZED, "unauthorized", "A drip needs the backend's bearer token.");
    }
    let cfg = g.cfg.clone();
    let address = req.address.trim().to_string();
    let account = req.account.trim().to_string();
    if account.is_empty() || account.len() > 200 {
        return err(StatusCode::BAD_REQUEST, "invalid_account", "account is required.");
    }
    if !valid_address(&address, cfg.mainnet) {
        return err(StatusCode::BAD_REQUEST, "invalid_address", "That is not a Zcash testnet address.");
    }
    let amount = match req.amount.as_deref() {
        None => cfg.drip_default_zat,
        Some(a) => match parse_taz(a) {
            Some(z) if z > 0 => z,
            _ => return err(StatusCode::BAD_REQUEST, "invalid_amount", "amount is TAZ, e.g. \"1\" or \"0.5\"."),
        },
    };
    if g.live.synced_at == 0 || g.live.spendable_zat < g.queued_zat() + amount {
        return err(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "The faucet cannot pay that right now.");
    }
    let used = g.sum(DAY, |c| c.kind == Kind::Drip && c.account.as_deref() == Some(account.as_str()));
    if used + amount > cfg.drip_account_daily_zat {
        let mut body = drip_account_json(&g, &account);
        body["error"] = json!("allowance_exceeded");
        body["message"] = json!("That is more than this account's TAZ allowance for today.");
        return (StatusCode::TOO_MANY_REQUESTS, Json(body)).into_response();
    }
    if g.sum(DAY, |c| c.kind == Kind::Drip) + amount > cfg.drip_daily_cap_zat {
        return err(StatusCode::TOO_MANY_REQUESTS, "pot_exhausted", "Today's customer TAZ budget is used up.");
    }
    let t = now();
    let c = Claim {
        id: new_id(),
        kind: Kind::Drip,
        address,
        amount_zat: amount,
        account: Some(account.clone()),
        ip: None,
        status: Status::Queued,
        txid: None,
        error: None,
        created: t,
        updated: t,
        attempts: 0,
    };
    let mut body = json!({"id": c.id, "status": c.status, "amount": taz(amount)});
    g.data.claims.push(c);
    g.save();
    body["account"] = drip_account_json(&g, &account);
    drop(g);
    s.1.notify_one();
    (StatusCode::ACCEPTED, Json(body)).into_response()
}

async fn drip_account(State(s): State<Shared>, headers: HeaderMap, Path(account): Path<String>) -> Response {
    let g = s.0.lock().unwrap();
    if !drip_authorized(&g.cfg, &headers) {
        return err(StatusCode::UNAUTHORIZED, "unauthorized", "A drip needs the backend's bearer token.");
    }
    Json(drip_account_json(&g, &account)).into_response()
}

async fn page() -> Html<&'static str> {
    Html(include_str!("faucet.html"))
}

// ── worker ──

async fn refresh(s: &Shared, seed: &WalletSeed) -> Result<(), Error> {
    let (endpoint, verify, mainnet) = {
        let g = s.0.lock().unwrap();
        (g.cfg.endpoint.clone(), g.cfg.verify_endpoints.clone(), g.cfg.mainnet)
    };
    crate::ops::sync::sync(seed, &endpoint, &verify, mainnet, true, None, None).await?;
    let wallet = Wallet::open(&Wallet::default_path())?;
    let height = wallet.sync_height()?;
    let (_, notes) = wallet.shielded_balance()?;
    let mut g = s.0.lock().unwrap();
    // release notes whose spend is mined (now spent) or can no longer be
    let mined: HashSet<[u8; 32]> = g
        .inflight
        .keys()
        .filter(|nf| wallet.is_spent(nf).unwrap_or(false))
        .copied()
        .collect();
    g.inflight
        .retain(|nf, at| !mined.contains(nf) && height <= *at + INFLIGHT_BLOCKS);
    let (mut spendable, mut held) = (0u64, 0u64);
    for n in &notes {
        if g.inflight.contains_key(&n.nullifier) {
            held += n.value;
        } else if n.pool == crate::wallet::Pool::Ironwood {
            spendable += n.value;
        }
    }
    g.live.height = height;
    g.live.spendable_zat = spendable;
    g.live.inflight_zat = held;
    g.live.synced_at = now();
    g.live.last_error = None;
    Ok(())
}

/// Pay every queued claim the balance covers, oldest first.
async fn pay_queue(s: &Shared, seed: &WalletSeed) {
    loop {
        let (claim, cfg, exclude) = {
            let mut g = s.0.lock().unwrap();
            let Some(i) = g.data.claims.iter().position(|c| c.status == Status::Queued) else {
                return;
            };
            let t = now();
            let c = &mut g.data.claims[i];
            c.status = Status::Sending;
            c.attempts += 1;
            c.updated = t;
            let claim = c.clone();
            g.save();
            let exclude: HashSet<[u8; 32]> = g.inflight.keys().copied().collect();
            (claim, g.cfg.clone(), exclude)
        };
        let res = crate::ops::send_ironwood::send_ironwood_excluding(
            seed,
            claim.amount_zat,
            &claim.address,
            Some(cfg.memo.as_str()).filter(|m| !m.is_empty() && !claim.address.starts_with('t')),
            &cfg.endpoint,
            None,
            false,
            cfg.mainnet,
            true,
            &exclude,
        )
        .await;
        let mut g = s.0.lock().unwrap();
        let height = g.live.height;
        let Some(c) = g.data.claims.iter_mut().find(|c| c.id == claim.id) else {
            return;
        };
        c.updated = now();
        let mut stop = false;
        match res {
            Ok(Some(out)) => {
                c.status = Status::Sent;
                c.txid = Some(out.txid.clone());
                c.error = None;
                eprintln!(
                    "faucet: sent {} TAZ to {} ({:?}) txid {}",
                    taz(claim.amount_zat),
                    mask(&claim.address),
                    claim.kind,
                    out.txid
                );
                for nf in out.spent_nullifiers {
                    g.inflight.insert(nf, height);
                }
            }
            Ok(None) => {
                c.status = Status::Failed;
                c.error = Some("not broadcast".into());
            }
            Err(Error::InsufficientFunds { .. }) => {
                // the notes are held by in-flight sends: wait for the next sync
                c.status = Status::Queued;
                stop = true;
            }
            Err(e) => {
                eprintln!("faucet: claim {} failed: {e}", claim.id);
                if c.attempts < 3 {
                    c.status = Status::Queued;
                    stop = true;
                } else {
                    c.status = Status::Failed;
                    c.error = Some(e.to_string());
                }
            }
        }
        g.save();
        if stop {
            return;
        }
    }
}

pub async fn run(cfg: FaucetConfig, seed: &WalletSeed) -> Result<(), Error> {
    let mut data: Persisted = match std::fs::read(&cfg.state_path) {
        Ok(b) => serde_json::from_slice(&b)
            .map_err(|e| Error::Other(format!("{}: {e}", cfg.state_path.display())))?,
        Err(_) => Persisted::default(),
    };
    // a claim that was being sent when we stopped may have been broadcast
    for c in data.claims.iter_mut().filter(|c| c.status == Status::Sending) {
        c.status = Status::Review;
        c.error = Some("interrupted while sending; check the wallet history before paying again".into());
    }
    let listen = cfg.listen;
    let interval = cfg.sync_interval_secs.max(5);
    let shared: Shared = Arc::new((
        Mutex::new(Inner {
            cfg,
            data,
            live: Live::default(),
            inflight: HashMap::new(),
        }),
        Notify::new(),
    ));
    shared.0.lock().unwrap().save();

    let worker = Arc::clone(&shared);
    let seed_bytes = *seed.as_bytes();
    tokio::spawn(async move {
        let seed = WalletSeed::from_bytes(seed_bytes);
        loop {
            match refresh(&worker, &seed).await {
                Ok(()) => pay_queue(&worker, &seed).await,
                Err(e) => {
                    eprintln!("faucet: sync failed: {e}");
                    worker.0.lock().unwrap().live.last_error = Some(e.to_string());
                }
            }
            // a new claim wakes the worker; otherwise poll the chain
            let _ = tokio::time::timeout(std::time::Duration::from_secs(interval), worker.1.notified()).await;
        }
    });

    let app = Router::new()
        .route("/", get(page))
        .route("/api/status", get(status))
        .route("/api/claim", post(claim))
        .route("/api/claim/{id}", get(claim_status))
        .route("/api/drip", post(drip))
        .route("/api/drip/account/{account}", get(drip_account))
        .with_state(shared);
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| Error::Other(format!("bind {listen}: {e}")))?;
    eprintln!("faucet: serving on {listen}");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .await
        .map_err(|e| Error::Other(format!("serve: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn taz_round_trips() {
        assert_eq!(parse_taz("0.1"), Some(10_000_000));
        assert_eq!(parse_taz("1"), Some(ZAT));
        assert_eq!(parse_taz("2.5"), Some(250_000_000));
        assert_eq!(parse_taz(".5"), Some(50_000_000));
        assert_eq!(parse_taz("0.000000001"), None);
        assert_eq!(parse_taz("-1"), None);
        assert_eq!(parse_taz(""), None);
        assert_eq!(parse_taz("1e3"), None);
        assert_eq!(taz(10_000_000), "0.1");
        assert_eq!(taz(ZAT), "1");
        assert_eq!(taz(0), "0");
        assert_eq!(taz(126_093_658_047), "1260.93658047");
    }

    #[test]
    fn v6_limits_by_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(ip_key(a), ip_key(b));
        assert_ne!(ip_key(a), ip_key(c));
        let m: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(ip_key(m), "192.0.2.7");
    }

    #[test]
    fn drip_token_check() {
        let mut cfg = FaucetConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            state_path: PathBuf::from("/dev/null"),
            endpoint: String::new(),
            verify_endpoints: String::new(),
            mainnet: false,
            sync_interval_secs: 20,
            trust_proxy: true,
            explorer_tx_url: String::new(),
            memo: String::new(),
            payout_zat: 1,
            ip_limit_zat: 1,
            window_secs: 1,
            address_cooldown_secs: 1,
            public_daily_cap_zat: 1,
            max_queue: 1,
            drip_token: None,
            drip_default_zat: 1,
            drip_account_daily_zat: 1,
            drip_daily_cap_zat: 1,
        };
        let mut h = HeaderMap::new();
        h.insert("authorization", HeaderValue::from_static("Bearer s3cret"));
        assert!(!drip_authorized(&cfg, &h), "no token configured: drips are off");
        cfg.drip_token = Some("s3cret".into());
        assert!(drip_authorized(&cfg, &h));
        cfg.drip_token = Some("s3cre7".into());
        assert!(!drip_authorized(&cfg, &h));
    }
}
