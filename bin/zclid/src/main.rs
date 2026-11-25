use clap::Parser;
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio_stream::StreamExt;
use tonic::transport::Server;
use tracing::{error, info};
use zecli::store::WalletStore;

mod auth;
mod service;
mod syncer;

pub use zecli::daemon::proto;

/// mempool spend events kept for clients
pub const MAX_PENDING_EVENTS: usize = 1024;
/// PCZTs awaiting external signatures
pub const MAX_PREPARED_TXS: usize = 16;

#[derive(Parser, Debug)]
#[command(name = "zclid")]
#[command(about = "background wallet daemon for zcli")]
struct Args {
    /// zidecar endpoint
    #[arg(long, default_value = "https://zcash.rotko.net", env = "ZCLI_ENDPOINT")]
    endpoint: String,

    /// lightwalletd cross-verification endpoints (comma-separated)
    #[arg(long, default_value = "", env = "ZCLI_VERIFY")]
    verify_endpoints: String,

    /// unix socket for local zcli (same-uid peers only; spend methods need
    /// the token). Default: zclid.sock beside the wallet db
    #[arg(long)]
    socket: Option<String>,

    /// tcp listen address for remote access (zafu, agents)
    /// disabled by default — enable with e.g. --listen 127.0.0.1:9067
    #[arg(long)]
    listen: Option<String>,

    /// path to ed25519 SSH key for wallet derivation
    #[arg(short = 'i', long, default_value = "~/.ssh/id_ed25519")]
    identity: String,

    /// BIP-39 mnemonic (alternative to SSH key)
    #[arg(long, env = "ZCLI_MNEMONIC")]
    mnemonic: Option<String>,

    /// view-only mode — no spending key, builds unsigned txs for external signing
    #[arg(long)]
    view_only: bool,

    /// FVK hex (for view-only mode without SSH key)
    #[arg(long, env = "ZCLI_FVK")]
    fvk: Option<String>,

    /// use testnet
    #[arg(long)]
    testnet: bool,

    /// mempool poll interval in seconds
    #[arg(long, default_value_t = 10)]
    mempool_interval: u64,

    /// sync poll interval in seconds
    #[arg(long, default_value_t = 30)]
    sync_interval: u64,
}

pub struct DaemonState {
    pub synced_to: u32,
    pub chain_tip: u32,
    pub syncing: bool,
    pub mempool_txs_seen: u32,
    pub mempool_actions_scanned: u32,
    pub pending_events: Vec<proto::PendingEvent>,
    pub started_at: u64,
    pub endpoint: String,
    /// prepared transactions awaiting external signatures (keyed by random ID)
    /// entries expire after 10 minutes to prevent memory leaks
    pub prepared_txs: std::collections::HashMap<[u8; 32], PreparedTxEntry>,
}

pub struct PreparedTxEntry {
    pub pczt_state: zecli::pczt::PcztState,
    pub created_at: u64,
}

impl DaemonState {
    fn new(endpoint: &str) -> Self {
        Self {
            synced_to: 0,
            chain_tip: 0,
            syncing: false,
            mempool_txs_seen: 0,
            mempool_actions_scanned: 0,
            pending_events: Vec::new(),
            started_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            endpoint: endpoint.to_string(),
            prepared_txs: std::collections::HashMap::new(),
        }
    }

    /// remove prepared transactions older than 10 minutes
    pub fn gc_prepared_txs(&mut self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.prepared_txs
            .retain(|_, entry| now - entry.created_at < 600);
    }
}

pub type SharedState = Arc<RwLock<DaemonState>>;

fn expand_tilde(p: &str) -> String {
    if let Some(stripped) = p.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return format!("{}/{}", home, stripped);
        }
    }
    p.to_string()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "zclid=info".into()),
        )
        .init();

    // disable core dumps — spending key should not be written to disk
    #[cfg(unix)]
    {
        use std::io::Error;
        let ret = unsafe {
            libc::setrlimit(
                libc::RLIMIT_CORE,
                &libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                },
            )
        };
        if ret != 0 {
            tracing::warn!("failed to disable core dumps: {}", Error::last_os_error());
        }
    }

    let args = Args::parse();
    let mainnet = !args.testnet;
    zecli::wallet::set_testnet(args.testnet);

    info!("zclid v{}", env!("CARGO_PKG_VERSION"));
    info!("endpoint: {}", args.endpoint);

    let wallet_path = zecli::wallet::Wallet::default_path();
    let (fvk, spending_key) = derive_keys(
        &args,
        mainnet,
        &zecli::wallet::Wallet::derivation_marker_path(),
        &zecli::wallet::Wallet::spending_path(),
    )?;

    // the one and only open of the wallet db in this process
    let store = WalletStore::open_waiting(&wallet_path).await?;
    info!("wallet: {} (opened once)", wallet_path);

    let state: SharedState = Arc::new(RwLock::new(DaemonState::new(&args.endpoint)));
    let (sync_tx, sync_rx) = tokio::sync::mpsc::channel(8);

    let svc_fvk = fvk.clone();
    let syncer = syncer::Syncer {
        fvk,
        endpoint: args.endpoint.clone(),
        verify_endpoints: args.verify_endpoints.clone(),
        mainnet,
        store: store.clone(),
        state: state.clone(),
        sync_interval: args.sync_interval,
        mempool_interval: args.mempool_interval,
        requests: sync_rx,
    };
    tokio::spawn(syncer.run());

    let svc = service::WalletDaemonService {
        state: state.clone(),
        store,
        sync_requests: sync_tx,
        endpoint: args.endpoint.clone(),
        fvk: svc_fvk,
        spending_key: spending_key.map(Arc::new),
        mainnet,
    };

    let grpc_svc = proto::wallet_daemon_server::WalletDaemonServer::new(svc);

    let token_path = zecli::wallet::Wallet::daemon_token_path();
    let token = auth::load_or_generate_token(&token_path)?;
    info!("auth token: {}", token_path);

    // optional tcp for remote access (token on every method)
    if let Some(ref addr_str) = args.listen {
        let addr: std::net::SocketAddr = addr_str.parse()?;
        info!("remote tcp: {}", addr);

        let tcp_svc = grpc_svc.clone();
        let auth_layer = auth::AuthLayer::new(token.clone());
        tokio::spawn(async move {
            if let Err(e) = Server::builder()
                .layer(auth_layer)
                .add_service(tcp_svc)
                .serve(addr)
                .await
            {
                error!("tcp server failed: {}", e);
            }
        });
    }

    let socket_path = args
        .socket
        .as_deref()
        .map(expand_tilde)
        .unwrap_or_else(zecli::wallet::Wallet::daemon_socket_path);
    let uds = bind_socket(&socket_path)?;
    info!("local socket: {}", socket_path);
    serve_uds(uds, grpc_svc, token).await?;

    Ok(())
}

/// Derive the wallet keys exactly as zcli does: an ssh-key wallet uses the
/// derivation its `seed_derivation` marker names (legacy vs mnemonic-v1).
fn derive_keys(
    args: &Args,
    mainnet: bool,
    marker_path: &str,
    spending_db_path: &str,
) -> anyhow::Result<(
    orchard::keys::FullViewingKey,
    Option<orchard::keys::SpendingKey>,
)> {
    if args.view_only {
        // view-only: FVK required — spending key never touches memory
        let fvk_hex = args.fvk.as_ref().ok_or_else(|| {
            anyhow::anyhow!("--view-only requires --fvk <hex> (use `zcli export --fvk` to get it)")
        })?;
        let bytes = hex::decode(fvk_hex).map_err(|e| anyhow::anyhow!("invalid FVK hex: {}", e))?;
        let fvk_arr: [u8; 96] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("FVK must be 96 bytes"))?;
        let fvk = orchard::keys::FullViewingKey::from_bytes(&fvk_arr)
            .ok_or_else(|| anyhow::anyhow!("invalid FVK"))?;
        info!("mode: view-only (FVK only, spending key never loaded)");
        return Ok((fvk, None));
    }
    let seed = if let Some(ref mnemonic) = args.mnemonic {
        zecli::key::load_mnemonic_seed(mnemonic)?
    } else {
        let key_path = expand_tilde(&args.identity);
        info!("identity: {}", key_path);
        zecli::key::load_ssh_wallet_seed(&key_path, marker_path, spending_db_path)?
    };
    let coin_type = if mainnet { 133 } else { 1 };
    let sk = orchard::keys::SpendingKey::from_zip32_seed(
        seed.as_bytes(),
        coin_type,
        zip32::AccountId::ZERO,
    )
    .map_err(|_| anyhow::anyhow!("failed to derive spending key"))?;
    let fvk = orchard::keys::FullViewingKey::from(&sk);
    info!("mode: full custody (spending key held)");
    Ok((fvk, Some(sk)))
}

/// Bind the local socket: parent dir 0700, socket 0600 from the start.
fn bind_socket(socket_path: &str) -> anyhow::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    let sp = std::path::Path::new(socket_path);
    if let Some(parent) = sp.parent() {
        std::fs::create_dir_all(parent)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    // remove stale socket — but only if it's actually a socket (prevent symlink attack)
    if let Ok(meta) = std::fs::symlink_metadata(sp) {
        if meta.file_type().is_symlink() {
            anyhow::bail!(
                "socket path {} is a symlink — refusing to proceed",
                socket_path
            );
        }
        std::fs::remove_file(sp)?;
    }
    // no window where the socket exists with looser permissions
    let old = unsafe { libc::umask(0o177) };
    let bound = tokio::net::UnixListener::bind(socket_path);
    unsafe { libc::umask(old) };
    let uds = bound?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    Ok(uds)
}

/// Serve the API on the local socket: other-uid peers are dropped at accept,
/// spend-capable methods require the token.
async fn serve_uds(
    uds: tokio::net::UnixListener,
    svc: proto::wallet_daemon_server::WalletDaemonServer<service::WalletDaemonService>,
    token: String,
) -> anyhow::Result<()> {
    let incoming = tokio_stream::wrappers::UnixListenerStream::new(uds).filter(|conn| match conn {
        Ok(stream) => {
            let ok = auth::peer_is_us(stream);
            if !ok {
                tracing::warn!("rejected local socket peer with a different uid");
            }
            ok
        }
        Err(_) => true,
    });
    Server::builder()
        .layer(auth::AuthLayer::for_methods(token, auth::SPEND_METHODS))
        .add_service(svc)
        .serve_with_incoming(incoming)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn write_test_key(dir: &std::path::Path) -> String {
        let kp = ssh_key::private::Ed25519Keypair::from_seed(&[7u8; 32]);
        let key = ssh_key::PrivateKey::from(kp);
        let pem = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let path = dir.join("id_ed25519");
        std::fs::write(&path, pem.as_bytes()).unwrap();
        path.to_str().unwrap().to_string()
    }

    fn address(fvk: &orchard::keys::FullViewingKey) -> String {
        zecli::address::orchard_address_from_fvk(fvk, true).unwrap()
    }

    /// what zcli derives for the same key and seed
    fn cli_address(seed: zecli::key::WalletSeed) -> String {
        let sk = orchard::keys::SpendingKey::from_zip32_seed(
            seed.as_bytes(),
            133,
            zip32::AccountId::ZERO,
        )
        .unwrap();
        address(&orchard::keys::FullViewingKey::from(&sk))
    }

    #[test]
    fn daemon_honours_the_seed_derivation_marker() {
        let dir = tempfile::tempdir().unwrap();
        let key = write_test_key(dir.path());
        let marker = dir.path().join("seed_derivation");
        let marker = marker.to_str().unwrap();
        let db = dir.path().join("wallet");
        let db = db.to_str().unwrap();
        let args = Args::parse_from(["zclid", "--identity", &key]);

        let mut seen = Vec::new();
        for (tag, cli_seed) in [
            ("legacy-ssh", zecli::key::load_ssh_seed(&key).unwrap()),
            (
                "mnemonic-v1",
                zecli::key::load_ssh_mnemonic_seed(&key).unwrap(),
            ),
        ] {
            std::fs::write(marker, tag).unwrap();
            let (fvk, sk) = derive_keys(&args, true, marker, db).unwrap();
            assert!(sk.is_some());
            let daemon = address(&fvk);
            // zcli's load_seed path, through the shared helper
            let via_cli = cli_address(zecli::key::load_ssh_wallet_seed(&key, marker, db).unwrap());
            assert_eq!(daemon, via_cli, "{tag}: daemon and zcli disagree");
            assert_eq!(daemon, cli_address(cli_seed), "{tag}: wrong derivation");
            seen.push(daemon);
        }
        assert_ne!(seen[0], seen[1], "the two derivations must differ");

        // no marker + an existing wallet db resolves to legacy, as in zcli
        std::fs::remove_file(marker).unwrap();
        std::fs::create_dir_all(db).unwrap();
        let (fvk, _) = derive_keys(&args, true, marker, db).unwrap();
        assert_eq!(address(&fvk), seen[0]);
        assert_eq!(std::fs::read_to_string(marker).unwrap().trim(), "legacy-ssh");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_socket_requires_token_for_spend_methods() {
        let dir = tempfile::tempdir().unwrap();
        let sock_dir = dir.path().join("zcli");
        let sock = sock_dir.join("zclid.sock");
        let sock = sock.to_str().unwrap().to_string();
        let key = write_test_key(dir.path());
        let args = Args::parse_from(["zclid", "--identity", &key]);
        let marker = dir.path().join("seed_derivation");
        std::fs::write(&marker, "mnemonic-v1").unwrap();
        let (fvk, sk) = derive_keys(&args, true, marker.to_str().unwrap(), "/nonexistent").unwrap();

        let store = WalletStore::open(dir.path().join("wallet").to_str().unwrap())
            .await
            .unwrap();
        let (sync_tx, _sync_rx) = tokio::sync::mpsc::channel(8);
        let svc = service::WalletDaemonService {
            state: Arc::new(RwLock::new(DaemonState::new("http://127.0.0.1:1"))),
            store,
            sync_requests: sync_tx,
            endpoint: "http://127.0.0.1:1".into(),
            fvk,
            spending_key: sk.map(Arc::new),
            mainnet: true,
        };
        let token = "ab".repeat(32);
        let uds = bind_socket(&sock).unwrap();
        let mode = |p: &str| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&sock), 0o600);
        assert_eq!(mode(sock_dir.to_str().unwrap()), 0o700);
        tokio::spawn(serve_uds(
            uds,
            proto::wallet_daemon_server::WalletDaemonServer::new(svc),
            token.clone(),
        ));

        let intent = || proto::TransactionIntent {
            to_address: String::new(),
            amount_zat: 1,
            memo: String::new(),
        };

        // no token: reads work, every spend-capable method is refused
        let mut anon = zecli::daemon::connect(&sock, None).await.unwrap();
        let status = anon.get_status(proto::Empty {}).await.unwrap().into_inner();
        assert!(status.wallet_path.ends_with("/wallet"));
        anon.get_balance(proto::Empty {}).await.unwrap();
        let e = anon.sign_and_send(intent()).await.unwrap_err();
        assert_eq!(e.code(), tonic::Code::Unauthenticated);
        let e = anon.prepare_transaction(intent()).await.unwrap_err();
        assert_eq!(e.code(), tonic::Code::Unauthenticated);
        let e = anon
            .send_raw_transaction(proto::RawTransaction { data: vec![0] })
            .await
            .unwrap_err();
        assert_eq!(e.code(), tonic::Code::Unauthenticated);
        let e = anon
            .submit_signed(proto::SignedTransaction::default())
            .await
            .unwrap_err();
        assert_eq!(e.code(), tonic::Code::Unauthenticated);

        // wrong token: still refused
        let mut wrong = zecli::daemon::connect(&sock, Some(&"cd".repeat(32)))
            .await
            .unwrap();
        let e = wrong.sign_and_send(intent()).await.unwrap_err();
        assert_eq!(e.code(), tonic::Code::Unauthenticated);

        // right token: gets past auth to request validation
        let mut authed = zecli::daemon::connect(&sock, Some(&token)).await.unwrap();
        let e = authed.sign_and_send(intent()).await.unwrap_err();
        assert_eq!(e.code(), tonic::Code::InvalidArgument, "{:?}", e);
    }
}
