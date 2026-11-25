//! zclid API: generated types plus the local (unix socket) client zcli uses
//! to reach a running daemon instead of opening the wallet db itself.

use std::time::Duration;

use tonic::metadata::MetadataValue;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint};

use crate::error::Error;
use crate::wallet::Wallet;

#[allow(clippy::result_large_err, clippy::double_must_use)]
pub mod proto {
    tonic::include_proto!("zclid.v1");
}

use proto::wallet_daemon_client::WalletDaemonClient;

const CONNECT_TIMEOUT: Duration = Duration::from_millis(500);
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// adds `authorization: Bearer <token>` to every call
#[derive(Clone)]
pub struct BearerToken(Option<MetadataValue<tonic::metadata::Ascii>>);

impl tonic::service::Interceptor for BearerToken {
    fn call(&mut self, mut req: tonic::Request<()>) -> Result<tonic::Request<()>, tonic::Status> {
        if let Some(v) = &self.0 {
            req.metadata_mut().insert("authorization", v.clone());
        }
        Ok(req)
    }
}

pub type Client = WalletDaemonClient<InterceptedService<Channel, BearerToken>>;

/// Connect to the daemon socket at `socket`, sending `token` if given.
pub async fn connect(socket: &str, token: Option<&str>) -> Result<Client, Error> {
    let path = socket.to_string();
    let channel = Endpoint::try_from("http://[::1]:50051")
        .map_err(|e| Error::Network(format!("zclid endpoint: {}", e)))?
        .connect_timeout(CONNECT_TIMEOUT)
        .connect_with_connector(tower::service_fn(move |_| {
            tokio::net::UnixStream::connect(path.clone())
        }))
        .await
        .map_err(|e| Error::Network(format!("zclid at {}: {}", socket, e)))?;
    let token = match token {
        Some(t) => Some(
            format!("Bearer {}", t)
                .parse()
                .map_err(|_| Error::Other("zclid token is not ascii".into()))?,
        ),
        None => None,
    };
    Ok(WalletDaemonClient::with_interceptor(
        channel,
        BearerToken(token),
    ))
}

/// The running daemon that owns this zcli's wallet db, if there is one.
///
/// `None` when no socket exists, nothing answers, or the daemon serves a
/// different db (watch wallet, other network); the caller then opens the db
/// itself as before.
pub async fn local() -> Option<Client> {
    let socket = Wallet::daemon_socket_path();
    if !std::path::Path::new(&socket).exists() {
        return None;
    }
    let token = std::fs::read_to_string(Wallet::daemon_token_path())
        .ok()
        .map(|t| t.trim().to_string());
    let mut client = tokio::time::timeout(PROBE_TIMEOUT, connect(&socket, token.as_deref()))
        .await
        .ok()?
        .ok()?;
    let status = tokio::time::timeout(PROBE_TIMEOUT, client.get_status(proto::Empty {}))
        .await
        .ok()?
        .ok()?
        .into_inner();
    let ours = Wallet::default_path();
    if !status.wallet_path.is_empty() && !same_path(&status.wallet_path, &ours) {
        return None;
    }
    Some(client)
}

fn same_path(a: &str, b: &str) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

/// map a daemon status into this crate's error type
pub fn status_err(s: tonic::Status) -> Error {
    Error::Network(format!("zclid: {}", s.message()))
}
