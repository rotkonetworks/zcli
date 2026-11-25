use crate::address;
use crate::client::ZidecarClient;
use crate::error::Error;
use crate::key::WalletSeed;
use crate::wallet::Wallet;

#[derive(Debug, serde::Serialize)]
pub struct Balance {
    pub transparent: u64,
    pub shielded: u64,
    pub total: u64,
    /// subtotal of `shielded` held in ironwood notes — visible funds that are
    /// not yet spendable (needs v6 transaction support). 0 pre-NU6.3.
    #[serde(default)]
    pub ironwood: u64,
}

pub async fn get_balance(
    seed: &WalletSeed,
    endpoint: &str,
    mainnet: bool,
) -> Result<Balance, Error> {
    let transparent = transparent_balance(seed, endpoint, mainnet).await?;

    // shielded balance from local wallet
    let wallet = Wallet::open(&Wallet::default_path())?;
    let (shielded, notes) = wallet.shielded_balance()?;
    let ironwood: u64 = notes
        .iter()
        .filter(|n| n.pool == crate::wallet::Pool::Ironwood)
        .map(|n| n.value)
        .sum();

    Ok(Balance {
        transparent,
        shielded,
        total: transparent + shielded,
        ironwood,
    })
}

/// transparent balance from the UTXOs of this wallet's first t-address
pub async fn transparent_balance(
    seed: &WalletSeed,
    endpoint: &str,
    mainnet: bool,
) -> Result<u64, Error> {
    let taddr = address::transparent_address(seed, mainnet)?;
    let client = ZidecarClient::connect(endpoint).await?;
    let utxos = client.get_address_utxos(vec![taddr]).await?;
    Ok(utxos.iter().map(|u| u.value_zat).sum())
}
