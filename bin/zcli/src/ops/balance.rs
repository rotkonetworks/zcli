use crate::address;
use crate::client::ZidecarClient;
use crate::error::Error;
use crate::key::WalletSeed;
use crate::wallet::Wallet;

#[derive(Debug, serde::Serialize)]
pub struct Balance {
    pub transparent: u64,
    #[serde(default)]
    pub pq_transparent: u64,
    pub shielded: u64,
    pub total: u64,
    /// subtotal of `shielded` held in ironwood notes. 0 pre-NU6.3.
    #[serde(default)]
    pub ironwood: u64,
}

pub async fn get_balance(
    seed: &WalletSeed,
    endpoint: &str,
    mainnet: bool,
) -> Result<Balance, Error> {
    let taddr = address::transparent_address(seed, mainnet)?;

    let client = ZidecarClient::connect(endpoint).await?;

    // transparent balance from UTXOs
    let utxos = client.get_address_utxos(vec![taddr]).await?;
    let transparent: u64 = utxos.iter().map(|u| u.value_zat).sum();

    // NU8 Bonsai PQ transparent balance (best-effort so pre-NU8 nodes never break balance)
    let pq_transparent: u64 = match zafu_wasm::pq_transparent::derive_bonsai_address_core(
        seed.as_bytes(),
        0,
        mainnet,
    ) {
        Ok(info) => match client.get_address_utxos(vec![info.address]).await {
            Ok(pq_utxos) => pq_utxos.iter().map(|u| u.value_zat).sum(),
            Err(_) => 0,
        },
        Err(_) => 0,
    };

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
        pq_transparent,
        shielded,
        total: transparent + pq_transparent + shielded,
        ironwood,
    })
}
