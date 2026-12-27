mod cli;

use std::sync::{Arc, Mutex};

use clap::Parser;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

#[cfg(target_os = "linux")]
use zecli::cam;
use zecli::{address, client, frost_qr, key, notes_export, ops, quic, wallet, witness};

use cli::{
    Cli, Command, InitAction, MerchantAction, MultisigAction, PokerAction, ServiceAction,
    SignerAction, TxAction, ViewAction,
};
use zecli::error::Error;

#[tokio::main]
async fn main() {
    let mut cli = Cli::parse();
    cli.apply_network_defaults();
    wallet::set_testnet(cli.testnet);
    let code = match run(&cli).await {
        Ok(()) => 0,
        Err(e) => {
            let code = e.exit_code();
            if cli.json {
                let msg = serde_json::json!({ "error": e.to_string() });
                eprintln!("{}", msg);
            } else {
                eprintln!("error: {}", e);
            }
            code
        }
    };
    std::process::exit(code);
}

async fn run(cli: &Cli) -> Result<(), Error> {
    let mainnet = cli.is_mainnet();
    wallet::set_watch_mode(cli.watch);

    match &cli.command {
        Command::View { action } => {
            // Auto-sync if wallet has never been synced
            ensure_synced(cli, mainnet).await?;
            match action {
                ViewAction::Balance => cmd_balance(cli, mainnet).await,
                ViewAction::Address {
                    transparent,
                    pq,
                    account,
                    ephemeral,
                } => {
                    if *pq {
                        cmd_pq_address(cli, mainnet, *account, *ephemeral)
                    } else if *transparent {
                        cmd_address(cli, mainnet, false, true)
                    } else {
                        cmd_receive(cli, mainnet, *ephemeral)
                    }
                }
                ViewAction::Notes => cmd_notes(cli),
                ViewAction::History => cmd_history(cli),
                ViewAction::Export => {
                    if cli.watch {
                        return Err(Error::Other(
                            "watch-only wallet: export requires spending key".into(),
                        ));
                    }
                    let seed = load_seed(cli)?;
                    ops::export::export(&seed, mainnet, cli.json)
                }
            }
        }
        Command::Transaction { action } => match action {
            TxAction::Send {
                amount,
                recipient,
                from_pq,
                account,
                memo,
                airgap,
                dry_run,
                fee,
            } => {
                if *from_pq {
                    if cli.watch {
                        return Err(Error::Other(
                            "watch-only wallet: PQ transparent spends require the spending key"
                                .into(),
                        ));
                    }
                    if *airgap {
                        return Err(Error::Other(
                            "--airgap is supported for Ironwood→PQ sends; drop --from-pq to build a PCZT v3"
                                .into(),
                        ));
                    }
                    let seed = load_seed(cli)?;
                    ops::send::send_from_pq(
                        &seed,
                        *account,
                        amount,
                        recipient,
                        memo.as_deref(),
                        &cli.endpoint,
                        *dry_run,
                        *fee,
                        mainnet,
                        cli.json,
                    )
                    .await
                } else if cli.watch {
                    let fvk = load_fvk(cli, mainnet)?;
                    ops::airgap::send_airgap_with_fvk(
                        &fvk,
                        amount,
                        recipient,
                        memo.as_deref(),
                        &cli.endpoint,
                        mainnet,
                        cli.json,
                    )
                    .await
                } else if *airgap {
                    let seed = load_seed(cli)?;
                    ops::airgap::send_airgap(
                        &seed,
                        amount,
                        recipient,
                        memo.as_deref(),
                        &cli.endpoint,
                        mainnet,
                        cli.json,
                    )
                    .await
                } else {
                    let seed = load_seed(cli)?;
                    ops::send::send(
                        &seed,
                        amount,
                        recipient,
                        memo.as_deref(),
                        &cli.endpoint,
                        *dry_run,
                        *fee,
                        mainnet,
                        cli.json,
                    )
                    .await
                }
            }
            TxAction::Shield {
                source,
                pq,
                account,
                fee,
                dry_run,
            } => {
                if cli.watch {
                    return Err(Error::Other(
                        "watch-only wallet: shielding requires spending key".into(),
                    ));
                }
                let seed = load_seed(cli)?;
                if *pq {
                    ops::shield::shield_pq(
                        &seed,
                        &cli.endpoint,
                        *account,
                        *fee,
                        *dry_run,
                        mainnet,
                        cli.json,
                    )
                    .await
                } else {
                    ops::shield::shield(&seed, &cli.endpoint, *source, *fee, mainnet, cli.json)
                        .await
                }
            }
            TxAction::Migrate {
                dry_run,
                fee,
                memo,
                max_notes,
            } => {
                if cli.watch {
                    return Err(Error::Other(
                        "watch-only wallet: the turnstile migration signs orchard \
                         spends and requires the spending key"
                            .into(),
                    ));
                }
                let seed = load_seed(cli)?;
                ops::migrate::migrate(
                    &seed,
                    &cli.endpoint,
                    *fee,
                    memo.as_deref(),
                    *max_notes,
                    *dry_run,
                    mainnet,
                    cli.json,
                )
                .await
            }
        },
        Command::Signer { action } => match action {
            SignerAction::ExportNotes {
                interval,
                fragment_size,
                signing_key,
                transport,
                zt_frame_size,
                zt_redundancy,
            } => {
                cmd_export_notes(
                    cli,
                    mainnet,
                    *interval,
                    *fragment_size,
                    signing_key.as_deref(),
                    transport,
                    *zt_frame_size,
                    *zt_redundancy,
                )
                .await
            }
            SignerAction::Scan { device, timeout } => cmd_scan(cli, device, *timeout),
            SignerAction::Verify => cmd_verify(cli, mainnet).await,
        },
        Command::Init { action } => match action {
            InitAction::Create { words } => cmd_init_create(cli, *words),
            InitAction::Phrase => cmd_init_phrase(cli),
            InitAction::Migrate { dry_run } => cmd_init_migrate(cli, mainnet, *dry_run).await,
            InitAction::ImportFvk { hex } => cmd_import_fvk(cli, mainnet, hex.as_deref()),
            InitAction::Sync {
                from,
                position,
                full,
            } => {
                // `--from H` scans from H+1, so the activation block itself
                // needs H = activation - 1. Starting AT activation is what makes
                // the sync count both note positions from empty rather than
                // resume the stored ones.
                let activation = if mainnet {
                    zync_core::ORCHARD_ACTIVATION_HEIGHT
                } else {
                    zync_core::ORCHARD_ACTIVATION_HEIGHT_TESTNET
                };
                let from = if *full { Some(activation - 1) } else { *from };
                if *full && !cli.json {
                    eprintln!("full rescan from orchard activation ({})...", activation);
                }
                cmd_sync(cli, mainnet, from, *position).await
            }
        },
        Command::Service { action } => match action {
            ServiceAction::Faucet {
                listen,
                state,
                interval,
                trust_proxy,
                payout,
                ip_limit,
                window,
                address_cooldown,
                public_daily_cap,
                max_queue,
                drip_token_file,
                drip_default,
                drip_account_daily,
                drip_daily_cap,
                explorer_tx_url,
                memo,
            } => {
                let seed = load_seed(cli)?;
                let taz = |name: &str, v: &str| {
                    ops::faucet::parse_taz(v)
                        .ok_or_else(|| Error::Other(format!("--{name}: {v:?} is not a TAZ amount")))
                };
                let drip_token = match drip_token_file {
                    Some(p) => {
                        let t = std::fs::read_to_string(p)
                            .map_err(|e| Error::Other(format!("--drip-token-file {p}: {e}")))?;
                        let t = t.trim().to_string();
                        if t.len() < 32 {
                            return Err(Error::Other("drip token must be at least 32 characters".into()));
                        }
                        Some(t)
                    }
                    None => None,
                };
                let cfg = ops::faucet::FaucetConfig {
                    listen: *listen,
                    state_path: std::path::PathBuf::from(state),
                    endpoint: cli.endpoint.clone(),
                    verify_endpoints: cli.verify_endpoints.clone(),
                    mainnet,
                    sync_interval_secs: *interval,
                    trust_proxy: *trust_proxy,
                    explorer_tx_url: explorer_tx_url.clone(),
                    memo: memo.clone(),
                    payout_zat: taz("payout", payout)?,
                    ip_limit_zat: taz("ip-limit", ip_limit)?,
                    window_secs: *window,
                    address_cooldown_secs: *address_cooldown,
                    public_daily_cap_zat: taz("public-daily-cap", public_daily_cap)?,
                    max_queue: *max_queue,
                    drip_token,
                    drip_default_zat: taz("drip-default", drip_default)?,
                    drip_account_daily_zat: taz("drip-account-daily", drip_account_daily)?,
                    drip_daily_cap_zat: taz("drip-daily-cap", drip_daily_cap)?,
                };
                ops::faucet::run(cfg, &seed).await
            }
            ServiceAction::Merchant { action } => cmd_merchant(cli, mainnet, action).await,
            ServiceAction::Board {
                port,
                interval,
                dir,
            } => {
                let seed = load_seed(cli)?;
                cmd_board(cli, &seed, mainnet, *port, *interval, dir.as_deref()).await
            }
            ServiceAction::LicenseServer {
                port,
                interval,
                dir,
                signing_key,
                confirmations,
                instant_threshold,
            } => {
                let seed = load_seed(cli)?;
                let config = ops::license::LicenseConfig {
                    required_confs: *confirmations,
                    instant_threshold_zat: *instant_threshold,
                };
                cmd_license_server(
                    cli,
                    &seed,
                    mainnet,
                    *port,
                    *interval,
                    dir.as_deref(),
                    signing_key.as_deref(),
                    &config,
                )
                .await
            }
            ServiceAction::TreeInfo { height } => cmd_tree_info(cli, *height).await,
        },
        Command::Multisig { action } => cmd_multisig(cli, action).await,
        Command::Poker { action } => cmd_poker(cli, action).await,
    }
}

fn cmd_address(
    cli: &Cli,
    mainnet: bool,
    show_orchard: bool,
    show_transparent: bool,
) -> Result<(), Error> {
    let (show_o, show_t) = if !show_orchard && !show_transparent {
        (true, true)
    } else {
        (show_orchard, show_transparent)
    };

    let mut result = serde_json::Map::new();

    if show_t {
        if cli.watch {
            if cli.json {
                result.insert(
                    "transparent".into(),
                    serde_json::Value::String("(watch-only: no transparent key)".into()),
                );
            } else {
                eprintln!("(watch-only wallet: transparent address unavailable)");
            }
        } else {
            let seed = load_seed(cli)?;
            let taddr = address::transparent_address(&seed, mainnet)?;
            if cli.json {
                result.insert("transparent".into(), serde_json::Value::String(taddr));
            } else {
                println!("{}", taddr);
            }
        }
    }

    if show_o {
        let uaddr = if cli.watch {
            let fvk = load_fvk(cli, mainnet)?;
            address::orchard_address_from_fvk(&fvk, mainnet)?
        } else {
            let seed = load_seed(cli)?;
            address::orchard_address(&seed, mainnet)?
        };
        if cli.json {
            result.insert("orchard".into(), serde_json::Value::String(uaddr));
        } else {
            println!("{}", uaddr);
        }
    }

    if cli.json {
        println!("{}", serde_json::Value::Object(result));
    }

    Ok(())
}

fn cmd_receive(cli: &Cli, mainnet: bool, ephemeral: bool) -> Result<(), Error> {
    let uaddr = if cli.watch {
        let fvk = load_fvk(cli, mainnet)?;
        address::orchard_address_from_fvk(&fvk, mainnet)?
    } else {
        let seed = load_seed(cli)?;
        address::orchard_address(&seed, mainnet)?
    };

    if cli.json {
        println!("{}", serde_json::json!({ "address": uaddr }));
        return Ok(());
    }

    if ephemeral {
        println!("{}", uaddr);
        return Ok(());
    }

    // render unified address as terminal QR using unicode half-blocks
    use qrcode::QrCode;
    let code =
        QrCode::new(uaddr.as_bytes()).map_err(|e| Error::Other(format!("qr encode: {}", e)))?;
    let width = code.width();
    let modules = code.into_colors();

    let dark = |r: usize, c: usize| -> bool {
        if r < width && c < width {
            modules[r * width + c] == qrcode::Color::Dark
        } else {
            false
        }
    };

    // quiet zone + half-block rendering (2 rows per line using ▀▄█ )
    let quiet = 1;
    let total = width + quiet * 2;

    for row in (0..total).step_by(2) {
        for col in 0..total {
            let r0 = row.wrapping_sub(quiet);
            let c0 = col.wrapping_sub(quiet);
            let r1 = r0.wrapping_add(1);
            let top = dark(r0, c0);
            let bot = dark(r1, c0);
            match (top, bot) {
                (true, true) => print!("\u{2588}"),  // █
                (true, false) => print!("\u{2580}"), // ▀
                (false, true) => print!("\u{2584}"), // ▄
                (false, false) => print!(" "),
            }
        }
        println!();
    }

    println!();
    println!("{}", uaddr);

    Ok(())
}

fn cmd_pq_address(
    cli: &Cli,
    mainnet: bool,
    account: u32,
    ephemeral: bool,
) -> Result<(), Error> {
    if cli.watch {
        return Err(Error::Other(
            "watch-only wallet: PQ Bonsai address derivation requires the spending seed".into(),
        ));
    }
    let seed = load_seed(cli)?;
    let info = zafu_wasm::pq_transparent::derive_bonsai_address_core(
        seed.as_bytes(),
        account,
        mainnet,
    )
    .map_err(Error::Address)?;
    if cli.json {
        println!(
            "{}",
            serde_json::json!({
                "pq_transparent": info.address,
                "public_key_hex": info.public_key_hex,
                "commitment_hex": info.commitment_hex,
                "account": account,
            })
        );
        return Ok(());
    }
    if ephemeral {
        println!("{}", info.address);
        return Ok(());
    }
    use qrcode::QrCode;
    let code = QrCode::new(info.address.as_bytes())
        .map_err(|e| Error::Other(format!("qr encode: {}", e)))?;
    let width = code.width();
    let modules = code.into_colors();
    let dark = |r: usize, c: usize| -> bool {
        r < width && c < width && modules[r * width + c] == qrcode::Color::Dark
    };
    let quiet = 1;
    let total = width + quiet * 2;
    for row in (0..total).step_by(2) {
        for col in 0..total {
            let r0 = row.wrapping_sub(quiet);
            let c0 = col.wrapping_sub(quiet);
            let r1 = r0.wrapping_add(1);
            match (dark(r0, c0), dark(r1, c0)) {
                (true, true) => print!("\u{2588}"),
                (true, false) => print!("\u{2580}"),
                (false, true) => print!("\u{2584}"),
                (false, false) => print!(" "),
            }
        }
        println!();
    }
    println!();
    println!("{}", info.address);
    Ok(())
}

async fn cmd_balance(cli: &Cli, mainnet: bool) -> Result<(), Error> {
    let bal = if cli.watch {
        // watch-only: shielded balance only (from local wallet db)
        let wallet = wallet::Wallet::open(&wallet::Wallet::default_path())?;
        let (shielded, notes) = wallet.shielded_balance()?;
        let ironwood: u64 = notes
            .iter()
            .filter(|n| n.pool == wallet::Pool::Ironwood)
            .map(|n| n.value)
            .sum();
        ops::balance::Balance {
            transparent: 0,
            pq_transparent: 0,
            shielded,
            total: shielded,
            ironwood,
        }
    } else {
        let seed = load_seed(cli)?;
        ops::balance::get_balance(&seed, &cli.endpoint, mainnet).await?
    };

    if cli.json {
        println!(
            "{}",
            serde_json::json!({
                "transparent": bal.transparent,
                "pq_transparent": bal.pq_transparent,
                "shielded": bal.shielded,
                "total": bal.total,
                "ironwood": bal.ironwood,
                "transparent_zec": format!("{:.8}", bal.transparent as f64 / 1e8),
                "pq_transparent_zec": format!("{:.8}", bal.pq_transparent as f64 / 1e8),
                "shielded_zec": format!("{:.8}", bal.shielded as f64 / 1e8),
                "total_zec": format!("{:.8}", bal.total as f64 / 1e8),
                "ironwood_zec": format!("{:.8}", bal.ironwood as f64 / 1e8),
            })
        );
    } else {
        let t = bal.transparent as f64 / 1e8;
        let pq = bal.pq_transparent as f64 / 1e8;
        let s = bal.shielded as f64 / 1e8;
        let total = bal.total as f64 / 1e8;
        println!("transparent:    {:.8} ZEC", t);
        if bal.pq_transparent > 0 {
            println!("pq_transparent: {:.8} ZEC", pq);
        }
        println!("shielded:       {:.8} ZEC", s);
        if bal.ironwood > 0 {
            println!("  of which ironwood: {:.8} ZEC", bal.ironwood as f64 / 1e8);
        }
        println!("total:          {:.8} ZEC", total);
    }

    Ok(())
}

/// Auto-sync if wallet has never been synced. For view commands.
async fn ensure_synced(cli: &Cli, mainnet: bool) -> Result<(), Error> {
    let wallet = wallet::Wallet::open(&wallet::Wallet::default_path())?;
    let height = wallet.sync_height()?;
    let birth = wallet.birth_height()?;
    let has_notes = wallet
        .shielded_balance()
        .map(|(b, _)| b > 0)
        .unwrap_or(false);
    drop(wallet);

    if height > 0 || has_notes {
        // Already synced or has notes from board — nothing to do
        return Ok(());
    }

    // Never synced, no notes — first use
    if birth == 0 {
        if cli.json {
            // Non-interactive: default to new wallet (birth = current tip)
            if let Ok(c) = client::ZidecarClient::connect(&cli.endpoint).await {
                if let Ok((tip, _)) = c.get_tip().await {
                    let w = wallet::Wallet::open(&wallet::Wallet::default_path())?;
                    let _ = w.set_birth_height(tip);
                    drop(w);
                }
            }
        } else {
            // Interactive: ask user
            eprint!("first use — is this a new wallet? [Y/n] ");
            let mut input = String::new();
            let _ = std::io::stdin().read_line(&mut input);
            let is_new = input.trim().is_empty() || input.trim().to_lowercase().starts_with('y');

            if is_new {
                if let Ok(c) = client::ZidecarClient::connect(&cli.endpoint).await {
                    if let Ok((tip, _)) = c.get_tip().await {
                        let w = wallet::Wallet::open(&wallet::Wallet::default_path())?;
                        let _ = w.set_birth_height(tip);
                        drop(w);
                        eprintln!("birth height set to {} (current tip)", tip);
                    }
                }
            } else {
                eprintln!(
                    "restoring wallet — will scan from orchard activation (this takes a while)"
                );
            }
        }
    }

    if !cli.json {
        eprintln!("syncing...");
    }
    cmd_sync(cli, mainnet, None, None).await?;
    Ok(())
}

async fn cmd_sync(
    cli: &Cli,
    mainnet: bool,
    from: Option<u32>,
    position: Option<u64>,
) -> Result<(), Error> {
    let found = if cli.watch {
        let fvk = load_fvk(cli, mainnet)?;
        ops::sync::sync_with_fvk(
            &fvk,
            &cli.endpoint,
            &cli.verify_endpoints,
            mainnet,
            cli.json,
            from,
            position,
        )
        .await?
    } else {
        match load_seed(cli) {
            Ok(seed) => {
                // auto-store FVK in watch wallet for future non-interactive syncs
                ensure_fvk_cached(&seed, mainnet);
                ops::sync::sync(
                    &seed,
                    &cli.endpoint,
                    &cli.verify_endpoints,
                    mainnet,
                    cli.json,
                    from,
                    position,
                )
                .await?
            }
            Err(e) if e.is_key_error() => {
                // SSH key failed (encrypted, wrong type, etc) — try watch wallet FVK
                match load_fvk(cli, mainnet) {
                    Ok(fvk) => {
                        eprintln!("SSH key unavailable ({}), using watch-only FVK", e);
                        ops::sync::sync_with_fvk(
                            &fvk,
                            &cli.endpoint,
                            &cli.verify_endpoints,
                            mainnet,
                            cli.json,
                            from,
                            position,
                        )
                        .await?
                    }
                    Err(_) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        }
    };

    if cli.json {
        println!("{}", serde_json::json!({ "notes_found": found }));
    }

    Ok(())
}

async fn cmd_verify(cli: &Cli, mainnet: bool) -> Result<(), Error> {
    let zidecar = client::ZidecarClient::connect(&cli.endpoint).await?;
    let (tip, tip_hash) = zidecar.get_tip().await?;

    let activation = if mainnet {
        zync_core::ORCHARD_ACTIVATION_HEIGHT
    } else {
        zync_core::ORCHARD_ACTIVATION_HEIGHT_TESTNET
    };
    let network = if mainnet { "mainnet" } else { "testnet" };

    if !cli.json {
        eprintln!("zcli verify - chain verification");
        eprintln!("network:  {}", network);
        eprintln!("endpoint: {}", cli.endpoint);
        eprintln!("tip:      {} ({})", tip, hex::encode(&tip_hash[..8]));
        eprintln!();
    }

    // step 1: trust anchor
    if !cli.json {
        eprintln!("1. trust anchor");
        eprintln!(
            "   hardcoded orchard activation hash at height {}",
            activation
        );
    }
    if mainnet {
        let blocks = zidecar.get_compact_blocks(activation, activation).await?;
        if blocks.is_empty() || blocks[0].hash != zync_core::ACTIVATION_HASH_MAINNET {
            return Err(Error::Other(
                "activation block hash mismatch — server not on canonical chain".into(),
            ));
        }
        if !cli.json {
            eprintln!("   server returned: {}", hex::encode(&blocks[0].hash[..8]));
            eprintln!(
                "   expected:        {}",
                hex::encode(&zync_core::ACTIVATION_HASH_MAINNET[..8])
            );
            eprintln!("   PASS");
        }
    }

    // step 2: cross-verification
    let endpoints: Vec<&str> = cli
        .verify_endpoints
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if !cli.json {
        eprintln!();
        eprintln!(
            "2. cross-verification ({} independent node{})",
            endpoints.len(),
            if endpoints.len() == 1 { "" } else { "s" }
        );
    }
    if !endpoints.is_empty() {
        let mut agree = 0u32;
        let mut disagree = 0u32;
        for &ep in &endpoints {
            let lwd = match client::LightwalletdClient::connect(ep).await {
                Ok(c) => c,
                Err(e) => {
                    if !cli.json {
                        eprintln!("   {} - connect failed: {}", ep, e);
                    }
                    continue;
                }
            };
            match lwd.get_block(tip as u64).await {
                Ok((_, hash, _)) => {
                    let mut hash_rev = hash.clone();
                    hash_rev.reverse();
                    if hash == tip_hash || hash_rev == tip_hash {
                        agree += 1;
                        if !cli.json {
                            eprintln!("   {} - tip matches", ep);
                        }
                    } else {
                        disagree += 1;
                        if !cli.json {
                            eprintln!("   {} - MISMATCH", ep);
                        }
                    }
                }
                Err(e) => {
                    if !cli.json {
                        eprintln!("   {} - unreachable: {}", ep, e);
                    }
                }
            }
        }
        let total = agree + disagree;
        if total == 0 {
            return Err(Error::Other(
                "cross-verification failed: no nodes responded".into(),
            ));
        }
        let threshold = (total * 2).div_ceil(3);
        if agree < threshold {
            return Err(Error::Other(format!(
                "cross-verification failed: {}/{} nodes disagree on tip",
                disagree, total,
            )));
        }
        if !cli.json {
            eprintln!("   consensus: {}/{} agree (threshold: >2/3)", agree, total);
            eprintln!("   PASS");
        }
    } else if !cli.json {
        eprintln!("   skipped (no --verify-endpoints configured)");
    }

    // step 3: FlyClient over the ZIP-221 history tree
    let fly = verify_flyclient_step(cli, &zidecar, mainnet, tip, &tip_hash, &endpoints).await?;

    if !cli.json {
        eprintln!();
        eprintln!("all checks passed");
    }

    if cli.json {
        println!(
            "{}",
            serde_json::json!({
                "network": network,
                "tip": tip,
                "tip_hash": hex::encode(&tip_hash),
                "cross_verified": !endpoints.is_empty(),
                "flyclient": fly,
            })
        );
    }

    Ok(())
}

/// Check the server's chain against proof-of-work through the ZIP-221
/// history tree: sampled headers with valid Equihash, MMR paths to the root
/// each committing header carries, epochs linked down to a compiled anchor.
/// Returns a JSON summary, or `null` when the server does not offer it.
async fn verify_flyclient_step(
    cli: &Cli,
    zidecar: &client::ZidecarClient,
    mainnet: bool,
    tip: u32,
    tip_hash: &[u8],
    endpoints: &[&str],
) -> Result<serde_json::Value, Error> {
    use zync_core::flyclient::{verify_flyclient, Anchor, FlyParams, Network};

    if !cli.json {
        eprintln!();
        eprintln!("3. flyclient (ZIP-221 history tree)");
    }
    if !mainnet {
        if !cli.json {
            eprintln!("   skipped (anchors are mainnet blocks)");
        }
        return Ok(serde_json::Value::Null);
    }
    let params = FlyParams::default();
    let Some((proof, anchor_height)) = zidecar.get_flyclient_proof(&params).await? else {
        if !cli.json {
            eprintln!("   skipped (server does not serve FlyClient proofs)");
        }
        return Ok(serde_json::Value::Null);
    };
    let anchor = [Anchor::nu6_3_mainnet(), Anchor::nu5_mainnet()]
        .into_iter()
        .find(|a| a.height == anchor_height)
        .ok_or_else(|| {
            Error::Other(format!(
                "flyclient: server anchored at {anchor_height}, which is not a compiled anchor"
            ))
        })?;
    let opened: usize = proof.epochs.iter().map(|e| e.leaves.len()).sum();
    let chain = verify_flyclient(&proof, Network::Mainnet, &params, &anchor)
        .map_err(|e| Error::Other(format!("flyclient verification failed: {e}")))?;

    // PoW sampling binds the header chain, not the tree's other fields: a
    // server could mine one block on the honest chain whose commitment opens
    // to a made-up tree, and every sample would still pass. So the committing
    // tip must be a block other nodes have: either the tip step 2 already
    // cross-verified, or one the --verify-endpoints agree on.
    //
    // A tip AHEAD of the one read in step 2 is a block mined between the two
    // calls (one every ~25s), not tampering: it gets the same independent-node
    // check as a trailing tip, which a block the network does not have fails.
    let mut fly_tip_display = chain.tip_hash;
    fly_tip_display.reverse();
    if chain.tip_height == tip {
        if fly_tip_display.as_slice() != tip_hash {
            return Err(Error::Other(
                "flyclient tip differs from the server's tip at the same height".into(),
            ));
        }
    } else if endpoints.is_empty() {
        return Err(Error::Other(format!(
            "flyclient tip {} differs from the server tip {} and no --verify-endpoints are \
             configured to cross-check it; retry, or configure endpoints",
            chain.tip_height, tip
        )));
    } else {
        let (mut agree, mut disagree) = (0u32, 0u32);
        for &ep in endpoints {
            let Ok(lwd) = client::LightwalletdClient::connect(ep).await else {
                continue;
            };
            if let Ok((_, hash, _)) = lwd.get_block(chain.tip_height as u64).await {
                let mut rev = hash.clone();
                rev.reverse();
                if hash == fly_tip_display || rev == fly_tip_display {
                    agree += 1;
                } else {
                    disagree += 1;
                }
            }
        }
        let total = agree + disagree;
        if total == 0 || agree < (total * 2).div_ceil(3) {
            return Err(Error::Other(format!(
                "flyclient tip {} not confirmed by independent nodes ({agree}/{total} agree)",
                chain.tip_height
            )));
        }
        if !cli.json {
            eprintln!("   flyclient tip confirmed by {agree}/{total} independent nodes");
        }
    }
    let root = chain.tip_root();
    if !cli.json {
        eprintln!("   anchor: block {} (compiled hash)", anchor.height);
        eprintln!(
            "   {} epoch{}, {} blocks opened, each with valid Equihash",
            chain.epochs.len(),
            if chain.epochs.len() == 1 { "" } else { "s" },
            opened
        );
        eprintln!(
            "   tip {} ({}), {} blocks behind the server tip",
            chain.tip_height,
            hex::encode(&fly_tip_display[..8]),
            tip.saturating_sub(chain.tip_height)
        );
        if let Some(r) = root.end_orchard_root() {
            eprintln!(
                "   orchard root after {}: {}",
                chain.tip_height - 1,
                hex::encode(r)
            );
        }
        if let Some(r) = root.end_ironwood_root() {
            eprintln!(
                "   ironwood root after {}: {}",
                chain.tip_height - 1,
                hex::encode(r)
            );
        }
        eprintln!("   PASS");
    }
    Ok(serde_json::json!({
        "anchor_height": anchor.height,
        "tip_height": chain.tip_height,
        "tip_hash": hex::encode(fly_tip_display),
        "epochs": chain.epochs.len(),
        "blocks_opened": opened,
        "total_work": format!("{:#x}", chain.total_work),
        "orchard_tx_in_tip_epoch": root.orchard_tx(),
        "ironwood_tx_in_tip_epoch": root.ironwood_tx(),
        "orchard_root": root.end_orchard_root().map(hex::encode),
        "ironwood_root": root.end_ironwood_root().map(hex::encode),
    }))
}

async fn cmd_tree_info(cli: &Cli, height: u32) -> Result<(), Error> {
    let client = client::ZidecarClient::connect(&cli.endpoint).await?;
    let (tree_hex, actual_height) = client.get_tree_state(height).await?;

    // parse frontier to get tree size
    // lightwalletd orchard tree format: hex-encoded binary frontier
    let tree_bytes =
        hex::decode(&tree_hex).map_err(|e| Error::Other(format!("invalid tree hex: {}", e)))?;
    // frontier encoding: depth-first serialization of the frontier
    // the number of leaves = tree size, derivable from the frontier structure
    // quick parse: count the 01-prefixed nodes in the frontier
    let tree_size = parse_frontier_size(&tree_bytes)?;

    if cli.json {
        println!(
            "{}",
            serde_json::json!({
                "height": actual_height,
                "orchard_tree_size": tree_size,
                "tree_hex_len": tree_hex.len(),
            })
        );
    } else {
        eprintln!("height: {}", actual_height);
        eprintln!("orchard tree size (leaves): {}", tree_size);
        eprintln!("tree hex length: {} chars", tree_hex.len());
    }
    Ok(())
}

/// parse the size (number of leaves) from a zcashd frontier encoding
fn parse_frontier_size(data: &[u8]) -> Result<u64, Error> {
    witness::frontier_tree_size(data)
}

fn cmd_notes(cli: &Cli) -> Result<(), Error> {
    let wallet = wallet::Wallet::open(&wallet::Wallet::default_path())?;
    let notes = wallet.all_received_notes()?;

    if cli.json {
        let json: Vec<_> = notes
            .iter()
            .map(|n| {
                let spent = wallet.is_spent(&n.nullifier).unwrap_or(false);
                let mut obj = serde_json::json!({
                    "zat": n.value,
                    "zec": format!("{:.8}", n.value as f64 / 1e8),
                    "height": n.block_height,
                    "cmx": hex::encode(&n.cmx[..8]),
                    "nullifier": hex::encode(n.nullifier),
                    "spent": spent,
                    "pool": match n.pool {
                        wallet::Pool::Orchard => "orchard",
                        wallet::Pool::Ironwood => "ironwood",
                    },
                });
                if !n.txid.is_empty() {
                    obj["txid"] = hex::encode(&n.txid).into();
                }
                if let Some(ref memo) = n.memo {
                    obj["memo"] = serde_json::Value::String(memo.clone());
                }
                obj
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string(&json).unwrap_or_else(|_| "[]".into())
        );
    } else {
        if notes.is_empty() {
            println!("no received notes");
            return Ok(());
        }
        println!(
            "{:<10} {:>14} {:>9} {:>7} memo",
            "height", "ZEC", "pool", "spent"
        );
        for n in &notes {
            let spent = wallet.is_spent(&n.nullifier).unwrap_or(false);
            let memo = n.memo.as_deref().unwrap_or("");
            let pool = match n.pool {
                wallet::Pool::Orchard => "orchard",
                wallet::Pool::Ironwood => "ironwood",
            };
            println!(
                "{:<10} {:>14.8} {:>9} {:>7} {}",
                n.block_height,
                n.value as f64 / 1e8,
                pool,
                if spent { "yes" } else { "" },
                memo,
            );
        }
    }

    Ok(())
}

/// unified history entry for sorting recv + sent together
struct HistoryEntry {
    height: u32,
    timestamp: u64,
    direction: &'static str,
    amount: u64,
    memo: Option<String>,
    txid: String,
    // sent-only fields
    fee: Option<u64>,
    recipient: Option<String>,
    tx_type: Option<String>,
    // recv-only
    spent: Option<bool>,
}

impl HistoryEntry {
    /// sort key: height first (descending), then timestamp for unconfirmed
    fn sort_key(&self) -> (std::cmp::Reverse<u32>, std::cmp::Reverse<u64>) {
        (
            std::cmp::Reverse(self.height),
            std::cmp::Reverse(self.timestamp),
        )
    }
}

fn cmd_history(cli: &Cli) -> Result<(), Error> {
    let wallet = wallet::Wallet::open(&wallet::Wallet::default_path())?;

    let mut entries: Vec<HistoryEntry> = Vec::new();

    // received notes
    for n in wallet.all_received_notes()? {
        let spent = wallet.is_spent(&n.nullifier).unwrap_or(false);
        entries.push(HistoryEntry {
            height: n.block_height,
            timestamp: 0,
            direction: "recv",
            amount: n.value,
            memo: n.memo.clone(),
            txid: if n.txid.is_empty() {
                String::new()
            } else {
                hex::encode(&n.txid)
            },
            fee: None,
            recipient: None,
            tx_type: None,
            spent: Some(spent),
        });
    }

    // sent transactions
    for tx in wallet.all_sent_txs()? {
        entries.push(HistoryEntry {
            height: tx.block_height,
            timestamp: tx.timestamp,
            direction: "sent",
            amount: tx.amount,
            memo: tx.memo.clone(),
            txid: tx.txid.clone(),
            fee: Some(tx.fee),
            recipient: Some(tx.recipient.clone()),
            tx_type: Some(tx.tx_type.clone()),
            spent: None,
        });
    }

    entries.sort_by_key(|e| e.sort_key());

    if cli.json {
        let json: Vec<_> = entries
            .iter()
            .map(|e| {
                let mut obj = serde_json::json!({
                    "direction": e.direction,
                    "zat": e.amount,
                    "zec": format!("{:.8}", e.amount as f64 / 1e8),
                    "height": e.height,
                    "txid": e.txid,
                });
                if let Some(fee) = e.fee {
                    obj["fee_zat"] = fee.into();
                }
                if let Some(ref r) = e.recipient {
                    obj["recipient"] = r.clone().into();
                }
                if let Some(ref t) = e.tx_type {
                    obj["type"] = t.clone().into();
                }
                if let Some(spent) = e.spent {
                    obj["spent"] = spent.into();
                }
                if let Some(ref m) = e.memo {
                    obj["memo"] = m.clone().into();
                }
                if e.timestamp > 0 {
                    obj["timestamp"] = e.timestamp.into();
                }
                obj
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string(&json).unwrap_or_else(|_| "[]".into())
        );
        return Ok(());
    }

    if entries.is_empty() {
        println!("no transaction history");
        return Ok(());
    }

    println!(
        "{:<6} {:<10} {:>14} {:>8} info",
        "dir", "height", "ZEC", "txid"
    );
    for e in &entries {
        let txid_short = if e.txid.len() >= 8 {
            &e.txid[..8]
        } else {
            &e.txid
        };
        let info = match e.direction {
            "recv" => e.memo.as_deref().unwrap_or("").to_string(),
            "sent" => e.tx_type.as_deref().unwrap_or("").to_string(),
            _ => String::new(),
        };
        println!(
            "{:<6} {:<10} {:>14.8} {:>8} {}",
            e.direction,
            if e.height > 0 {
                e.height.to_string()
            } else {
                "pending".into()
            },
            e.amount as f64 / 1e8,
            txid_short,
            info,
        );
    }

    Ok(())
}

fn notes_json() -> String {
    let wallet = match wallet::Wallet::open(&wallet::Wallet::default_path()) {
        Ok(w) => w,
        Err(_) => return "[]".into(),
    };
    let notes = match wallet.all_received_notes() {
        Ok(n) => n,
        Err(_) => return "[]".into(),
    };
    let json: Vec<_> = notes
        .iter()
        .map(|n| {
            let spent = wallet.is_spent(&n.nullifier).unwrap_or(false);
            let mut obj = serde_json::json!({
                "zat": n.value,
                "zec": format!("{:.8}", n.value as f64 / 1e8),
                "height": n.block_height,
                "spent": spent,
            });
            if !n.txid.is_empty() {
                obj["txid"] = hex::encode(&n.txid).into();
            }
            if let Some(ref memo) = n.memo {
                obj["memo"] = serde_json::Value::String(memo.clone());
            }
            obj
        })
        .collect();
    serde_json::to_string(&json).unwrap_or_else(|_| "[]".into())
}

async fn cmd_board(
    cli: &Cli,
    seed: &key::WalletSeed,
    mainnet: bool,
    port: u16,
    interval: u64,
    dir: Option<&str>,
) -> Result<(), Error> {
    let state: Arc<Mutex<String>> = Arc::new(Mutex::new(notes_json()));

    // initial sync
    eprintln!("board: initial sync...");
    let _ = ops::sync::sync(
        seed,
        &cli.endpoint,
        &cli.verify_endpoints,
        mainnet,
        true,
        None,
        None,
    )
    .await;
    *state.lock().unwrap() = notes_json();
    if let Some(d) = dir {
        let _ = std::fs::write(
            format!("{}/memos.json", d),
            state.lock().unwrap().as_bytes(),
        );
    }
    eprintln!("board: serving on :{}", port);

    // sync loop
    let sync_state = Arc::clone(&state);
    let endpoint = cli.endpoint.clone();
    let verify_endpoints = cli.verify_endpoints.clone();
    let seed_bytes: [u8; 64] = *seed.as_bytes();
    let dir_owned = dir.map(String::from);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
            let seed = key::WalletSeed::from_bytes(seed_bytes);
            match ops::sync::sync(
                &seed,
                &endpoint,
                &verify_endpoints,
                mainnet,
                true,
                None,
                None,
            )
            .await
            {
                Ok(found) => {
                    let json = notes_json();
                    if let Some(ref d) = dir_owned {
                        let _ = std::fs::write(format!("{}/memos.json", d), json.as_bytes());
                    }
                    *sync_state.lock().unwrap() = json;
                    eprintln!("board: synced, {} new notes", found);
                }
                Err(e) => eprintln!("board: sync error: {}", e),
            }
        }
    });

    // http server
    let listener = TcpListener::bind(format!("0.0.0.0:{}", port))
        .await
        .map_err(|e| Error::Other(format!("bind :{}: {}", port, e)))?;

    loop {
        let (mut stream, _) = listener
            .accept()
            .await
            .map_err(|e| Error::Other(format!("accept: {}", e)))?;
        let json = state.lock().unwrap().clone();
        let response = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: application/json\r\n\
             Access-Control-Allow-Origin: *\r\n\
             Cache-Control: no-cache\r\n\
             Content-Length: {}\r\n\
             \r\n\
             {}",
            json.len(),
            json,
        );
        let _ = stream.write_all(response.as_bytes()).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn cmd_license_server(
    cli: &Cli,
    seed: &key::WalletSeed,
    mainnet: bool,
    port: u16,
    interval: u64,
    dir: Option<&str>,
    signing_key_hex: Option<&str>,
    config: &ops::license::LicenseConfig,
) -> Result<(), Error> {
    // resolve signing key: CLI flag > env var
    let key_hex = match signing_key_hex {
        Some(k) => k.to_string(),
        None => std::env::var("ZCLI_SIGNING_KEY").map_err(|_| {
            Error::Other("signing key required: pass --signing-key or set ZCLI_SIGNING_KEY".into())
        })?,
    };
    let signing_key = ops::license::parse_signing_key(&key_hex)?;
    let vk = signing_key.verification_key();
    eprintln!(
        "license-server: verifier key = {}",
        hex::encode(vk.as_ref())
    );

    // open license database
    let license_dir = dir.map(String::from).unwrap_or_else(|| {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_else(|_| ".".into());
        format!("{}/.zcli/license", home)
    });
    let license_db = ops::license::open_license_db(&license_dir)?;
    eprintln!("license-server: db at {}/license-db", license_dir);

    // initial sync + process
    eprintln!("license-server: initial sync...");
    let _ = ops::sync::sync(
        seed,
        &cli.endpoint,
        &cli.verify_endpoints,
        mainnet,
        true,
        None,
        None,
    )
    .await;
    match ops::license::process_payments(&license_db, &signing_key, config) {
        Ok(n) => eprintln!("license-server: processed {} payments on startup", n),
        Err(e) => eprintln!("license-server: process error: {}", e),
    }
    eprintln!(
        "license-server: instant credit < {} zat, {} confs for larger",
        config.instant_threshold_zat, config.required_confs
    );

    eprintln!("license-server: serving on :{}", port);

    // background sync + process loop
    let sync_db = license_db.clone();
    let endpoint = cli.endpoint.clone();
    let verify_endpoints = cli.verify_endpoints.clone();
    let seed_bytes: [u8; 64] = *seed.as_bytes();
    let sync_key_hex = key_hex.clone();
    let sync_config = config.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
            let seed = key::WalletSeed::from_bytes(seed_bytes);
            match ops::sync::sync(
                &seed,
                &endpoint,
                &verify_endpoints,
                mainnet,
                true,
                None,
                None,
            )
            .await
            {
                Ok(found) => {
                    eprintln!("license-server: synced, {} new notes", found);
                    if let Ok(sk) = ops::license::parse_signing_key(&sync_key_hex) {
                        match ops::license::process_payments(&sync_db, &sk, &sync_config) {
                            Ok(n) if n > 0 => {
                                eprintln!("license-server: processed {} new payments", n)
                            }
                            Ok(_) => {}
                            Err(e) => eprintln!("license-server: process error: {}", e),
                        }
                    }
                }
                Err(e) => eprintln!("license-server: sync error: {}", e),
            }
        }
    });

    // HTTP server
    let state = Arc::new(ops::license::LicenseState {
        db: license_db,
        config: config.clone(),
    });
    let listener = TcpListener::bind(format!("0.0.0.0:{}", port))
        .await
        .map_err(|e| Error::Other(format!("bind :{}: {}", port, e)))?;

    loop {
        let (mut stream, _) = listener
            .accept()
            .await
            .map_err(|e| Error::Other(format!("accept: {}", e)))?;

        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let n = match tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await {
                Ok(n) if n > 0 => n,
                _ => return,
            };

            // parse HTTP request line: "GET /path HTTP/1.1\r\n..."
            let request = String::from_utf8_lossy(&buf[..n]);
            let path = request.split_whitespace().nth(1).unwrap_or("/");

            let (status, body) = state.handle_request(path);
            let status_text = match status {
                200 => "OK",
                400 => "Bad Request",
                404 => "Not Found",
                _ => "Internal Server Error",
            };

            let response = format!(
                "HTTP/1.1 {} {}\r\n\
                 Content-Type: application/json\r\n\
                 Access-Control-Allow-Origin: *\r\n\
                 Cache-Control: no-cache\r\n\
                 Content-Length: {}\r\n\
                 \r\n\
                 {}",
                status,
                status_text,
                body.len(),
                body,
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });
    }
}

async fn cmd_merchant(cli: &Cli, mainnet: bool, action: &MerchantAction) -> Result<(), Error> {
    match action {
        MerchantAction::Create {
            amount,
            memo,
            deposit,
        } => {
            let amount_zat = ops::merchant::parse_amount(amount)?;
            // Watch-only (-w): addresses come from the imported FVK; the
            // spending key never has to be on the merchant host.
            let req = if cli.watch {
                let fvk = load_fvk(cli, mainnet)?;
                ops::merchant::create_request_fvk(
                    &fvk,
                    amount_zat,
                    memo.as_deref(),
                    *deposit,
                    mainnet,
                )?
            } else {
                let seed = load_seed(cli)?;
                ops::merchant::create_request(
                    &seed,
                    amount_zat,
                    memo.as_deref(),
                    *deposit,
                    mainnet,
                )?
            };

            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "id": req.id,
                        "address": req.address,
                        "amount_zat": req.amount_zat,
                        "amount_zec": format!("{:.8}", req.amount_zat as f64 / 1e8),
                        "label": req.label,
                        "deposit": req.deposit,
                        "status": req.status,
                    })
                );
            } else {
                // QR code
                use qrcode::QrCode;
                if let Ok(code) = QrCode::new(req.address.as_bytes()) {
                    let width = code.width();
                    let modules = code.into_colors();
                    let dark = |r: usize, c: usize| -> bool {
                        if r < width && c < width {
                            modules[r * width + c] == qrcode::Color::Dark
                        } else {
                            false
                        }
                    };
                    let quiet = 1;
                    let total = width + quiet * 2;
                    for row in (0..total).step_by(2) {
                        for col in 0..total {
                            let r0 = row.wrapping_sub(quiet);
                            let c0 = col.wrapping_sub(quiet);
                            let r1 = r0.wrapping_add(1);
                            let top = dark(r0, c0);
                            let bot = dark(r1, c0);
                            match (top, bot) {
                                (true, true) => print!("\u{2588}"),
                                (true, false) => print!("\u{2580}"),
                                (false, true) => print!("\u{2584}"),
                                (false, false) => print!(" "),
                            }
                        }
                        println!();
                    }
                    println!();
                }

                println!("request: #{}", req.id);
                println!("address: {}", req.address);
                if req.amount_zat > 0 {
                    println!("amount:  {:.8} ZEC", req.amount_zat as f64 / 1e8);
                } else {
                    println!("amount:  any");
                }
                if req.deposit {
                    println!("mode:    deposit (permanent, accumulates)");
                }
                if let Some(ref label) = req.label {
                    println!("label:   {}", label);
                }
            }
            Ok(())
        }

        MerchantAction::List { status } => {
            let wallet = wallet::Wallet::open(&wallet::Wallet::default_path())?;
            let reqs = wallet.list_payment_requests(status.as_deref())?;

            if cli.json {
                let json: Vec<_> = reqs
                    .iter()
                    .map(|r| {
                        serde_json::json!({
                            "id": r.id,
                            "address": r.address,
                            "amount_zat": r.amount_zat,
                            "amount_zec": format!("{:.8}", r.amount_zat as f64 / 1e8),
                            "label": r.label,
                            "status": r.status,
                            "received_zat": r.received_zat,
                            "forward_txid": r.forward_txid,
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string(&json).unwrap_or_else(|_| "[]".into())
                );
            } else {
                if reqs.is_empty() {
                    println!("no payment requests");
                    return Ok(());
                }
                println!(
                    "{:<4} {:>14} {:<12} {:<24} label",
                    "id", "ZEC", "status", "address"
                );
                for r in &reqs {
                    let addr_short = if r.address.len() > 20 {
                        &r.address[..20]
                    } else {
                        &r.address
                    };
                    let amt = if r.amount_zat > 0 {
                        format!("{:.8}", r.amount_zat as f64 / 1e8)
                    } else {
                        "any".into()
                    };
                    println!(
                        "{:<4} {:>14} {:<12} {:<24} {}",
                        r.id,
                        amt,
                        r.status,
                        format!("{}...", addr_short),
                        r.label.as_deref().unwrap_or(""),
                    );
                }
            }
            Ok(())
        }

        MerchantAction::Check {
            forward,
            confirmations,
            webhook_url,
            webhook_secret,
        } => {
            let seed = load_seed(cli)?;

            // sync first
            if !cli.json {
                eprintln!("syncing...");
            }
            let _ = ops::sync::sync(
                &seed,
                &cli.endpoint,
                &cli.verify_endpoints,
                mainnet,
                cli.json,
                None,
                None,
            )
            .await;

            // match payments (with confirmation depth)
            let tip = wallet::Wallet::open(&wallet::Wallet::default_path())?.sync_height()?;
            let matched = ops::merchant::match_payments(tip, *confirmations)?;
            if !cli.json && matched > 0 {
                eprintln!("{} payment(s) matched", matched);
            }

            // process withdrawals
            let (w_ok, w_fail, w_insuf) =
                ops::merchant::process_withdrawals(&seed, &cli.endpoint, mainnet, cli.json)
                    .await
                    .unwrap_or((0, 0, 0));

            // forward if address available
            let fwd_addr = ops::merchant::resolve_forward_address(forward.as_deref())?;
            let (forwarded, fwd_failed) = if let Some(ref addr) = fwd_addr {
                ops::merchant::forward_payments(&seed, addr, &cli.endpoint, mainnet, cli.json)
                    .await?
            } else {
                (0, 0)
            };

            // webhook: POST full state
            if let (Some(url), Some(secret)) = (webhook_url.as_deref(), webhook_secret.as_deref()) {
                let body = ops::merchant::requests_json();
                if let Err(e) = ops::merchant::post_webhook(url, secret, &body).await {
                    eprintln!("webhook failed: {}", e);
                }
            }

            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "matched": matched,
                        "forwarded": forwarded,
                        "forward_failed": fwd_failed,
                        "forward_address": fwd_addr,
                        "withdrawals_completed": w_ok,
                        "withdrawals_failed": w_fail,
                        "withdrawals_insufficient": w_insuf,
                    })
                );
            } else {
                println!(
                    "matched: {}, forwarded: {}, failed: {}, withdrawals: {}/{}/{}",
                    matched, forwarded, fwd_failed, w_ok, w_fail, w_insuf
                );
            }
            Ok(())
        }

        MerchantAction::Watch {
            forward,
            confirmations,
            interval,
            dir,
            webhook_url,
            webhook_secret,
            quic,
            peer_key,
        } => {
            // Watch-only (-w): sync and match with the FVK; withdrawals and
            // forwarding need the spending key and are skipped.
            let seed = if cli.watch {
                None
            } else {
                Some(load_seed(cli)?)
            };
            let fvk = if cli.watch {
                Some(load_fvk(cli, mainnet)?)
            } else {
                None
            };
            if cli.watch && forward.is_some() {
                eprintln!("watch-only: --forward ignored (needs the spending key)");
            }
            let interval = *interval;
            let confirmations = *confirmations;

            // QUIC link to exchange API
            let mut quic_link = if let Some(ref addr) = quic {
                let seed = seed
                    .as_ref()
                    .ok_or_else(|| Error::Other("--quic needs the spending key (not -w)".into()))?;
                let peer_hex = peer_key
                    .as_deref()
                    .ok_or_else(|| Error::Other("--peer-key required when using --quic".into()))?;
                let peer_pk = quic::parse_peer_key(peer_hex)?;
                let (seed32, pub32) = key::load_ssh_ed25519_keypair(&cli.identity_path())?;
                let (cert, qkey) = quic::generate_cert(&seed32, &pub32)?;
                let config = quic::client_config(cert, qkey, &peer_pk)?;
                let link = quic::QuicLink::connect(addr, config).await?;

                // spawn CE stream handler
                let conn = link.connection().clone();
                let seed_copy = key::WalletSeed::from_bytes(*seed.as_bytes());
                tokio::spawn(async move {
                    quic::QuicLink::handle_incoming(conn, seed_copy, mainnet).await;
                });

                if !cli.json {
                    eprintln!("quic: connected to {}", addr);
                }
                Some(link)
            } else {
                None
            };

            loop {
                // sync
                if !cli.json {
                    eprintln!("syncing...");
                }
                match (&seed, &fvk) {
                    (Some(seed), _) => {
                        let _ = ops::sync::sync(
                            seed,
                            &cli.endpoint,
                            &cli.verify_endpoints,
                            mainnet,
                            cli.json,
                            None,
                            None,
                        )
                        .await;
                    }
                    (None, Some(fvk)) => {
                        let _ = ops::sync::sync_with_fvk(
                            fvk,
                            &cli.endpoint,
                            &cli.verify_endpoints,
                            mainnet,
                            cli.json,
                            None,
                            None,
                        )
                        .await;
                    }
                    (None, None) => unreachable!("watch mode loads the FVK"),
                }

                // match (with confirmation depth)
                let tip = wallet::Wallet::open(&wallet::Wallet::default_path())?.sync_height()?;
                let matched = ops::merchant::match_payments(tip, confirmations)?;

                // withdraw / forward: spending key only
                let (w_ok, w_fail, w_insuf) = match &seed {
                    Some(seed) => {
                        ops::merchant::process_withdrawals(seed, &cli.endpoint, mainnet, cli.json)
                            .await
                            .unwrap_or((0, 0, 0))
                    }
                    None => (0, 0, 0),
                };
                let fwd_addr = match &seed {
                    Some(_) => ops::merchant::resolve_forward_address(forward.as_deref())?,
                    None => None,
                };
                let (forwarded, fwd_failed) = match (&seed, &fwd_addr) {
                    (Some(seed), Some(addr)) => ops::merchant::forward_payments(
                        seed,
                        addr,
                        &cli.endpoint,
                        mainnet,
                        cli.json,
                    )
                    .await
                    .unwrap_or((0, 0)),
                    _ => (0, 0),
                };

                let state_json = ops::merchant::requests_json();

                // local: atomic file push (same-machine)
                if let Some(ref d) = dir {
                    if let Err(e) = ops::merchant::atomic_write(
                        &format!("{}/requests.json", d),
                        state_json.as_bytes(),
                    ) {
                        eprintln!("warning: failed to write requests.json: {}", e);
                    }
                }

                // remote: outbound webhook (HMAC-SHA256 signed)
                if let (Some(url), Some(secret)) =
                    (webhook_url.as_deref(), webhook_secret.as_deref())
                {
                    if let Err(e) = ops::merchant::post_webhook(url, secret, &state_json).await {
                        eprintln!("webhook failed: {}", e);
                    }
                }

                // QUIC: push state to exchange API
                if let Some(ref mut link) = quic_link {
                    if let Err(e) = link.push_state(&state_json).await {
                        eprintln!("quic push failed: {}", e);
                    }
                }

                if !cli.json {
                    eprintln!(
                        "matched: {}, fwd: {}/{}, withdraw: {}/{}/{} — sleeping {}s",
                        matched, forwarded, fwd_failed, w_ok, w_fail, w_insuf, interval
                    );
                }

                tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
            }
        }

        MerchantAction::Withdraw {
            amount,
            address,
            memo,
        } => {
            // validate address format
            if !(address.starts_with("t1")
                || address.starts_with("tm")
                || address.starts_with("u1")
                || address.starts_with("utest1"))
            {
                return Err(Error::Address(format!(
                    "unrecognized address format: {}",
                    address
                )));
            }

            let amount_zat = ops::merchant::parse_amount(amount)?;
            let min_amount = 10_000; // MARGINAL_FEE * 2
            if amount_zat <= min_amount {
                return Err(Error::Transaction(format!(
                    "withdrawal amount must be > {} zat (got {})",
                    min_amount, amount_zat
                )));
            }

            let w = wallet::Wallet::open(&wallet::Wallet::default_path())?;
            let id = w.next_withdrawal_id()?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);

            let wr = wallet::WithdrawalRequest {
                id,
                address: address.clone(),
                amount_zat,
                label: memo.clone(),
                created_at: now,
                status: "pending".into(),
                txid: None,
                fee_zat: None,
                error: None,
            };
            w.insert_withdrawal_request(&wr)?;

            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "id": wr.id,
                        "amount_zat": wr.amount_zat,
                        "amount_zec": format!("{:.8}", wr.amount_zat as f64 / 1e8),
                        "address": wr.address,
                        "label": wr.label,
                        "status": wr.status,
                    })
                );
            } else {
                println!(
                    "withdrawal #{} queued: {:.8} ZEC → {}",
                    wr.id,
                    wr.amount_zat as f64 / 1e8,
                    address
                );
                if let Some(ref label) = wr.label {
                    println!("label: {}", label);
                }
            }
            Ok(())
        }

        MerchantAction::WithdrawList { status } => {
            let w = wallet::Wallet::open(&wallet::Wallet::default_path())?;
            let reqs = w.list_withdrawal_requests(status.as_deref())?;

            if cli.json {
                let json: Vec<_> = reqs
                    .iter()
                    .map(|r| {
                        serde_json::json!({
                            "id": r.id,
                            "amount_zat": r.amount_zat,
                            "amount_zec": format!("{:.8}", r.amount_zat as f64 / 1e8),
                            "address": r.address,
                            "label": r.label,
                            "status": r.status,
                            "txid": r.txid,
                            "fee_zat": r.fee_zat,
                            "error": r.error,
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string(&json).unwrap_or_else(|_| "[]".into())
                );
            } else {
                if reqs.is_empty() {
                    println!("no withdrawal requests");
                    return Ok(());
                }
                println!(
                    "{:<4} {:>14} {:<12} {:>10} label",
                    "id", "ZEC", "status", "txid"
                );
                for r in &reqs {
                    let txid_short = r
                        .txid
                        .as_deref()
                        .map(|t| if t.len() > 8 { &t[..8] } else { t })
                        .unwrap_or("");
                    println!(
                        "{:<4} {:>14.8} {:<12} {:>10} {}",
                        r.id,
                        r.amount_zat as f64 / 1e8,
                        r.status,
                        txid_short,
                        r.label.as_deref().unwrap_or(""),
                    );
                }
            }
            Ok(())
        }

        MerchantAction::SetForward { address } => {
            let wallet = wallet::Wallet::open(&wallet::Wallet::default_path())?;
            if let Some(addr) = address {
                // validate address format before storing
                if !(addr.starts_with("t1")
                    || addr.starts_with("tm")
                    || addr.starts_with("u1")
                    || addr.starts_with("utest1"))
                {
                    return Err(Error::Address(format!(
                        "unrecognized address format: {}",
                        addr
                    )));
                }
                wallet.set_forward_address(addr)?;
                if cli.json {
                    println!("{}", serde_json::json!({ "forward_address": addr }));
                } else {
                    println!("forward address set: {}", addr);
                }
            } else {
                let current = wallet.get_forward_address()?;
                if cli.json {
                    println!("{}", serde_json::json!({ "forward_address": current }));
                } else {
                    match current {
                        Some(addr) => println!("forward address: {}", addr),
                        None => println!("no forward address set"),
                    }
                }
            }
            Ok(())
        }
    }
}

fn cmd_scan(cli: &Cli, device: &str, timeout: u64) -> Result<(), Error> {
    #[cfg(not(target_os = "linux"))]
    {
        return Err(Error::Other("webcam scanning requires linux".into()));
    }

    #[cfg(target_os = "linux")]
    {
        if !cli.json {
            eprintln!("scanning QR from {}... ({}s timeout)", device, timeout);
        }
        let data = cam::scan_qr(device, timeout)?;

        // try to interpret the data
        let hex_str = hex::encode(&data);

        if cli.json {
            // try utf-8 interpretation
            let text = String::from_utf8_lossy(&data);
            println!(
                "{}",
                serde_json::json!({
                    "hex": hex_str,
                    "bytes": data.len(),
                    "text": text,
                })
            );
        } else {
            eprintln!("decoded {} bytes", data.len());

            // detect zigner protocol types
            if data.len() >= 3 && data[0] == 0x53 && data[1] == 0x04 {
                match data[2] {
                    0x01 => eprintln!("type: zigner FVK export"),
                    0x02 => eprintln!("type: zigner sign request"),
                    0x03 => eprintln!("type: zigner signature response"),
                    _ => eprintln!("type: zigner unknown (0x{:02x})", data[2]),
                }
            }

            // show hex
            println!("{}", hex_str);

            // also try to show as text if it looks like UTF-8
            if let Ok(text) = std::str::from_utf8(&data) {
                if text.chars().all(|c| !c.is_control() || c == '\n') {
                    eprintln!("text: {}", text);
                }
            }
        }
        Ok(())
    }
}

/// load FVK from the watch wallet (~/.zcli/watch)
fn load_fvk(_cli: &Cli, _mainnet: bool) -> Result<orchard::keys::FullViewingKey, Error> {
    let watch = wallet::Wallet::open(&wallet::Wallet::watch_path())?;
    let fvk_bytes = watch
        .get_fvk_bytes()?
        .ok_or_else(|| Error::Other("no FVK imported — run `zcli import-fvk` first".into()))?;
    address::fvk_from_bytes(&fvk_bytes)
}

fn cmd_import_fvk(cli: &Cli, mainnet: bool, hex_input: Option<&str>) -> Result<(), Error> {
    let data = if let Some(hex_str) = hex_input {
        hex::decode(hex_str.trim()).map_err(|e| Error::Other(format!("invalid hex: {}", e)))?
    } else {
        // try webcam scan or manual input
        #[cfg(target_os = "linux")]
        {
            let cam_device = std::env::var("ZCLI_CAM").unwrap_or_else(|_| "/dev/video0".into());
            if cam_device != "none" && std::path::Path::new(&cam_device).exists() {
                eprintln!("show zigner FVK export QR to camera ({})...", cam_device);
                match cam::scan_qr(&cam_device, 60) {
                    Ok(d) => {
                        eprintln!("QR decoded ({} bytes)", d.len());
                        d
                    }
                    Err(e) => {
                        eprintln!("camera scan failed: {}", e);
                        eprintln!("enter FVK export hex:");
                        read_hex_line()?
                    }
                }
            } else {
                eprintln!("enter FVK export hex:");
                read_hex_line()?
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            eprintln!("enter FVK export hex:");
            read_hex_line()?
        }
    };

    let (fvk_bytes, is_mainnet, account, label) = ops::airgap::parse_fvk_export(&data)?;

    // validate the FVK parses correctly
    let fvk = address::fvk_from_bytes(&fvk_bytes)?;
    let uaddr = address::orchard_address_from_fvk(&fvk, is_mainnet)?;

    if is_mainnet != mainnet {
        eprintln!(
            "warning: FVK is for {} but cli is set to {}",
            if is_mainnet { "mainnet" } else { "testnet" },
            if mainnet { "mainnet" } else { "testnet" },
        );
    }

    // store in watch wallet (separate from SSH key wallet)
    let watch = wallet::Wallet::open(&wallet::Wallet::watch_path())?;
    watch.store_fvk(&fvk_bytes)?;

    if cli.json {
        println!(
            "{}",
            serde_json::json!({
                "mode": "watch-only",
                "account": account,
                "label": label,
                "mainnet": is_mainnet,
                "address": uaddr,
                "fvk_hex": hex::encode(fvk_bytes),
            })
        );
    } else {
        eprintln!("imported FVK (watch-only wallet)");
        if !label.is_empty() {
            eprintln!("label:   {}", label);
        }
        eprintln!("account: {}", account);
        eprintln!(
            "network: {}",
            if is_mainnet { "mainnet" } else { "testnet" }
        );
        println!("{}", uaddr);
    }

    Ok(())
}

fn read_hex_line() -> Result<Vec<u8>, Error> {
    use std::io::{self, BufRead};
    let stdin = io::stdin();
    let line = stdin
        .lock()
        .lines()
        .next()
        .ok_or_else(|| Error::Other("no input".into()))?
        .map_err(|e| Error::Other(format!("read stdin: {}", e)))?;
    hex::decode(line.trim()).map_err(|e| Error::Other(format!("invalid hex: {}", e)))
}

/// derive FVK from seed and store in watch wallet if not already cached
fn ensure_fvk_cached(seed: &key::WalletSeed, mainnet: bool) {
    let coin_type = if mainnet { 133 } else { 1 };
    let sk = match orchard::keys::SpendingKey::from_zip32_seed(
        seed.as_bytes(),
        coin_type,
        zip32::AccountId::ZERO,
    ) {
        Ok(sk) => sk,
        Err(_) => return,
    };
    let fvk = orchard::keys::FullViewingKey::from(&sk);
    let fvk_bytes = fvk.to_bytes();
    let watch = match wallet::Wallet::open(&wallet::Wallet::watch_path()) {
        Ok(w) => w,
        Err(_) => return,
    };
    // only write if not already stored
    if watch.get_fvk_bytes().ok().flatten().is_none() && watch.store_fvk(&fvk_bytes).is_ok() {
        watch.flush();
        eprintln!("cached FVK in watch wallet for future non-interactive syncs");
    }
}

fn cmd_init_create(cli: &Cli, words: usize) -> Result<(), Error> {
    let age_path = cli::Cli::expand_tilde("~/.config/zcli/mnemonic.age");
    if std::path::Path::new(&age_path).exists() {
        return Err(Error::Other(format!(
            "mnemonic already exists at {}. Delete it first to create a new wallet.",
            age_path
        )));
    }

    // Generate mnemonic
    let word_count = if words == 12 { 12 } else { 24 };
    let mnemonic = if word_count == 12 {
        bip39::Mnemonic::generate(12).expect("valid").to_string()
    } else {
        key::generate_mnemonic()
    };

    if cli.json {
        println!("{}", serde_json::json!({ "mnemonic": mnemonic }));
    } else {
        eprintln!("\n  ╔══════════════════════════════════════════════════════════╗");
        eprintln!("  ║  WRITE DOWN THESE WORDS. THEY ARE YOUR WALLET.          ║");
        eprintln!("  ║  Anyone with these words can spend your funds.           ║");
        eprintln!("  ╚══════════════════════════════════════════════════════════╝\n");
        for (i, word) in mnemonic.split_whitespace().enumerate() {
            eprint!("  {:>2}. {:<12}", i + 1, word);
            if (i + 1) % 4 == 0 {
                eprintln!();
            }
        }
        eprintln!();
    }

    // Encrypt with age using the SSH key
    let identity_path = cli.identity_path();
    let config_dir = cli::Cli::expand_tilde("~/.config/zcli");
    std::fs::create_dir_all(&config_dir)
        .map_err(|e| Error::Other(format!("create config dir: {}", e)))?;

    // Get the public key from the SSH key for age encryption
    let pubkey_output = std::process::Command::new("ssh-keygen")
        .args(["-y", "-f", &identity_path])
        .output()
        .map_err(|e| Error::Other(format!("ssh-keygen: {}", e)))?;
    if !pubkey_output.status.success() {
        return Err(Error::Other(
            "failed to extract public key from SSH key".into(),
        ));
    }
    let pubkey = String::from_utf8_lossy(&pubkey_output.stdout)
        .trim()
        .to_string();

    // Encrypt with age
    let mut child = std::process::Command::new("age")
        .args(["-r", &pubkey, "-o", &age_path])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| Error::Other(format!("age not found: {}", e)))?;

    use std::io::Write;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(mnemonic.as_bytes())
        .map_err(|e| Error::Other(format!("write to age: {}", e)))?;

    let status = child
        .wait()
        .map_err(|e| Error::Other(format!("age wait: {}", e)))?;
    if !status.success() {
        return Err(Error::Other("age encryption failed".into()));
    }

    if !cli.json {
        eprintln!("mnemonic encrypted and saved to {}", age_path);
        eprintln!("decryptable with: age -d -i {} {}", identity_path, age_path);
    }

    Ok(())
}

/// print a mnemonic with the standard backup warning, 4 words per row
fn print_mnemonic_words(mnemonic: &str) {
    eprintln!("\n  ╔══════════════════════════════════════════════════════════╗");
    eprintln!("  ║  WRITE DOWN THESE WORDS. THEY ARE YOUR WALLET.          ║");
    eprintln!("  ║  Anyone with these words can spend your funds.           ║");
    eprintln!("  ╚══════════════════════════════════════════════════════════╝\n");
    for (i, word) in mnemonic.split_whitespace().enumerate() {
        eprint!("  {:>2}. {:<12}", i + 1, word);
        if (i + 1) % 4 == 0 {
            eprintln!();
        }
    }
    eprintln!();
}

/// show the recovery phrase backing the active wallet
fn cmd_init_phrase(cli: &Cli) -> Result<(), Error> {
    use cli::MnemonicSource;
    let phrase = match cli.mnemonic_source() {
        Some(MnemonicSource::Plaintext(ref p)) => p.clone(),
        Some(MnemonicSource::AgeFile(ref path)) => {
            key::decrypt_age_file(path, &cli.identity_path())?
        }
        None => match key::resolve_ssh_derivation(
            &wallet::Wallet::derivation_marker_path(),
            &wallet::Wallet::spending_path(),
        )? {
            key::SshDerivation::Legacy => {
                return Err(Error::Key(
                    "this wallet uses the legacy ssh derivation, which has no recovery \
                     phrase.\nrun `zcli init migrate` to move funds to the mnemonic-backed \
                     wallet first."
                        .into(),
                ));
            }
            key::SshDerivation::MnemonicV1 => key::derive_ssh_mnemonic(&cli.identity_path())?,
        },
    };

    if cli.json {
        println!("{}", serde_json::json!({ "mnemonic": phrase }));
    } else {
        print_mnemonic_words(&phrase);
        eprintln!("  this phrase fully recovers the wallet — no ssh key needed.");
    }
    Ok(())
}

/// migrate a legacy ssh-key wallet to the mnemonic-backed derivation:
/// sweep spendable funds to the new wallet's address, back up the old
/// wallet db, and flip the derivation marker.
async fn cmd_init_migrate(cli: &Cli, mainnet: bool, dry_run: bool) -> Result<(), Error> {
    if cli.mnemonic_source().is_some() {
        return Err(Error::Other(
            "this wallet already uses a mnemonic — nothing to migrate".into(),
        ));
    }

    let marker = wallet::Wallet::derivation_marker_path();
    let db_path = wallet::Wallet::spending_path();
    if key::resolve_ssh_derivation(&marker, &db_path)? == key::SshDerivation::MnemonicV1 {
        eprintln!("already on the mnemonic-backed derivation — nothing to migrate");
        return Ok(());
    }

    let identity = cli.identity_path();
    let legacy_seed = key::load_ssh_seed(&identity)?;
    let phrase = key::derive_ssh_mnemonic(&identity)?;
    let new_seed = key::load_mnemonic_seed(&phrase)?;
    let new_addr = address::orchard_address(&new_seed, mainnet)?;

    // Past NU6.3 the sweep is an IRONWOOD spend: orchard outputs are
    // consensus-disabled, so orchard value cannot be paid to the new wallet
    // directly. It has to cross the turnstile first (`zcli tx migrate`, which
    // lands it in THIS wallet's own ironwood address), and only then can it be
    // swept here.
    let (orchard_zat, ironwood_zat, n_notes, birthday) = {
        let w = wallet::Wallet::open(&db_path)?;
        let (_, notes) = w.shielded_balance()?;
        let orchard_zat: u64 = notes
            .iter()
            .filter(|n| n.pool == wallet::Pool::Orchard)
            .map(|n| n.value)
            .sum();
        let ironwood_zat: u64 = notes
            .iter()
            .filter(|n| n.pool == wallet::Pool::Ironwood)
            .map(|n| n.value)
            .sum();
        let n = notes
            .iter()
            .filter(|n| n.pool == wallet::Pool::Ironwood)
            .count();
        let birthday = w.sync_height().unwrap_or(0);
        (orchard_zat, ironwood_zat, n, birthday)
    }; // wallet handle dropped before the db dir is renamed

    // Refuse rather than strand it: switching the derivation marker with
    // orchard value still on the legacy key would leave that value behind.
    if orchard_zat > 0 {
        return Err(Error::Other(format!(
            "{:.8} ZEC is still in orchard notes on the legacy derivation, and \
             orchard value cannot be swept directly past NU6.3. run `zcli tx \
             migrate` first to move it into this wallet's ironwood pool, wait for \
             it to confirm and `zcli init sync`, then re-run this migration.",
            orchard_zat as f64 / 1e8
        )));
    }

    if ironwood_zat == 0 {
        eprintln!("no spendable funds on the legacy derivation — switching without a sweep");
        if dry_run {
            eprintln!("dry run — nothing changed");
            return Ok(());
        }
        finalize_migration(&db_path, &marker, birthday)?;
        print_mnemonic_words(&phrase);
        eprintln!("  migration complete. run `zcli init sync` to use the new wallet.");
        return Ok(());
    }

    // whole balance, one shielded output, no change
    let fee = ops::send::compute_fee(n_notes, 1, 0, false);
    if ironwood_zat <= fee {
        return Err(Error::Other(format!(
            "balance {:.8} ZEC does not cover the sweep fee {:.8} ZEC",
            ironwood_zat as f64 / 1e8,
            fee as f64 / 1e8
        )));
    }
    let sweep_zat = ironwood_zat - fee;

    eprintln!(
        "sweeping {:.8} ZEC ({} ironwood notes, fee {:.8} ZEC) to the mnemonic-backed wallet\n  {}",
        sweep_zat as f64 / 1e8,
        n_notes,
        fee as f64 / 1e8,
        new_addr
    );
    if dry_run {
        eprintln!("dry run — nothing broadcast");
        return Ok(());
    }

    // Pinning the fee makes `send_ironwood` select against exactly
    // sweep + fee == the whole ironwood balance, so every note is spent.
    ops::send_ironwood::send_ironwood(
        &legacy_seed,
        sweep_zat,
        &new_addr,
        None,
        &cli.endpoint,
        Some(fee),
        false,
        mainnet,
        cli.json,
    )
    .await?;

    finalize_migration(&db_path, &marker, birthday)?;
    print_mnemonic_words(&phrase);
    eprintln!("  sweep broadcast. once it confirms, run `zcli init sync` — the funds");
    eprintln!("  will appear in the mnemonic-backed wallet.");
    Ok(())
}

/// back up the legacy wallet db, flip the derivation marker, and seed the
/// fresh wallet's birthday so sync doesn't rescan from orchard activation
fn finalize_migration(db_path: &str, marker: &str, birthday: u32) -> Result<(), Error> {
    if std::path::Path::new(db_path).exists() {
        let bak = format!("{}.legacy.bak", db_path);
        if std::path::Path::new(&bak).exists() {
            return Err(Error::Other(format!(
                "backup {} already exists — move it aside and re-run",
                bak
            )));
        }
        std::fs::rename(db_path, &bak)
            .map_err(|e| Error::Other(format!("cannot back up wallet db: {}", e)))?;
        eprintln!("legacy wallet db backed up to {}", bak);
    }
    key::write_ssh_derivation(marker, key::SshDerivation::MnemonicV1)?;
    if birthday > 0 {
        let w = wallet::Wallet::open(db_path)?;
        w.set_sync_height(birthday.saturating_sub(2))?;
    }
    Ok(())
}

fn load_seed(cli: &Cli) -> Result<key::WalletSeed, Error> {
    use cli::MnemonicSource;
    match cli.mnemonic_source() {
        Some(MnemonicSource::Plaintext(ref phrase)) => key::load_mnemonic_seed(phrase),
        Some(MnemonicSource::AgeFile(ref path)) => {
            let phrase = key::decrypt_age_file(path, &cli.identity_path())?;
            key::load_mnemonic_seed(&phrase)
        }
        None => match key::resolve_ssh_derivation(
            &wallet::Wallet::derivation_marker_path(),
            &wallet::Wallet::spending_path(),
        )? {
            key::SshDerivation::Legacy => key::load_ssh_seed(&cli.identity_path()),
            key::SshDerivation::MnemonicV1 => key::load_ssh_mnemonic_seed(&cli.identity_path()),
        },
    }
}

fn parse_ephemeral_seed(hex_str: &str) -> Result<[u8; 32], Error> {
    let bytes =
        hex::decode(hex_str).map_err(|e| Error::Other(format!("bad ephemeral seed hex: {}", e)))?;
    bytes
        .try_into()
        .map_err(|_| Error::Other("ephemeral seed must be 32 bytes".into()))
}

fn parse_32_bytes(hex_str: &str, name: &str) -> Result<[u8; 32], Error> {
    let bytes =
        hex::decode(hex_str).map_err(|e| Error::Other(format!("bad {} hex: {}", name, e)))?;
    bytes
        .try_into()
        .map_err(|_| Error::Other(format!("{} must be 32 bytes", name)))
}

#[allow(clippy::too_many_arguments)]
async fn cmd_export_notes(
    cli: &Cli,
    mainnet: bool,
    interval_ms: u64,
    fragment_size: usize,
    signing_key: Option<&str>,
    transport: &str,
    zt_frame_size: usize,
    zt_redundancy: u8,
) -> Result<(), Error> {
    let wallet_obj = wallet::Wallet::open(&wallet::Wallet::default_path())?;
    let (_all_balance, all_notes) = wallet_obj.shielded_balance()?;

    // The export carries ONE anchor, and orchard/ironwood commitments live in
    // separate trees with separate roots — a mixed export would attach ironwood
    // paths to an orchard anchor. Export the orchard set and say so.
    let ironwood_count = all_notes
        .iter()
        .filter(|n| n.pool == wallet::Pool::Ironwood)
        .count();
    let notes: Vec<_> = all_notes
        .into_iter()
        .filter(|n| n.pool == wallet::Pool::Orchard)
        .collect();
    let balance: u64 = notes.iter().map(|n| n.value).sum();
    if ironwood_count > 0 && !cli.json {
        eprintln!(
            "skipping {} ironwood note(s): the export format carries a single \
             anchor and ironwood commitments live in a different tree",
            ironwood_count
        );
    }

    if notes.is_empty() {
        return Err(Error::Other("no unspent orchard notes to export".into()));
    }

    if !cli.json {
        eprintln!(
            "{} unspent notes, {:.8} ZEC",
            notes.len(),
            balance as f64 / 1e8
        );
        eprintln!("connecting to {}...", cli.endpoint);
    }

    let client_obj = client::ZidecarClient::connect(&cli.endpoint).await?;
    let (tip, _) = client_obj.get_tip().await?;

    if !cli.json {
        eprintln!("building merkle witnesses (anchor height {})...", tip);
    }

    let (cached_frontier, sync_height) = witness::load_frontier_from_wallet(wallet::Pool::Orchard);
    let (anchor, paths) = witness::build_witnesses(
        &client_obj,
        &notes,
        tip,
        wallet::Pool::Orchard,
        cli.json,
        cached_frontier,
        sync_height,
    )
    .await?;

    // sign anchor attestation if signing key provided
    let attestation: Option<[u8; 64]> = match signing_key {
        Some(key_str) => {
            use sha2::{Digest, Sha256};

            // parse signing key: hex seed (32 bytes) or 0x-prefixed
            let key_hex = key_str.strip_prefix("0x").unwrap_or(key_str);
            let seed_bytes: [u8; 32] = hex::decode(key_hex)
                .map_err(|e| Error::Other(format!("bad signing key hex: {e}")))?
                .try_into()
                .map_err(|v: Vec<u8>| {
                    Error::Other(format!("signing key must be 32 bytes, got {}", v.len()))
                })?;

            let signing_key = ed25519_consensus::SigningKey::from(seed_bytes);
            let verification_key = signing_key.verification_key();

            // compute attestation digest (same as zigner verifier)
            let mut hasher = Sha256::new();
            hasher.update(b"zcash-anchor-v1");
            hasher.update(verification_key.as_ref());
            hasher.update(anchor.to_bytes());
            hasher.update(tip.to_le_bytes());
            hasher.update([u8::from(mainnet)]);
            let digest: [u8; 32] = hasher.finalize().into();

            let signature = signing_key.sign(&digest);

            if !cli.json {
                eprintln!(
                    "signed by verifier: {}",
                    hex::encode(verification_key.as_ref())
                );
            }

            Some(signature.to_bytes())
        }
        None => None,
    };
    let mut cbor = notes_export::encode_notes_cbor(
        &anchor, tip, mainnet, &notes, &paths, None, // we'll append attestation manually
    );
    // append attestation as CBOR key 5 if present
    if let Some(sig) = &attestation {
        // need to update map length: currently map(5) for versioned, make it map(6)
        if cbor[0] >= 0xa0 {
            cbor[0] += 1; // increment map length
        }
        cbor.push(0x05); // key 5
        cbor.push(0x58); // bstr with 1-byte length
        cbor.push(0x40); // 64 bytes
        cbor.extend_from_slice(sig);
    }

    if !cli.json {
        eprintln!(
            "encoded {} notes into {} bytes CBOR",
            notes.len(),
            cbor.len()
        );
    }

    let (parts, transport_label) = match transport {
        "zt" => {
            let (frames, _session_id) =
                zoda_vss::transport::Encoder::encode_auto(&cbor, zt_frame_size, zt_redundancy);
            let n = frames.len();
            let strings: Vec<String> = frames
                .iter()
                .map(|f| format!("zt:zcash-notes/{}", hex::encode(f.to_bytes())))
                .collect();
            if !cli.json && !frames.is_empty() {
                let frame_bytes = frames[0].to_bytes().len();
                eprintln!(
                    "~{} bytes/frame, ~{} hex chars/QR",
                    frame_bytes,
                    frame_bytes * 2 + 15
                );
            }
            (strings, format!("zt {n} frames"))
        }
        _ => {
            let ur = notes_export::generate_ur_parts(&cbor, fragment_size)?;
            (ur, "ur".to_string())
        }
    };

    if cli.json {
        println!(
            "{}",
            serde_json::json!({
                "transport": transport,
                "cbor_hex": hex::encode(&cbor),
                "cbor_bytes": cbor.len(),
                "notes": notes.len(),
                "balance_zat": balance,
                "anchor_height": tip,
                "anchor": hex::encode(anchor.to_bytes()),
                "signed": attestation.is_some(),
                "parts": parts,
                "frame_count": parts.len(),
            })
        );
        return Ok(());
    }

    eprintln!(
        "{} frames ({}), showing at {}ms interval (ctrl+c to stop)",
        parts.len(),
        transport_label,
        interval_ms
    );
    eprintln!();

    let status = format!(
        "{:.8} ZEC  {} notes  anchor {}  [{}]",
        balance as f64 / 1e8,
        notes.len(),
        tip,
        transport_label,
    );

    notes_export::display_animated_qr(&parts, interval_ms, &status)
}

async fn cmd_multisig(cli: &Cli, action: &MultisigAction) -> Result<(), Error> {
    match action {
        MultisigAction::RelayKeygen => {
            let (private, public) =
                frost_spend::relay_cipher::generate_keypair().map_err(Error::Other)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "private": hex::encode(private),
                        "public": hex::encode(public),
                    })
                );
            } else {
                println!("private: {}", hex::encode(private));
                println!("public:  {}", hex::encode(public));
                println!();
                println!("Share the public key with the other participants.");
                println!("Keep the private key secret - it is your relay identity.");
            }
            Ok(())
        }

        // Wormhole-style verbs: mint a per-ceremony identity here so the user
        // never touches hex keys - same privacy property the UI has (fresh
        // identity per ceremony, unlinkable across them).
        MultisigAction::Host {
            min_signers,
            max_signers,
            server,
        } => {
            let (private, public) =
                frost_spend::relay_cipher::generate_keypair().map_err(Error::Other)?;
            cmd_relay_dkg(
                cli,
                server,
                &hex::encode(private),
                &hex::encode(public),
                &[],
                None,
                Some(""),
                *min_signers,
                *max_signers,
                None,
            )
            .await
        }
        MultisigAction::Join {
            code,
            server,
            label,
        } => {
            // a tagged (zafu / escrow) vault is kept under this name; refuse
            // a taken one now rather than after the ceremony
            ops::custody::ensure_free(label.as_deref().unwrap_or(code))?;
            let (private, public) =
                frost_spend::relay_cipher::generate_keypair().map_err(Error::Other)?;
            // 0/0 = learn t and n from the coordinator's room entry
            cmd_relay_dkg(
                cli,
                server,
                &hex::encode(private),
                &hex::encode(public),
                &[],
                None,
                Some(code),
                0,
                0,
                Some(label.as_deref().unwrap_or(code)),
            )
            .await
        }
        MultisigAction::Cosign {
            vault,
            server,
            session,
            peer,
            plan,
            escrow,
            room,
            max_fee,
        } => {
            let vault = ops::custody::Vault::load(vault)?;
            let plan = match (plan, escrow, room) {
                (Some(file), _, _) => ops::custody::read_plan(file)?,
                (None, Some(url), Some(room)) => ops::custody::parse_plan(
                    &ops::custody::Escrow::new(url).get(room, "/payout").await?,
                )?,
                _ => return Err(Error::Other("give --plan, or --escrow with --room".into())),
            };
            let server = server.as_deref().unwrap_or(&vault.server);
            let spends = ops::custody::cosign(
                &vault,
                server,
                session,
                peer,
                &plan,
                *max_fee,
                cli.is_mainnet(),
            )
            .await?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "cosigned": true,
                        "vault": vault.label,
                        "spends": spends,
                        "relay_pubkey": vault.relay_public,
                    })
                );
            } else {
                eprintln!(
                    "co-signed {spends} spend(s) from vault {} - the PCZT pays exactly the plan",
                    vault.label
                );
            }
            Ok(())
        }

        MultisigAction::RelayDkg {
            server,
            key,
            pubkey,
            peer,
            session,
            room,
            min_signers,
            max_signers,
        } => {
            cmd_relay_dkg(
                cli,
                server,
                key,
                pubkey,
                peer,
                session.as_deref(),
                room.as_deref(),
                *min_signers,
                *max_signers,
                None,
            )
            .await
        }

        MultisigAction::Dealer {
            min_signers,
            max_signers,
        } => {
            let result = ops::multisig::dealer_keygen(*min_signers, *max_signers)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "packages": result.packages,
                        "public_key_package": result.public_key_package_hex,
                    })
                );
            } else {
                eprintln!("generated {}-of-{} key packages:", min_signers, max_signers);
                for (i, pkg) in result.packages.iter().enumerate() {
                    eprintln!("  participant {}: {}...", i + 1, &pkg[..40]);
                }
                eprintln!("public key package: {}", result.public_key_package_hex);
            }
            Ok(())
        }
        MultisigAction::DkgPart1 {
            max_signers,
            min_signers,
            qr,
            label,
        } => {
            if *qr {
                // Display QR for zigner to initiate DKG
                let json =
                    frost_qr::dkg_init_qr(*max_signers, *min_signers, label, cli.is_mainnet());
                eprintln!(
                    "scan this QR with zigner to start {}-of-{} DKG:",
                    min_signers, max_signers
                );
                frost_qr::display_text_qr(&json);
                eprintln!("after zigner completes round 1, scan its broadcast QR with:");
                eprintln!("  zcli multisig dkg-part2 ...");
                return Ok(());
            }
            let result = ops::multisig::dkg_part1(*max_signers, *min_signers)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "secret": result.secret_hex,
                        "broadcast": result.broadcast_hex,
                    })
                );
            } else {
                eprintln!("DKG round 1 complete");
                eprintln!("secret (keep safe): {}", result.secret_hex);
                eprintln!("broadcast to all:   {}", result.broadcast_hex);
            }
            Ok(())
        }
        MultisigAction::DkgPart2 {
            secret,
            packages,
            qr,
        } => {
            if *qr {
                let json = frost_qr::dkg_round2_qr(packages);
                eprintln!("scan this QR with zigner for DKG round 2:");
                frost_qr::display_text_qr(&json);
                return Ok(());
            }
            let result = ops::multisig::dkg_part2(secret, packages)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "secret": result.secret_hex,
                        "peer_packages": result.peer_packages,
                    })
                );
            } else {
                eprintln!("DKG round 2 complete");
                eprintln!("secret (keep safe): {}", result.secret_hex);
                for (i, pkg) in result.peer_packages.iter().enumerate() {
                    eprintln!("  peer package {}: {}...", i, &pkg[..40.min(pkg.len())]);
                }
            }
            Ok(())
        }
        MultisigAction::DkgPart3 {
            secret,
            round1_packages,
            round2_packages,
            qr,
        } => {
            if *qr {
                let json = frost_qr::dkg_round3_qr(round1_packages, round2_packages);
                eprintln!("scan this QR with zigner for DKG round 3:");
                frost_qr::display_text_qr(&json);
                return Ok(());
            }
            let result = ops::multisig::dkg_part3(secret, round1_packages, round2_packages)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "key_package": result.key_package_hex,
                        "public_key_package": result.public_key_package_hex,
                        "ephemeral_seed": result.ephemeral_seed_hex,
                    })
                );
            } else {
                eprintln!("DKG complete!");
                eprintln!(
                    "ephemeral seed (for signing): {}",
                    result.ephemeral_seed_hex
                );
                eprintln!("key package (SECRET): {}", result.key_package_hex);
                eprintln!("public key package: {}", result.public_key_package_hex);
            }
            Ok(())
        }
        MultisigAction::SignRound1 {
            ephemeral_seed,
            key_package,
        } => {
            let seed = parse_ephemeral_seed(ephemeral_seed)?;
            let (nonces_hex, signed_commitments_hex) =
                ops::multisig::sign_round1(&seed, key_package)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "nonces": nonces_hex,
                        "commitments": signed_commitments_hex,
                    })
                );
            } else {
                eprintln!("signing round 1 complete");
                eprintln!("nonces (keep safe): {}", nonces_hex);
                eprintln!("broadcast commitments: {}", signed_commitments_hex);
            }
            Ok(())
        }
        MultisigAction::Randomize {
            ephemeral_seed,
            message,
            commitments,
        } => {
            let seed = parse_ephemeral_seed(ephemeral_seed)?;
            let msg_bytes = hex::decode(message)
                .map_err(|e| Error::Other(format!("bad message hex: {}", e)))?;
            let signed_randomizer =
                ops::multisig::generate_randomizer(&seed, &msg_bytes, commitments)?;
            if cli.json {
                println!("{}", serde_json::json!({"randomizer": signed_randomizer}));
            } else {
                eprintln!("signed randomizer: {}", signed_randomizer);
            }
            Ok(())
        }
        MultisigAction::SignRound2 {
            ephemeral_seed,
            key_package,
            nonces,
            message,
            randomizer,
            commitments,
        } => {
            let seed = parse_ephemeral_seed(ephemeral_seed)?;
            let msg_bytes = hex::decode(message)
                .map_err(|e| Error::Other(format!("bad message hex: {}", e)))?;
            let signed_share = ops::multisig::sign_round2(
                &seed,
                key_package,
                nonces,
                &msg_bytes,
                commitments,
                randomizer,
            )?;
            if cli.json {
                println!("{}", serde_json::json!({"signature_share": signed_share}));
            } else {
                eprintln!("signed signature share: {}", signed_share);
            }
            Ok(())
        }
        MultisigAction::Aggregate {
            public_key_package,
            message,
            randomizer,
            commitments,
            shares,
        } => {
            let msg_bytes = hex::decode(message)
                .map_err(|e| Error::Other(format!("bad message hex: {}", e)))?;
            let sig_hex = ops::multisig::aggregate_shares(
                public_key_package,
                &msg_bytes,
                commitments,
                shares,
                randomizer,
            )?;
            if cli.json {
                println!("{}", serde_json::json!({"signature": sig_hex}));
            } else {
                eprintln!("aggregated signature: {}", sig_hex);
            }
            Ok(())
        }
        MultisigAction::DeriveAddress {
            public_key_package,
            index,
            sk,
        } => {
            let address =
                ops::multisig::derive_address(public_key_package, *index, cli.is_mainnet(), sk.as_deref())?;
            if cli.json {
                println!("{}", serde_json::json!({"address": address}));
            } else {
                println!("{}", address);
            }
            Ok(())
        }
        MultisigAction::MigratePq(args) => {
            let seed = if args.to.is_none() {
                Some(load_seed(cli)?)
            } else {
                None
            };
            ops::multisig_migrate::migrate_pq(
                seed.as_ref(),
                &args.vaults,
                args.pkp.as_deref(),
                args.fvk.as_deref(),
                args.sk.as_deref(),
                &args.key_packages,
                args.to.as_deref(),
                args.account,
                args.amount.as_deref(),
                args.birthday,
                args.fee,
                args.dry_run,
                &cli.endpoint,
                cli.is_mainnet(),
                cli.json,
            )
            .await
        }
        MultisigAction::SpendSign {
            key_package,
            nonces,
            sighash,
            alpha,
            commitments,
        } => {
            let sighash = parse_32_bytes(sighash, "sighash")?;
            let alpha = parse_32_bytes(alpha, "alpha")?;
            let share_hex = ops::multisig::spend_sign_round2(
                key_package,
                nonces,
                &sighash,
                &alpha,
                commitments,
            )?;
            if cli.json {
                println!("{}", serde_json::json!({"signature_share": share_hex}));
            } else {
                eprintln!("spend signature share: {}", share_hex);
            }
            Ok(())
        }
        MultisigAction::SpendAggregate {
            public_key_package,
            sighash,
            alpha,
            commitments,
            shares,
        } => {
            let sighash = parse_32_bytes(sighash, "sighash")?;
            let alpha = parse_32_bytes(alpha, "alpha")?;
            let sig_hex = ops::multisig::spend_aggregate(
                public_key_package,
                &sighash,
                &alpha,
                commitments,
                shares,
            )?;
            if cli.json {
                println!("{}", serde_json::json!({"spend_auth_signature": sig_hex}));
            } else {
                eprintln!("Orchard SpendAuth signature: {}", sig_hex);
            }
            Ok(())
        }
    }
}

/// Run a DKG over a standard frostd relay.
///
/// The coordinator omits --session, creates one and prints its id; the others
/// pass that id. Everything after that is symmetric.
#[allow(clippy::too_many_arguments)]
async fn cmd_relay_dkg(
    cli: &Cli,
    server: &str,
    key_hex: &str,
    pubkey_hex: &str,
    peer_hex: &[String],
    session: Option<&str>,
    room: Option<&str>,
    min_signers: u16,
    max_signers: u16,
    label: Option<&str>,
) -> Result<(), Error> {
    use zecli::frost_ceremony::{detect_dialect, run_dkg_with, Dialect, Mailbox};
    use zecli::frostd_transport::FrostdTransport;

    let decode = |h: &str, what: &str| -> Result<Vec<u8>, Error> {
        hex::decode(h).map_err(|e| Error::Other(format!("{what}: bad hex: {e}")))
    };

    let private = frost_client::cipher::PrivateKey::from(decode(key_hex, "--key")?);
    let public = frost_client::cipher::PublicKey(decode(pubkey_hex, "--pubkey")?);

    // Room-code flow: discover the peer set and session id through the
    // relay's rendezvous instead of couriering hex keys and a uuid around.
    // The uuid remains the ground truth - this only front-loads discovery.
    let (peers, discovered_session) = match room {
        Some(code) => {
            relay_dkg_rendezvous(server, pubkey_hex, code, min_signers, max_signers).await?
        }
        None => {
            if peer_hex.is_empty() {
                return Err(Error::Other(
                    "list every co-signer with --peer, or use --room for the code flow".into(),
                ));
            }
            (peer_hex.to_vec(), None)
        }
    };
    // `multisig join` passes 0/0 and learns t-of-n from the coordinator's
    // room entry; explicit flags are respected as given. A room joiner whose
    // coordinator left it out may still learn it from a tagged host's R1, so
    // that one is only an error once we know the wire (below).
    let no_shape = "the coordinator's room entry carries no t-of-n - pass -t/-n explicitly";
    let room_joiner_early = matches!(&discovered_session, Some(r) if r.session_id.is_some())
        && session.is_none();
    let (min_signers, max_signers) = if min_signers == 0 {
        match discovered_session.as_ref().and_then(|r| r.signers) {
            Some(shape) => shape,
            None if room_joiner_early => (0, 0),
            None => return Err(Error::Other(no_shape.into())),
        }
    } else {
        (min_signers, max_signers)
    };
    let peers = peers
        .iter()
        .map(|p| Ok(frost_client::cipher::PublicKey(decode(p, "--peer")?)))
        .collect::<Result<Vec<_>, Error>>()?;

    let mut t =
        FrostdTransport::connect(server.to_string(), private, public.clone(), peers.clone())
            .await
            .map_err(|e| Error::Other(e.to_string()))?;

    // A room-code joiner listens before it speaks: the first message tells
    // zcli's own wire from zafu's tagged one (zafu, the zk.poker escrow).
    let room_joiner = room_joiner_early;
    match (&discovered_session, session) {
        // room-code host: create the session and hand the uuid to the room
        (Some(rdv), None) if rdv.session_id.is_none() => {
            let mut all = vec![public];
            all.extend(peers.clone());
            let id = t
                .create_session(all, 3)
                .await
                .map_err(|e| Error::Other(e.to_string()))?;
            rdv.rendezvous
                .announce(
                    &rdv.room_id,
                    rdv.creator_token.as_deref().unwrap_or(""),
                    &id.to_string(),
                )
                .await
                .map_err(|e| Error::Other(e.to_string()))?;
            eprintln!("session {id} announced to the room - waiting for the others");
        }
        // room-code joiner: the uuid came out of the room
        (Some(rdv), None) => {
            let id = rdv
                .session_id
                .as_deref()
                .expect("checked above")
                .parse()
                .map_err(|e| Error::Other(format!("announced session id is not a uuid: {e}")))?;
            t.join_session(id);
        }
        (None, None) => {
            let mut all = vec![public];
            all.extend(peers.clone());
            let id = t
                .create_session(all, 3)
                .await
                .map_err(|e| Error::Other(e.to_string()))?;
            eprintln!("session: {id}");
            eprintln!("Give that id to the other participants, then wait.");
        }
        (_, Some(id)) => {
            let id = id
                .parse()
                .map_err(|e| Error::Other(format!("--session is not a uuid: {e}")))?;
            t.join_session(id);
        }
    }

    let mailbox = if room_joiner {
        let (dialect, mailbox) = detect_dialect(&mut t)
            .await
            .map_err(|e| Error::Other(e.to_string()))?;
        if dialect == Dialect::Tagged {
            let dkg = zecli::frost_tagged::run_dkg(
                &mut t,
                mailbox,
                peers,
                min_signers,
                max_signers,
                if cli.is_mainnet() {
                    zcash_protocol::consensus::NetworkType::Main
                } else {
                    zcash_protocol::consensus::NetworkType::Test
                },
            )
            .await
            .map_err(|e| Error::Other(e.to_string()))?;
            let code = room.unwrap_or_default();
            let (vault, path) = ops::custody::store_tagged(
                dkg,
                label.unwrap_or(code),
                code,
                server,
                cli.is_mainnet(),
                key_hex,
                pubkey_hex,
            )?;
            if cli.json {
                println!("{}", vault.public_json(&path));
            } else {
                println!("vault:        {}", vault.address);
                println!("viewing key:  {}", vault.ufvk);
                println!("relay pubkey: {}", vault.relay_public);
                println!();
                println!(
                    "Your share of this {}-of-{} vault is in {}.",
                    vault.min_signers,
                    vault.max_signers,
                    path.display()
                );
                println!("Keep it: without it you cannot co-sign a payout.");
            }
            return Ok(());
        }
        if min_signers == 0 {
            return Err(Error::Other(no_shape.into()));
        }
        mailbox
    } else {
        Mailbox::default()
    };
    let result = run_dkg_with(&mut t, mailbox, peers, min_signers, max_signers)
        .await
        .map_err(|e| Error::Other(e.to_string()))?;

    if cli.json {
        println!(
            "{}",
            serde_json::json!({
                "key_package": result.key_package_hex,
                "public_key_package": result.public_key_package_hex,
                "ephemeral_seed": result.ephemeral_seed_hex,
            })
        );
    } else {
        println!("key_package:        {}", result.key_package_hex);
        println!("public_key_package: {}", result.public_key_package_hex);
        println!("ephemeral_seed:     {}", result.ephemeral_seed_hex);
        println!();
        println!("Keep the key package and ephemeral seed secret. Every participant");
        println!("should see the SAME public_key_package - compare before using it.");
    }
    Ok(())
}

/// What the room-code discovery hands back to the DKG proper.
struct RdvOutcome {
    rendezvous: zecli::rendezvous::Rendezvous,
    room_id: String,
    /// Some for the host (needed to announce), None for a joiner.
    creator_token: Option<String>,
    /// Some for a joiner (the announced uuid), None for the host.
    session_id: Option<String>,
    /// t-of-n parsed from the coordinator's room entry (joiner side).
    signers: Option<(u16, u16)>,
}

/// Discover the peer set (and, for a joiner, the session uuid) through the
/// relay's rendezvous. `code` is "" for the host (bare --room mints one).
async fn relay_dkg_rendezvous(
    server: &str,
    my_pubkey: &str,
    code: &str,
    min_signers: u16,
    max_signers: u16,
) -> Result<(Vec<String>, Option<RdvOutcome>), Error> {
    use std::io::IsTerminal;

    const POLL: std::time::Duration = std::time::Duration::from_secs(1);
    const DEADLINE: std::time::Duration = std::time::Duration::from_secs(600);

    let rdv = zecli::rendezvous::Rendezvous::new(server);
    if !rdv.available().await {
        return Err(Error::Other(format!(
            "{server} has no rendezvous - use the manual --peer/--session flow on this relay"
        )));
    }
    let my_pubkey = my_pubkey.to_lowercase();
    let started = std::time::Instant::now();

    if code.is_empty() {
        // ── host: mint a code, own the room, collect keys ──
        let mut room_code = String::new();
        let mut room_id = String::new();
        let mut token = None;
        for _ in 0..3 {
            room_code = zecli::rendezvous::generate_room_code();
            room_id = zecli::rendezvous::room_id_from_code(&room_code);
            // t-of-n rides in the note so joiners need no flags at all
            token = rdv
                .publish(
                    &room_id,
                    &my_pubkey,
                    &format!("coordinator:{min_signers}:{max_signers}"),
                )
                .await
                .map_err(|e| Error::Other(e.to_string()))?;
            if token.is_some() {
                break;
            }
        }
        if token.is_none() {
            return Err(Error::Other("could not open a rendezvous room".into()));
        }
        eprintln!("room code: {room_code}");
        eprintln!("Send that to your co-signers; they run: zcli multisig join {room_code}");

        let mut seen = 0usize;
        let peers = loop {
            let view = rdv
                .poll(&room_id)
                .await
                .map_err(|e| Error::Other(e.to_string()))?;
            let peers: Vec<String> = view
                .entries
                .iter()
                .filter(|e| e.pubkey != my_pubkey)
                .map(|e| e.pubkey.clone())
                .collect();
            for e in view
                .entries
                .iter()
                .filter(|e| e.pubkey != my_pubkey)
                .skip(seen)
            {
                eprintln!("  joined: {}… ({})", &e.pubkey[..8], e.note);
            }
            seen = peers.len();
            if peers.len() >= usize::from(max_signers) - 1 {
                break peers;
            }
            if started.elapsed() > DEADLINE {
                return Err(Error::Other(format!(
                    "waited {}s and only {} of {} co-signers joined the room",
                    DEADLINE.as_secs(),
                    peers.len(),
                    max_signers - 1
                )));
            }
            tokio::time::sleep(POLL).await;
        };

        // The code is discovery, not admission - this confirmation is the
        // admission. Whoever holds these keys becomes a signer.
        if std::io::stdin().is_terminal() {
            eprint!("create the session with these {} keys? [y/N] ", peers.len());
            let mut line = String::new();
            std::io::stdin()
                .read_line(&mut line)
                .map_err(|e| Error::Other(e.to_string()))?;
            if !matches!(line.trim(), "y" | "Y" | "yes") {
                return Err(Error::Other("aborted before session creation".into()));
            }
        } else {
            eprintln!("(non-interactive: proceeding with the keys listed above)");
        }

        Ok((
            peers,
            Some(RdvOutcome {
                rendezvous: rdv,
                room_id,
                creator_token: token,
                session_id: None,
                signers: None,
            }),
        ))
    } else {
        // ── joiner: drop our key in, wait for the announce ──
        let room_id = zecli::rendezvous::room_id_from_code(code);
        let token = rdv
            .publish(&room_id, &my_pubkey, "")
            .await
            .map_err(|e| Error::Other(e.to_string()))?;
        if token.is_some() {
            return Err(Error::Other(
                "that room does not exist (yet) - check the code with the coordinator, \
                 who hosts with bare --room"
                    .into(),
            ));
        }
        eprintln!("in the room - waiting for the coordinator to start…");
        loop {
            let view = rdv
                .poll(&room_id)
                .await
                .map_err(|e| Error::Other(e.to_string()))?;
            if let Some(session_id) = view.session_id {
                let peers = view
                    .entries
                    .iter()
                    .filter(|e| e.pubkey != my_pubkey)
                    .map(|e| e.pubkey.clone())
                    .collect();
                let signers = view.entries.iter().find_map(|e| {
                    let (t, n) = e.note.strip_prefix("coordinator:")?.split_once(':')?;
                    Some((t.parse().ok()?, n.parse().ok()?))
                });
                return Ok((
                    peers,
                    Some(RdvOutcome {
                        rendezvous: rdv,
                        room_id,
                        creator_token: None,
                        session_id: Some(session_id),
                        signers,
                    }),
                ));
            }
            if started.elapsed() > DEADLINE {
                return Err(Error::Other(format!(
                    "waited {}s and the coordinator never announced a session",
                    DEADLINE.as_secs()
                )));
            }
            tokio::time::sleep(POLL).await;
        }
    }
}

async fn cmd_poker(cli: &Cli, action: &PokerAction) -> Result<(), Error> {
    use ops::custody;
    let (done, what) = match action {
        PokerAction::Collect {
            escrow,
            room,
            token,
            vault,
            plan,
            to,
            server,
            max_fee,
        } => {
            let vault = custody::Vault::load(vault.as_deref().unwrap_or(room))?;
            let plan = plan.as_deref().map(custody::read_plan).transpose()?;
            let server = server.as_deref().unwrap_or(&vault.server);
            let done = custody::collect(
                &vault,
                server,
                escrow,
                room,
                token,
                plan,
                to.as_deref(),
                *max_fee,
                cli.is_mainnet(),
            )
            .await?;
            (done, "payout")
        }
        PokerAction::Refund {
            escrow,
            room,
            token,
            vault,
            to,
            server,
            max_fee,
        } => {
            let vault = custody::Vault::load(vault.as_deref().unwrap_or(room))?;
            let server = server.as_deref().unwrap_or(&vault.server);
            let done = custody::refund(
                &vault,
                server,
                escrow,
                room,
                token,
                to.as_deref(),
                *max_fee,
                cli.is_mainnet(),
            )
            .await?;
            (done, "refund")
        }
    };
    if cli.json {
        let plan: Vec<_> = done
            .plan
            .iter()
            .map(|(a, v)| serde_json::json!({"address": a, "amount": v}))
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "kind": what,
                "txid": done.txid,
                "plan": plan,
                "ours": done.ours,
                "spends": done.spends,
            })
        );
    } else {
        for (a, v) in &done.plan {
            eprintln!("  {v:>12} zat -> {a}");
        }
        eprintln!("co-signed {} spend(s); {what} broadcast", done.spends);
        println!("txid: {}", done.txid);
    }
    Ok(())
}
