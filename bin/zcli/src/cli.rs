#![allow(unknown_lints)]
#![allow(clippy::large_unopt_stack_frames)]

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "zcli", version, about = "zcash wallet CLI - ssh keys as wallet seed")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,

    /// path to ed25519 ssh private key
    #[arg(
        short = 'i',
        long = "identity",
        global = true,
        env = "ZCLI_IDENTITY",
        default_value = "~/.ssh/id_ed25519"
    )]
    pub identity: String,

    /// use bip39 mnemonic instead of ssh key
    #[arg(long, global = true, env = "ZCLI_MNEMONIC")]
    pub mnemonic: Option<String>,

    /// zidecar gRPC endpoint
    #[arg(
        long,
        global = true,
        env = "ZCLI_ENDPOINT",
        default_value = MAINNET_ENDPOINT
    )]
    pub endpoint: String,

    /// lightwalletd endpoints for cross-verification (comma-separated)
    #[arg(
        long,
        global = true,
        env = "ZCLI_VERIFY_ENDPOINTS",
        default_value = MAINNET_VERIFY_ENDPOINTS,
        hide = true
    )]
    pub verify_endpoints: String,

    /// machine-readable json output, no prompts/progress/qr
    #[arg(long, global = true, env = "ZCLI_JSON")]
    pub json: bool,

    /// use mainnet (the default; kept so old scripts passing it still parse)
    #[arg(long, global = true, default_value_t = true, hide = true)]
    pub mainnet: bool,

    /// use testnet: endpoint defaults to tzcash.rotko.net, wallet lives
    /// in ~/.zcli/testnet, no cross-verification against mainnet nodes
    #[arg(long, global = true, env = "ZCLI_TESTNET")]
    pub testnet: bool,

    /// use watch-only (FVK) wallet instead of SSH key wallet
    #[arg(short = 'w', long, global = true, env = "ZCLI_WATCH")]
    pub watch: bool,
}

pub const MAINNET_ENDPOINT: &str = "https://zcash.rotko.net";
// testzcash.rotko.net (the default up to v0.9.0) still resolves to the same
// backend; it is deprecated and goes away once those releases have aged out.
pub const TESTNET_ENDPOINT: &str = "https://tzcash.rotko.net";
pub const MAINNET_VERIFY_ENDPOINTS: &str = "https://na.zec.rocks,https://eu.zec.rocks,https://ap.zec.rocks,https://us.zec.stardust.rest,https://eu.zec.stardust.rest,https://jp.zec.stardust.rest,https://rpc.fastz.cash";

impl Cli {
    pub fn is_mainnet(&self) -> bool {
        !self.testnet
    }

    /// On testnet, swap the mainnet defaults for testnet ones. An explicit
    /// non-default `--endpoint` / `--verify-endpoints` is left alone.
    pub fn apply_network_defaults(&mut self) {
        if self.testnet {
            if self.endpoint == MAINNET_ENDPOINT {
                self.endpoint = TESTNET_ENDPOINT.into();
            }
            if self.verify_endpoints == MAINNET_VERIFY_ENDPOINTS {
                self.verify_endpoints.clear();
            }
        }
    }

    pub fn expand_tilde(path: &str) -> String {
        if let Some(rest) = path.strip_prefix("~/") {
            if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
            {
                return format!("{}/{}", home.to_string_lossy(), rest);
            }
        }
        path.to_string()
    }

    /// resolve identity key path with priority:
    /// - i flag / ZCLI_IDENTITY → ~/.config/zcli/id_zcli → ~/.ssh/id_ed25519
    pub fn identity_path(&self) -> String {
        let explicit = Self::expand_tilde(&self.identity);

        // if user explicitly set - i or ZCLI_IDENTITY, use that
        if self.identity != "~/.ssh/id_ed25519" {
            return explicit;
        }

        // check ~/.config/zcli/id_zcli
        let config_key = Self::expand_tilde("~/.config/zcli/id_zcli");
        if std::path::Path::new(&config_key).exists() {
            return config_key;
        }

        explicit
    }

    /// resolve mnemonic with priority:
    /// --mnemonic / ZCLI_MNEMONIC → ~/.config/zcli/mnemonic.age (decrypted via identity key)
    pub fn mnemonic_source(&self) -> Option<MnemonicSource> {
        if let Some(ref m) = self.mnemonic {
            return Some(MnemonicSource::Plaintext(m.clone()));
        }

        let age_path = Self::expand_tilde("~/.config/zcli/mnemonic.age");
        if std::path::Path::new(&age_path).exists() {
            return Some(MnemonicSource::AgeFile(age_path));
        }

        None
    }
}

pub enum MnemonicSource {
    Plaintext(String),
    AgeFile(String),
}

#[derive(Subcommand)]
pub enum Command {
    /// View private chain state: balance, notes, addresses, history [aliases: v]
    #[command(alias = "v")]
    View {
        #[command(subcommand)]
        action: ViewAction,
    },

    /// Create and broadcast transactions [aliases: tx]
    #[command(alias = "tx")]
    Transaction {
        #[command(subcommand)]
        action: TxAction,
    },

    /// Air-gapped signer interaction: export notes, scan QR, verify the chain [aliases: s]
    #[command(alias = "s")]
    Signer {
        #[command(subcommand)]
        action: SignerAction,
    },

    /// FROST threshold multisig (t-of-n) [aliases: ms]
    #[command(alias = "ms")]
    Multisig {
        #[command(subcommand)]
        action: MultisigAction,
    },

    /// zk.poker escrow custody: collect a pot or a refund by co-signing it
    Poker {
        #[command(subcommand)]
        action: PokerAction,
    },

    /// Initialize wallet: import FVK, sync chain
    Init {
        #[command(subcommand)]
        action: InitAction,
    },

    /// Background services and debug tools
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
}

#[derive(Subcommand)]
pub enum ViewAction {
    /// show wallet balance
    Balance,

    /// show receiving address (default: shielded u1, rotates each call)
    Address {
        /// show transparent t-address instead of shielded
        #[arg(short = 't', long)]
        transparent: bool,

        /// show NU8 Bonsai post-quantum transparent address (tu1.../tutest1...)
        #[arg(short = 'p', long)]
        pq: bool,

        /// PQ Bonsai account index (m/1009'/2'/N')
        #[arg(long, default_value_t = 0)]
        account: u32,

        /// print only the address string (no QR), for scripting/piping
        #[arg(short = 'e', long = "ephemeral")]
        ephemeral: bool,
    },

    /// list all received notes
    Notes,

    /// show transaction history (received + sent)
    History,

    /// export wallet keys (requires confirmation)
    Export,
}

#[derive(Subcommand)]
pub enum TxAction {
    /// send zcash
    Send {
        /// amount in ZEC (e.g. 0.001)
        amount: String,

        /// recipient: t1.../u1.../tu1.../tutest1...
        recipient: String,

        /// spend from NU8 Bonsai PQ transparent UTXOs instead of shielded Ironwood
        #[arg(long)]
        from_pq: bool,

        /// PQ Bonsai account index (m/1009'/2'/N') used with --from-pq
        #[arg(long, default_value_t = 0)]
        account: u32,

        /// memo text (shielded only)
        #[arg(long)]
        memo: Option<String>,

        /// airgap mode: display PCZT QR for zigner signing
        #[arg(long)]
        airgap: bool,

        /// build and prove the transaction but do NOT broadcast it
        ///
        /// Ironwood sends only (i.e. at/after NU6.3). Proving is the expensive
        /// and failure-prone step, so this exercises the whole money path —
        /// note selection, witnesses, fee, proof, signatures — without
        /// committing to it.
        #[arg(long)]
        dry_run: bool,

        /// fee override in zatoshis (ZIP-317 auto-computed if omitted)
        ///
        /// Ironwood sends only. ZIP-317 is a consensus floor: underpaying is
        /// rejected outright, so this can only sensibly be used to overpay.
        #[arg(long)]
        fee: Option<u64>,
    },

/// shield transparent funds (t->z)
///
/// Shields the UTXOs of one transparent address. Ironwood is the only pool
/// (an orchard output created at/after NU6.3 is a stranded note), and the
/// recipient is this wallet's own ironwood address.
Shield {
/// transparent address index to shield from, m/44'/133'/0'/0/N
#[arg(long, default_value_t = 0)]
source: u32,
/// shield NU8 Bonsai PQ transparent UTXOs (tu1.../tutest1...) instead of legacy t1...
#[arg(long)]
pq: bool,
/// PQ Bonsai account index (m/1009'/2'/N') used with --pq
#[arg(long, default_value_t = 0)]
account: u32,
/// fee override in zatoshis (auto-computed if omitted)
#[arg(long)]
fee: Option<u64>,
/// build and sign the transaction but do NOT broadcast it
#[arg(long)]
dry_run: bool,
},

    /// NU6.3 turnstile: migrate orchard notes to your own ironwood address
    ///
    /// Orchard outputs are consensus-disabled at NU6.3 while orchard spends
    /// stay valid, so `tx send` cannot run. This spends your orchard notes and
    /// re-outputs the value (minus fee) to your OWN ironwood address. It moves
    /// no value to anyone else, but it IS irreversible: the turnstile is
    /// one-way. Use --dry-run first.
    Migrate {
        /// build and prove the transaction but do NOT broadcast it
        #[arg(long)]
        dry_run: bool,

        /// fee override in zatoshis (ZIP-317 auto-computed if omitted)
        #[arg(long)]
        fee: Option<u64>,

        /// memo text attached to the ironwood output
        #[arg(long)]
        memo: Option<String>,

        /// migrate at most this many orchard notes (largest first)
        #[arg(long)]
        max_notes: Option<usize>,
    },
}

#[derive(Subcommand)]
pub enum SignerAction {
    /// export notes + merkle paths as animated QR for zigner
    ExportNotes {
        /// QR frame interval in milliseconds
        #[arg(long, default_value_t = 250)]
        interval: u64,

        /// max UR fragment length in bytes (controls QR density vs frame count)
        #[arg(long, default_value_t = 200)]
        fragment_size: usize,

        /// ed25519 signing key for anchor attestation (hex seed, seed phrase, or SURI)
        /// same format as metadata-portal's SIGNING_KEY [env: ZCLI_SIGNING_KEY=]
        #[arg(long, env = "ZCLI_SIGNING_KEY")]
        signing_key: Option<String>,

        /// transport: "ur" (fountain codes) or "zt" (zoda verified erasure coding)
        #[arg(long, default_value = "ur")]
        transport: String,

        /// zoda transport: max raw bytes per QR frame (auto-sizes k/n from payload)
        #[arg(long, default_value_t = 1200)]
        zt_frame_size: usize,

        /// zoda transport: parity redundancy percentage (30 = 30% extra frames)
        #[arg(long, default_value_t = 30)]
        zt_redundancy: u8,
    },

    /// scan QR code from webcam
    Scan {
        /// camera device
        #[arg(long, default_value = "/dev/video0", env = "ZCLI_CAM")]
        device: String,

        /// timeout in seconds
        #[arg(long, default_value_t = 60)]
        timeout: u64,
    },

    /// verify the chain: activation anchor, tip cross-check, FlyClient proof
    Verify,
}

#[derive(Subcommand)]
pub enum InitAction {
    /// create a new wallet with a BIP39 mnemonic
    Create {
        /// number of words (12 or 24)
        #[arg(short, long, default_value_t = 24)]
        words: usize,
    },

    /// import FVK from zigner QR (watch-only wallet)
    ImportFvk {
        /// hex-encoded FVK bytes (or scan from webcam if omitted)
        hex: Option<String>,
    },

    /// scan chain for wallet notes
    Sync {
        /// full rescan from orchard activation (for restoring old wallets)
        #[arg(long)]
        full: bool,

        /// resume from specific block height (advanced)
        #[arg(long, hide = true)]
        from: Option<u32>,

        /// orchard tree position counter (advanced, internal)
        #[arg(long, hide = true)]
        position: Option<u64>,
    },

    /// show the 24-word recovery phrase backing this ssh-key wallet
    Phrase,

    /// migrate a legacy ssh-key wallet to the mnemonic-backed derivation
    /// (sweeps funds to the new wallet, then switches the derivation)
    Migrate {
        /// print what would happen without broadcasting anything
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
pub enum ServiceAction {
    /// merchant payment acceptance + cold storage forwarding
    Merchant {
        #[command(subcommand)]
        action: MerchantAction,
    },

    /// run board: sync loop + HTTP API serving notes as JSON
    Board {
        /// HTTP port
        #[arg(long, default_value_t = 3333)]
        port: u16,

        /// sync interval in seconds
        #[arg(long, default_value_t = 300)]
        interval: u64,

        /// also write memos.json to this directory after each sync
        #[arg(long)]
        dir: Option<String>,
    },

    /// license server: sync wallet, detect ZEC payments, issue pro licenses
    LicenseServer {
        /// HTTP port for license lookups
        #[arg(long, default_value_t = 3334)]
        port: u16,

        /// wallet sync interval in seconds
        #[arg(long, default_value_t = 60)]
        interval: u64,

        /// directory for license sled database (default: ~/.zcli/license)
        #[arg(long)]
        dir: Option<String>,

        /// ed25519 signing key hex (overrides ZCLI_SIGNING_KEY env var)
        #[arg(long)]
        signing_key: Option<String>,

        /// confirmations required for large payments (default: 10)
        #[arg(long, default_value_t = 10)]
        confirmations: u32,

        /// payments under this amount (in zatoshi) are credited instantly with 0 confs
        /// default: 10000000 (0.1 ZEC)
        #[arg(long, default_value_t = 10_000_000)]
        instant_threshold: u64,
    },

    /// testnet faucet paid from this wallet: public claims plus a token-gated
    /// drip for a trusted backend (per-account daily allowance)
    Faucet {
        /// HTTP listen address
        #[arg(long, default_value = "127.0.0.1:8261")]
        listen: std::net::SocketAddr,
        /// claims state file (JSON)
        #[arg(long, default_value = "faucet.json")]
        state: String,
        /// seconds between syncs when idle
        #[arg(long, default_value_t = 20)]
        interval: u64,
        /// trust X-Real-IP from a loopback peer (a reverse proxy on this host)
        #[arg(long)]
        trust_proxy: bool,
        /// TAZ per public claim
        #[arg(long, default_value = "0.1")]
        payout: String,
        /// TAZ per IP (v6: per /64) per window
        #[arg(long, default_value = "0.1")]
        ip_limit: String,
        /// rate-limit window, seconds
        #[arg(long, default_value_t = 86_400)]
        window: u64,
        /// seconds before an address may claim again
        #[arg(long, default_value_t = 86_400)]
        address_cooldown: u64,
        /// TAZ all public claims may take per 24 h
        #[arg(long, default_value = "20")]
        public_daily_cap: String,
        /// most claims waiting to be paid
        #[arg(long, default_value_t = 20)]
        max_queue: usize,
        /// file holding the bearer token that enables /api/drip
        #[arg(long)]
        drip_token_file: Option<String>,
        /// TAZ per drip when the request names no amount
        #[arg(long, default_value = "1")]
        drip_default: String,
        /// TAZ one account may drip per 24 h
        #[arg(long, default_value = "5")]
        drip_account_daily: String,
        /// TAZ all drips may take per 24 h
        #[arg(long, default_value = "200")]
        drip_daily_cap: String,
        /// transaction link template, {txid} is replaced
        #[arg(long, default_value = "https://testnet.zcashexplorer.app/transactions/{txid}")]
        explorer_tx_url: String,
        /// memo on shielded payouts
        #[arg(long, default_value = "testnet TAZ from Rotko")]
        memo: String,
    },

    /// show orchard tree info at a height (for --position)
    TreeInfo {
        /// block height
        height: u32,
    },
}

#[derive(Subcommand)]
pub enum PokerAction {
    /// collect a settled pot: ask the escrow to pay out, co-sign if the PCZT
    /// pays exactly the plan, wait for the broadcast
    Collect {
        /// escrow base URL
        #[arg(long)]
        escrow: String,
        /// escrow room
        #[arg(long)]
        room: String,
        /// the room's payout token (from creating the room)
        #[arg(long)]
        token: String,
        /// the vault (label or DKG room code; default: --room)
        #[arg(long)]
        vault: Option<String>,
        /// the plan you agreed to, a JSON file (default: the escrow's settled plan)
        #[arg(long)]
        plan: Option<String>,
        /// refuse unless the plan pays this address
        #[arg(long)]
        to: Option<String>,
        /// frostd relay (default: the one the vault was made on)
        #[arg(long)]
        server: Option<String>,
        /// the most network fee the payout may pay, zatoshi
        #[arg(long, default_value_t = 10_000)]
        max_fee: u64,
    },

    /// cancel an unplayed table and co-sign the refund of each seat's
    /// confirmed deposit
    Refund {
        /// escrow base URL
        #[arg(long)]
        escrow: String,
        /// escrow room
        #[arg(long)]
        room: String,
        /// the room's payout token (from creating the room)
        #[arg(long)]
        token: String,
        /// the vault (label or DKG room code; default: --room)
        #[arg(long)]
        vault: Option<String>,
        /// refuse unless the refund pays this address
        #[arg(long)]
        to: Option<String>,
        /// frostd relay (default: the one the vault was made on)
        #[arg(long)]
        server: Option<String>,
        /// the most network fee the refund may pay, zatoshi
        #[arg(long, default_value_t = 10_000)]
        max_fee: u64,
    },
}

#[derive(Subcommand)]
pub enum MultisigAction {
    /// generate a relay identity keypair (frostd addresses you by its pubkey)
    RelayKeygen,

    /// host a multisig DKG - prints a room code for the others to join
    ///
    /// Wormhole-style: no keys or uuids to courier. A fresh relay identity
    /// is minted for the ceremony, co-signers run `multisig join <code>`,
    /// and you approve the joined keys before anything is created.
    Host {
        #[arg(short = 't', long, default_value_t = 2)]
        min_signers: u16,
        #[arg(short = 'n', long, default_value_t = 3)]
        max_signers: u16,
        /// frostd relay with a rendezvous
        #[arg(long, default_value = "https://relay.zafu.pro")]
        server: String,
    },

    /// join a multisig DKG with the room code the host gave you
    ///
    /// Speaks whichever wire the host does: zcli's own, or zafu's tagged
    /// one (zafu, the zk.poker escrow). A tagged vault is kept under
    /// ~/.zcli/multisig/<label>.json for `multisig cosign` / `poker collect`.
    Join {
        /// the four-word room code
        code: String,
        /// frostd relay with a rendezvous
        #[arg(long, default_value = "https://relay.zafu.pro")]
        server: String,
        /// name to keep the vault under (default: the room code)
        #[arg(long)]
        label: Option<String>,
    },

    /// co-sign a payout from a vault you hold a share of - only if it pays
    /// exactly the expected plan
    ///
    /// Joins the signing session the coordinator (e.g. the zk.poker escrow)
    /// opened, checks its PCZT - spends are vault notes, outputs are the plan
    /// plus change to the vault, fee within the cap, sighash and randomizers
    /// its own - and only then contributes a share. Signs with the relay key
    /// the vault was made with (`multisig join --json` prints it).
    Cosign {
        /// the vault: its label, or the room code it was joined from
        vault: String,
        /// frostd relay (default: the one the vault was made on)
        #[arg(long)]
        server: Option<String>,
        /// the signing session's uuid
        #[arg(long)]
        session: String,
        /// the coordinator's relay public key, hex
        #[arg(long)]
        peer: String,
        /// the expected plan, a JSON file: [{address, amount}] or {outputs: [...]}
        #[arg(long, required_unless_present = "escrow", conflicts_with = "escrow")]
        plan: Option<String>,
        /// fetch the plan from this escrow's GET /room/<room>/payout
        #[arg(long, requires = "room")]
        escrow: Option<String>,
        /// escrow room (with --escrow)
        #[arg(long, requires = "escrow")]
        room: Option<String>,
        /// the most network fee the payout may pay, zatoshi
        #[arg(long, default_value_t = 10_000)]
        max_fee: u64,
    },

    /// run a full DKG over a standard frostd relay
    ///
    /// Friendly flow (relays with a rendezvous, e.g. zidecar): the
    /// coordinator passes bare --room to mint a four-word code, everyone
    /// else passes --room <code> - keys and the session id flow through the
    /// room, no --peer or --session needed.
    ///
    /// Manual flow (works everywhere): swap relay pubkeys out of band and
    /// list them with --peer; the coordinator omits --session to create one
    /// and print its uuid, everyone else passes the uuid they were given.
    RelayDkg {
        /// frostd base URL, e.g. http://relay.example:2744
        #[arg(long)]
        server: String,
        /// our relay private key, hex (from relay-keygen)
        #[arg(long)]
        key: String,
        /// our relay public key, hex (from relay-keygen)
        #[arg(long)]
        pubkey: String,
        /// every OTHER participant's relay public key, hex (manual flow)
        #[arg(long, num_args = 1..)]
        peer: Vec<String>,
        /// join an existing session by uuid instead of creating one (manual flow)
        #[arg(long, conflicts_with = "room")]
        session: Option<String>,
        /// room-code flow: bare --room hosts (mints and prints a code),
        /// --room <code> joins one
        #[arg(long, num_args = 0..=1, default_missing_value = "", conflicts_with = "peer")]
        room: Option<String>,
        #[arg(short = 't', long, default_value_t = 2)]
        min_signers: u16,
        #[arg(short = 'n', long, default_value_t = 3)]
        max_signers: u16,
    },

    /// generate key shares using trusted dealer (each share includes an ed25519 identity)
    Dealer {
        #[arg(short = 't', long, default_value_t = 2)]
        min_signers: u16,
        #[arg(short = 'n', long, default_value_t = 3)]
        max_signers: u16,
    },

    /// DKG round 1: generate ephemeral identity + signed commitment
    DkgPart1 {
        #[arg(short = 'n', long)]
        max_signers: u16,
        #[arg(short = 't', long)]
        min_signers: u16,
        /// display QR code for air-gapped zigner to scan
        #[arg(long)]
        qr: bool,
        /// label for the multisig wallet (used with --qr)
        #[arg(long, default_value = "")]
        label: String,
    },

    /// DKG round 2: process signed round1 broadcasts from peers
    DkgPart2 {
        /// your round1 secret state (hex, from dkg-part1)
        secret: String,
        /// signed round1 broadcasts from all other participants (hex, comma-separated)
        #[arg(short, long, value_delimiter = ',')]
        packages: Vec<String>,
        /// display QR for zigner instead of hex output
        #[arg(long)]
        qr: bool,
    },

    /// DKG round 3: finalize — produces key package + public key package
    DkgPart3 {
        /// your round2 secret state (hex, from dkg-part2)
        secret: String,
        /// signed round1 broadcasts from peers (hex, comma-separated)
        #[arg(short = 'r', long, value_delimiter = ',')]
        round1_packages: Vec<String>,
        /// signed round2 packages received from peers (hex, comma-separated)
        #[arg(short = 's', long, value_delimiter = ',')]
        round2_packages: Vec<String>,
        /// display QR for zigner instead of hex output
        #[arg(long)]
        qr: bool,
    },

    /// signing round 1: generate ephemeral-signed nonces + commitments
    SignRound1 {
        /// your ephemeral seed (hex, from dealer bundle or dkg-part3)
        ephemeral_seed: String,
        /// your key package (hex)
        key_package: String,
    },

    /// coordinator: generate signed randomizer (broadcast to all signers)
    Randomize {
        /// coordinator's ephemeral seed (hex)
        ephemeral_seed: String,
        /// message to sign (hex)
        message: String,
        /// signed commitments from all signers (hex, comma-separated)
        #[arg(short, long, value_delimiter = ',')]
        commitments: Vec<String>,
    },

    /// signing round 2: produce ephemeral-signed signature share
    SignRound2 {
        /// your ephemeral seed (hex)
        ephemeral_seed: String,
        /// your key package (hex)
        key_package: String,
        /// your nonces from round1 (hex, NOT the signed broadcast)
        nonces: String,
        /// message to sign (hex)
        message: String,
        /// signed randomizer from coordinator (hex)
        randomizer: String,
        /// signed commitments from all signers (hex, comma-separated)
        #[arg(short, long, value_delimiter = ',')]
        commitments: Vec<String>,
    },

    /// coordinator: aggregate signed shares into final signature
    Aggregate {
        /// public key package (hex)
        public_key_package: String,
        /// message that was signed (hex)
        message: String,
        /// signed randomizer (hex, from randomize step)
        randomizer: String,
        /// signed commitments from all signers (hex, comma-separated)
        #[arg(short, long, value_delimiter = ',')]
        commitments: Vec<String>,
        /// signed signature shares (hex, comma-separated)
        #[arg(short, long, value_delimiter = ',')]
        shares: Vec<String>,
    },

    /// derive the multisig wallet's Orchard receiving address
    DeriveAddress {
        /// public key package (hex, from dealer or dkg-part3)
        public_key_package: String,
        /// diversifier index (default 0)
        #[arg(short, long, default_value_t = 0)]
        index: u32,
        /// optional 32-byte spending-key seed hex for deterministic FVK/address derivation
        #[arg(long)]
        sk: Option<String>,
    },

    /// migrate FROST Ironwood funds into an NU8 Bonsai PQ transparent address (tu1.../tutest1...)
    MigratePq(Box<MigratePqArgs>),

    /// spend-authorize round 2: produce FROST share bound to sighash + alpha
    SpendSign {
        /// your key package (hex)
        key_package: String,
        /// your nonces from round1 (hex)
        nonces: String,
        /// transaction sighash (32 bytes hex)
        sighash: String,
        /// per-action alpha randomizer (32 bytes hex)
        alpha: String,
        /// signed commitments from all signers (hex, comma-separated)
        #[arg(short, long, value_delimiter = ',')]
        commitments: Vec<String>,
    },

    /// coordinator: aggregate FROST shares into Orchard SpendAuth signature
    SpendAggregate {
        /// public key package (hex)
        public_key_package: String,
        /// transaction sighash (32 bytes hex)
        sighash: String,
        /// per-action alpha randomizer (32 bytes hex)
        alpha: String,
        /// signed commitments from all signers (hex, comma-separated)
        #[arg(short, long, value_delimiter = ',')]
        commitments: Vec<String>,
        /// signature shares (hex, comma-separated)
        #[arg(short, long, value_delimiter = ',')]
        shares: Vec<String>,
    },
}

#[derive(Subcommand)]
pub enum MerchantAction {
    /// create a new payment request (unique diversified address)
    Create {
        /// amount in ZEC (e.g. 0.001), or "0" for any amount
        amount: String,

        /// label / memo for this request
        #[arg(long)]
        memo: Option<String>,

        /// permanent deposit address (exchange-style, accumulates deposits)
        #[arg(long)]
        deposit: bool,
    },

    /// list payment requests
    List {
        /// filter by status: pending, paid, forwarded, forward_failed
        #[arg(long)]
        status: Option<String>,
    },

    /// sync + match payments + optionally forward to cold storage
    Check {
        /// cold storage address (overrides env/db)
        #[arg(long, env = "ZCLI_FORWARD")]
        forward: Option<String>,

        /// minimum confirmation depth for matching payments
        #[arg(long, default_value_t = 10, env = "ZCLI_CONFIRMATIONS")]
        confirmations: u32,

        /// webhook URL to POST payment state
        #[arg(long, env = "ZCLI_WEBHOOK_URL")]
        webhook_url: Option<String>,

        /// HMAC-SHA256 secret for webhook signatures
        #[arg(long, env = "ZCLI_WEBHOOK_SECRET")]
        webhook_secret: Option<String>,
    },

    /// continuous sync + match + forward loop
    Watch {
        /// cold storage address (overrides env/db)
        #[arg(long, env = "ZCLI_FORWARD")]
        forward: Option<String>,

        /// minimum confirmation depth for matching payments
        #[arg(long, default_value_t = 10, env = "ZCLI_CONFIRMATIONS")]
        confirmations: u32,

        /// sync interval in seconds
        #[arg(long, default_value_t = 300)]
        interval: u64,

        /// write requests.json to this directory after each cycle (same-machine)
        #[arg(long)]
        dir: Option<String>,

        /// webhook URL to POST payment state (remote)
        #[arg(long, env = "ZCLI_WEBHOOK_URL")]
        webhook_url: Option<String>,

        /// HMAC-SHA256 secret for webhook signatures
        #[arg(long, env = "ZCLI_WEBHOOK_SECRET")]
        webhook_secret: Option<String>,

        /// exchange API QUIC address (e.g. "192.168.1.10:4433")
        #[arg(long, env = "ZCLI_QUIC")]
        quic: Option<String>,

        /// hex-encoded ed25519 pubkey of the exchange API (peer verification)
        #[arg(long, env = "ZCLI_PEER_KEY")]
        peer_key: Option<String>,
    },

    /// queue a withdrawal (payout from hot wallet)
    Withdraw {
        /// amount in ZEC (e.g. 0.5)
        amount: String,

        /// recipient address: t1.../u1...
        address: String,

        /// label / memo for this withdrawal
        #[arg(long)]
        memo: Option<String>,
    },

    /// list withdrawal requests
    WithdrawList {
        /// filter by status: pending, completed, failed, insufficient
        #[arg(long)]
        status: Option<String>,
    },

    /// set or show the default forward address
    SetForward {
        /// cold storage address to store (omit to show current)
        address: Option<String>,
    },
}

#[derive(clap::Args)]
pub struct MigratePqArgs {
    /// vault label or path to vault JSON (repeat t times for tagged DKG vaults)
    #[arg(long = "vault")]
    pub vaults: Vec<String>,
    /// FROST public key package (hex or path; required when not using --vault)
    #[arg(long)]
    pub pkp: Option<String>,
    /// Orchard FVK (96-byte hex or uview1.../uviewtest1...; optional with --vault or --sk)
    #[arg(long)]
    pub fvk: Option<String>,
    /// 32-byte viewing-key seed hex (for deterministic dealer/DKG vaults)
    #[arg(long)]
    pub sk: Option<String>,
    /// FROST signer key package (hex or path; repeat t times)
    #[arg(long = "key-package")]
    pub key_packages: Vec<String>,
    /// destination PQ transparent address (tu1.../tutest1...; defaults to this wallet's --pq address)
    #[arg(long)]
    pub to: Option<String>,
    /// PQ Bonsai account index used when --to is omitted
    #[arg(long, default_value_t = 0)]
    pub account: u32,
    /// amount in ZEC to migrate (omit to sweep all unspent Ironwood notes)
    #[arg(long)]
    pub amount: Option<String>,
    /// block height to start scanning Ironwood notes from (defaults to tip - 2000)
    #[arg(long)]
    pub birthday: Option<u32>,
    /// fee override in zatoshis (ZIP-317 auto-computed if omitted)
    #[arg(long)]
    pub fee: Option<u64>,
    /// build, prove, FROST-sign, and verify the v7 transaction without broadcasting
    #[arg(long)]
    pub dry_run: bool,
}
