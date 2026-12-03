// SPDX-License-Identifier: MIT
//! oafctl: OAF-Rust command-line front end.
//!
//! A pure command-line interface for DPI-based application filtering. All
//! management, feature-database, rule, and analysis operations are driven
//! from the command line; there is no web UI and no OpenWrt/UCI dependency.

mod output;

#[cfg(target_os = "linux")]
mod live;
#[cfg(target_os = "linux")]
mod nfqueue;
#[cfg(target_os = "linux")]
mod push;
#[cfg(target_os = "linux")]
mod rules;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use oaf_core::config::{default_config_path, normalize_mac, Config};
use oaf_core::feature::crypto::{decrypt_feature_file, encrypt_feature_file};
use oaf_core::feature::db::FeatureDb;
use oaf_core::feature::format::parse_feature_text;
use oaf_core::matcher::MatchContext;
use oaf_core::model::App;
use oaf_core::pcap::PcapReader;
use oaf_core::record::{compute_stats, FlowRecord, RecordStore};
use oaf_core::rule::{app_verdict, Verdict};

use output::{render, OutputFormat};

#[derive(Parser)]
#[command(
    name = "oafctl",
    version,
    about = "OAF-Rust: DPI-based application filtering from the command line"
)]
struct Cli {
    /// Configuration file path (default: platform config dir).
    #[arg(short = 'c', long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Feature database path (default: <config-dir>/feature.bin).
    #[arg(short = 'd', long, global = true, value_name = "PATH")]
    db: Option<PathBuf>,

    /// Output format.
    #[arg(long, global = true, value_enum, default_value = "table")]
    output: OutputFormat,

    /// Disable colored/ANSI output.
    #[arg(long, global = true)]
    no_color: bool,

    /// Skip TLS certificate verification (danger: testing only).
    #[arg(long, global = true)]
    insecure: bool,

    /// Custom CA certificate bundle in PEM format for HTTPS.
    #[arg(long, global = true, value_name = "FILE")]
    ca: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

/// TLS knobs set once in `main` and read by `https_request`.
static INSECURE_TLS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static CA_FILE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

#[derive(Subcommand)]
enum Commands {
    /// Get or set configuration.
    Config(ConfigCmd),
    /// Feature database and application signatures.
    Feature(FeatureCmd),
    /// Application filter rules.
    App(AppCmd),
    /// MAC address filter and device management.
    Mac(MacCmd),
    /// User/device management.
    User(UserCmd),
    /// Domain whitelist.
    Whitelist(WhitelistCmd),
    /// Flow records and statistics.
    Record(RecordCmd),
    /// Show engine/configuration/statistics summary.
    Status,
    /// Validate the environment and dependencies.
    Selfcheck,
    /// Offline pcap analysis (match + enforce + statistics).
    Analyze(AnalyzeCmd),
    /// Export unidentified flow features (signature feedback loop).
    Report(ReportCmd),
    /// Run the engine (offline pcap replay; live NFQUEUE engine requires Linux).
    Run(RunCmd),
}

#[derive(clap::Args)]
struct ConfigCmd {
    #[command(subcommand)]
    cmd: ConfigSub,
}

#[derive(Subcommand)]
enum ConfigSub {
    /// Show the full configuration.
    Show,
    /// Read one field (dot path, e.g. `appfilter.enable`).
    Get { key: String },
    /// Set one field from a JSON literal or string.
    Set { key: String, value: String },
}

#[derive(clap::Args)]
struct FeatureCmd {
    #[command(subcommand)]
    cmd: FeatureSub,
}

#[derive(Subcommand)]
enum FeatureSub {
    /// List applications.
    List {
        #[arg(long)]
        class: Option<u32>,
        #[arg(long)]
        search: Option<String>,
    },
    /// Show one application by id or name.
    Show { id_or_name: String },
    /// Decrypt an encrypted feature.bin to plaintext.
    Decrypt {
        #[arg(short, long, value_name = "FILE")]
        input: PathBuf,
        #[arg(short, long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Encrypt a plaintext signature file to feature.bin format.
    Encrypt {
        #[arg(long, value_name = "FILE")]
        input: PathBuf,
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        #[arg(long, value_name = "HEX")]
        nonce: Option<String>,
    },
    /// Validate a plaintext or encrypted feature database.
    Validate { file: PathBuf },
    /// Import a plaintext signature file into the active feature.bin.
    Import { file: PathBuf },
    /// Export the active feature database to plaintext.
    Export {
        #[arg(short, long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Download, validate and atomically apply a feature database.
    Update {
        #[arg(long, value_name = "URL")]
        url: String,
    },
    /// Pull the latest bundle from a signature server (manifest + sha256 verify).
    Sync {
        /// Server URL (default: `server.url` from the config).
        #[arg(long, value_name = "URL")]
        server: Option<String>,
    },
    /// Manage custom application signatures.
    Custom(CustomCmd),
    /// Test the matcher against a pcap capture.
    Test {
        #[arg(long, value_name = "FILE")]
        pcap: PathBuf,
        #[arg(long)]
        top: Option<usize>,
    },
}

#[derive(clap::Args)]
struct CustomCmd {
    #[command(subcommand)]
    cmd: CustomSub,
}

#[derive(Subcommand)]
enum CustomSub {
    /// List custom application signatures.
    List,
    /// Add a custom application (features like `tcp;;443;example.com;;`).
    Add {
        class_id: u32,
        name: String,
        #[arg(required = true, value_name = "FEATURE")]
        features: Vec<String>,
    },
    /// Remove a custom application by appid.
    Remove { appid: u32 },
}

#[derive(clap::Args)]
struct AppCmd {
    #[command(subcommand)]
    cmd: AppSub,
}

#[derive(Subcommand)]
enum AppSub {
    /// Enable application filtering.
    Enable,
    /// Disable application filtering.
    Disable,
    /// List application filter rules.
    List,
    /// Block applications (by id or name).
    Block { apps: Vec<String> },
    /// Unblock applications (by id or name).
    Unblock { apps: Vec<String> },
    /// Block an entire application class.
    BlockClass { classes: Vec<u32> },
    /// Unblock an application class.
    UnblockClass { classes: Vec<u32> },
}

#[derive(clap::Args)]
struct MacCmd {
    #[command(subcommand)]
    cmd: MacSub,
}

#[derive(Subcommand)]
enum MacSub {
    /// List known devices and blocked MACs.
    List,
    /// Add/update a device.
    Add {
        mac: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        user_id: Option<String>,
    },
    /// Remove a device.
    Remove { mac: String },
    /// Block a MAC address.
    Block { mac: String },
    /// Unblock a MAC address.
    Unblock { mac: String },
}

#[derive(clap::Args)]
struct UserCmd {
    #[command(subcommand)]
    cmd: UserSub,
}

#[derive(Subcommand)]
enum UserSub {
    /// List users/devices.
    List,
    /// Add a user/device. <mac> may be an IP address when the traffic reaches
    /// the sensor through a layer-3 hop (no client MAC is visible there).
    Add {
        mac: String,
        name: String,
        #[arg(long)]
        user_id: Option<String>,
    },
    /// Remove a user/device.
    Remove { mac: String },
    /// Show one device.
    Show { mac: String },
    /// Bind a name to a MAC (alias of add).
    Bind { mac: String, name: String },
}

#[derive(clap::Args)]
struct WhitelistCmd {
    #[command(subcommand)]
    cmd: WhitelistSub,
}

#[derive(Subcommand)]
enum WhitelistSub {
    List,
    Add { domain: String },
    Remove { domain: String },
    Clear,
}

#[derive(clap::Args)]
struct RecordCmd {
    #[command(subcommand)]
    cmd: RecordSub,
}

#[derive(Subcommand)]
enum RecordSub {
    /// List flow records.
    List {
        #[arg(long)]
        app: Option<String>,
        #[arg(long)]
        mac: Option<String>,
        /// Only records at/after this unix timestamp.
        #[arg(long)]
        since: Option<u64>,
        /// Only records at/before this unix timestamp.
        #[arg(long)]
        until: Option<u64>,
        /// Shortcut: start at now - N days.
        #[arg(long)]
        days: Option<u64>,
        /// Shortcut: start at now - N hours.
        #[arg(long)]
        hours: Option<u64>,
    },
    /// Aggregate statistics over all records.
    Stats {
        #[arg(long)]
        since: Option<u64>,
        #[arg(long)]
        until: Option<u64>,
        #[arg(long)]
        days: Option<u64>,
        #[arg(long)]
        hours: Option<u64>,
    },
    /// Per-app traffic table (recognised applications, largest first).
    Apps {
        #[arg(long)]
        since: Option<u64>,
        #[arg(long)]
        until: Option<u64>,
        #[arg(long)]
        days: Option<u64>,
        #[arg(long)]
        hours: Option<u64>,
    },
    /// Per-user (LAN client) traffic: which device used which app the most.
    Users {
        #[arg(long)]
        since: Option<u64>,
        #[arg(long)]
        until: Option<u64>,
        #[arg(long)]
        days: Option<u64>,
        #[arg(long)]
        hours: Option<u64>,
        /// Only rows whose app name contains this text.
        #[arg(long)]
        app: Option<String>,
        /// Only rows for this client (IP, or a MAC fragment).
        #[arg(long)]
        client: Option<String>,
        /// Keep only the top N rows by traffic (0 = all).
        #[arg(long, default_value_t = 20)]
        top: usize,
        /// Only rows whose MAC vendor / device class matches this text
        /// (e.g. 手机, 电脑, Apple, 虚拟机).
        #[arg(long)]
        device: Option<String>,
    },
    /// Delete all records.
    Clear,
}

/// Resolve a `--since/--until/--days/--hours` window into `(since, until)`.
fn record_window(
    since: Option<u64>,
    until: Option<u64>,
    days: Option<u64>,
    hours: Option<u64>,
) -> (u64, u64) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut start = since.unwrap_or(0);
    if let Some(d) = days {
        start = now.saturating_sub(d.saturating_mul(86_400));
    }
    if let Some(h) = hours {
        start = now.saturating_sub(h.saturating_mul(3_600));
    }
    (start, until.unwrap_or(0))
}

#[derive(clap::Args)]
struct AnalyzeCmd {
    #[arg(long, value_name = "FILE")]
    pcap: PathBuf,
    #[arg(long)]
    top: Option<usize>,
    /// Append classified flows to the record store.
    #[arg(long)]
    write: bool,
}

#[derive(clap::Args)]
struct RunCmd {
    /// Replay a pcap capture through the engine (offline mode).
    #[arg(long, value_name = "FILE")]
    pcap: Option<PathBuf>,
}

#[derive(clap::Args)]
struct ReportCmd {
    /// Pcap file to scan for unidentified flows.
    #[arg(long, value_name = "FILE")]
    pcap: PathBuf,
    /// Only report flows seen at least this many times.
    #[arg(long, default_value_t = 1)]
    min_count: u64,
    /// Keep only the top N flows (by count).
    #[arg(long)]
    top: Option<usize>,
    /// Write the report JSON to a file instead of stdout.
    #[arg(short, long, value_name = "FILE")]
    out: Option<PathBuf>,
    /// Upload the report to a signature-maintenance server (http://host:port).
    #[arg(long, value_name = "URL")]
    server: Option<String>,
}

fn main() {
    let cli = Cli::parse();
    INSECURE_TLS.store(cli.insecure, std::sync::atomic::Ordering::Relaxed);
    let _ = CA_FILE.set(cli.ca.as_ref().map(|p| p.to_string_lossy().into_owned()));
    if let Err(e) = run(&cli) {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn run(cli: &Cli) -> anyhow::Result<()> {
    match &cli.command {
        Commands::Config(c) => cmd_config(cli, &c.cmd),
        Commands::Feature(f) => cmd_feature(cli, &f.cmd),
        Commands::App(a) => cmd_app(cli, &a.cmd),
        Commands::Mac(m) => cmd_mac(cli, &m.cmd),
        Commands::User(u) => cmd_user(cli, &u.cmd),
        Commands::Whitelist(w) => cmd_whitelist(cli, &w.cmd),
        Commands::Record(r) => cmd_record(cli, &r.cmd),
        Commands::Status => cmd_status(cli),
        Commands::Selfcheck => cmd_selfcheck(cli),
        Commands::Analyze(a) => cmd_analyze(cli, a),
        Commands::Report(r) => cmd_report(cli, r),
        Commands::Run(r) => cmd_run(cli, r),
    }
}

// ---------------------------------------------------------------------------
// Paths and shared helpers
// ---------------------------------------------------------------------------

fn config_path(cli: &Cli) -> PathBuf {
    cli.config.clone().unwrap_or_else(default_config_path)
}

fn config_dir(cli: &Cli) -> PathBuf {
    config_path(cli)
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

fn feature_bin_path(cli: &Cli) -> PathBuf {
    cli.db
        .clone()
        .unwrap_or_else(|| config_dir(cli).join("feature.bin"))
}

fn custom_feature_path(cli: &Cli) -> PathBuf {
    config_dir(cli).join("custom_feature.cfg")
}

fn load_config(cli: &Cli) -> anyhow::Result<Config> {
    Ok(Config::load(&config_path(cli))?)
}

fn save_config(cli: &Cli, cfg: &Config) -> anyhow::Result<()> {
    cfg.save(&config_path(cli))?;
    Ok(())
}

fn empty_db() -> FeatureDb {
    FeatureDb {
        version: "(none)".into(),
        ..Default::default()
    }
}

fn load_base_db(cli: &Cli) -> anyhow::Result<FeatureDb> {
    let path = feature_bin_path(cli);
    if !path.exists() {
        return Ok(empty_db());
    }
    let bytes = fs::read(&path)?;
    if bytes.starts_with(b"OAF1") {
        Ok(FeatureDb::from_encrypted(&bytes)?)
    } else {
        Ok(FeatureDb::from_plaintext(&bytes)?)
    }
}

fn load_custom_db(cli: &Cli) -> anyhow::Result<FeatureDb> {
    let path = custom_feature_path(cli);
    if !path.exists() {
        return Ok(FeatureDb {
            version: "custom".into(),
            ..Default::default()
        });
    }
    let text = fs::read_to_string(&path)?;
    if text.contains("version ") {
        Ok(FeatureDb::parse(&text)?)
    } else {
        Ok(FeatureDb::parse(&format!("version custom\n{text}"))?)
    }
}

fn save_custom_db(cli: &Cli, db: &FeatureDb) -> anyhow::Result<()> {
    let path = custom_feature_path(cli);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&path, db.to_plaintext()?)?;
    Ok(())
}

fn load_combined_db(cli: &Cli) -> anyhow::Result<FeatureDb> {
    let mut base = load_base_db(cli)?;
    let custom = load_custom_db(cli)?;
    base.apps.extend(custom.apps);
    for (k, v) in custom.class_names {
        base.class_names.entry(k).or_insert(v);
    }
    Ok(base)
}

fn resolve_appid(db: &FeatureDb, s: &str) -> anyhow::Result<u32> {
    if let Ok(id) = s.parse::<u32>() {
        return Ok(id);
    }
    db.find_by_name(s)
        .map(|a| a.appid)
        .ok_or_else(|| anyhow::anyhow!("no such application: {s}"))
}

fn random_nonce() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x5eed_5eed_5eed_5eed)
}

fn parse_nonce(s: &str) -> anyhow::Result<u64> {
    let s = s.trim().trim_start_matches("0x");
    u64::from_str_radix(s, 16).map_err(|_| anyhow::anyhow!("invalid nonce (hex): {s}"))
}

fn print(cli: &Cli, value: &Value) {
    println!("{}", render(value, cli.output));
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

fn cmd_config(cli: &Cli, cmd: &ConfigSub) -> anyhow::Result<()> {
    match cmd {
        ConfigSub::Show => {
            let cfg = load_config(cli)?;
            print(cli, &serde_json::to_value(&cfg)?);
        }
        ConfigSub::Get { key } => {
            let cfg = load_config(cli)?;
            print(cli, &cfg.get(key)?);
        }
        ConfigSub::Set { key, value } => {
            let mut cfg = load_config(cli)?;
            cfg.set(key, value)?;
            save_config(cli, &cfg)?;
            println!("set {key} = {value}");
        }
    }
    Ok(())
}

fn cmd_feature(cli: &Cli, cmd: &FeatureSub) -> anyhow::Result<()> {
    match cmd {
        FeatureSub::List { class, search } => {
            let db = load_combined_db(cli)?;
            let apps = db.list(*class, search.as_deref());
            let items: Vec<Value> = apps
                .iter()
                .map(|a| {
                    json!({
                        "appid": a.appid,
                        "name": a.name,
                        "class_id": a.class_id,
                        "class": db.class_name(a.class_id).unwrap_or(""),
                        "features": a.features.len(),
                    })
                })
                .collect();
            print(cli, &Value::Array(items));
        }
        FeatureSub::Show { id_or_name } => {
            let db = load_combined_db(cli)?;
            let appid = resolve_appid(&db, id_or_name)?;
            let app = db
                .find_by_id(appid)
                .ok_or_else(|| anyhow::anyhow!("no such application: {id_or_name}"))?;
            let features: Vec<Value> = app
                .features
                .iter()
                .map(|f| {
                    json!({
                        "protocol": f.protocol.to_string(),
                        "dest_port": f.dest_port.map(|p| p.to_string()).unwrap_or_default(),
                        "domain": f.domain.clone().unwrap_or_default(),
                        "uri": f.uri.clone().unwrap_or_default(),
                        "payload": oaf_core::feature::format::payload_to_text(&f.payloads),
                    })
                })
                .collect();
            print(
                cli,
                &json!({
                    "appid": app.appid,
                    "name": app.name,
                    "class_id": app.class_id,
                    "class": db.class_name(app.class_id).unwrap_or(""),
                    "features": features,
                }),
            );
        }
        FeatureSub::Decrypt { input, out } => {
            let bytes = fs::read(input)?;
            let plain = decrypt_feature_file(&bytes)?;
            fs::write(out, &plain)?;
            println!("decrypted {} bytes -> {}", plain.len(), out.display());
        }
        FeatureSub::Encrypt { input, out, nonce } => {
            let plain = fs::read(input)?;
            let nonce = match nonce {
                Some(s) => parse_nonce(s)?,
                None => random_nonce(),
            };
            let enc = encrypt_feature_file(&plain, nonce);
            fs::write(out, &enc)?;
            println!("encrypted {} bytes -> {}", plain.len(), out.display());
        }
        FeatureSub::Validate { file } => {
            let bytes = fs::read(file)?;
            let db = if bytes.starts_with(b"OAF1") {
                FeatureDb::from_encrypted(&bytes)?
            } else {
                FeatureDb::from_plaintext(&bytes)?
            };
            print(
                cli,
                &json!({
                    "valid": true,
                    "version": db.version,
                    "apps": db.app_count(),
                    "classes": db.classes().len(),
                }),
            );
        }
        FeatureSub::Import { file } => {
            let plain = fs::read(file)?;
            let db = FeatureDb::from_plaintext(&plain)?;
            let nonce = random_nonce();
            let enc = encrypt_feature_file(&plain, nonce);
            install_feature_bin(cli, &enc)?;
            println!(
                "imported feature db {} ({} apps) -> {}",
                db.version,
                db.app_count(),
                feature_bin_path(cli).display()
            );
        }
        FeatureSub::Export { out } => {
            let db = load_base_db(cli)?;
            let plain = db.to_plaintext()?;
            match out {
                Some(path) => fs::write(path, &plain)?,
                None => println!("{plain}"),
            }
        }
        FeatureSub::Update { url } => {
            let resp = download(url)?;
            let db = if resp.starts_with(b"OAF1") {
                FeatureDb::from_encrypted(&resp)?
            } else {
                FeatureDb::from_plaintext(&resp)?
            };
            install_feature_bin(cli, &resp)?;
            println!(
                "updated feature db to {} ({} apps)",
                db.version,
                db.app_count()
            );
        }
        FeatureSub::Sync { server } => {
            let url = match server {
                Some(s) => s.clone(),
                None => {
                    let cfg = load_config(cli)?;
                    if cfg.server.url.is_empty() {
                        anyhow::bail!(
                            "no server URL: set `server.url` in the config or pass --server"
                        );
                    }
                    cfg.server.url.clone()
                }
            };
            let (version, apps) = sync_from_server(cli, &url)?;
            println!("synced feature db to version {version} ({apps} apps)");
        }
        FeatureSub::Custom(c) => cmd_custom(cli, &c.cmd)?,
        FeatureSub::Test { pcap, top } => {
            let db = load_combined_db(cli)?;
            let mut flows = classify_pcap(pcap, &db)?;
            if let Some(n) = top {
                flows.truncate(*n);
            }
            print(cli, &Value::Array(flows));
        }
    }
    Ok(())
}

fn cmd_custom(cli: &Cli, cmd: &CustomSub) -> anyhow::Result<()> {
    match cmd {
        CustomSub::List => {
            let db = load_custom_db(cli)?;
            let items: Vec<Value> = db
                .apps
                .iter()
                .map(|a| json!({ "appid": a.appid, "name": a.name, "class_id": a.class_id, "features": a.features.len() }))
                .collect();
            print(cli, &Value::Array(items));
        }
        CustomSub::Add {
            class_id,
            name,
            features,
        } => {
            if *class_id == 0 {
                anyhow::bail!("class_id must be >= 1");
            }
            let mut feats = Vec::new();
            for f in features {
                feats.push(parse_feature_text(f)?);
            }
            let mut db = load_custom_db(cli)?;
            let appid = db
                .apps
                .iter()
                .map(|a| a.appid)
                .max()
                .map_or(90000, |m| m + 1);
            db.apps.push(App {
                appid,
                name: name.to_string(),
                class_id: *class_id,
                features: feats,
            });
            db.apps.sort_by_key(|a| a.appid);
            save_custom_db(cli, &db)?;
            println!("added custom app {appid} ({name}) in class {class_id}");
        }
        CustomSub::Remove { appid } => {
            let mut db = load_custom_db(cli)?;
            let before = db.apps.len();
            db.apps.retain(|a| a.appid != *appid);
            if db.apps.len() == before {
                anyhow::bail!("no custom app with appid {appid}");
            }
            save_custom_db(cli, &db)?;
            println!("removed custom app {appid}");
        }
    }
    Ok(())
}

fn cmd_app(cli: &Cli, cmd: &AppSub) -> anyhow::Result<()> {
    match cmd {
        AppSub::Enable | AppSub::Disable => {
            let mut cfg = load_config(cli)?;
            cfg.appfilter.enable = matches!(cmd, AppSub::Enable);
            save_config(cli, &cfg)?;
            println!("appfilter enable = {}", cfg.appfilter.enable);
        }
        AppSub::List => {
            let cfg = load_config(cli)?;
            let db = load_combined_db(cli)?;
            let blocked: Vec<Value> = cfg
                .appfilter
                .blocked_apps
                .iter()
                .map(|id| {
                    let app = db.find_by_id(*id);
                    json!({
                        "appid": id,
                        "name": app.map(|a| a.name.as_str()).unwrap_or("?"),
                    })
                })
                .collect();
            let classes: Vec<Value> = cfg
                .appfilter
                .blocked_classes
                .iter()
                .map(|c| json!({ "class_id": c, "class": db.class_name(*c).unwrap_or("") }))
                .collect();
            print(
                cli,
                &json!({ "enable": cfg.appfilter.enable, "blocked_apps": blocked, "blocked_classes": classes }),
            );
        }
        AppSub::Block { apps } | AppSub::Unblock { apps } => {
            let mut cfg = load_config(cli)?;
            let db = load_combined_db(cli)?;
            let block = matches!(cmd, AppSub::Block { .. });
            for s in apps {
                let id = resolve_appid(&db, s)?;
                if block {
                    cfg.block_app(id);
                } else {
                    cfg.unblock_app(id);
                }
            }
            save_config(cli, &cfg)?;
            println!(
                "{} {} apps",
                if block { "blocked" } else { "unblocked" },
                apps.len()
            );
        }
        AppSub::BlockClass { classes } | AppSub::UnblockClass { classes } => {
            let mut cfg = load_config(cli)?;
            let block = matches!(cmd, AppSub::BlockClass { .. });
            for c in classes {
                if block {
                    cfg.block_class(*c);
                } else {
                    cfg.unblock_class(*c);
                }
            }
            save_config(cli, &cfg)?;
            println!(
                "{} {} classes",
                if block { "blocked" } else { "unblocked" },
                classes.len()
            );
        }
    }
    Ok(())
}

fn cmd_mac(cli: &Cli, cmd: &MacSub) -> anyhow::Result<()> {
    match cmd {
        MacSub::List => {
            let cfg = load_config(cli)?;
            print(
                cli,
                &json!({ "devices": cfg.devices, "blocked_macs": cfg.macfilter.blocked_macs }),
            );
        }
        MacSub::Add { mac, name, user_id } => {
            let mut cfg = load_config(cli)?;
            cfg.upsert_device(
                mac,
                name.as_deref().unwrap_or(""),
                user_id.as_deref().unwrap_or(""),
            );
            save_config(cli, &cfg)?;
            println!("added device {}", normalize_mac(mac));
        }
        MacSub::Remove { mac } => {
            let mut cfg = load_config(cli)?;
            if cfg.remove_device(mac) {
                save_config(cli, &cfg)?;
                println!("removed device {}", normalize_mac(mac));
            } else {
                anyhow::bail!("no device with mac {mac}");
            }
        }
        MacSub::Block { mac } => {
            let mut cfg = load_config(cli)?;
            cfg.block_mac(mac);
            save_config(cli, &cfg)?;
            println!("blocked mac {}", normalize_mac(mac));
        }
        MacSub::Unblock { mac } => {
            let mut cfg = load_config(cli)?;
            cfg.unblock_mac(mac);
            save_config(cli, &cfg)?;
            println!("unblocked mac {}", normalize_mac(mac));
        }
    }
    Ok(())
}

/// Display an identifier that may be a MAC or an IP.
fn user_ident(ident: &str) -> String {
    if ident.trim().parse::<std::net::IpAddr>().is_ok() {
        ident.trim().to_string()
    } else {
        normalize_mac(ident)
    }
}
fn cmd_user(cli: &Cli, cmd: &UserSub) -> anyhow::Result<()> {
    match cmd {
        UserSub::List => {
            let cfg = load_config(cli)?;
            print(cli, &serde_json::to_value(&cfg.devices)?);
        }
        UserSub::Add { mac, name, user_id } => {
            let mut cfg = load_config(cli)?;
            cfg.upsert_device(mac, name, user_id.as_deref().unwrap_or(""));
            save_config(cli, &cfg)?;
            println!("added user {name} ({})", user_ident(mac));
        }
        UserSub::Bind { mac, name } => {
            let mut cfg = load_config(cli)?;
            cfg.upsert_device(mac, name, "");
            save_config(cli, &cfg)?;
            println!("bound {name} to {}", user_ident(mac));
        }
        UserSub::Remove { mac } => {
            let mut cfg = load_config(cli)?;
            if cfg.remove_device(mac) {
                save_config(cli, &cfg)?;
                println!("removed user {}", user_ident(mac));
            } else {
                anyhow::bail!("no user with mac {mac}");
            }
        }
        UserSub::Show { mac } => {
            let cfg = load_config(cli)?;
            let mac_n = normalize_mac(mac);
            match cfg.devices.iter().find(|d| d.mac == mac_n) {
                Some(d) => print(cli, &serde_json::to_value(d)?),
                None => anyhow::bail!("no user with mac {mac}"),
            }
        }
    }
    Ok(())
}

fn cmd_whitelist(cli: &Cli, cmd: &WhitelistSub) -> anyhow::Result<()> {
    match cmd {
        WhitelistSub::List => {
            let cfg = load_config(cli)?;
            print(cli, &serde_json::to_value(&cfg.whitelist_domains)?);
        }
        WhitelistSub::Add { domain } => {
            let mut cfg = load_config(cli)?;
            cfg.add_whitelist_domain(domain);
            save_config(cli, &cfg)?;
            println!("whitelisted {domain}");
        }
        WhitelistSub::Remove { domain } => {
            let mut cfg = load_config(cli)?;
            cfg.remove_whitelist_domain(domain);
            save_config(cli, &cfg)?;
            println!("removed {domain} from whitelist");
        }
        WhitelistSub::Clear => {
            let mut cfg = load_config(cli)?;
            cfg.whitelist_domains.clear();
            save_config(cli, &cfg)?;
            println!("cleared whitelist");
        }
    }
    Ok(())
}

fn cmd_record(cli: &Cli, cmd: &RecordSub) -> anyhow::Result<()> {
    let cfg = load_config(cli)?;
    let store = RecordStore::new(cfg.record.data_path.clone());
    match cmd {
        RecordSub::List {
            app,
            mac,
            since,
            until,
            days,
            hours,
        } => {
            let (s, u) = record_window(*since, *until, *days, *hours);
            let mut records = store.read_range(s, u)?;
            if let Some(a) = app {
                records.retain(|r| r.app_name.eq_ignore_ascii_case(a));
            }
            if let Some(m) = mac {
                records.retain(|r| r.src_mac.eq_ignore_ascii_case(m));
            }
            print(cli, &serde_json::to_value(&records)?);
        }
        RecordSub::Stats {
            since,
            until,
            days,
            hours,
        } => {
            let (s, u) = record_window(*since, *until, *days, *hours);
            let stats = match store.index_stats(s, u, store.index_interval())? {
                Some(st) => st,
                None => {
                    let records = store.read_range(s, u)?;
                    oaf_core::record::compute_stats(&records)
                }
            };
            print(cli, &serde_json::to_value(&stats)?);
        }
        RecordSub::Apps {
            since,
            until,
            days,
            hours,
        } => {
            let (s, u) = record_window(*since, *until, *days, *hours);
            let stats = match store.index_stats(s, u, store.index_interval())? {
                Some(st) => st,
                None => {
                    let records = store.read_range(s, u)?;
                    oaf_core::record::compute_stats(&records)
                }
            };
            let mut rows = stats.by_app.clone();
            rows.sort_by_key(|r| std::cmp::Reverse(r.bytes));
            println!(
                "{:<26} {:>8} {:>9} {:>12} {:>10}",
                "app", "appid", "flows", "traffic", "blocked"
            );
            for r in &rows {
                println!(
                    "{:<26} {:>8} {:>9} {:>12} {:>10}",
                    r.app_name,
                    r.appid,
                    r.flows,
                    human_bytes(r.bytes),
                    r.blocked_flows
                );
            }
            println!(
                "total: {} flows, {}",
                stats.total_flows,
                human_bytes(stats.total_bytes)
            );
        }
        RecordSub::Users {
            since,
            until,
            days,
            hours,
            app,
            client,
            top,
            device,
        } => {
            let (s, u) = record_window(*since, *until, *days, *hours);
            let interval = store.index_interval();
            // Prefer the index; fall back to a scan when it is missing or stale.
            let mut idx = oaf_core::record::StatsIndex::from_json(
                &fs::read_to_string(store.index_path()).unwrap_or_default(),
            );
            let mut rows =
                idx.client_stats(s, u, interval, app.as_deref(), client.as_deref(), *top);
            if rows.is_none() {
                idx = oaf_core::record::StatsIndex::default();
                for r in store.read_range(s, u)? {
                    idx.add(&r, interval);
                }
                idx.saved_at = 0;
                rows = idx.client_stats(s, u, interval, app.as_deref(), client.as_deref(), *top);
            }
            let rows = rows.unwrap_or_default();
            if matches!(cli.output, OutputFormat::Json) {
                print(cli, &serde_json::to_value(&rows)?);
            } else {
                // Resolve MAC -> configured device/user name, so the table reads
                // "which person", not just "which IP".
                let names: std::collections::BTreeMap<String, String> = cfg
                    .devices
                    .iter()
                    .map(|d| {
                        let label = if d.name.is_empty() {
                            d.user_id.clone()
                        } else {
                            d.name.clone()
                        };
                        (d.mac.to_ascii_lowercase(), label)
                    })
                    .collect();
                let ip_names: std::collections::BTreeMap<String, String> = cfg
                    .devices
                    .iter()
                    .filter(|d| !d.ip.is_empty())
                    .map(|d| {
                        let l = if d.name.is_empty() {
                            d.user_id.clone()
                        } else {
                            d.name.clone()
                        };
                        (d.ip.clone(), l)
                    })
                    .collect();
                let label = |r: &oaf_core::record::ClientAppStat| {
                    let by_mac = names
                        .get(&r.mac.to_ascii_lowercase())
                        .filter(|n| !n.is_empty());
                    let by_ip = ip_names.get(&r.client).filter(|n| !n.is_empty()).or(by_mac);
                    match by_ip {
                        Some(n) => format!("{n} [{}]", r.client),
                        None => r.client.clone(),
                    }
                };
                let rows: Vec<_> = rows
                    .iter()
                    .filter(|r| match device.as_deref() {
                        None => true,
                        Some(q) => {
                            let q = q.to_ascii_lowercase();
                            oaf_core::oui::describe(&r.mac)
                                .to_ascii_lowercase()
                                .contains(&q)
                        }
                    })
                    .filter(|r| match client.as_deref() {
                        None => true,
                        Some(q) => {
                            let q = q.to_ascii_lowercase();
                            let n = names
                                .get(&r.mac.to_ascii_lowercase())
                                .map(|s| s.to_ascii_lowercase())
                                .unwrap_or_default();
                            n.contains(&q) || r.client.to_ascii_lowercase().contains(&q)
                        }
                    })
                    .collect();
                println!(
                    "{:<32} {:<20} {:<22} {:<24} {:>8} {:>11}",
                    "client", "mac", "device", "app", "flows", "traffic"
                );
                println!("{}", "-".repeat(124));
                for r in &rows {
                    println!(
                        "{:<32} {:<20} {:<22} {:<24} {:>8} {:>11}",
                        label(r),
                        if r.mac.is_empty() { "-" } else { &r.mac },
                        crate::trunc(&oaf_core::oui::describe(&r.mac), 22),
                        r.app_name,
                        r.flows,
                        human_bytes(r.bytes)
                    );
                }
                let clients: std::collections::BTreeSet<String> =
                    rows.iter().map(|r| r.client.clone()).collect();
                let total: u64 = rows.iter().map(|r| r.bytes).sum();
                println!(
                    "共 {} 行 / {} 个客户端，合计 {}",
                    rows.len(),
                    clients.len(),
                    human_bytes(total)
                );
            }
        }
        RecordSub::Clear => {
            store.clear()?;
            println!("cleared records");
        }
    }
    Ok(())
}

/// Truncate to `n` characters (multi-byte safe) with an ellipsis.
fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    let mut out: String = s.chars().take(n.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn human_bytes(n: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1}{}", U[i])
}

fn cmd_status(cli: &Cli) -> anyhow::Result<()> {
    let cfg = load_config(cli)?;
    let db = load_combined_db(cli)?;
    let stats = RecordStore::new(cfg.record.data_path.clone()).stats()?;
    print(
        cli,
        &json!({
            "config": config_path(cli).display().to_string(),
            "feature_db": {
                "path": feature_bin_path(cli).display().to_string(),
                "version": db.version,
                "apps": db.app_count(),
                "classes": db.classes().len(),
            },
            "appfilter": { "enable": cfg.appfilter.enable, "blocked_apps": cfg.appfilter.blocked_apps.len(), "blocked_classes": cfg.appfilter.blocked_classes.len() },
            "macfilter": { "enable": cfg.macfilter.enable, "blocked_macs": cfg.macfilter.blocked_macs.len() },
            "devices": cfg.devices.len(),
            "whitelist_domains": cfg.whitelist_domains.len(),
            "records": stats.total_flows,
        }),
    );
    Ok(())
}

fn cmd_selfcheck(cli: &Cli) -> anyhow::Result<()> {
    let cfg = load_config(cli)?;
    let db = load_base_db(cli)?;
    let cfg_ok = load_config(cli).is_ok();
    let db_ok = !db.version.is_empty() && db.version != "(none)";
    let live_engine = cfg!(target_os = "linux");
    print(
        cli,
        &json!({
            "os": std::env::consts::OS,
            "config_file": config_path(cli).display().to_string(),
            "config_valid": cfg_ok,
            "feature_db": feature_bin_path(cli).display().to_string(),
            "feature_db_loaded": db_ok,
            "feature_db_apps": db.app_count(),
            "record_dir": cfg.record.data_path,
            "live_engine_available": live_engine,
            "note": if live_engine { "live NFQUEUE enforcement requires Linux + root + libnetfilter_queue" } else { "live engine unavailable on this platform; offline pcap analysis works" },
        }),
    );
    Ok(())
}

fn cmd_analyze(cli: &Cli, a: &AnalyzeCmd) -> anyhow::Result<()> {
    let cfg = load_config(cli)?;
    let db = load_combined_db(cli)?;
    let records = analyze_pcap(&a.pcap, &db, Some(&cfg))?;
    if a.write {
        let store = RecordStore::new(cfg.record.data_path.clone());
        for r in &records {
            store.append(r)?;
        }
    }
    let stats = compute_stats(&records);
    print(cli, &serde_json::to_value(&stats)?);
    Ok(())
}

fn cmd_report(cli: &Cli, r: &ReportCmd) -> anyhow::Result<()> {
    let db = load_combined_db(cli)?;
    let mut flows = oaf_core::report::extract_unknown(&r.pcap, &db)?;
    flows.retain(|f| f.count >= r.min_count);
    if let Some(n) = r.top {
        flows.truncate(n);
    }
    let report = oaf_core::report::build_report(&db, flows);
    let json = serde_json::to_string_pretty(&report)?;

    if let Some(server) = &r.server {
        let url = format!("{}/v1/report", server.trim_end_matches('/'));
        let resp = http_post(&url, json.as_bytes())?;
        println!(
            "uploaded {} unknown flows to {server}: {}",
            report.flows.len(),
            String::from_utf8_lossy(&resp).trim()
        );
    }
    match &r.out {
        Some(path) => {
            fs::write(path, &json)?;
            println!(
                "report written to {} ({} unknown flows)",
                path.display(),
                report.flows.len()
            );
        }
        None => {
            if r.server.is_none() {
                print(cli, &serde_json::to_value(&report)?);
            }
        }
    }
    Ok(())
}

/// Parse "HH:MM" into `(hour, minute)`.
fn parse_hhmm(s: &str) -> Option<(u32, u32)> {
    let (h, m) = s.split_once(':')?;
    let h: u32 = h.trim().parse().ok()?;
    let m: u32 = m.trim().parse().ok()?;
    (h <= 23 && m <= 59).then_some((h, m))
}

/// Return a per-day slot id once the local `HH:MM` target has passed today.
#[cfg(unix)]
fn daily_slot(sync_at: &str) -> Option<String> {
    let (th, tmin) = parse_hhmm(sync_at)?;
    // SAFETY: `localtime_r` writes into `t` on success and returns non-null.
    let now = unsafe { libc::time(std::ptr::null_mut()) };
    let mut t: libc::tm = unsafe { std::mem::zeroed() };
    let ok = unsafe { !libc::localtime_r(&now, &mut t).is_null() };
    if !ok {
        return None;
    }
    if (t.tm_hour as u32, t.tm_min as u32) < (th, tmin) {
        return None;
    }
    Some(format!(
        "{}-{}-{}",
        t.tm_year + 1900,
        t.tm_mon + 1,
        t.tm_mday
    ))
}

/// Non-Unix fallback: use UTC (deployment targets are Linux).
#[cfg(not(unix))]
fn daily_slot(sync_at: &str) -> Option<String> {
    let (th, tm) = parse_hhmm(sync_at)?;
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cur = (((secs / 3600) % 24) as u32, ((secs / 60) % 60) as u32);
    if cur < (th, tm) {
        return None;
    }
    Some((secs / 86400).to_string())
}

fn cmd_run(cli: &Cli, r: &RunCmd) -> anyhow::Result<()> {
    match &r.pcap {
        Some(pcap) => {
            let cfg = load_config(cli)?;
            let db = load_combined_db(cli)?;
            let records = analyze_pcap(pcap, &db, Some(&cfg))?;
            let stats = compute_stats(&records);
            print(cli, &serde_json::to_value(&stats)?);
        }
        None => {
            // Keep a supervised daemon alive: live capture / nfqueue
            // enforcement (Linux) feeds the traffic table, plus a daily
            // feature-library auto-sync.
            let cfg = load_config(cli)?;
            let db = load_combined_db(cli)?;

            #[cfg(target_os = "linux")]
            {
                rules::install_signal_handlers();
                if cfg.global.nfqueue > 0 && cfg.global.auto_rule {
                    match rules::install(cfg.global.nfqueue, &cfg.global.nfqueue_chain) {
                        Ok(()) => eprintln!(
                            "oafd: installed iptables rule: -I {} -j NFQUEUE --queue-num {} --queue-bypass",
                            cfg.global.nfqueue_chain, cfg.global.nfqueue
                        ),
                        Err(e) => eprintln!("oafd: rule install failed: {e:#}"),
                    }
                }
                let cfg2 = cfg.clone();
                let db2 = db.clone();
                let nfq = cfg.global.nfqueue;
                std::thread::spawn(move || {
                    if nfq > 0 {
                        if let Err(e) = nfqueue::run(&cfg2, &db2, nfq) {
                            eprintln!("oafd: nfqueue stopped: {e:#}");
                        }
                    } else if let Err(e) = live::run_capture(cfg2, db2) {
                        eprintln!("oafd: live capture stopped: {e:#}");
                    }
                });
            }
            eprintln!(
                "oafd: engine started 鈥?{} apps loaded, appfilter={}",
                db.app_count(),
                cfg.appfilter.enable
            );

            let auto = cfg.server.auto_sync && !cfg.server.url.is_empty();
            let sync_at = cfg.server.sync_at.clone();
            let server = cfg.server.url.clone();
            if auto {
                eprintln!("oafd: auto-sync enabled (daily at {sync_at} local, server {server})");
            }
            let mut last_slot: Option<String> = None;
            loop {
                #[cfg(target_os = "linux")]
                if rules::shutdown_requested() {
                    break;
                }
                if auto {
                    if let Some(slot) = daily_slot(&sync_at) {
                        if last_slot.as_deref() != Some(slot.as_str()) {
                            match sync_from_server(cli, &server) {
                                Ok((v, n)) => {
                                    eprintln!("oafd: auto-synced feature db to {v} ({n} apps)")
                                }
                                Err(e) => eprintln!("oafd: auto-sync failed: {e:#}"),
                            }
                            last_slot = Some(slot);
                        }
                    }
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            #[cfg(target_os = "linux")]
            if cfg.global.nfqueue > 0 && cfg.global.auto_rule {
                rules::remove(cfg.global.nfqueue, &cfg.global.nfqueue_chain);
                eprintln!("oafd: removed iptables nfqueue rule");
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Feature DB install + pcap analysis helpers
// ---------------------------------------------------------------------------

/// Pull the manifest + bundle from a server, verify it, and install it.
/// Returns `(version, app_count)`.
fn sync_from_server(cli: &Cli, server: &str) -> anyhow::Result<(String, usize)> {
    let base = server.trim_end_matches('/');
    let manifest_bytes = download(&format!("{base}/v1/manifest"))?;
    let m: serde_json::Value = serde_json::from_slice(&manifest_bytes)?;
    let version = m["version"].as_str().unwrap_or("").to_string();
    let expected_sha = m["sha256"].as_str().unwrap_or("").to_string();
    let signature = m["signature"].as_str().map(str::to_string);
    let url_path = m["url"].as_str().unwrap_or("/v1/feature.bin").to_string();

    let bin = download(&format!("{base}{url_path}"))?;

    // Verify the HMAC signature when the server signed the manifest.
    if let Some(sig) = &signature {
        let cfg = load_config(cli)?;
        let key = oaf_core::hash::parse_hex_32(&cfg.global.sign_key).ok_or_else(|| {
            anyhow::anyhow!(
                "manifest is signed but no sign_key is configured \
                 (set global.sign_key to the 64-char hex key)"
            )
        })?;
        let msg = format!("{version}:{expected_sha}");
        let expect = oaf_core::hash::hex(&oaf_core::hash::hmac_sha256(&key, msg.as_bytes()));
        if expect != *sig {
            anyhow::bail!("signature verification failed");
        }
    }

    if !expected_sha.is_empty() {
        let actual = oaf_core::hash::hex(&oaf_core::hash::sha256(&bin));
        if actual != expected_sha {
            anyhow::bail!("sha256 mismatch: manifest={expected_sha} actual={actual}");
        }
    }
    let db = FeatureDb::from_encrypted(&bin)?; // validate (decrypt + parse)
    install_feature_bin(cli, &bin)?;
    Ok((db.version.clone(), db.app_count()))
}

fn install_feature_bin(cli: &Cli, bytes: &[u8]) -> anyhow::Result<()> {
    let target = feature_bin_path(cli);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    // Back up the existing database, then atomically replace.
    if target.exists() {
        let backup = target.with_extension("bin.bak");
        fs::copy(&target, &backup)?;
    }
    let tmp = target.with_extension("bin.tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, &target)?;
    Ok(())
}

fn classify_pcap(path: &Path, db: &FeatureDb) -> anyhow::Result<Vec<Value>> {
    let bytes = fs::read(path)?;
    let bytes = oaf_core::pcap::normalize(&bytes)?;
    let mut reader = PcapReader::parse(bytes.as_ref())?;
    let mut out = Vec::new();
    while let Some(pkt) = reader.next_parsed()? {
        let ctx = MatchContext {
            protocol: pkt.protocol,
            dest_port: Some(oaf_core::filter::service_port(
                &pkt.dst_ip,
                pkt.src_port,
                pkt.dst_port,
            )),
            payload: &pkt.payload,
            host: pkt.host.as_deref(),
            uri: pkt.uri.as_deref(),
        };
        let app = db.match_app(&ctx);
        out.push(json!({
            "src_ip": pkt.src_ip,
            "dst_ip": pkt.dst_ip,
            "dst_port": pkt.dst_port,
            "protocol": pkt.protocol.to_string(),
            "host": pkt.host.unwrap_or_default(),
            "appid": app.map(|a| a.appid).unwrap_or(0),
            "app_name": app.map(|a| a.name.clone()).unwrap_or_else(|| "unknown".into()),
            "bytes": pkt.payload.len(),
        }));
    }
    Ok(out)
}

fn analyze_pcap(
    path: &Path,
    db: &FeatureDb,
    cfg: Option<&Config>,
) -> anyhow::Result<Vec<FlowRecord>> {
    let bytes = fs::read(path)?;
    let bytes = oaf_core::pcap::normalize(&bytes)?;
    let mut reader = PcapReader::parse(bytes.as_ref())?;
    let mut records = Vec::new();
    while let Some(pkt) = reader.next_parsed()? {
        let ctx = MatchContext {
            protocol: pkt.protocol,
            dest_port: Some(oaf_core::filter::service_port(
                &pkt.dst_ip,
                pkt.src_port,
                pkt.dst_port,
            )),
            payload: &pkt.payload,
            host: pkt.host.as_deref(),
            uri: pkt.uri.as_deref(),
        };
        let app = db.match_app(&ctx);
        let blocked = cfg
            .map(|c| matches!(app_verdict(c, app), Verdict::Block { .. }))
            .unwrap_or(false);
        records.push(FlowRecord {
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            src_mac: String::new(),
            src_ip: pkt.src_ip,
            dst_ip: pkt.dst_ip,
            src_port: pkt.src_port,
            dst_port: pkt.dst_port,
            protocol: pkt.protocol.to_string(),
            appid: app.map(|a| a.appid).unwrap_or(0),
            app_name: app
                .map(|a| a.name.clone())
                .unwrap_or_else(|| "unknown".into()),
            bytes: pkt.payload.len() as u64,
            blocked,
        });
    }
    Ok(records)
}

/// Minimal plain-HTTP request (no external HTTP client dependency).
///
/// Note: HTTPS is intentionally not implemented here to keep the dependency
/// surface small; use `oafctl feature import <file>` after downloading a
/// database out-of-band when HTTPS is required.
fn tls_opts() -> oaf_core::client::TlsOptions {
    oaf_core::client::TlsOptions {
        insecure: INSECURE_TLS.load(std::sync::atomic::Ordering::Relaxed),
        ca_file: CA_FILE.get().and_then(|p| p.clone()).map(PathBuf::from),
    }
}

fn http_request(method: &str, url: &str, body: &[u8]) -> anyhow::Result<Vec<u8>> {
    http_request_h(method, url, body, &[])
}

/// HTTP request with optional extra headers (shared client in `oaf-core`).
fn http_request_h(
    method: &str,
    url: &str,
    body: &[u8],
    headers: &[(&str, &str)],
) -> anyhow::Result<Vec<u8>> {
    Ok(oaf_core::client::request(
        &tls_opts(),
        method,
        url,
        body,
        headers,
    )?)
}

fn download(url: &str) -> anyhow::Result<Vec<u8>> {
    http_request("GET", url, b"")
}

fn http_post(url: &str, body: &[u8]) -> anyhow::Result<Vec<u8>> {
    http_request("POST", url, body)
}
