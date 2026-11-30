//! `parallax`: the command-line harness over `parallax-core`.
//!
//! The database (`parallax-store`) is the source of truth. TOML is only a
//! way in and out: `config import`, `config export` and `config edit`.
//!
//! `parallax daemon` holds the database and keeps the gateway applied. While
//! it answers on its socket, every command goes through it; otherwise
//! commands open the database themselves.

use std::io::{BufRead, IsTerminal, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use clap::{Args, Parser, Subcommand};
use parallax_core::date::Date;
use parallax_core::doctor::Outcome;
use parallax_core::generate::proxy::ProxyRoutes;
use parallax_core::generate::{self, Export};
use parallax_core::grants;
use parallax_core::headscale::{HostTailnet, Tailnet};
use parallax_core::io::real::{RealFs, RealRunner};
use parallax_core::io::{FileSystem, KeyGenerator, OsKeyGenerator, System};
use parallax_core::logging;
use parallax_core::logging::{Record, RecordKind};
use parallax_core::model::{
    AllowedIpsStrategy, DnsMode, Interval, LogLevel, Peer, Platform, Rule, ServerConfig,
    TransportKind,
};
use parallax_core::names::{self, Resolved};
use parallax_core::public_ip;
use parallax_core::secret::PrivateKey;
use parallax_core::transport::{self, ProvisionOptions};
use parallax_core::validate::ReachKind;
use parallax_core::{Config, Model};
use parallax_store::logs::{Logs, Query};
use parallax_store::{Store, TempDir};

use crate::protocol::{Reply, Request};

// Declared before the print macros below, so they aren't in scope there: the
// daemon must outlive whoever reads its log.
mod daemon;
mod headscale;

// `print!`, `println!`, `eprint!` and `eprintln!` for the commands, which panic
// when the reader has gone (`parallax peer show | head -1`, a pager that quits).
// stdout carries what a command produces: a lost write there is an error
// (`StdoutClosed`), so the command stops at that line and its cleanup runs
// (temp dirs hold private copies), and `main` exits with SIGPIPE's status.
// stderr only carries messages about the work: losing one never stops it, so
// `peer add` still prints its one-time config.
macro_rules! out {
    ($($arg:tt)*) => { $crate::emit(format_args!($($arg)*)) };
}
macro_rules! outln {
    () => { out!("\n") };
    ($($arg:tt)*) => { out!("{}\n", format_args!($($arg)*)) };
}
macro_rules! eout {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let mut err = std::io::stderr().lock();
        let _ = err.write_fmt(format_args!($($arg)*)).and_then(|()| err.flush());
    }};
}
macro_rules! eoutln {
    () => { eout!("\n") };
    ($($arg:tt)*) => { eout!("{}\n", format_args!($($arg)*)) };
}

/// stdout's reader went away before the command finished writing.
#[derive(Debug)]
struct StdoutClosed;

impl std::fmt::Display for StdoutClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("stdout was closed")
    }
}

impl std::error::Error for StdoutClosed {}

/// What `out!` and `outln!` call.
fn emit(args: std::fmt::Arguments) -> anyhow::Result<()> {
    let mut out = std::io::stdout().lock();
    match out.write_fmt(args).and_then(|()| out.flush()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Err(StdoutClosed.into()),
        Err(e) => Err(anyhow::Error::new(e).context("writing to stdout")),
    }
}

mod backup;
mod owner;
mod protocol;

#[derive(Parser)]
#[command(
    name = "parallax",
    version,
    about = "WireGuard + Headscale gateway with subnet remapping, DNS rewriting and grant-based access policies"
)]
struct Cli {
    /// The database: the source of truth for the configuration.
    #[arg(
        long,
        global = true,
        default_value = "/var/lib/parallax/parallax.db",
        env = "PARALLAX_DB"
    )]
    db: PathBuf,
    /// The daemon's socket. Commands go through the daemon while it answers here.
    #[arg(
        long,
        global = true,
        default_value = "/run/parallax/parallax.sock",
        env = "PARALLAX_SOCKET"
    )]
    socket: PathBuf,
    /// The socket of the `tailscaled` that is the Tailscale subnet router:
    /// Parallax's own, or this machine's own Tailscale.
    #[arg(
        long,
        global = true,
        default_value = "/var/run/tailscale/tailscaled.sock",
        env = "PARALLAX_TAILSCALE_SOCKET"
    )]
    tailscale_socket: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check the configuration and report every problem.
    Validate,
    /// Check this host can run the gateway: privileges, kernel features, tools, interfaces.
    Doctor,
    /// Generate everything and show what would change under the output directory.
    Plan(OutArgs),
    /// Generate everything into the output directory without touching the system.
    Generate(OutArgs),
    /// Generate, write, and reconcile the live gateway (firewall, WireGuard).
    /// With a daemon running, it applies.
    Apply(OutArgs),
    /// Run the gateway: hold the database, apply, serve DNS and the HTTPS
    /// proxy, apply every saved change, and repair drift. SIGHUP re-applies.
    Daemon {
        #[command(flatten)]
        out: OutArgs,
        /// Seconds between checks for drift and a new day.
        #[arg(long, default_value_t = 60, hide = true)]
        reconcile_every: u64,
        /// Write Headscale's DNS settings for Tailscale devices to this file,
        /// which Parallax's Headscale image loads (a volume both share).
        #[arg(long, env = "PARALLAX_HEADSCALE_ENV")]
        headscale_env: Option<PathBuf>,
    },
    /// Show whether a daemon is running and how its last apply went.
    Status,
    /// One file operation as whoever runs it; root runs it as the service's
    /// user (`owner::ConfigFiles`).
    #[command(hide = true)]
    File {
        #[command(subcommand)]
        op: owner::FileOp,
    },
    /// Create the gateway's WireGuard private key file and print its public key.
    Keygen {
        /// Also record the public key in the configuration.
        #[arg(long)]
        write_config: bool,
        /// Do nothing if the key file already exists.
        #[arg(long)]
        if_missing: bool,
    },
    /// Move the configuration in and out of the database as TOML.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Back up and restore everything Parallax keeps: the database and the server key.
    Backup {
        #[command(subcommand)]
        command: backup::BackupCommand,
    },
    /// Manage grants: named bundles of rules that peers are given.
    Grant {
        #[command(subcommand)]
        command: GrantCommand,
    },
    /// Manage peers.
    Peer {
        #[command(subcommand)]
        command: PeerCommand,
    },
    /// Per-peer activity logging (docs/logging.md).
    Log {
        #[command(subcommand)]
        command: LogCommand,
    },
    /// Built-in web GUI administration (docs/adr/0019-web-gui.md).
    Gui {
        #[command(subcommand)]
        command: GuiCommand,
    },
    /// Ask Headscale, the Tailscale control server.
    Headscale {
        #[command(subcommand)]
        command: HeadscaleCommand,
    },
    /// Render a peer's client config for a platform; for a Tailscale peer, a
    /// fresh login key.
    Export {
        peer: String,
        #[arg(long, default_value = "linux")]
        platform: Platform,
    },
}

#[derive(Args)]
struct OutArgs {
    /// Output directory for generated artifacts.
    #[arg(short, long, default_value = "/var/lib/parallax", env = "PARALLAX_OUT")]
    out: PathBuf,
}

#[derive(Subcommand)]
enum HeadscaleCommand {
    /// Show Headscale's version, users and nodes, and which peer each user is.
    Status,
    /// Print the policy Parallax gives Headscale, and say whether Headscale
    /// has it. The daemon keeps it in place, over an empty policy or one
    /// Parallax wrote.
    Policy {
        /// Replace a policy Parallax didn't write with this one. From then on
        /// the daemon keeps it.
        #[arg(long)]
        take_over: bool,
    },
    /// Print Headscale's DNS settings for Tailscale devices, as Headscale
    /// variables. Parallax's Headscale image loads them by itself; give them
    /// to any other Headscale through its environment (an env file).
    Dns,
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Replace the configuration with a TOML file. Peers without an address get one.
    Import {
        file: PathBuf,
        /// Only import into a database that holds no configuration yet (the
        /// container's first start). Prints `imported ...` when it did.
        #[arg(long)]
        if_empty: bool,
    },
    /// Print the configuration as TOML. It holds any stored private keys.
    Export {
        /// Write to this file (mode 0600) instead of standard output.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Edit the configuration as TOML in $VISUAL or $EDITOR, then review and save it.
    Edit {
        #[command(flatten)]
        out: OutArgs,
        /// Save without asking.
        #[arg(short, long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum PeerCommand {
    /// Add a peer: allocates an address, generates keys, prints the one-time
    /// client config. On Tailscale: creates its Headscale user and prints a
    /// login key.
    Add {
        name: String,
        /// A grant it gets (repeat, or separate with commas). Without any,
        /// it reaches only what grants for everyone give.
        #[arg(short, long = "grant", value_delimiter = ',')]
        grants: Vec<String>,
        /// DNS of its config: split, tunnel_wide or none (default:
        /// server.wireguard.peer_defaults).
        #[arg(long)]
        dns: Option<DnsMode>,
        /// What its config routes: mapped_subnets, grants_only or full_tunnel
        /// (default: server.wireguard.peer_defaults).
        #[arg(long)]
        allowed_ips: Option<AllowedIpsStrategy>,
        #[arg(long, default_value = "wireguard")]
        transport: TransportKind,
        /// Keep the private key in the configuration so configs can be regenerated.
        #[arg(long)]
        keep_private_key: bool,
        /// Also issue a preshared key.
        #[arg(long)]
        preshared_key: bool,
        /// Last valid day, YYYY-MM-DD.
        #[arg(long)]
        expires: Option<Date>,
        /// Platform flavour of the printed config.
        #[arg(long, default_value = "linux")]
        platform: Platform,
        /// Tailscale: the Headscale user it is (default: its name). Every
        /// device that user logs in gets its grants. Parallax creates it.
        #[arg(long)]
        user: Option<String>,
        /// Tailscale: the Headscale user exists already, and its devices
        /// get this peer's grants.
        #[arg(long)]
        existing: bool,
    },
    /// Remove a peer from the configuration. A Tailscale peer's Headscale
    /// user and its devices stay in Headscale, without its grants.
    Remove { name: String },
    /// Log a device in as a Tailscale peer: approve the login its Tailscale
    /// app started, by the id on the page the app opens.
    Register {
        peer: String,
        /// The login id (`hskey-authreq-...`) or the page's address.
        id: String,
    },
    /// Show peers, their addresses and what they can reach.
    Show { name: Option<String> },
    /// Change which grants a peer has. Its address stays, and so does its
    /// client config unless it uses allowed_ips = grants_only.
    Grants {
        peer: String,
        #[command(subcommand)]
        change: PeerGrants,
    },
}

#[derive(Subcommand)]
enum PeerGrants {
    /// Give it exactly these grants (none: it keeps only grants for everyone).
    Set {
        #[arg(value_delimiter = ',')]
        grants: Vec<String>,
    },
    /// Attach grants to it.
    Add {
        #[arg(required = true, value_delimiter = ',')]
        grants: Vec<String>,
    },
    /// Detach grants from it. It must have each one attached.
    Remove {
        #[arg(required = true, value_delimiter = ',')]
        grants: Vec<String>,
    },
}

/// A rule on the command line: `all_networks`, `internet`, `public_dns`,
/// `network:<name>`, `service:<name>`, `host:<address or name>[:<ports>]`
/// with ufw-style ports (`host:nas.mydomain.com:139/tcp,445/tcp`).
const RULE_HELP: &str = "Rules: all_networks, internet, public_dns, gui, network:<name>, service:<name>, host:<address or name>[:<ports>] (ports like ufw: 445/tcp,137-138/udp,25565)";

#[derive(Subcommand)]
enum GrantCommand {
    /// Create a grant with these rules. It applies to no one until attached.
    #[command(after_help = RULE_HELP)]
    Create {
        name: String,
        rules: Vec<Rule>,
        /// Apply it to every peer, current and future.
        #[arg(long)]
        everyone: bool,
    },
    /// Remove a grant and take it from everyone who has it.
    Remove {
        name: String,
        /// Remove it even though peers have it.
        #[arg(long)]
        force: bool,
    },
    /// Rename a grant; peers keep it under the new name.
    Rename { from: String, to: String },
    /// Show grants, their rules and who has them.
    Show { name: Option<String> },
    /// Change a grant's rules.
    Rule {
        #[command(subcommand)]
        change: GrantRule,
    },
    /// Attach a grant to peers.
    Attach {
        grant: String,
        /// The peers (repeat, or separate with commas).
        #[arg(long, required = true, value_delimiter = ',')]
        to: Vec<String>,
    },
    /// Detach a grant from peers. Each must have it attached.
    Detach {
        grant: String,
        /// The peers (repeat, or separate with commas).
        #[arg(long, required = true, value_delimiter = ',')]
        from: Vec<String>,
    },
    /// Whether a grant applies to every peer, current and future.
    Everyone { grant: String, switch: Switch },
}

#[derive(Subcommand)]
enum GrantRule {
    /// Add rules to a grant.
    #[command(after_help = RULE_HELP)]
    Add {
        grant: String,
        #[arg(required = true)]
        rules: Vec<Rule>,
    },
    /// Remove rules from a grant, written as `grant show` lists them.
    #[command(after_help = RULE_HELP)]
    Remove {
        grant: String,
        #[arg(required = true)]
        rules: Vec<Rule>,
    },
}

#[derive(Subcommand)]
enum LogCommand {
    /// Set how much is logged: for everyone (`server.logs.level`), for a
    /// grant's peers, or for one peer. A peer's own level wins, then the most
    /// detailed of its grants', then the global one.
    Level {
        level: LevelArg,
        /// Set this peer's own level (`inherit`: follow its grants again).
        #[arg(long, conflicts_with = "grant")]
        peer: Option<String>,
        /// Set this grant's level for the peers that have it (`inherit`: none).
        #[arg(long)]
        grant: Option<String>,
    },
    /// Log DNS queries (name, type, outcome; never the answer): for
    /// everyone (`server.logs.dns`), a grant's peers, or one peer. No level
    /// implies it. A peer's own setting wins, then on if any of its grants
    /// turn it on, then the global one.
    Dns {
        setting: DnsArg,
        /// Set this peer's own (`inherit`: follow its grants again).
        #[arg(long, conflicts_with = "grant")]
        peer: Option<String>,
        /// Set this grant's for the peers that have it (`inherit`: none).
        #[arg(long)]
        grant: Option<String>,
    },
    /// Show activity records, oldest first.
    Show {
        /// Only this peer's.
        #[arg(long)]
        peer: Option<String>,
        /// Only these kinds: opened, closed, blocked, blocked_gateway,
        /// request, refused, query (repeat, or separate with commas).
        #[arg(long, value_delimiter = ',', value_parser = parse_record_kind)]
        kind: Vec<RecordKind>,
        /// Only from this long ago: 30m, 6h, 1d.
        #[arg(long)]
        since: Option<Interval>,
        /// At most this many, the newest.
        #[arg(long, default_value_t = 50)]
        limit: u32,
        /// Keep showing new ones as they're recorded.
        #[arg(long)]
        follow: bool,
    },
}

fn parse_record_kind(s: &str) -> Result<RecordKind, String> {
    s.parse().map_err(|e: parallax_core::Error| e.to_string())
}

#[derive(Subcommand)]
enum GuiCommand {
    /// Set or replace the web GUI's local admin password and clear all active sessions.
    Password {
        /// Read the new password from stdin (one line, for scripts and automation).
        #[arg(long)]
        stdin: bool,
    },
}

fn gui_command(ctx: &Ctx, command: GuiCommand) -> anyhow::Result<()> {
    match command {
        GuiCommand::Password { stdin } => {
            let password = if stdin {
                let mut line = String::new();
                std::io::stdin()
                    .read_line(&mut line)
                    .context("reading GUI password from stdin")?;
                parallax_core::secret::Secret::new(
                    line.trim_end_matches(&['\r', '\n'][..]).to_string(),
                )
            } else {
                let first = backup::read_secret("New GUI admin password: ")?;
                let second = backup::read_secret("Confirm GUI admin password: ")?;
                if first != second {
                    bail!("passwords did not match; nothing changed");
                }
                parallax_core::secret::Secret::new(first)
            };
            let password_hash = parallax_core::secret::Secret::new(
                parallax_store::gui_auth::hash_password(&password)?,
            );
            let req = Request::GuiSetPassword {
                password_hash: password_hash.clone(),
            };
            match ctx.ask(&req)? {
                Some(Reply::Done { lines }) => {
                    for line in lines {
                        outln!("{line}")?;
                    }
                    Ok(())
                }
                Some(other) => Err(unexpected(other)),
                None => {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    block_on(async {
                        let store = ctx.open_store().await?;
                        store
                            .gui_auth()
                            .set_admin_password(password_hash.expose(), now)
                            .await?;
                        anyhow::Ok(())
                    })?;
                    if let Some(dir) = ctx.db.parent() {
                        let _ = std::fs::remove_file(dir.join("gui-setup.token"));
                    }
                    outln!("GUI admin password updated; active sessions cleared.")?;
                    Ok(())
                }
            }
        }
    }
}

/// How far back `--follow` reads again each second. Feeds commit
/// concurrently, so ids don't arrive in order: a cursor on the last id
/// could skip a batch that commits after a later one. Re-reading a window
/// and skipping what was shown can't.
const FOLLOW_WINDOW_MS: u64 = 10_000;

/// Print records as they match; with `follow`, keep showing new ones.
fn show_records(ctx: &Ctx, query: Query, follow: bool) -> anyhow::Result<()> {
    let records = read_history(ctx, &query)?;
    for (_, r) in &records {
        outln!("{}", record_line(r))?;
    }
    if !follow {
        if records.is_empty() {
            eoutln!("no records (see `parallax log level` and docs/logging.md)");
        }
        return Ok(());
    }
    // Shown, by id and time (ids start over in a new database).
    let mut shown: std::collections::HashSet<(i64, u64)> =
        records.iter().map(|(id, r)| (*id, r.time)).collect();
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let since = now_ms().saturating_sub(FOLLOW_WINDOW_MS);
        let window = Query {
            since: Some(since.max(query.since.unwrap_or(0))),
            before: None,
            limit: PAGE,
            ..query.clone()
        };
        let mut fresh = read_records(ctx, &window)?;
        fresh.sort_by_key(|(id, r)| (r.time, *id));
        for (id, r) in &fresh {
            if shown.insert((*id, r.time)) {
                outln!("{}", record_line(r))?;
            }
        }
        shown.retain(|(_, time)| *time + 2 * FOLLOW_WINDOW_MS >= since);
    }
}

/// Records per request: each answer stays far below the socket's limit on
/// a message, however many are asked for.
const PAGE: u32 = 5000;

/// The newest `query.limit` records, oldest first, read a page at a time
/// from the newest back.
fn read_history(ctx: &Ctx, query: &Query) -> anyhow::Result<Vec<(i64, Record)>> {
    let mut pages: Vec<Vec<(i64, Record)>> = Vec::new();
    let mut left = query.limit;
    let mut before = None;
    while left > 0 {
        let page = read_records(
            ctx,
            &Query {
                before,
                limit: left.min(PAGE),
                ..query.clone()
            },
        )?;
        let Some((oldest, _)) = page.first() else {
            break;
        };
        before = Some(*oldest);
        left = left.saturating_sub(page.len() as u32);
        let full = page.len() as u32 == PAGE;
        pages.push(page);
        if !full {
            break;
        }
    }
    Ok(pages.into_iter().rev().flatten().collect())
}

/// Through the daemon, which holds logs.db; without one, from the file.
fn read_records(ctx: &Ctx, query: &Query) -> anyhow::Result<Vec<(i64, Record)>> {
    match ctx.ask(&Request::Logs {
        query: query.clone(),
    })? {
        Some(Reply::Logs { records }) => Ok(records),
        Some(other) => Err(unexpected(other)),
        None => {
            let (config, revision, _) = ctx.load_full()?;
            // A daemon that skipped the logs but answered for the
            // configuration: its logs.db isn't root's to open.
            if revision.is_some() {
                bail!(
                    "the daemon at {} didn't answer for the logs; run it again",
                    ctx.socket.display()
                );
            }
            let path = config.server.logs.path;
            if let Some((who, sudo_u)) = owner::database_belongs_to_another_user(&path) {
                bail!(
                    "{} belongs to {who}, and no daemon answers on {}: start the service, or \
                     run this as that user (`sudo -u {sudo_u} parallax log ...`)",
                    path.display(),
                    ctx.socket.display()
                );
            }
            if !path.exists() {
                return Ok(Vec::new());
            }
            block_on(async { Ok(Logs::open(&path).await?.query(query).await?) })
        }
    }
}

/// `2026-11-26T10:23:22Z  sister-phone  opened  tcp 198.18.1.5:2283 (192.168.1.5, home)  grants family`;
/// a Tailscale peer's with its device: `grandma (device 7 "tablet")`.
fn record_line(r: &Record) -> String {
    let secs = r.time / 1000;
    let date = Date::from_unix_days((secs / 86_400) as i64);
    let rest = secs % 86_400;
    let time = format!(
        "{date}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    );
    let target = match r.port {
        Some(p) => format!("{}:{p}", r.destination),
        None => r.destination.to_string(),
    };
    // Quoted and escaped: the device chose the name it logged in with.
    let device = match (r.device_id, &r.device) {
        (Some(id), Some(name)) => format!(" (device {id} {name:?})"),
        (Some(id), None) => format!(" (device {id})"),
        (None, _) => String::new(),
    };
    let mut line = format!(
        "{time}  {}{device}  {}  {} {target}",
        r.peer,
        r.kind.as_str(),
        r.protocol
    );
    let real = r.real_destination.map(|a| a.to_string());
    match (real, &r.network) {
        (Some(a), Some(n)) => line.push_str(&format!(" ({a}, {n})")),
        (Some(a), None) => line.push_str(&format!(" ({a})")),
        (None, Some(n)) => line.push_str(&format!(" ({n})")),
        (None, None) => {}
    }
    // A proxied request: method, site, status; a DNS query: name, type,
    // outcome; a refusal: what was refused, and why.
    let detail: Vec<String> = [
        r.method.clone(),
        r.hostname.clone(),
        r.query_type.clone(),
        r.status.map(|s| s.to_string()),
    ]
    .into_iter()
    .flatten()
    .collect();
    let mut detail = detail.join(" ");
    if let Some(outcome) = &r.outcome {
        let sep = match (detail.is_empty(), r.kind) {
            (true, _) => "",
            (false, RecordKind::Refused) => ": ",
            (false, _) => " ",
        };
        detail.push_str(sep);
        detail.push_str(outcome);
    }
    if !detail.is_empty() {
        line.push_str("  ");
        line.push_str(&detail);
    }
    if let (Some(out), Some(back)) = (r.bytes_out, r.bytes_in) {
        line.push_str(&format!("  {} out, {} in", bytes(out), bytes(back)));
    }
    if !r.grants.is_empty() {
        line.push_str(&format!("  grants {}", r.grants));
    }
    line
}

fn bytes(n: u64) -> String {
    match n {
        n if n >= 1 << 30 => format!("{:.1} GiB", n as f64 / (1u64 << 30) as f64),
        n if n >= 1 << 20 => format!("{:.1} MiB", n as f64 / (1u64 << 20) as f64),
        n if n >= 1 << 10 => format!("{:.1} KiB", n as f64 / 1024.0),
        n => format!("{n} B"),
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum LevelArg {
    Off,
    /// Attempts the firewall stopped.
    Blocked,
    /// Also every connection.
    Connections,
    /// Also the bytes of each connection.
    Detailed,
    /// Clear a peer's or grant's own level.
    Inherit,
}

impl LevelArg {
    fn level(self) -> Option<LogLevel> {
        match self {
            LevelArg::Off => Some(LogLevel::Off),
            LevelArg::Blocked => Some(LogLevel::Blocked),
            LevelArg::Connections => Some(LogLevel::Connections),
            LevelArg::Detailed => Some(LogLevel::Detailed),
            LevelArg::Inherit => None,
        }
    }
}

fn log_target(peer: Option<String>, grant: Option<String>) -> logging::Target {
    match (peer, grant) {
        (Some(p), _) => logging::Target::Peer(p),
        (None, Some(g)) => logging::Target::Grant(g),
        (None, None) => logging::Target::Global,
    }
}

fn log_command(ctx: &Ctx, command: LogCommand) -> anyhow::Result<()> {
    let (level, peer, grant) = match command {
        LogCommand::Level { level, peer, grant } => (level, peer, grant),
        LogCommand::Dns {
            setting,
            peer,
            grant,
        } => return log_dns(ctx, log_target(peer, grant), setting.on()),
        LogCommand::Show {
            peer,
            kind,
            since,
            limit,
            follow,
        } => {
            let now = now_ms();
            let query = Query {
                peer,
                kinds: kind,
                since: since.map(|s| now.saturating_sub(s.as_secs().saturating_mul(1000))),
                before: None,
                limit,
            };
            return show_records(ctx, query, follow);
        }
    };
    let target = log_target(peer, grant);
    let level = level.level();
    grant_change(
        ctx,
        |c| {
            let changed = logging::set_level(c, &target, level)?;
            // What a peer that went back to inheriting ends up with.
            let effective = match (&target, level) {
                (logging::Target::Peer(p), None) => c.peer(p).map(|peer| logging::level(c, peer)),
                _ => None,
            };
            Ok((changed, effective))
        },
        |(changed, effective)| {
            let what = match (&target, level) {
                (logging::Target::Global, Some(l)) => format!("everyone logs {l} by default"),
                (logging::Target::Peer(p), Some(l)) => format!("peer '{p}' logs {l}"),
                (logging::Target::Peer(p), None) => {
                    format!("peer '{p}' follows its grants and the global level")
                }
                (logging::Target::Grant(g), Some(l)) => {
                    format!("grant '{g}' logs {l} for its peers")
                }
                (logging::Target::Grant(g), None) => format!("grant '{g}' sets no level"),
                (logging::Target::Global, None) => String::new(),
            };
            if *changed {
                outln!("{what} now")?;
            } else {
                outln!("{what} already")?;
            }
            if let Some(l) = effective {
                outln!("in effect: {l}")?;
            }
            Ok(())
        },
    )
}

/// `parallax log dns`: turn DNS query logging on or off for `target`, or
/// with `None` clear a peer's or grant's own.
fn log_dns(ctx: &Ctx, target: logging::Target, on: Option<bool>) -> anyhow::Result<()> {
    let logs = |on: bool| {
        if on {
            "logs DNS queries"
        } else {
            "logs no DNS queries"
        }
    };
    grant_change(
        ctx,
        |c| {
            let changed = logging::set_dns(c, &target, on)?;
            let effective = match (&target, on) {
                (logging::Target::Peer(p), None) => c.peer(p).map(|peer| logging::dns(c, peer)),
                _ => None,
            };
            Ok((changed, effective))
        },
        |(changed, effective)| {
            let what = match (&target, on) {
                (logging::Target::Global, Some(on)) => format!("everyone {} by default", logs(on)),
                (logging::Target::Peer(p), Some(on)) => format!("peer '{p}' {}", logs(on)),
                (logging::Target::Peer(p), None) => {
                    format!("peer '{p}' follows its grants and the global setting for DNS queries")
                }
                (logging::Target::Grant(g), Some(on)) => {
                    format!("grant '{g}' {} for its peers", logs(on))
                }
                (logging::Target::Grant(g), None) => {
                    format!("grant '{g}' sets nothing for DNS queries")
                }
                (logging::Target::Global, None) => String::new(),
            };
            if *changed {
                outln!("{what} now")?;
            } else {
                outln!("{what} already")?;
            }
            if let Some(on) = effective {
                outln!("in effect: {}", logs(*on))?;
            }
            Ok(())
        },
    )
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum DnsArg {
    On,
    Off,
    /// Clear a peer's or grant's own setting.
    Inherit,
}

impl DnsArg {
    fn on(self) -> Option<bool> {
        match self {
            DnsArg::On => Some(true),
            DnsArg::Off => Some(false),
            DnsArg::Inherit => None,
        }
    }
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Switch {
    On,
    Off,
}

fn main() {
    // Owner-only by default: the database and the files Turso creates next to
    // it (its log, its coordination file) hold private keys. Files Parallax
    // writes itself get explicit modes (`RealFs`).
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    if let Err(e) = run() {
        if e.downcast_ref::<StdoutClosed>().is_some() {
            // 128 + SIGPIPE: what a shell reports for a tool the signal ended.
            std::process::exit(141);
        }
        eoutln!("error: {e:#}");
        std::process::exit(1);
    }
}

pub(crate) fn today() -> Date {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    Date::from_unix_days(secs.div_euclid(86_400))
}

/// The store is async; the CLI does one thing at a time.
pub(crate) fn block_on<T>(
    f: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .context("starting the async runtime")?
        .block_on(f)
}

/// How often a change through the daemon is retried when another saved first.
const SAVE_ATTEMPTS: usize = 10;

/// Where the configuration lives: the daemon, when one answers on the
/// socket, otherwise the database itself.
pub(crate) struct Ctx {
    db: PathBuf,
    socket: PathBuf,
    tailscale_socket: String,
    /// Set once a daemon running as another user answered, when this is root.
    daemon_user: std::cell::Cell<Option<owner::User>>,
}

/// How a change was saved.
pub(crate) enum Saved {
    /// Into the database directly; `parallax apply` puts it into effect.
    Direct,
    /// Through the daemon, which applied it: the apply log, or why it failed.
    Applied {
        log: Vec<String>,
        error: Option<String>,
    },
}

impl Ctx {
    pub(crate) fn db(&self) -> &Path {
        &self.db
    }

    /// Ask the daemon. `None`: no daemon (no socket, or nothing listening on
    /// it). A refusal comes back as an error.
    pub(crate) fn ask(&self, request: &Request) -> anyhow::Result<Option<Reply>> {
        use std::io::ErrorKind;
        let mut stream = match std::os::unix::net::UnixStream::connect(&self.socket) {
            Ok(stream) => stream,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
                return Ok(None)
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("connecting to the daemon at {}", self.socket.display())
                })
            }
        };
        let user = owner::daemon_user(&stream).with_context(|| {
            format!(
                "reading which user the daemon at {} runs as",
                self.socket.display()
            )
        })?;
        if user.is_some() {
            self.daemon_user.set(user);
        }
        stream
            .write_all(&protocol::encode_request(request, &self.db)?)
            .with_context(|| format!("writing to the daemon at {}", self.socket.display()))?;
        let line = protocol::read_line(&mut std::io::BufReader::new(&stream))
            .with_context(|| format!("the daemon at {}", self.socket.display()))?;
        match protocol::decode(&line)
            .with_context(|| format!("the daemon at {}", self.socket.display()))?
        {
            Reply::Error { message } => Err(anyhow!(message)),
            reply => Ok(Some(reply)),
        }
    }

    /// The files the configuration names, as this process should touch
    /// them. Ask after loading the configuration: as root, the files of a
    /// configuration a daemon handed out are its user's to write.
    pub(crate) fn config_files(&self) -> owner::ConfigFiles {
        owner::ConfigFiles {
            from: self.daemon_user.get(),
        }
    }

    /// Open the database, which must exist.
    pub(crate) async fn open_store(&self) -> anyhow::Result<Store> {
        self.not_root_on_the_services_database()?;
        Store::open(&self.db).await.map_err(|e| self.locked(e))
    }

    /// Open the database, creating an empty one if there is none.
    pub(crate) async fn create_store(&self) -> anyhow::Result<Store> {
        self.not_root_on_the_services_database()?;
        Store::create(&self.db).await.map_err(|e| self.locked(e))
    }

    /// On a native install the database belongs to the service's user.
    fn not_root_on_the_services_database(&self) -> anyhow::Result<()> {
        if let Some((who, sudo_u)) = owner::database_belongs_to_another_user(&self.db) {
            bail!(
                "{} belongs to {who}, and no daemon answers on {}. Opening the database as \
                 root would leave files that user can't open. Start the service (`sudo \
                 systemctl start parallax`) so this goes through its socket, or run it as that \
                 user (`sudo -u {sudo_u} parallax ...`)",
                self.db.display(),
                self.socket.display(),
            );
        }
        Ok(())
    }

    /// Another process holds the database, yet no daemon answered.
    fn locked(&self, e: parallax_store::Error) -> anyhow::Error {
        match e {
            parallax_store::Error::InUse(_) => anyhow!(
                "the database {} is locked by another process; is a daemon running whose socket at {} isn't answering?",
                self.db.display(),
                self.socket.display()
            ),
            e => e.into(),
        }
    }

    /// The configuration, its revision when it came from the daemon, and
    /// what the gateway learned (the home's public IP, named hosts). The
    /// database is closed again before this returns.
    fn load_full(&self) -> anyhow::Result<(Config, Option<u64>, Learned)> {
        match self.ask(&Request::Load)? {
            Some(Reply::Configuration {
                configuration,
                revision,
                public_ip,
                names,
                tailnet,
                host_tailnet,
            }) => Ok((
                *configuration,
                Some(revision),
                Learned {
                    public_ip,
                    names,
                    tailnet,
                    host_tailnet: *host_tailnet,
                },
            )),
            Some(other) => Err(unexpected(other)),
            None => {
                let (config, public_ip) = block_on(async {
                    let mut store = self.open_store().await?;
                    Ok((store.load().await?, store.public_ip().await?))
                })?;
                let learned = Learned {
                    public_ip,
                    names: Resolved::new(),
                    tailnet: None,
                    host_tailnet: HostTailnet::default(),
                };
                Ok((config, None, learned))
            }
        }
    }

    fn load_revision(&self) -> anyhow::Result<(Config, Option<u64>)> {
        let (config, revision, _) = self.load_full()?;
        Ok((config, revision))
    }

    pub(crate) fn load(&self) -> anyhow::Result<Config> {
        Ok(self.load_revision()?.0)
    }

    /// The configuration and what the gateway learned: what generation
    /// needs. Without a daemon, the home's public IP and the named hosts are
    /// looked up and Headscale is asked here, as `apply` does, so what this
    /// shows is what `apply` would do. Nothing is written: the public
    /// IP is remembered by `apply` and the daemon. A lookup that fails, or a
    /// Headscale that doesn't answer, is a warning.
    pub(crate) fn load_for_generation(&self) -> anyhow::Result<(Config, Learned)> {
        let (config, revision, mut learned) = self.load_full()?;
        if revision.is_none() {
            if public_ip::needed(&config) {
                match find_public_ip(&config.server) {
                    Ok(found) => learned.public_ip = Some(found.address),
                    Err(problems) => {
                        print_warnings(&[public_ip_lookup_failed(&problems, learned.public_ip)])
                    }
                }
            }
            let home = public_ip::effective(&config.server, learned.public_ip);
            learned.names = find_names(&config, home).resolved;
            let poll = find_tailnet(&config, &self.tailscale_socket);
            learned.tailnet = poll.tailnet.unwrap_or_else(|problem| {
                print_warnings(&[tailnet_unknown(&problem)]);
                None
            });
            learned.host_tailnet = poll.host_tailnet.into_host();
        }
        Ok((config, learned))
    }

    /// What the database holds: `None` before the first import. Any other
    /// failure (unreadable, locked) is an error, never "empty". With the
    /// daemon's revision when it came from the daemon.
    pub(crate) fn current(&self) -> anyhow::Result<(Option<Config>, Option<u64>)> {
        match self.load_revision() {
            Ok((config, revision)) => Ok((Some(config), revision)),
            Err(e) => match e.downcast_ref::<parallax_store::Error>() {
                Some(parallax_store::Error::Missing(_) | parallax_store::Error::Empty(_)) => {
                    Ok((None, None))
                }
                _ => Err(e),
            },
        }
    }

    /// Change the configuration, refusing an invalid result. Directly, in
    /// one write transaction. Through the daemon, against its latest
    /// configuration, again if another change landed first; the daemon then
    /// applies it.
    fn update<T>(
        &self,
        mut change: impl FnMut(&mut Config) -> anyhow::Result<T>,
    ) -> anyhow::Result<(T, Saved)> {
        for _ in 0..SAVE_ATTEMPTS {
            let (mut config, revision) = match self.ask(&Request::Load)? {
                Some(Reply::Configuration {
                    configuration,
                    revision,
                    ..
                }) => (configuration, revision),
                Some(other) => return Err(unexpected(other)),
                None => {
                    let out = block_on(async {
                        let mut store = self.open_store().await?;
                        store
                            .update(|config| {
                                let out = change(config)?;
                                check(config)?;
                                Ok(out)
                            })
                            .await
                    })?;
                    return Ok((out, Saved::Direct));
                }
            };
            let out = change(&mut config)?;
            check(&config)?;
            match self.save(config, revision)? {
                Some(saved) => return Ok((out, saved)),
                None => continue,
            }
        }
        bail!("the configuration kept changing under this command ({SAVE_ATTEMPTS} tries); nothing saved, try again")
    }

    /// Save through the daemon. `None`: the configuration moved past `revision`.
    fn save(&self, config: Box<Config>, revision: u64) -> anyhow::Result<Option<Saved>> {
        let request = Request::Save {
            configuration: config,
            revision,
        };
        match self.ask(&request)? {
            Some(Reply::Applied { log, error, .. }) => Ok(Some(Saved::Applied { log, error })),
            Some(Reply::Conflict { .. }) => Ok(None),
            Some(other) => Err(unexpected(other)),
            None => bail!("the daemon stopped answering; nothing saved"),
        }
    }
}

/// A reply that doesn't answer the request.
pub(crate) fn unexpected(reply: Reply) -> anyhow::Error {
    let kind = match reply {
        Reply::Status { .. } => "status",
        Reply::Configuration { .. } => "configuration",
        Reply::Applied { .. } => "applied",
        Reply::Conflict { .. } => "conflict",
        Reply::Done { .. } => "done",
        Reply::Logs { .. } => "logs",
        Reply::Error { .. } => "error",
    };
    anyhow!("the daemon answered with an unexpected '{kind}' reply")
}

/// A change was saved, but putting it into effect failed.
pub(crate) fn apply_failed(error: &str) -> anyhow::Error {
    anyhow!("saved, but applying it failed: {error}. The daemon tries again every minute; fix the cause, or run `parallax apply`")
}

/// Say what became of a saved change: `direct` is the hint without a
/// daemon. The apply log goes to stderr, so stdout stays the command's own.
fn report(saved: Saved, direct: &str) -> anyhow::Result<()> {
    match saved {
        Saved::Direct => {
            if !direct.is_empty() {
                eoutln!("{direct}");
            }
            Ok(())
        }
        Saved::Applied { log, error } => {
            for line in log {
                eoutln!("{line}");
            }
            match error {
                None => Ok(()),
                Some(e) => Err(apply_failed(&e)),
            }
        }
    }
}

/// Validation errors, as one error.
pub(crate) fn check(config: &Config) -> anyhow::Result<()> {
    let (errors, _) = parallax_core::validate::check(config);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(parallax_core::Error::Invalid(errors).into())
    }
}

pub(crate) fn resolve(config: &Config) -> anyhow::Result<Model<'_>> {
    Model::resolve(config, today()).map_err(|e| anyhow!("{e}"))
}

/// What the gateway learned while running that generation needs besides
/// the configuration: the home's public IP as a lookup last found it, what
/// each host named by DNS name resolved to, the addresses Headscale gave its
/// nodes, and (in host mode) the host router's own user's devices.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Learned {
    pub(crate) public_ip: Option<Ipv4Addr>,
    pub(crate) names: Resolved,
    pub(crate) tailnet: Option<Tailnet>,
    pub(crate) host_tailnet: HostTailnet,
}

impl Learned {
    /// Drop Headscale state that belongs to another control server (or peers
    /// no longer needed) when previewing an edited configuration.
    fn for_config(&self, before: &Config, after: &Config) -> Self {
        let same = after.server.headscale.server_url == before.server.headscale.server_url;
        Self {
            public_ip: self.public_ip,
            names: self.names.clone(),
            tailnet: self
                .tailnet
                .clone()
                .filter(|_| same && parallax_core::headscale::needed(after)),
            host_tailnet: if same {
                self.host_tailnet.clone()
            } else {
                HostTailnet::default()
            },
        }
    }
}

/// The model generation uses: validated, with what the gateway learned.
pub(crate) fn model_for<'a>(
    config: &'a Config,
    today: Date,
    learned: &Learned,
) -> anyhow::Result<Model<'a>> {
    Ok(Model::resolve(config, today)
        .map_err(|e| anyhow!("{e}"))?
        .with_public_ip(public_ip::effective(&config.server, learned.public_ip))
        .with_names(learned.names.clone())
        .with_tailnet(learned.tailnet.clone())
        .with_host_tailnet(learned.host_tailnet.clone()))
}

/// Result of one Headscale + local host-router poll.
pub(crate) struct TailnetPoll {
    /// Headscale peer map (`Ok(None)` when no peer is on Tailscale; `Err` when
    /// Headscale could not be reached while a Tailscale peer is configured).
    pub(crate) tailnet: Result<Option<Tailnet>, String>,
    /// Authoritative or conditional update for the host-mode `tailscale0`
    /// input exception (#155).
    pub(crate) host_tailnet: HostTailnetPoll,
    /// Why querying the local host `tailscaled` failed, if it did.
    pub(crate) host_problem: Option<String>,
}

/// How one poll updates the host-mode `tailscale0` input exception.
pub(crate) enum HostTailnetPoll {
    /// Authoritative value (empty in own-router mode, when `tailscaled` is
    /// absent/stopped/logged out, or when Headscale answered).
    Set {
        host: HostTailnet,
        /// The host router's node key when `host` is non-empty.
        node_key: Option<String>,
    },
    /// Headscale was unreachable while the local host `tailscaled` is still
    /// running with this node key: keep the previous exception only if it was
    /// learned for the same key; clear it otherwise.
    KeepIfKey(String),
}

impl HostTailnetPoll {
    pub(crate) fn into_host(self) -> HostTailnet {
        match self {
            Self::Set { host, .. } => host,
            Self::KeepIfKey(_) => HostTailnet::default(),
        }
    }
}

/// Ask Headscale for its nodes when some peer is on Tailscale
/// ([`parallax_core::headscale`]). In host mode (no `.parallax` marker next
/// to `tailscale_socket`), also checks the local `tailscaled` and Headscale's
/// nodes for this host's own user's devices (#155), even when no Parallax peer
/// uses Tailscale, so the firewall never cuts off the host's own Tailscale
/// devices and always drops the exception if the local router stops, logs out,
/// switches node key, or enters own-router mode.
pub(crate) fn find_tailnet(config: &Config, tailscale_socket: &str) -> TailnetPoll {
    let needed = parallax_core::headscale::needed(config);
    let own = own_tailscaled(tailscale_socket);
    let mut host_problem = None;
    let local = if own || !Path::new(tailscale_socket).exists() {
        None
    } else {
        let operator = owner::tailscale_operator();
        let ts = parallax_core::subnet_router::Tailscaled {
            socket: tailscale_socket,
            own: false,
            operator: operator.as_deref(),
            runner: &RealRunner,
        };
        match parallax_core::subnet_router::client(&ts) {
            Ok(c) if c.state == "Running" && c.node_key.is_some() => Some(c),
            Ok(_) => None,
            Err(e) => {
                host_problem = Some(e.to_string());
                None
            }
        }
    };
    if !needed && local.is_none() {
        return TailnetPoll {
            tailnet: Ok(None),
            host_tailnet: HostTailnetPoll::Set {
                host: HostTailnet::default(),
                node_key: None,
            },
            host_problem,
        };
    }
    // Without a daemon (or in it): the configuration is this process's own.
    let api = headscale::Api::new(&config.server, owner::ConfigFiles::default());
    let server = &config.server.headscale;
    if !needed {
        // WireGuard-only config on a host with its own running `tailscaled`:
        // ask Headscale quietly so a host on another control server produces
        // no error spam while a host on this Headscale keeps its own access.
        let host_tailnet = match (local, parallax_core::headscale::nodes(server, &api)) {
            (Some(c), Ok(nodes)) => {
                let host = parallax_core::headscale::host_tailnet(&c, &nodes);
                let node_key = (!host.is_empty()).then_some(c.node_key).flatten();
                HostTailnetPoll::Set { host, node_key }
            }
            (Some(c), Err(_)) => match c.node_key {
                Some(key) => HostTailnetPoll::KeepIfKey(key),
                None => HostTailnetPoll::Set {
                    host: HostTailnet::default(),
                    node_key: None,
                },
            },
            (None, _) => HostTailnetPoll::Set {
                host: HostTailnet::default(),
                node_key: None,
            },
        };
        return TailnetPoll {
            tailnet: Ok(None),
            host_tailnet,
            host_problem,
        };
    }
    // The users too: a name two users share counts for neither.
    let fetched = parallax_core::headscale::users(server, &api)
        .and_then(|users| Ok((users, parallax_core::headscale::nodes(server, &api)?)))
        .map_err(|e| e.to_string());
    match fetched {
        Ok((users, nodes)) => {
            let tailnet = parallax_core::headscale::tailnet(&nodes, &users);
            let host_tailnet = match local {
                Some(c) => {
                    let host = parallax_core::headscale::host_tailnet(&c, &nodes);
                    let node_key = (!host.is_empty()).then_some(c.node_key).flatten();
                    HostTailnetPoll::Set { host, node_key }
                }
                None => HostTailnetPoll::Set {
                    host: HostTailnet::default(),
                    node_key: None,
                },
            };
            TailnetPoll {
                tailnet: Ok(Some(tailnet)),
                host_tailnet,
                host_problem,
            }
        }
        Err(e) => {
            let host_tailnet = match local.and_then(|c| c.node_key) {
                Some(key) => HostTailnetPoll::KeepIfKey(key),
                None => HostTailnetPoll::Set {
                    host: HostTailnet::default(),
                    node_key: None,
                },
            };
            TailnetPoll {
                tailnet: Err(e),
                host_tailnet,
                host_problem,
            }
        }
    }
}

/// Keep Headscale's policy ([`parallax_core::headscale::keep_policy`]).
pub(crate) fn keep_policy(
    config: &Config,
    wanted: &str,
    take_over: bool,
) -> Result<parallax_core::headscale::PolicyState, String> {
    let api = headscale::Api::new(&config.server, owner::ConfigFiles::default());
    parallax_core::headscale::keep_policy(&config.server.headscale, &api, wanted, take_over)
        .map_err(|e| e.to_string())
}

/// Write `contents` to `path` unless it holds them already: into a file
/// beside it, then renamed over it, so a reader never sees half of it.
/// True if it wrote.
pub(crate) fn write_if_changed(path: &Path, contents: &str) -> std::io::Result<bool> {
    match std::fs::read(path) {
        Ok(now) if now == contents.as_bytes() => return Ok(false),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("not a file name"))?;
    let tmp = path.with_file_name(format!(".{}.tmp", name.to_string_lossy()));
    std::fs::write(&tmp, contents)?;
    std::fs::rename(&tmp, path)?;
    Ok(true)
}

/// What one look at the subnet router did and found.
pub(crate) struct RouterLook {
    /// What was done, one line each.
    pub done: Vec<String>,
    /// What's still wrong or left to the operator.
    pub note: Option<String>,
    /// Whose the router is, as far as this look could tell.
    pub owner: Owner,
}

/// Whose the subnet router is, from one look at it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Owner {
    /// Parallax's own router, with this node key.
    Ours(String),
    /// The operator's own node: never Parallax's to withdraw.
    Theirs,
    /// The look couldn't tell: another Headscale's node, logged out,
    /// waiting, or the look failed. Whatever an earlier look found still
    /// holds: a router Parallax logged in still routes when the configured
    /// Headscale moves or forgets it (#119).
    Unknown,
}

impl Owner {
    /// The node key to remember as Parallax's router, given what was
    /// remembered before this look.
    pub(crate) fn remember(&self, known: Option<String>) -> Option<String> {
        match self {
            Owner::Ours(key) => Some(key.clone()),
            Owner::Theirs => None,
            Owner::Unknown => known,
        }
    }
}

/// Look at the subnet router and make it what `config` says, while
/// `current` says the look still counts. With no peer on Tailscale, only
/// Parallax's own router follows the routes, and nothing is reported: the
/// machine may have no Tailscale at all.
pub(crate) fn sync_router(
    config: &Config,
    socket: &str,
    current: &dyn Fn() -> bool,
) -> Result<RouterLook, String> {
    let needed = parallax_core::subnet_router::needed(config);
    let model = parallax_core::Model::resolve(config, today()).map_err(|e| e.to_string())?;
    let api = headscale::Api::new(&config.server, owner::ConfigFiles::default());
    let operator = owner::tailscale_operator();
    let ts = parallax_core::subnet_router::Tailscaled {
        socket,
        own: own_tailscaled(socket),
        operator: operator.as_deref(),
        runner: &RealRunner,
    };
    let synced = parallax_core::subnet_router::sync(&model, &ts, &api, needed, current);
    let (router, done) = match synced {
        Ok(synced) => synced,
        Err(_) if !needed => {
            return Ok(RouterLook {
                done: Vec::new(),
                note: None,
                owner: Owner::Unknown,
            })
        }
        Err(e) => return Err(e.to_string()),
    };
    let owner = match &router {
        parallax_core::subnet_router::Router::Ours { key, .. } => Owner::Ours(key.clone()),
        // A stray one is Parallax's to withdraw at shutdown until its routes
        // are gone; then there's nothing to withdraw, and it's not Parallax's.
        parallax_core::subnet_router::Router::Stray {
            key,
            withdraw: true,
            ..
        } if done.is_empty() => Owner::Ours(key.clone()),
        parallax_core::subnet_router::Router::Stray { .. } => Owner::Theirs,
        parallax_core::subnet_router::Router::Theirs { .. } => Owner::Theirs,
        _ => Owner::Unknown,
    };
    // Right after a login or a change, the next look says how it went.
    let note = if needed && done.is_empty() {
        parallax_core::subnet_router::describe(&model, &router).err()
    } else {
        None
    };
    Ok(RouterLook { done, note, owner })
}

/// Whether Parallax started the tailscaled at `socket`
/// ([`parallax_core::subnet_router::own_marker`]). Only that one is logged
/// in: it routes nothing after a crash until the daemon is back (#130).
pub(crate) fn own_tailscaled(socket: &str) -> bool {
    Path::new(&parallax_core::subnet_router::own_marker(socket)).exists()
}

/// How long a stopping daemon waits for a tailscaled whose socket refuses
/// connections to come back: one restarting comes back with the routes it
/// saved.
const TAILSCALED_BACK: Duration = Duration::from_secs(5);

/// Take Parallax's own router's routes away, for a daemon about to remove
/// its firewall ([`parallax_core::subnet_router::withdraw`]). `known`: the
/// key the last look found as Parallax's. `applied`: the configuration
/// of the last apply that worked, whose Tailscale interface may still be
/// the live one. True if it withdrew; false if there was nothing to
/// withdraw. `Err` when it can't tell that nothing routes: the firewall
/// has to stay.
pub(crate) fn withdraw_router(
    config: &Config,
    applied: Option<&Config>,
    socket: &str,
    known: Option<&str>,
) -> Result<bool, String> {
    let mut interfaces = vec![config.server.headscale.interface.as_str()];
    if let Some(applied) = applied {
        interfaces.push(applied.server.headscale.interface.as_str());
        interfaces.dedup();
    }
    if !tailscaled_reachable(socket, &interfaces, TAILSCALED_BACK)? {
        // Gone for now, but a router Parallax logged in may come back with
        // the routes it saved when its tailscaled restarts: the host's own
        // does (Parallax's own starts with none, #120).
        if known.is_some() {
            return Err(format!(
                "can't reach Parallax's router at {socket}; restarted, it would route again"
            ));
        }
        return Ok(false);
    }
    let api = headscale::Api::new(&config.server, owner::ConfigFiles::default());
    let ts = parallax_core::subnet_router::Tailscaled {
        socket,
        own: own_tailscaled(socket),
        operator: None,
        runner: &RealRunner,
    };
    parallax_core::subnet_router::withdraw(&config.server.headscale, &ts, &api, known)
        .map_err(|e| e.to_string())
}

/// Whether a tailscaled answers on `socket`. False only when none does and
/// every one of `interfaces` is gone too: with no tailscaled, nothing
/// routes Tailscale peers' traffic. A socket that can't be reached says
/// nothing about the router by itself (#119): it may have been moved or
/// hidden (a stale bind mount), or its tailscaled may be restarting. So
/// while one of `interfaces` is up that's an `Err`; a socket that refuses
/// connections gets `wait` for its tailscaled to come back first.
fn tailscaled_reachable(socket: &str, interfaces: &[&str], wait: Duration) -> Result<bool, String> {
    let until = std::time::Instant::now() + wait;
    let mut restarting = false;
    let refused = loop {
        match std::os::unix::net::UnixStream::connect(socket) {
            Ok(_) => return Ok(true),
            // A tailscaled starting again unlinks the old socket before it
            // binds its own: once refused, a missing socket is still waited on.
            Err(e)
                if e.kind() == std::io::ErrorKind::ConnectionRefused
                    || (restarting && e.kind() == std::io::ErrorKind::NotFound) =>
            {
                restarting = true;
                if std::time::Instant::now() >= until {
                    break e;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break e,
            // Anything else (no permission, say): try it, and let
            // `tailscale` say what's wrong.
            Err(_) => return Ok(true),
        }
    };
    for interface in interfaces {
        match interface_exists(interface) {
            Ok(false) => {}
            Ok(true) => {
                return Err(format!(
                    "can't reach tailscaled at {socket} ({refused}), but {interface} is up, so a tailscaled may still route"
                ))
            }
            Err(e) => {
                return Err(format!(
                    "can't reach tailscaled at {socket} ({refused}), and can't tell whether {interface} is up: {e}"
                ))
            }
        }
    }
    Ok(false)
}

/// Whether this network namespace has an interface named `name`.
fn interface_exists(name: &str) -> std::io::Result<bool> {
    use rustix::net::{socket, AddressFamily, SocketType};
    let fd = socket(AddressFamily::INET, SocketType::DGRAM, None)?;
    match rustix::net::netdevice::name_to_index(&fd, name) {
        Ok(_) => Ok(true),
        Err(rustix::io::Errno::NODEV) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Why Headscale's nodes are unknown, and what that means.
pub(crate) fn tailnet_unknown(problem: &str) -> String {
    format!("{problem}; Tailscale peers get no access until it answers")
}

pub(crate) fn print_warnings(warnings: &[String]) {
    for w in warnings {
        eoutln!("warning: {w}");
    }
}

fn print_export(export: &Export) -> anyhow::Result<()> {
    print_warnings(&export.warnings);
    out!("{}", export.contents)
}

/// Every hostname the proxy will serve needs a usable certificate, and the
/// upstream CA bundle must load. Parallax never issues certificates, so say
/// plainly what's missing before the proxy is handed routes it would refuse.
/// Returns warnings about unreadable certificates.
///
/// `applied` is what this check covered at the last apply. A change that
/// grants no more than that goes through with a warning instead: it only
/// takes access away, and the proxy refuses what it can't serve (#116).
fn check_certificates(
    model: &Model<'_>,
    applied: Option<&ProxyRoutes>,
) -> anyhow::Result<Vec<String>> {
    let wanted = generate::proxy::certificate_check(model);
    match parallax_proxy::preflight(&wanted) {
        Ok(warnings) => Ok(warnings),
        Err(e) if applied.is_some_and(|a| wanted.grants_no_more_than(a)) => Ok(vec![format!(
            "{e}; going ahead, since the change grants no proxied access the last apply didn't. The HTTPS proxy refuses what it can't serve until that's fixed"
        )]),
        Err(e) => Err(e.into()),
    }
}

/// Everything short of writing: validate and generate. The daemon refuses
/// a change that fails here before saving it. Missing certificates don't
/// refuse it: the apply holds back the proxied access they'd serve, and
/// removals in the same change still go live (#131). Its warnings come
/// with the apply that follows.
pub(crate) fn preview(config: &Config, today: Date, learned: &Learned) -> anyhow::Result<()> {
    check(config)?;
    let model = model_for(config, today, learned)?;
    generate::generate_all(&model, &RealFs)?;
    Ok(())
}

/// What [`apply_config`] did.
pub(crate) struct Applied {
    pub warnings: Vec<String>,
    /// The apply log.
    pub log: Vec<String>,
    /// Why the proxied access the change adds is held back: the
    /// certificate check failed. The rest of the change is live; refusing
    /// it whole would keep its removals from going live too, and a daemon
    /// whose saved change can't pass from starting at all (#131).
    pub held_back: Option<String>,
}

/// Generate, write and reconcile the live gateway with what the gateway
/// learned. `before_live` runs before anything is written or changed, told
/// whether the proxied access the change adds is held back; its error
/// stops the apply there. `applied` as for [`check_certificates`]. A
/// failed certificate check refuses the apply unless `hold_back` (the
/// daemon, which serves what it may and retries).
pub(crate) fn apply_config(
    config: &Config,
    out: &Path,
    today: Date,
    learned: &Learned,
    applied: Option<&ProxyRoutes>,
    hold_back: bool,
    before_live: impl FnOnce(&Model<'_>, bool) -> anyhow::Result<()>,
) -> anyhow::Result<Applied> {
    let model = model_for(config, today, learned)?;
    let mut bundle = generate::generate_all(&model, &RealFs)?;
    let mut warnings = std::mem::take(&mut bundle.warnings);
    warnings.extend(public_ip_unknown(config, model.public_ip()));
    warnings.extend(model.name_problems());
    let held_back = match check_certificates(&model, applied) {
        Ok(more) => {
            warnings.extend(more);
            None
        }
        Err(e) if hold_back => Some(format!("{e:#}")),
        Err(e) => return Err(e),
    };
    let runner = RealRunner;
    let sys = System {
        fs: &RealFs,
        runner: &runner,
    };
    before_live(&model, held_back.is_some())?;
    let report = parallax_core::apply::apply(&model, &bundle, out, sys)?;
    Ok(Applied {
        warnings,
        log: report.log,
        held_back,
    })
}

/// Look up the home's public IP ([`parallax_core::public_ip`]). Blocks
/// for up to a few seconds per nameserver it asks.
pub(crate) fn find_public_ip(server: &ServerConfig) -> Result<public_ip::Found, Vec<String>> {
    public_ip::find(server, &lookup(server))
}

/// Look up every host named by DNS name ([`parallax_core::names`]).
/// Blocks for up to a few seconds per resolver it asks.
/// `public_ip` is the home's public IP in effect, where a name may point.
pub(crate) fn find_names(config: &Config, public_ip: Option<Ipv4Addr>) -> names::Refreshed {
    names::refresh(config, public_ip, &lookup(&config.server))
}

/// The real resolver.
pub(crate) fn lookup(server: &ServerConfig) -> parallax_dns::Lookup {
    parallax_dns::Lookup::new(&server.proxy.upstream_ca)
}

/// `name: address, address` per named host, for `plan` and `status`.
fn name_lines(names: &Resolved) -> Vec<String> {
    names
        .iter()
        .map(|(name, addresses)| format!("{name}: {}", names::list(addresses)))
        .collect()
}

/// Why a lookup failed, and what stays in effect.
pub(crate) fn public_ip_lookup_failed(problems: &[String], known: Option<Ipv4Addr>) -> String {
    let problems = problems.join("; ");
    match known {
        Some(ip) => {
            format!("can't look up the home's public IP ({problems}); keeping the last known {ip}")
        }
        None => format!("can't look up the home's public IP ({problems})"),
    }
}

/// Guests need the home's public IP and it was never found.
fn public_ip_unknown(config: &Config, public_ip: Option<Ipv4Addr>) -> Option<String> {
    (public_ip.is_none() && public_ip::hairpin(config)).then(|| {
        "the home's public IP isn't known: until it is, guests with internet can reach the home through the router (hairpin). Set server.public_ip.address, or server.public_ip.encrypted_dns if your resolver rewrites your own hostname".to_string()
    })
}

fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let fs = RealFs;
    let ctx = Ctx {
        db: cli.db,
        socket: cli.socket,
        tailscale_socket: cli.tailscale_socket,
        daemon_user: std::cell::Cell::new(None),
    };
    let db = ctx.db();
    match cli.command {
        Command::Validate => {
            let config = ctx.load()?;
            let model = resolve(&config)?;
            print_warnings(model.warnings());
            outln!(
                "{}: valid ({} networks, {} grants, {} peers, {} active)",
                db.display(),
                config.networks.len(),
                config.grants.len(),
                config.peers.len(),
                model.active_peers().count()
            )?;
        }
        Command::Doctor => doctor(&ctx)?,
        Command::Plan(out) => {
            let (config, learned) = ctx.load_for_generation()?;
            let model = model_for(&config, today(), &learned)?;
            let bundle = generate::generate_all(&model, &fs)?;
            print_warnings(&model.name_problems());
            // No daemon state to compare with: nothing it lacks is let through.
            print_warnings(&check_certificates(&model, None)?);
            for line in name_lines(model.names()) {
                outln!("name {line}")?;
            }
            let plan = parallax_core::plan::plan(&bundle, &out.out, &fs)?;
            out!("{}", plan.render())?;
        }
        Command::Generate(out) => {
            if let Some((who, sudo_u)) = owner::belongs_to_another_user(&out.out) {
                bail!(
                    "{} belongs to {who}: files generated there as root would be ones the \
                     service can't replace. See the changes with `parallax plan`, generate \
                     elsewhere (`-o <dir>`), or run it as that user (`sudo -u {sudo_u} parallax \
                     generate`)",
                    out.out.display()
                );
            }
            let (config, learned) = ctx.load_for_generation()?;
            let model = model_for(&config, today(), &learned)?;
            let bundle = generate::generate_all(&model, &fs)?;
            print_warnings(&bundle.warnings);
            print_warnings(&model.name_problems());
            parallax_core::plan::write_bundle(&bundle, &out.out, &fs)?;
            for a in &bundle.artifacts {
                outln!("wrote {}", out.out.join(&a.path).display())?;
            }
        }
        Command::Apply(out) => match ctx.ask(&Request::Apply)? {
            Some(Reply::Applied { log, error, .. }) => {
                for line in log {
                    outln!("{line}")?;
                }
                if let Some(e) = error {
                    bail!("apply failed: {e}");
                }
            }
            Some(other) => return Err(unexpected(other)),
            None => {
                if let Some((who, _)) = owner::belongs_to_another_user(&out.out) {
                    bail!(
                        "{} belongs to {who}, and no daemon answers on {}: files applied there \
                         as root would be ones the service can't replace. Start the service \
                         (`sudo systemctl start parallax`) so this goes through it, or apply \
                         elsewhere (`-o <dir>`)",
                        out.out.display(),
                        ctx.socket.display()
                    );
                }
                // The database stays open (locked) through the apply, so a
                // daemon starting meanwhile can't apply something newer first.
                let (warnings, log) = block_on(async {
                    let mut store = ctx.open_store().await?;
                    let config = store.load().await?;
                    let mut known = store.public_ip().await?;
                    let mut notes = Vec::new();
                    if public_ip::needed(&config) {
                        match find_public_ip(&config.server) {
                            Ok(found) => {
                                if known != Some(found.address) {
                                    store.set_public_ip(found.address).await?;
                                    known = Some(found.address);
                                }
                            }
                            Err(problems) => notes.push(public_ip_lookup_failed(&problems, known)),
                        }
                    }
                    let home = public_ip::effective(&config.server, known);
                    let found = find_names(&config, home);
                    notes.extend(found.problems);
                    let poll = find_tailnet(&config, &ctx.tailscale_socket);
                    let tailnet = poll.tailnet.unwrap_or_else(|problem| {
                        notes.push(tailnet_unknown(&problem));
                        None
                    });
                    let learned = Learned {
                        public_ip: known,
                        names: found.resolved,
                        tailnet,
                        host_tailnet: poll.host_tailnet.into_host(),
                    };
                    // No daemon, so no proxy is running to hand routes to,
                    // nor a last apply to let a missing certificate through.
                    let applied =
                        apply_config(&config, &out.out, today(), &learned, None, false, |_, _| {
                            Ok(())
                        })?;
                    notes.extend(applied.warnings);
                    anyhow::Ok((notes, applied.log))
                })?;
                print_warnings(&warnings);
                for line in log {
                    outln!("{line}")?;
                }
            }
        },
        Command::Daemon {
            out,
            reconcile_every,
            headscale_env,
        } => daemon::run(daemon::Options {
            db: ctx.db,
            socket: ctx.socket,
            tailscale_socket: ctx.tailscale_socket,
            headscale_env,
            out: out.out,
            reconcile_every: Duration::from_secs(reconcile_every.max(1)),
        })?,
        Command::Status => match ctx.ask(&Request::Status)? {
            Some(Reply::Status {
                revision,
                apply_error,
                public_ip,
                names,
                tailnet,
                host_tailnet,
            }) => {
                outln!(
                    "daemon at {}: configuration revision {revision}",
                    ctx.socket.display()
                )?;
                if let Some(ip) = public_ip {
                    outln!("home public IP: {ip}")?;
                }
                for line in name_lines(&names) {
                    outln!("name {line}")?;
                }
                for (id, m) in tailnet.iter().flatten() {
                    outln!("Headscale node {id}: user {}, {}", m.user, m.address)?;
                }
                if let Some(line) = parallax_core::headscale::host_tailnet_changes(
                    &HostTailnet::default(),
                    &host_tailnet,
                ) {
                    outln!("{line}")?;
                }
                match apply_error {
                    None => outln!("last apply: ok")?,
                    Some(e) => bail!("last apply failed: {e}"),
                }
            }
            Some(other) => return Err(unexpected(other)),
            None => bail!(
                "no daemon is running (nothing answers at {})",
                ctx.socket.display()
            ),
        },
        Command::Keygen {
            write_config,
            if_missing,
        } => keygen(&ctx, write_config, if_missing)?,
        Command::File { op } => owner::file_command(op)?,
        Command::Config { command } => config_command(&ctx, command)?,
        Command::Backup { command } => backup::run(&ctx, command)?,
        Command::Grant { command } => grant_command(&ctx, command)?,
        Command::Peer { command } => peer_command(&ctx, command)?,
        Command::Log { command } => log_command(&ctx, command)?,
        Command::Gui { command } => gui_command(&ctx, command)?,
        Command::Headscale {
            command: HeadscaleCommand::Status,
        } => {
            let config = ctx.load()?;
            let api = headscale::Api::new(&config.server, ctx.config_files());
            for line in parallax_core::headscale::status(&config, &api)? {
                outln!("{line}")?;
            }
        }
        Command::Headscale {
            command: HeadscaleCommand::Policy { take_over },
        } => {
            let (config, learned) = ctx.load_for_generation()?;
            let model = model_for(&config, today(), &learned)?;
            print_warnings(&model.name_problems());
            let api = headscale::Api::new(&config.server, ctx.config_files());
            let server = &config.server.headscale;
            // With Headscale's nodes, also the routes a node outside the
            // peers' serves too; without, what the model alone says.
            let left_out = match parallax_core::headscale::users(server, &api)
                .and_then(|users| Ok((parallax_core::headscale::nodes(server, &api)?, users)))
            {
                Ok((nodes, users)) => {
                    parallax_core::headscale::left_out_routes(&model, &nodes, &users)
                }
                Err(_) => generate::headscale::own_routes(&model).1,
            };
            for p in left_out {
                eoutln!("warning: left out of the policy: {p}");
            }
            let wanted = generate::headscale::policy(&model);
            out!("{wanted}")?;
            let state = if take_over {
                // The policy follows the firewall, never ahead of it: with a
                // daemon, only while its last apply (of this configuration) worked.
                if let Some(Reply::Status {
                    apply_error: Some(e),
                    ..
                }) = ctx.ask(&Request::Status)?
                {
                    bail!("the daemon's last apply failed, so this configuration isn't in effect and its policy would run ahead of the firewall: {e}");
                }
                parallax_core::headscale::keep_policy(server, &api, &wanted, true)?
            } else {
                let live = parallax_core::headscale::policy(server, &api)?;
                if live.trim().is_empty() {
                    eoutln!(
                        "Headscale at {} has no policy yet, so every Tailscale device reaches every other; the daemon writes this one within {} seconds",
                        server.server_url,
                        parallax_core::headscale::POLL_SECONDS
                    );
                    return Ok(());
                }
                match (
                    live == wanted,
                    parallax_core::headscale::policy_is_ours(&live),
                ) {
                    (true, _) => parallax_core::headscale::PolicyState::InPlace,
                    (false, true) => parallax_core::headscale::PolicyState::Written,
                    (false, false) => parallax_core::headscale::PolicyState::NotOurs,
                }
            };
            eoutln!(
                "{}",
                match (state, take_over) {
                    (parallax_core::headscale::PolicyState::InPlace, _) =>
                        format!("Headscale at {} has this policy", server.server_url),
                    (_, true) => format!("wrote it to Headscale at {}", server.server_url),
                    (parallax_core::headscale::PolicyState::Written, false) => format!(
                        "Headscale at {} has an older one; the daemon writes this one within {} seconds",
                        server.server_url,
                        parallax_core::headscale::POLL_SECONDS
                    ),
                    (parallax_core::headscale::PolicyState::NotOurs, false) => format!(
                        "Headscale at {} has a policy Parallax didn't write, so it's left alone: `parallax headscale policy --take-over` replaces it with this one",
                        server.server_url
                    ),
                }
            );
        }
        Command::Headscale {
            command: HeadscaleCommand::Dns,
        } => {
            let config = ctx.load()?;
            let model = resolve(&config)?;
            out!("{}", generate::headscale::dns_env(&model))?;
        }
        Command::Export { peer, platform } => {
            // A Tailscale login needs only Headscale, not what generation does.
            let config = ctx.load()?;
            if let Some(Peer {
                transport: TransportKind::Tailscale,
                tailscale: Some(t),
                ..
            }) = config.peer(&peer)
            {
                let api = headscale::Api::new(&config.server, ctx.config_files());
                let server = &config.server.headscale;
                let login = parallax_core::headscale::login(server, &api, &t.user, today())?;
                eoutln!("the key below is shown once and not stored");
                out!("{}", login.instructions(server, &peer, &t.user))?;
                return Ok(());
            }
            let (config, learned) = ctx.load_for_generation()?;
            let model = model_for(&config, today(), &learned)?;
            let p = model.peer(&peer)?;
            let export = transport::by_kind(p.transport).export(&model, p, platform)?;
            print_export(&export)?;
        }
    }
    Ok(())
}

/// `peer add --transport tailscale`: the peer is a Headscale user. The
/// configuration with it must validate before Headscale is touched; then
/// the user is created, or, with `existing`, taken as it is. A user that
/// already exists is never taken without `existing`, so a typo can't give
/// someone else's devices these grants.
fn add_tailscale_peer(
    ctx: &Ctx,
    name: &str,
    grants: &[String],
    user: Option<String>,
    existing: bool,
    expires: Option<Date>,
) -> anyhow::Result<()> {
    let opts = ProvisionOptions {
        expires,
        user,
        ..ProvisionOptions::default()
    };
    let config = ctx.load()?;
    let peer = transport::by_kind(TransportKind::Tailscale).provision(
        &resolve(&config)?,
        grants,
        name,
        &OsKeyGenerator,
        &opts,
    )?;
    let mut with_peer = config.clone();
    with_peer.peers.push(peer.clone());
    resolve(&with_peer)?;
    let user = peer.tailscale.as_ref().map_or(name, |t| t.user.as_str());

    let api = headscale::Api::new(&config.server, ctx.config_files());
    let server = &config.server.headscale;
    let mut created = false;
    let found = match (parallax_core::headscale::existing_user(server, &api, user)?, existing) {
        (Some((_, nodes)), false) => bail!(
            "Headscale at {} already has a user '{user}' with {nodes} device(s); pass --existing to give it this peer's grants, or --user to pick another name",
            server.server_url
        ),
        (None, true) => bail!(
            "Headscale at {} has no user '{user}'; leave out --existing to create it",
            server.server_url
        ),
        (Some((found, nodes)), true) => {
            eoutln!("Headscale user '{user}' exists with {nodes} device(s); they get this peer's grants");
            found
        }
        (None, false) => {
            let found = parallax_core::headscale::create_user(server, &api, user)?;
            eoutln!("created Headscale user '{user}'");
            created = true;
            found
        }
    };

    let mut moved = false;
    let saved = ctx.update(|latest| {
        if latest.peer(name).is_some() {
            bail!("a peer named '{name}' already exists");
        }
        // The user was looked at in this Headscale; another one's user of
        // the same name is someone else.
        if latest.server.headscale.server_url != server.server_url {
            moved = true;
            bail!(
                "server.headscale.server_url changed to {} meanwhile",
                latest.server.headscale.server_url
            );
        }
        latest.peers.push(peer.clone());
        Ok(())
    });
    let ((), saved) = match saved {
        Ok(saved) => saved,
        Err(e) if created && moved => bail!(
            "{e:#}. Headscale user '{user}' was created at {}, which the configuration no longer uses; remove it there if it's not wanted",
            server.server_url
        ),
        Err(e) if created => bail!(
            "{e:#}. Headscale user '{user}' at {} was created but no peer has it; check the configuration, then run this again with --existing",
            server.server_url
        ),
        Err(e) => return Err(e),
    };
    eoutln!(
        "added peer '{name}' (grants {}, tailscale, Headscale user {user})",
        if grants.is_empty() {
            "none".to_string()
        } else {
            grants.join(",")
        }
    );
    match parallax_core::headscale::login_for(server, &api, &found, today()) {
        Ok(login) => {
            eoutln!("the key below is shown once and not stored; `parallax export {name}` makes another");
            out!("{}", login.instructions(server, name, user))?;
        }
        Err(e) => eoutln!("warning: no login key yet ({e}); `parallax export {name}` asks again"),
    }
    report(
        saved,
        "run `parallax apply` to give its devices their grants",
    )
}

fn doctor(ctx: &Ctx) -> anyhow::Result<()> {
    let runner = RealRunner;
    // Not `load_for_generation`: the Headscale check below asks it itself.
    let loaded = ctx.load_full().map_err(|e| format!("{e:#}"));
    // As root, the backup directory is probed as the service would write it.
    let files = ctx.config_files();
    let sys = System {
        fs: &files,
        runner: &runner,
    };
    let config = loaded
        .as_ref()
        .map(|(config, _, _)| config)
        .map_err(Clone::clone);
    let mut checks = parallax_core::doctor::diagnose(config.clone(), sys);
    if let Ok((config, revision, learned)) = &loaded {
        let known = public_ip::effective(&config.server, learned.public_ip);
        checks.push(parallax_core::doctor::public_ip_check(config, known));
        let api = headscale::Api::new(&config.server, files);
        checks.push(parallax_core::headscale::check(config, &api));
        // An invalid configuration is reported above; nothing to route then.
        if let Ok(model) = parallax_core::Model::resolve(config, today()) {
            let operator = owner::tailscale_operator();
            let ts = parallax_core::subnet_router::Tailscaled {
                socket: &ctx.tailscale_socket,
                own: own_tailscaled(&ctx.tailscale_socket),
                operator: operator.as_deref(),
                runner: &runner,
            };
            checks.push(parallax_core::subnet_router::check(&model, &ts, &api));
        }
        // With what names resolved to, as the daemon's policy has them.
        // Without a daemon, the nodes as Headscale has them now, as
        // `parallax headscale policy` reads them: the policy gives users their
        // nodes' routes (ADR 0018). A failed read is the checks' to report.
        let mut learned = learned.clone();
        if revision.is_none() && learned.tailnet.is_none() {
            let poll = find_tailnet(config, &ctx.tailscale_socket);
            if let Ok(tailnet) = poll.tailnet {
                learned.tailnet = tailnet;
            }
            learned.host_tailnet = poll.host_tailnet.into_host();
        }
        if let Ok(model) = model_for(config, today(), &learned) {
            checks.push(parallax_core::headscale::check_policy(&model, &api));
            checks.push(parallax_core::headscale::check_dns(&model, &api));
            checks.push(parallax_core::headscale::check_features(&model, &api));
        }
    }
    let mut failed = 0;
    for check in &checks {
        match &check.outcome {
            Outcome::Ok(detail) => outln!("ok    {}: {detail}", check.name)?,
            Outcome::Warn(problem) => outln!("warn  {}: {problem}", check.name)?,
            Outcome::Fail(problem) => {
                failed += 1;
                outln!("FAIL  {}: {problem}", check.name)?;
            }
        }
    }
    if failed > 0 {
        bail!("{failed} of {} checks failed", checks.len());
    }
    outln!("all {} checks passed", checks.len())?;
    Ok(())
}

fn keygen(ctx: &Ctx, write_config: bool, if_missing: bool) -> anyhow::Result<()> {
    let db = ctx.db();
    let config = ctx.load()?;
    let fs = ctx.config_files();
    let path = config.server.wireguard.private_key_file.clone();
    if let Some(existing) = fs.read_secret(&path)? {
        if if_missing {
            // Finish an earlier run that wrote the key but stopped before
            // recording its public half.
            if write_config {
                let public = existing
                    .trim()
                    .parse::<PrivateKey>()
                    .map_err(|_| anyhow!("{} does not hold a valid private key", path.display()))?
                    .public_key();
                if public != config.server.wireguard.public_key {
                    let shown = public.to_base64();
                    let ((), saved) = ctx.update(|c| {
                        c.server.wireguard.public_key = public.clone();
                        Ok(())
                    })?;
                    outln!(
                        "recorded the public key of {} ({shown}) in {}",
                        path.display(),
                        db.display()
                    )?;
                    report(saved, "")?;
                }
            }
            return Ok(());
        }
        bail!(
            "{} already exists; remove it first if you really want a new server identity (every client config would need re-export)",
            path.display()
        );
    }
    let kp = OsKeyGenerator.keypair();
    fs.write(&path, &format!("{}\n", kp.private.expose_base64()), true)?;
    // Record the key before printing anything, so a reader that goes away
    // can't leave a new key file with the old public key in the database.
    let saved = if write_config {
        let ((), saved) = ctx.update(|c| {
            c.server.wireguard.public_key = kp.public.clone();
            Ok(())
        })?;
        Some(saved)
    } else {
        None
    };
    outln!("wrote {} (mode 0600)", path.display())?;
    outln!("public key: {}", kp.public)?;
    if let Some(saved) = saved {
        outln!("recorded server.wireguard.public_key in {}", db.display())?;
        report(saved, "")?;
    } else {
        outln!(
            "set server.wireguard.public_key = \"{}\" with `parallax config edit`",
            kp.public
        )?;
    }
    Ok(())
}

/// Parse and validate a TOML configuration, giving any WireGuard peer
/// without an address the next free one.
fn prepare(text: &str) -> anyhow::Result<Config> {
    let mut config = Config::from_toml(text)?;
    let allocated = parallax_core::alloc::allocate_missing(&mut config)?;
    let (errors, warnings) = parallax_core::validate::check(&config);
    if !errors.is_empty() {
        return Err(parallax_core::Error::Invalid(errors).into());
    }
    for (name, addr) in allocated {
        eoutln!("allocated {addr} to peer '{name}'");
    }
    print_warnings(&warnings);
    Ok(config)
}

fn config_command(ctx: &Ctx, command: ConfigCommand) -> anyhow::Result<()> {
    let db = ctx.db();
    match command {
        ConfigCommand::Import { file, if_empty } => {
            let not_imported = || {
                eoutln!(
                    "{} already holds a configuration; {} not imported",
                    db.display(),
                    file.display()
                );
            };
            // Before parsing: a file the database already replaced may be stale.
            if if_empty && ctx.current()?.0.is_some() {
                not_imported();
                return Ok(());
            }
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("reading {}", file.display()))?;
            let config = prepare(&text).with_context(|| format!("importing {}", file.display()))?;
            let summary = format!(
                "imported {} into {} ({} networks, {} grants, {} peers)",
                file.display(),
                db.display(),
                config.networks.len(),
                config.grants.len(),
                config.peers.len()
            );
            if ctx.ask(&Request::Status)?.is_some() {
                let ((), saved) = ctx.update(|current| {
                    current.clone_from(&config);
                    Ok(())
                })?;
                outln!("{summary}")?;
                return report(saved, "run `parallax apply` to put it into effect");
            }
            let saved = block_on(async {
                let mut store = ctx.create_store().await?;
                if if_empty {
                    // Checked again inside the write: another process may
                    // have imported since.
                    Ok(store.save_if_empty(&config).await?)
                } else {
                    store.save(&config).await?;
                    Ok(true)
                }
            })?;
            if !saved {
                not_imported();
                return Ok(());
            }
            outln!("{summary}; run `parallax apply` to put it into effect")?;
        }
        ConfigCommand::Export { output } => {
            let text = ctx.load()?.to_toml()?;
            match output {
                Some(path) => {
                    // As root, into another user's directory as that user.
                    owner::ConfigFiles::default().write(&path, &text, true)?;
                    eoutln!("wrote {} (mode 0600)", path.display());
                }
                None => out!("{text}")?,
            }
        }
        ConfigCommand::Edit { out, yes } => config_edit(ctx, &out.out, yes)?,
    }
    Ok(())
}

fn config_edit(ctx: &Ctx, out_dir: &Path, yes: bool) -> anyhow::Result<()> {
    // The database stays closed while the editor is open, so the gateway and
    // other commands aren't locked out; a change in the meantime is caught below.
    let (before, revision, learned) = ctx.load_full()?;
    let original = before.to_toml()?;
    // Private (0700), removed with everything in it (editor backups and swap
    // files too) unless kept.
    let dir = TempDir::new_in(&std::env::temp_dir(), "parallax-edit")?;
    let file = dir.path().join("parallax.toml");
    RealFs.write(&file, &original, true)?;

    let edited = loop {
        run_editor(&file)?;
        let text = std::fs::read_to_string(&file)
            .with_context(|| format!("reading {}", file.display()))?;
        if text == original {
            outln!("no changes")?;
            return Ok(());
        }
        match prepare(&text) {
            Ok(config) => break config,
            Err(e) => {
                eoutln!("error: {e:#}");
                if !std::io::stdin().is_terminal() || !confirm("edit again?", true)? {
                    bail!("nothing saved");
                }
            }
        }
    };

    let new_text = edited.to_toml()?;
    if new_text == original {
        outln!("no changes")?;
        return Ok(());
    }
    outln!("configuration:")?;
    out!(
        "{}",
        redact(&parallax_core::plan::unified_diff(&original, &new_text))
    )?;
    let preview_learned = learned.for_config(&before, &edited);
    let model = model_for(&edited, today(), &preview_learned)?;
    match generate::generate_all(&model, &RealFs)
        .and_then(|bundle| parallax_core::plan::plan(&bundle, out_dir, &RealFs))
    {
        Ok(plan) => {
            outln!("generated files:")?;
            out!("{}", plan.render())?;
        }
        Err(e) => eoutln!("warning: can't preview the generated files: {e}"),
    }
    if !yes && !confirm("save?", false)? {
        bail!("nothing saved");
    }
    // `None`: someone else saved first.
    let outcome = match revision {
        Some(revision) => ctx.save(Box::new(edited), revision),
        None => {
            let mut moved = false;
            block_on(async {
                let mut store = ctx.open_store().await?;
                store
                    .update(|config| {
                        if *config != before {
                            moved = true;
                            bail!("the configuration changed while you were editing");
                        }
                        *config = edited;
                        Ok(())
                    })
                    .await
            })
            .map(|()| Some(Saved::Direct))
            .or_else(|e| if moved { Ok(None) } else { Err(e) })
        }
    };
    // Whatever went wrong, the edit isn't lost.
    let keep = |why: String| {
        let kept = dir.keep().join("parallax.toml");
        anyhow!(
            "{why}; nothing saved. Your version is in {}; run `parallax config edit` again",
            kept.display()
        )
    };
    match outcome {
        Ok(Some(saved)) => {
            outln!("saved")?;
            report(saved, "run `parallax apply` to put it into effect")
        }
        Ok(None) => Err(keep(
            "the configuration changed while you were editing".into(),
        )),
        Err(e) => Err(keep(format!("{e:#}"))),
    }
}

/// `$VISUAL`, then `$EDITOR`, then `vi`. The variable may carry arguments
/// (`code --wait`).
fn run_editor(file: &Path) -> anyhow::Result<()> {
    let editor = ["VISUAL", "EDITOR"]
        .iter()
        .find_map(|v| std::env::var(v).ok().filter(|e| !e.trim().is_empty()))
        .unwrap_or_else(|| "vi".to_string());
    let mut words = editor.split_whitespace();
    let program = words.next().unwrap_or("vi");
    let status = std::process::Command::new(program)
        .args(words)
        .arg(file)
        .status()
        .with_context(|| format!("starting the editor `{editor}`"))?;
    if !status.success() {
        bail!("the editor `{editor}` failed ({status}); nothing saved");
    }
    Ok(())
}

/// Ask a yes/no question on the terminal. Without one, only `--yes` can say yes.
fn confirm(question: &str, default: bool) -> anyhow::Result<bool> {
    if !std::io::stdin().is_terminal() {
        bail!("{question} needs a terminal to answer; pass --yes to go ahead without asking");
    }
    eout!("{question} [{}] ", if default { "Y/n" } else { "y/N" });
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    Ok(match answer.trim().to_ascii_lowercase().as_str() {
        "" => default,
        a => a.starts_with('y'),
    })
}

/// Hide private and preshared keys in a configuration diff.
fn redact(diff: &str) -> String {
    parallax_core::plan::redact_toml_diff(diff)
}

/// Make a change and return, with its result, the validation warnings it
/// adds: a grant change should say what it brought about (a grant for
/// everyone that opens a network), not repeat what was already there.
fn new_warnings<T>(
    config: &mut Config,
    change: impl FnOnce(&mut Config) -> anyhow::Result<T>,
) -> anyhow::Result<(T, Vec<String>)> {
    let (_, before) = parallax_core::validate::check(config);
    let out = change(config)?;
    let (_, after) = parallax_core::validate::check(config);
    Ok((
        out,
        after.into_iter().filter(|w| !before.contains(w)).collect(),
    ))
}

/// Save a grant change, print what it did, its new warnings, and what
/// became of it.
fn grant_change<T>(
    ctx: &Ctx,
    mut change: impl FnMut(&mut Config) -> anyhow::Result<T>,
    done: impl FnOnce(&T) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let ((out, warnings), saved) = ctx.update(|config| new_warnings(config, &mut change))?;
    done(&out)?;
    // Through the daemon, its apply log already carries every warning.
    if matches!(saved, Saved::Direct) {
        print_warnings(&warnings);
    }
    report(saved, "run `parallax apply` to put it into effect")
}

/// A grant named `service-<x>`, from before such names were refused
/// (issue #32), shared service x's nginx snippet: that file is the
/// service's, so it must stay.
fn shared_snippet(grant: &str) -> Option<String> {
    let service = grant.strip_prefix("service-")?;
    Some(format!(
        "note: snippets/parallax-{grant}.conf is service '{service}'s snippet (the grant shared it); keep it"
    ))
}

/// `'a', 'b'`, or `none`.
fn quoted(names: &[String]) -> String {
    if names.is_empty() {
        return "none".into();
    }
    names
        .iter()
        .map(|n| format!("'{n}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// One line per item an addition added, and per item already there.
fn print_added(
    added: &grants::Added,
    done: impl Fn(&str) -> String,
    already: impl Fn(&str) -> String,
) -> anyhow::Result<()> {
    for item in &added.added {
        outln!("{}", done(item))?;
    }
    for item in &added.already {
        outln!("{}", already(item))?;
    }
    Ok(())
}

fn grant_command(ctx: &Ctx, command: GrantCommand) -> anyhow::Result<()> {
    match command {
        GrantCommand::Create {
            name,
            rules,
            everyone,
        } => grant_change(
            ctx,
            |c| Ok(grants::create(c, &name, everyone, &rules)?),
            |()| {
                outln!(
                    "created grant '{name}'{}",
                    if everyone {
                        " for everyone"
                    } else {
                        "; attach it with `parallax grant attach`"
                    }
                )?;
                Ok(())
            },
        ),
        GrantCommand::Remove { name, force } => grant_change(
            ctx,
            |c| {
                let holders = grants::holders(c, &name)?;
                if !force && !holders.is_empty() {
                    let names: Vec<String> = holders.iter().map(|p| p.name.clone()).collect();
                    bail!(
                        "grant '{name}' is held by {}; removing it takes it from them. Pass --force to remove it anyway",
                        quoted(&names)
                    );
                }
                Ok(grants::remove(c, &name)?)
            },
            |had| {
                outln!("removed grant '{name}'")?;
                match shared_snippet(&name) {
                    Some(note) => eoutln!("{note}"),
                    None => eoutln!(
                        "note: snippets/parallax-{name}.conf stays on disk with its last allow lines; remove any nginx include of it, delete it, and reload nginx"
                    ),
                }
                if !had.is_empty() {
                    outln!("taken from {}", quoted(had))?;
                }
                Ok(())
            },
        ),
        GrantCommand::Rename { from, to } => grant_change(
            ctx,
            |c| Ok(grants::rename(c, &from, &to)?),
            |peers| {
                outln!("renamed grant '{from}' to '{to}' (peers {})", quoted(peers))?;
                match shared_snippet(&from) {
                    Some(note) => eoutln!(
                        "{note}; its own snippet is now snippets/parallax-{to}.conf, so point the grant's include there and reload nginx"
                    ),
                    None => eoutln!(
                        "note: its nginx snippet is now snippets/parallax-{to}.conf; parallax-{from}.conf stays on disk with its last allow lines, so point any include at the new one, delete the old, and reload nginx"
                    ),
                }
                Ok(())
            },
        ),
        GrantCommand::Show { name } => {
            let config = ctx.load()?;
            let shown: Vec<&parallax_core::Grant> = match &name {
                Some(n) => vec![config
                    .grant(n)
                    .ok_or_else(|| anyhow!("grant '{n}' not found"))?],
                None => config.grants.iter().collect(),
            };
            let list = |peers: Vec<&Peer>| match peers.is_empty() {
                true => "-".to_string(),
                false => peers
                    .iter()
                    .map(|p| p.name.as_str())
                    .collect::<Vec<_>>()
                    .join(","),
            };
            for g in shown {
                let attached = list(grants::attached(&config, &g.name)?);
                if g.everyone {
                    // Attachments still matter: they keep it when it's switched off.
                    let peers = match list(grants::holders(&config, &g.name)?).as_str() {
                        "-" => "everyone".to_string(),
                        all => format!("everyone ({all})"),
                    };
                    outln!(
                        "{}  everyone=true  peers={peers}  attached={attached}",
                        g.name
                    )?;
                } else {
                    outln!("{}  everyone=false  peers={attached}", g.name)?;
                }
                if g.rules.is_empty() {
                    outln!("    no rules: it gives nothing")?;
                }
                for rule in &g.rules {
                    outln!("    rule {rule}")?;
                }
            }
            Ok(())
        }
        GrantCommand::Rule { change } => match change {
            GrantRule::Add { grant, rules } => grant_change(
                ctx,
                |c| Ok(grants::add_rules(c, &grant, &rules)?),
                |added| {
                    print_added(
                        added,
                        |r| format!("added rule {r}"),
                        |r| format!("grant '{grant}' already has rule {r}"),
                    )?;
                    Ok(())
                },
            ),
            GrantRule::Remove { grant, rules } => grant_change(
                ctx,
                |c| Ok(grants::remove_rules(c, &grant, &rules)?),
                |()| {
                    for rule in &rules {
                        outln!("removed rule {rule}")?;
                    }
                    Ok(())
                },
            ),
        },
        GrantCommand::Attach { grant, to } => grant_change(
            ctx,
            |c| Ok(grants::attach(c, &grant, &to)?),
            |added| {
                print_added(
                    added,
                    |p| format!("attached '{grant}' to '{p}'"),
                    |p| format!("'{p}' already has '{grant}'"),
                )?;
                Ok(())
            },
        ),
        GrantCommand::Detach { grant, from } => grant_change(
            ctx,
            |c| {
                grants::detach(c, &grant, &from)?;
                Ok(c.grant(&grant).is_some_and(|g| g.everyone))
            },
            |everyone| {
                for peer in &from {
                    outln!("detached '{grant}' from '{peer}'")?;
                }
                if *everyone {
                    eoutln!(
                        "note: '{grant}' applies to everyone, so they still have it until that's switched off"
                    );
                }
                Ok(())
            },
        ),
        GrantCommand::Everyone { grant, switch } => {
            let on = matches!(switch, Switch::On);
            grant_change(
                ctx,
                |c| {
                    let changed = grants::set_everyone(c, &grant, on)?;
                    let kept: Vec<String> = grants::attached(c, &grant)?
                        .iter()
                        .map(|p| p.name.clone())
                        .collect();
                    Ok((changed, kept))
                },
                |(changed, kept)| {
                    let state = if on {
                        "applies to everyone"
                    } else {
                        "applies only to the peers it's attached to"
                    };
                    if *changed {
                        outln!("grant '{grant}' now {state}")?;
                    } else {
                        outln!("grant '{grant}' already {state}")?;
                    }
                    if !on {
                        outln!("attached to {}", quoted(kept))?;
                    }
                    Ok(())
                },
            )
        }
    }
}

fn peer_grants(ctx: &Ctx, peer: &str, change: PeerGrants) -> anyhow::Result<()> {
    let show = |config: &Config| -> String {
        let own = config
            .peer(peer)
            .map(|p| p.grants.as_slice())
            .unwrap_or_default();
        if own.is_empty() {
            format!("'{peer}' now has no grants of its own")
        } else {
            format!("'{peer}' now has {}", quoted(own))
        }
    };
    match change {
        PeerGrants::Set { grants: list } => grant_change(
            ctx,
            |c| {
                grants::set_peer(c, peer, &list)?;
                Ok(show(c))
            },
            |line| outln!("{line}"),
        ),
        PeerGrants::Add { grants: list } => grant_change(
            ctx,
            |c| {
                let added = grants::peer_add(c, peer, &list)?;
                Ok((added, show(c)))
            },
            |(added, line)| {
                print_added(
                    added,
                    |g| format!("attached '{g}' to '{peer}'"),
                    |g| format!("'{peer}' already has '{g}'"),
                )?;
                outln!("{line}")?;
                Ok(())
            },
        ),
        PeerGrants::Remove { grants: list } => grant_change(
            ctx,
            |c| {
                grants::peer_remove(c, peer, &list)?;
                Ok(show(c))
            },
            |line| outln!("{line}"),
        ),
    }
}

fn peer_command(ctx: &Ctx, command: PeerCommand) -> anyhow::Result<()> {
    match command {
        PeerCommand::Add {
            name,
            grants,
            dns,
            allowed_ips,
            transport: kind,
            keep_private_key,
            preshared_key,
            expires,
            platform,
            user,
            existing,
        } => {
            if kind == TransportKind::Tailscale {
                if dns.is_some() || allowed_ips.is_some() || keep_private_key || preshared_key {
                    bail!("--dns, --allowed-ips, --keep-private-key and --preshared-key are for WireGuard peers; a Tailscale device gets its settings from Headscale");
                }
                return add_tailscale_peer(ctx, &name, &grants, user, existing, expires);
            }
            if user.is_some() || existing {
                bail!("--user and --existing are for Tailscale peers (--transport tailscale)");
            }
            // For the export: a grant by name reaches what it resolved to.
            let (_, learned) = ctx.load_for_generation()?;
            let ((peer, export), saved) = ctx.update(|config| {
                let model = resolve(config)?;
                let tr = transport::by_kind(kind);
                let opts = ProvisionOptions {
                    retain_private_key: keep_private_key,
                    preshared_key,
                    expires,
                    user: None,
                };
                let mut peer = tr.provision(&model, &grants, &name, &OsKeyGenerator, &opts)?;
                if let Some(w) = peer.wireguard.as_mut() {
                    w.dns = dns.unwrap_or(w.dns);
                    w.allowed_ips = allowed_ips.unwrap_or(w.allowed_ips);
                }

                // One-time export against a model that includes the new peer.
                let mut with_peer = config.clone();
                with_peer.peers.push(peer.clone());
                let export =
                    tr.export(&model_for(&with_peer, today(), &learned)?, &peer, platform)?;

                let mut stored = peer.clone();
                if !keep_private_key {
                    if let Some(w) = stored.wireguard.as_mut() {
                        w.private_key = None;
                    }
                }
                config.peers.push(stored);
                Ok((peer, export))
            })?;

            eoutln!(
                "added peer '{}' (grants {}, {}, address {})",
                peer.name,
                if peer.grants.is_empty() {
                    "none".to_string()
                } else {
                    peer.grants.join(",")
                },
                peer.transport,
                peer.wireguard
                    .as_ref()
                    .and_then(|w| w.address)
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "-".into())
            );
            if !keep_private_key {
                eoutln!("the private key below is shown once and not stored; save the config now");
            }
            // Printed before any apply error: the key isn't stored anywhere else.
            print_export(&export)?;
            report(saved, "run `parallax apply` to let the gateway accept it")?;
        }
        PeerCommand::Remove { name } => {
            let (removed_user, saved) = ctx.update(|config| {
                let Some(at) = config.peers.iter().position(|p| p.name == name) else {
                    bail!("peer '{name}' not found");
                };
                Ok(config.peers.remove(at).tailscale.map(|t| t.user))
            })?;
            outln!("removed peer '{name}'")?;
            if let Some(user) = removed_user {
                eoutln!(
                    "Headscale user '{user}' and its devices stay in Headscale, without this peer's grants; to remove them, use `headscale nodes delete` and `headscale users destroy`"
                );
            }
            report(saved, "run `parallax apply` to revoke it on the gateway")?;
        }
        PeerCommand::Register { peer, id } => {
            let id = parallax_core::headscale::auth_id(&id).map_err(|e| anyhow!("{e}"))?;
            let config = ctx.load()?;
            let p = config
                .peer(&peer)
                .ok_or_else(|| anyhow!("peer '{peer}' not found"))?;
            let user = match (&p.transport, &p.tailscale) {
                (TransportKind::Tailscale, Some(t)) => t.user.as_str(),
                _ => bail!("peer '{peer}' is on WireGuard; only Tailscale peers log devices in"),
            };
            let api = headscale::Api::new(&config.server, ctx.config_files());
            let node =
                parallax_core::headscale::register(&config.server.headscale, &api, user, id)?;
            let address = node
                .address
                .map_or("no IPv4 address yet".into(), |a| a.to_string());
            outln!(
                "logged {} in as Headscale user {user} (peer '{peer}'): node {}, {address}",
                node.name,
                node.id
            )?;
            if p.is_active(today()) {
                eoutln!(
                    "it gets the peer's grants within {} seconds, once the daemon sees it",
                    parallax_core::headscale::POLL_SECONDS
                );
            } else {
                eoutln!("peer '{peer}' is disabled or expired: the device gets its grants only once the peer is active again");
            }
        }
        PeerCommand::Grants { peer, change } => peer_grants(ctx, &peer, change)?,
        PeerCommand::Show { name } => {
            let (config, learned) = ctx.load_for_generation()?;
            let model = model_for(&config, today(), &learned)?;
            let peers: Vec<&Peer> = match &name {
                Some(n) => vec![model.peer(n)?],
                None => config.peers.iter().collect(),
            };
            for p in peers {
                let tier = model.tier_of(p);
                // A Tailscale peer is a Headscale user: one address per node.
                let (who, addr) = match p.transport {
                    TransportKind::WireGuard => (
                        String::new(),
                        p.wireguard
                            .as_ref()
                            .and_then(|w| w.address)
                            .map(|a| a.to_string()),
                    ),
                    TransportKind::Tailscale => {
                        let user = p.tailscale.as_ref().map_or("-", |t| t.user.as_str());
                        let addrs = transport::TailscaleTransport::addresses(&model, p);
                        let addrs = (!addrs.is_empty()).then(|| {
                            addrs
                                .iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(",")
                        });
                        (format!("  user={user}"), addrs)
                    }
                };
                outln!(
                    "{}  grants={}  transport={}{who}  address={}  active={}{}",
                    p.name,
                    tier.map(|t| t.label().replace('+', ","))
                        .unwrap_or_else(|| "-".into()),
                    p.transport,
                    addr.unwrap_or_else(|| "-".into()),
                    p.is_active(model.today()),
                    p.expires
                        .map(|e| format!("  expires={e}"))
                        .unwrap_or_default()
                )?;
                for r in tier.map(|t| model.reaches(t)).unwrap_or_default() {
                    let via = r
                        .client_net()
                        .map(|n| format!(" as {n}"))
                        .unwrap_or_default();
                    let proxied = match r.kind {
                        ReachKind::Lan { proxied: true, .. }
                        | ReachKind::HomePublic { proxied: true, .. } => " through the HTTPS proxy",
                        _ => "",
                    };
                    let ports = match &r.kind {
                        ReachKind::Lan {
                            ports: Some(ports), ..
                        }
                        | ReachKind::HomePublic { ports, .. } => format!(
                            " ({})",
                            ports
                                .iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                        _ => String::new(),
                    };
                    outln!("    reaches {}{ports}{via}{proxied}", r.label)?;
                }
                let public = tier.is_some_and(|t| t.has(&parallax_core::Rule::PublicDns));
                match &p.wireguard {
                    Some(w) => outln!(
                        "    dns: {} public={public}; allowed_ips={}",
                        w.dns.as_str(),
                        w.allowed_ips.as_str()
                    )?,
                    None => outln!(
                        "    dns: {} public={public}",
                        model.server().headscale.dns.as_str()
                    )?,
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod router_tests {
    use super::*;

    #[test]
    fn remembers_parallaxs_router_until_a_look_says_whose_it_is() {
        let known = Some("nodekey:ab".to_string());
        assert_eq!(Owner::Unknown.remember(known.clone()), known);
        assert_eq!(Owner::Theirs.remember(known.clone()), None);
        assert_eq!(
            Owner::Ours("nodekey:cd".into()).remember(known),
            Some("nodekey:cd".into())
        );
        assert_eq!(Owner::Unknown.remember(None), None);
    }

    #[test]
    fn a_router_parallax_set_up_that_cant_be_reached_keeps_the_firewall() {
        let dir = TempDir::new_in(&std::env::temp_dir(), "parallax-router-test").unwrap();
        let socket = dir.path().join("tailscaled.sock");
        let mut config = parallax_core::testing::canonical_config();
        config.server.headscale.interface = "parallax-none0".into();
        let socket = socket.to_str().unwrap();
        assert_eq!(withdraw_router(&config, None, socket, None), Ok(false));
        let err = withdraw_router(&config, None, socket, Some("nodekey:ab")).unwrap_err();
        assert!(err.contains("would route again"), "{err}");
    }

    #[test]
    fn a_missing_socket_is_no_router_only_without_its_interface() {
        let dir = TempDir::new_in(&std::env::temp_dir(), "parallax-router-test").unwrap();
        let socket = dir.path().join("tailscaled.sock");
        let socket = socket.to_str().unwrap();
        assert_eq!(
            tailscaled_reachable(socket, &["parallax-none0"], Duration::ZERO),
            Ok(false)
        );
        // `lo` stands in for a tailscale0 whose tailscaled can't be reached,
        // here the one the last good apply used.
        let err =
            tailscaled_reachable(socket, &["parallax-none0", "lo"], Duration::ZERO).unwrap_err();
        assert!(err.contains("lo is up"), "{err}");
    }

    #[test]
    fn a_refusing_socket_is_given_time_to_come_back() {
        let dir = TempDir::new_in(&std::env::temp_dir(), "parallax-router-test").unwrap();
        let path = dir.path().join("tailscaled.sock");
        // A socket file nobody listens on any more: connections are refused.
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        let socket = path.to_str().unwrap();
        let err = tailscaled_reachable(socket, &["lo"], Duration::ZERO).unwrap_err();
        assert!(err.contains("lo is up"), "{err}");
        let back = std::thread::spawn({
            let path = path.clone();
            move || {
                std::thread::sleep(Duration::from_millis(300));
                // As tailscaled does: the old socket goes, a while later
                // the new one is bound.
                std::fs::remove_file(&path).unwrap();
                std::thread::sleep(Duration::from_millis(600));
                std::os::unix::net::UnixListener::bind(&path).unwrap()
            }
        });
        assert_eq!(
            tailscaled_reachable(socket, &["lo"], Duration::from_secs(5)),
            Ok(true)
        );
        drop(back.join().unwrap());
    }
}
