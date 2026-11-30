//! `parallax daemon`: the gateway as one long-running process.
//!
//! It holds the database (no other process can open it meanwhile), keeps
//! the configuration in memory, and applies it: at startup, after every
//! saved change, on SIGHUP, when the UTC date changes, and when the live
//! firewall or WireGuard interface drifts. The DNS server and the HTTPS
//! proxy run as tasks, and both get their routes from the engine around
//! each apply. The CLI
//! talks to it over a Unix socket ([`crate::protocol`]).
//!
//! When guests have `internet`, it looks up the home's public IP
//! (for their hairpin drop) at startup, every 5 minutes, and when a saved
//! change alters what the lookup depends on; it re-applies when the address
//! changes, and keeps the last one found across restarts. Hosts named by
//! DNS name are looked up right after startup, every 5 minutes and when
//! they change; only the latest answer counts. A save that adds a name looks
//! it up before saving, and refuses the change if it doesn't resolve
//! ([`parallax_core::names`]).
//!
//! While a peer is on Tailscale (a Headscale user), it asks Headscale for its
//! nodes before the first apply and every 10 seconds, and re-applies when a
//! user's nodes or their addresses change ([`parallax_core::headscale`]). When
//! Headscale doesn't answer, the last answer stays in effect.
//!
//! While a peer is on Tailscale, it keeps the subnet router (the
//! `tailscaled` at `--tailscale-socket`) logged in and routing what the
//! configuration says: every 30 seconds and after each saved change
//! ([`parallax_core::subnet_router`]). The machine's own Tailscale is left
//! alone; what its operator has to run is logged. Parallax's own router
//! follows route changes even with no peer on Tailscale, but isn't logged in.
//! On shutdown its routes are taken away before the firewall is.
//!
//! One engine thread owns the database and does everything that changes
//! state (saves, applies, backups), one batch at a time: requests that
//! arrive during an apply queue up, and a batch of them shares one apply.
//! It runs off the async threads, so blocking work (`nft`, `wg`, `ip`) never
//! stalls DNS or the proxy. Reads (`status`, `load`) are answered from the
//! last published view without waiting. A backup holds the engine only for
//! the database copy; its encryption and writing run on a backup thread of
//! their own, so they never delay a save.

use std::io::Write as _;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use parallax_core::generate;
use parallax_core::generate::dns::DnsRoutes;
use parallax_core::generate::proxy::{Holders, ProxyRoutes};
use parallax_core::headscale::{self, HostTailnet, Tailnet};
use parallax_core::io::real::{RealFs, RealRunner};
use parallax_core::io::System;
use parallax_core::model::{GuiServer, Network, PublicIpServer, ServerConfig};
use parallax_core::names::{self, Refreshed, Resolved};
use parallax_core::public_ip::{self, Found};
use parallax_core::reconcile::{self, Reconciler};
use parallax_core::secret::Secret;
use parallax_core::subnet_router;
use parallax_core::Config;
use parallax_store::{backup, Store, TempDir};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket, UnixListener, UnixStream};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use crate::protocol::{self, Reply, Request};

mod collector;

/// How `parallax daemon` was started.
#[derive(Debug)]
pub struct Options {
    pub db: PathBuf,
    pub socket: PathBuf,
    pub out: PathBuf,
    /// The subnet router's `tailscaled`.
    pub tailscale_socket: String,
    /// Where Headscale's DNS settings go, for Parallax's Headscale image to
    /// load (ADR 0017). Unset: nowhere (`parallax headscale dns` prints them).
    pub headscale_env: Option<PathBuf>,
    /// Between checks for drift and a new day.
    pub reconcile_every: Duration,
}

/// How often automatic backups are looked at; `backup create --if-due`
/// decides whether one is due.
const BACKUP_EVERY: Duration = Duration::from_secs(600);
/// How often the home's public IP is looked up.
const PUBLIC_IP_EVERY: Duration = Duration::from_secs(300);
/// How often hosts named by DNS name are looked up.
const NAMES_EVERY: Duration = Duration::from_secs(300);
/// How often Headscale is asked for its nodes.
const TAILNET_EVERY: Duration = Duration::from_secs(headscale::POLL_SECONDS);
/// How often the subnet router is looked at.
const ROUTER_EVERY: Duration = Duration::from_secs(subnet_router::POLL_SECONDS);
/// How soon it's looked at again after a change, so a router that just
/// logged in gets its routes approved without waiting a whole poll.
const ROUTER_SOON: Duration = Duration::from_secs(2);
/// The longest wait between looks while the router keeps failing.
const ROUTER_BACKOFF: Duration = Duration::from_secs(900);
/// How long shutdown waits for the router to withdraw its routes: a look in
/// flight may be a `tailscale up` with its 30 s timeout. Inside systemd's
/// default 90 s stop timeout.
const ROUTER_STOP: Duration = Duration::from_secs(45);
/// How long a client may take to send its request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// How long daemon shutdown waits for the embedded web GUI listener and its
/// active connections to finish closing before aborting the supervisor task
/// (longer than `parallax_gui::server`'s 2 s drain cap).
const GUI_SHUTDOWN_WAIT: Duration = Duration::from_secs(5);

// A log line nobody can read is dropped: `println!` would panic, possibly in a
// task, leaving the rest of the daemon running without it.
fn log(msg: impl std::fmt::Display) {
    let _ = writeln!(std::io::stdout(), "parallax: {msg}");
}

fn warn(msg: impl std::fmt::Display) {
    let _ = writeln!(std::io::stderr(), "parallax: {msg}");
}

fn sys() -> System<'static> {
    System {
        fs: &RealFs,
        runner: &RealRunner,
    }
}

/// What the engine tells everyone else: the configuration and how the last
/// apply went. Cheap to clone.
#[derive(Debug, Clone)]
struct View {
    config: Arc<Config>,
    revision: u64,
    apply_error: Option<String>,
    /// The configuration of the last apply that worked: what the activity
    /// log attributes by, since WireGuard holds its peers.
    applied: Option<Arc<Config>>,
    /// The home's public IP as last found.
    public_ip: Option<Ipv4Addr>,
    /// Bumped when a save looks the public IP up itself: lookups that
    /// started before then are older than its answer.
    public_ip_set: u64,
    /// What each host named by DNS name last resolved to.
    names: Resolved,
    /// Bumped when a save, a restore or a new public IP sets `names`
    /// itself: lookups that started before then are older than its answers.
    names_set: u64,
    /// The addresses Headscale last gave its nodes; `None` until it answers.
    /// Shared, since the activity log reads it for every event.
    tailnet: Option<Arc<Tailnet>>,
    /// The answer the last apply that worked went with: who its Tailscale
    /// peers' nodes are, as `applied` is who its WireGuard peers are.
    applied_tailnet: Option<Arc<Tailnet>>,
    /// In host mode, the host router's own tailnet addresses and its user's
    /// other untagged devices; empty in own-router mode or when unknown.
    host_tailnet: HostTailnet,
    /// What Headscale should have, from the last apply that worked: its
    /// policy follows the firewall, never ahead of it.
    headscale: Option<Arc<HeadscaleWanted>>,
}

/// Headscale's policy and DNS settings (ADR 0017), with the configuration
/// they were made from: where Headscale is, and whether any peer is on
/// Tailscale, are that configuration's, not a newer one's.
#[derive(Debug)]
struct HeadscaleWanted {
    config: Arc<Config>,
    policy: String,
    dns: String,
}

impl View {
    fn learned(&self) -> crate::Learned {
        crate::Learned {
            public_ip: self.public_ip,
            names: self.names.clone(),
            tailnet: self.tailnet.as_deref().cloned(),
            host_tailnet: self.host_tailnet.clone(),
        }
    }
}

/// Work for the engine thread.
enum Msg {
    Request(Request, oneshot::Sender<Reply>),
    Hangup,
    Tick,
    BackupTick,
    /// The DNS server and the proxy are up.
    Serving(Reloaders),
    /// A lookup of the home's public IP finished, for these inputs.
    PublicIp(Inputs, Result<Found, Vec<String>>),
    /// The named hosts were looked up, for these inputs.
    Names(NameInputs, Refreshed),
    /// Headscale was asked for its nodes, for these inputs.
    Tailnet(TailnetInputs, crate::TailnetPoll),
    /// Stop; `teardown` false leaves the gateway as it is, firewall included.
    Shutdown {
        teardown: bool,
    },
}

type Views = watch::Receiver<Option<View>>;

pub fn run(opts: Options) -> anyhow::Result<()> {
    not_root_in_anothers_place(&opts)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")?;
    let result = rt.block_on(serve(opts));
    // A lookup still blocking a thread (a wedged `tailscale`, a slow
    // Headscale) mustn't keep the process from exiting.
    rt.shutdown_timeout(Duration::from_secs(5));
    result
}

/// Before anything: a daemon run as root where another user's files are
/// (the service's, on a native install) would leave its database files,
/// generated files and socket as root's there.
fn not_root_in_anothers_place(opts: &Options) -> anyhow::Result<()> {
    use crate::owner::{belongs_to_another_user, database_belongs_to_another_user};
    let start = |sudo_u: &str| {
        format!(
            "Start the service instead (`sudo systemctl start parallax`), or run it as that user \
             (`sudo -u {sudo_u} parallax daemon ...`)"
        )
    };
    if let Some((who, sudo_u)) = database_belongs_to_another_user(&opts.db) {
        bail!(
            "{} belongs to {who}: a daemon run as root would leave files that user can't open. {}",
            opts.db.display(),
            start(&sudo_u)
        );
    }
    if let Some((who, sudo_u)) = belongs_to_another_user(&opts.out) {
        bail!(
            "{} belongs to {who}: a daemon run as root would write files there that user can't \
             replace. {}",
            opts.out.display(),
            start(&sudo_u)
        );
    }
    if let Some((who, sudo_u)) = belongs_to_another_user(&opts.socket) {
        bail!(
            "{} belongs to {who}: a daemon run as root would manage its socket there. {}",
            opts.socket.display(),
            start(&sudo_u)
        );
    }
    Ok(())
}

async fn serve(opts: Options) -> anyhow::Result<()> {
    // First: from here on SIGHUP re-applies instead of ending the process.
    let mut hangup = signal(SignalKind::hangup()).context("watching SIGHUP")?;
    let mut terminate = signal(SignalKind::terminate()).context("watching SIGTERM")?;
    let mut interrupt = signal(SignalKind::interrupt()).context("watching SIGINT")?;
    // Before touching anything: a daemon for another database may own this socket.
    if std::os::unix::net::UnixStream::connect(&opts.socket).is_ok() {
        bail!(
            "a daemon already answers on {}; stop it, or give this one another --socket",
            opts.socket.display()
        );
    }
    let database = Arc::new(same_file(&opts.db));

    let (tx, rx) = mpsc::unbounded_channel();
    let (publish, views) = watch::channel(None);
    let (ready_tx, ready_rx) = oneshot::channel();
    let (done_tx, mut done_rx) = oneshot::channel::<()>();
    let (db, out, ts_sock) = (
        opts.db.clone(),
        opts.out.clone(),
        opts.tailscale_socket.clone(),
    );
    std::thread::Builder::new()
        .name("parallax-engine".into())
        .spawn(move || {
            engine_thread(&db, out, ts_sock, publish, rx, ready_tx);
            // Dropped without sending if the thread panics: either way the
            // main task learns the engine is gone.
            let _ = done_tx.send(());
        })
        .context("starting the engine thread")?;
    let (routes, gui_auth) = match ready_rx.await {
        Ok(Ok(started)) => started,
        Ok(Err(failed)) => {
            if let Some((config, before)) = failed.added {
                // The router may still route from a run before (a crash, or
                // the host's own tailscaled): it stops first, as at shutdown,
                // or what the apply added stays (#120).
                let withdrawn = withdraw(
                    &views,
                    Some(Arc::clone(&config)),
                    opts.tailscale_socket.clone(),
                    None,
                );
                if withdrawn_in_time(tokio::time::timeout(ROUTER_STOP, withdrawn).await) {
                    let removed = tokio::task::spawn_blocking(move || {
                        reconcile::teardown_added(&config.server, before, sys())
                    })
                    .await;
                    match removed {
                        Ok(lines) => lines.into_iter().for_each(log),
                        Err(e) => warn(format!("could not take down what the apply added: {e}")),
                    }
                }
            }
            return Err(failed.error);
        }
        Err(_) => bail!("the engine stopped during startup"),
    };

    let mut engine_alive = true;
    let taps = collector::Taps::new();
    let (gui_tx, gui_rx) = mpsc::unbounded_channel();
    let started = async {
        let servers = start_servers(routes, &taps, GuiControl(gui_tx)).await?;
        let listener = bind_socket(&opts.socket)?;
        anyhow::Ok((servers, listener))
    }
    .await;
    let ((mut dns, mut proxy, reloaders), (listener, socket_id)) = match started {
        Ok(started) => started,
        Err(e) => {
            // The router may still route from a run before (one that
            // crashed): take that away too before this teardown.
            let withdrawn = withdraw(&views, None, opts.tailscale_socket.clone(), None);
            let teardown = withdrawn_in_time(tokio::time::timeout(ROUTER_STOP, withdrawn).await);
            stop_engine(&tx, &mut done_rx, teardown).await;
            return Err(e);
        }
    };
    let logs = collector::Slot::default();
    let collecting = tokio::spawn(collector::supervise(views.clone(), Arc::clone(&logs), taps));
    let (stop_gui, gui_stop) = watch::channel(false);
    let setup_token = Arc::new(parallax_gui::SetupToken::new(Some(
        opts.out.join("gui-setup.token"),
    )));
    let mut gui = tokio::spawn(supervise_gui(
        tx.clone(),
        views.clone(),
        gui_auth.clone(),
        Arc::clone(&logs),
        Arc::clone(&setup_token),
        gui_rx,
        gui_stop,
    ));
    let _ = tx.send(Msg::Serving(reloaders));
    let refresher = tokio::spawn(refresh_public_ip(tx.clone(), views.clone()));
    let names = tokio::spawn(refresh_names(tx.clone(), views.clone()));
    let tailnet = tokio::spawn(refresh_tailnet(
        tx.clone(),
        views.clone(),
        opts.tailscale_socket.clone(),
    ));
    let keeping = tokio::spawn(keep_headscale(views.clone(), opts.headscale_env.clone()));
    let (stop_router, router_stop) = watch::channel(false);
    let router = tokio::spawn(keep_router(
        views.clone(),
        opts.tailscale_socket.clone(),
        router_stop,
    ));
    let server = tokio::spawn(accept(
        listener,
        tx.clone(),
        views,
        database,
        logs,
        gui_auth,
        setup_token,
    ));
    let timers = tokio::spawn(timers(tx.clone(), opts.reconcile_every));
    log(format!(
        "gateway up; listening for commands on {}. Saved changes apply at once; SIGHUP re-applies",
        opts.socket.display()
    ));
    notify_ready();

    let result = loop {
        tokio::select! {
            _ = terminate.recv() => break Ok(()),
            _ = interrupt.recv() => break Ok(()),
            _ = hangup.recv() => {
                let _ = tx.send(Msg::Hangup);
            }
            r = &mut dns => break Err(stopped("the DNS server", r)),
            r = &mut proxy => break Err(stopped("the HTTPS proxy", r)),
            _ = &mut done_rx => {
                engine_alive = false;
                break Err(anyhow!("the engine stopped unexpectedly"));
            }
        }
    };
    log("shutting down");
    let _ = stop_gui.send(true);
    if tokio::time::timeout(GUI_SHUTDOWN_WAIT, &mut gui)
        .await
        .is_err()
    {
        gui.abort();
        let _ = gui.await;
    }
    server.abort();
    timers.abort();
    refresher.abort();
    names.abort();
    tailnet.abort();
    keeping.abort();
    // Before teardown removes the firewall: the router stops routing first.
    // Until it's known to have, the firewall stays, as after a crash (#75).
    let _ = stop_router.send(true);
    let teardown = withdrawn_in_time(match tokio::time::timeout(ROUTER_STOP, router).await {
        Ok(Ok(withdrawn)) => Ok(withdrawn),
        Ok(Err(e)) => {
            warn(format!("warning: the subnet router's task failed: {e}"));
            Ok(false)
        }
        Err(e) => Err(e),
    });
    // Only our own: another daemon may have bound the path since.
    if file_id(&opts.socket) == Some(socket_id) {
        if let Err(e) = std::fs::remove_file(&opts.socket) {
            warn(format!("could not remove {}: {e}", opts.socket.display()));
        }
    }
    dns.abort();
    proxy.abort();
    if engine_alive {
        stop_engine(&tx, &mut done_rx, teardown).await;
    }
    // With the engine gone its view closes, so the collector stops its
    // sources and writes what they hold; don't wait long for it.
    if tokio::time::timeout(Duration::from_secs(5), collecting)
        .await
        .is_err()
    {
        warn("the activity collector didn't stop in time; its last records may be lost");
    }
    result
}

/// Whether teardown may remove the firewall, given how the router's
/// withdraw went within [`ROUTER_STOP`]; says why not when it may not.
fn withdrawn_in_time(withdrawn: Result<bool, tokio::time::error::Elapsed>) -> bool {
    let teardown = withdrawn.unwrap_or_else(|_| {
        warn("warning: the subnet router didn't withdraw its routes in time");
        false
    });
    if !teardown {
        warn("warning: leaving the firewall and wg0 in place: Parallax's subnet router may still route Tailscale peers, and without the firewall they'd reach the networks unfiltered. Start Parallax again, or stop the router, then stop Parallax");
    }
    teardown
}

/// Ask the engine to stop, tearing the gateway down if `teardown`, and
/// wait until it has.
async fn stop_engine(
    tx: &mpsc::UnboundedSender<Msg>,
    done: &mut oneshot::Receiver<()>,
    teardown: bool,
) {
    if tx.send(Msg::Shutdown { teardown }).is_ok() {
        let _ = done.await;
    }
}

fn stopped(what: &str, r: Result<anyhow::Result<()>, tokio::task::JoinError>) -> anyhow::Error {
    match r {
        Ok(Ok(())) => anyhow!("{what} stopped"),
        Ok(Err(e)) => e.context(format!("{what} stopped")),
        Err(e) => anyhow!("{what} stopped: {e}"),
    }
}

type Servers = (
    JoinHandle<anyhow::Result<()>>,
    JoinHandle<anyhow::Result<()>>,
    Reloaders,
);

/// How the engine hands the running DNS server, HTTPS proxy and web GUI new
/// settings.
struct Reloaders {
    dns: parallax_dns::Reload,
    proxy: parallax_proxy::Reload,
    gui: GuiControl,
}

/// Start the HTTPS proxy and the DNS server on the routes the first apply
/// made. Both listen on the gateway address, which the WireGuard interface
/// carries since that apply.
async fn start_servers(
    (routes, dns_routes): (ProxyRoutes, DnsRoutes),
    taps: &collector::Taps,
    gui: GuiControl,
) -> anyhow::Result<Servers> {
    let dns = parallax_dns::Dns::new(dns_routes, 53)?.tap(taps.dns.clone());
    let listen = dns.listen();
    let udp = UdpSocket::bind(listen)
        .await
        .with_context(|| format!("the DNS server can't listen on udp {listen}"))?;
    let tcp = TcpListener::bind(listen)
        .await
        .with_context(|| format!("the DNS server can't listen on tcp {listen}"))?;
    let proxy = parallax_proxy::Proxy::new(routes)?.tap(taps.proxy.clone());
    let listen = proxy.listen();
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("the HTTPS proxy can't listen on {listen}"))?;
    let reloaders = Reloaders {
        dns: dns.reloader(),
        proxy: proxy.reloader(),
        gui,
    };
    let dns = tokio::spawn(async move { Ok(dns.run(udp, tcp).await?) });
    let proxy = tokio::spawn(async move { Ok(proxy.run(listener).await?) });
    Ok((dns, proxy, reloaders))
}

/// A path as the daemon compares it: resolved when it exists.
fn same_file(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Device and inode of `path`, to tell our socket from a later one.
fn file_id(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| (m.dev(), m.ino()))
}

/// Tell systemd the gateway is up (`Type=notify` in the native unit): applied,
/// serving, and answering on its socket, so `systemctl start` returns only
/// then. Outside systemd there's no `NOTIFY_SOCKET`, and nothing to do.
fn notify_ready() {
    let Some(target) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let sent = (|| -> std::io::Result<()> {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixDatagram};
        // "@name" is an abstract socket, anything else a path.
        let addr = match target.as_encoded_bytes().strip_prefix(b"@") {
            Some(name) => SocketAddr::from_abstract_name(name)?,
            None => SocketAddr::from_pathname(Path::new(&target))?,
        };
        UnixDatagram::unbound()?.send_to_addr(b"READY=1", &addr)?;
        Ok(())
    })();
    if let Err(e) = sent {
        warn(format!(
            "warning: couldn't tell systemd the gateway is up: {e}"
        ));
    }
}

/// Listen on `path`: directory 0700 when it's made here, socket 0600.
/// Returns the socket's identity, so shutdown removes only this one. A
/// socket file nobody answers on belongs to a daemon that's gone.
fn bind_socket(path: &Path) -> anyhow::Result<(UnixListener, (u64, u64))> {
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        if !dir.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .with_context(|| format!("creating {}", dir.display()))?;
        }
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                bail!(
                    "a daemon already answers on {}; stop it, or give this one another --socket",
                    path.display()
                );
            }
            std::fs::remove_file(path)
                .with_context(|| format!("removing the stale socket {}", path.display()))?
        }
        Ok(_) => bail!(
            "{} exists and is not a socket; remove it or pick another --socket",
            path.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("checking {}", path.display())),
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("listening on {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("securing {}", path.display()))?;
    let id = file_id(path).ok_or_else(|| anyhow!("{} vanished after binding", path.display()))?;
    Ok((listener, id))
}

async fn accept(
    listener: UnixListener,
    tx: mpsc::UnboundedSender<Msg>,
    views: Views,
    database: Arc<PathBuf>,
    logs: collector::Slot,
    gui_auth: parallax_store::gui_auth::GuiAuthStore,
    setup_token: Arc<parallax_gui::SetupToken>,
) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                tokio::spawn(answer(
                    stream,
                    tx.clone(),
                    views.clone(),
                    Arc::clone(&database),
                    Arc::clone(&logs),
                    gui_auth.clone(),
                    Arc::clone(&setup_token),
                ));
            }
            Err(e) => {
                // Usually out of file descriptors; back off rather than spin.
                warn(format!("accepting a command failed: {e}"));
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// One connection: one request, one reply.
async fn answer(
    stream: UnixStream,
    tx: mpsc::UnboundedSender<Msg>,
    views: Views,
    database: Arc<PathBuf>,
    logs: collector::Slot,
    gui_auth: parallax_store::gui_auth::GuiAuthStore,
    setup_token: Arc<parallax_gui::SetupToken>,
) {
    let (read, mut write) = stream.into_split();
    let reply = match tokio::time::timeout(REQUEST_TIMEOUT, read_request(read)).await {
        Err(_) => return,
        Ok(Err(e)) => Reply::Error {
            message: format!("{e:#}"),
        },
        Ok(Ok((theirs, _))) if same_file(&theirs) != *database => Reply::Error {
            message: format!(
                "this daemon holds the database {}, not {}; pass the matching --db, or --socket to reach another daemon",
                database.display(),
                theirs.display()
            ),
        },
        Ok(Ok((_, request))) => dispatch(request, &tx, &views, &logs, &gui_auth, &setup_token).await,
    };
    let line = protocol::encode(&reply).or_else(|e| {
        protocol::encode(&Reply::Error {
            message: format!("{e:#}"),
        })
    });
    if let Ok(line) = line {
        let _ = write.write_all(&line).await;
    }
}

async fn read_request(read: tokio::net::unix::OwnedReadHalf) -> anyhow::Result<(PathBuf, Request)> {
    let mut reader = tokio::io::BufReader::new(read.take(protocol::MAX_MESSAGE as u64));
    let mut line = Vec::new();
    reader
        .read_until(b'\n', &mut line)
        .await
        .context("reading the request")?;
    protocol::check_line(&line)?;
    protocol::decode_request(&line)
}

async fn dispatch(
    request: Request,
    tx: &mpsc::UnboundedSender<Msg>,
    views: &Views,
    logs: &collector::Slot,
    gui_auth: &parallax_store::gui_auth::GuiAuthStore,
    setup_token: &parallax_gui::SetupToken,
) -> Reply {
    let view = views.borrow().clone();
    let Some(view) = view else {
        return Reply::Error {
            message: "the daemon is still starting; try again in a moment".into(),
        };
    };
    match request {
        Request::Status => Reply::Status {
            revision: view.revision,
            apply_error: view.apply_error,
            public_ip: public_ip::effective(&view.config.server, view.public_ip),
            names: view.names,
            tailnet: view.tailnet.map(Arc::unwrap_or_clone),
            host_tailnet: Box::new(view.host_tailnet),
        },
        Request::Load => Reply::Configuration {
            configuration: Box::new((*view.config).clone()),
            revision: view.revision,
            public_ip: view.public_ip,
            names: view.names,
            tailnet: view.tailnet.map(Arc::unwrap_or_clone),
            host_tailnet: Box::new(view.host_tailnet),
        },
        Request::Logs { query } => {
            let open = logs.read().ok().and_then(|l| l.clone());
            match open {
                Some(logs) => match logs.query(&query).await {
                    Ok(records) => Reply::Logs { records },
                    Err(e) => Reply::Error {
                        message: format!("reading {}: {e}", logs.path().display()),
                    },
                },
                None => Reply::Logs {
                    records: Vec::new(),
                },
            }
        }
        Request::GuiSetPassword { password_hash } => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            match gui_auth
                .set_admin_password(password_hash.expose(), now)
                .await
            {
                Ok(()) => {
                    setup_token.clear();
                    Reply::Done {
                        lines: vec!["GUI admin password updated; active sessions cleared.".into()],
                    }
                }
                Err(e) => Reply::Error {
                    message: format!("updating GUI admin password: {e}"),
                },
            }
        }
        request => {
            let (reply_tx, reply_rx) = oneshot::channel();
            if tx.send(Msg::Request(request, reply_tx)).is_err() {
                return shutting_down();
            }
            reply_rx.await.unwrap_or_else(|_| shutting_down())
        }
    }
}

fn shutting_down() -> Reply {
    Reply::Error {
        message: "the daemon is shutting down; nothing changed".into(),
    }
}

async fn timers(tx: mpsc::UnboundedSender<Msg>, every: Duration) {
    let mut reconcile = tokio::time::interval(every);
    reconcile.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // The first tick is immediate; startup has just applied.
    reconcile.tick().await;
    // Its first tick is immediate too: a backup when one is due at startup.
    let mut backups = tokio::time::interval(BACKUP_EVERY);
    backups.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        let msg = tokio::select! {
            _ = reconcile.tick() => Msg::Tick,
            _ = backups.tick() => Msg::BackupTick,
        };
        if tx.send(msg).is_err() {
            return;
        }
    }
}

/// Where the home's public IP comes from: a change to any of it looks again.
type Source = (bool, String, Ipv4Addr, PublicIpServer, PathBuf);

fn public_ip_source(config: &Config) -> Source {
    (
        public_ip::needed(config),
        config.server.wireguard.endpoint.clone(),
        config.server.dns.public_resolver,
        config.server.public_ip.clone(),
        config.server.proxy.upstream_ca.clone(),
    )
}

/// The home's public IP a save judges names by: what its own lookup found,
/// else the last one known. A save looks only when the last one wasn't
/// found from the new settings (they moved, nothing needed it for a while,
/// it's from before a restart), so when that lookup fails the last address
/// mustn't vouch for a name at it as the home's (#98).
fn judged_public_ip(
    found: Option<&Result<Found, Vec<String>>>,
    last: Option<Ipv4Addr>,
) -> Option<Ipv4Addr> {
    match found {
        Some(Ok(found)) => Some(found.address),
        Some(Err(_)) => None,
        None => last,
    }
}

/// What a public IP lookup depends on: where it comes from, and the last
/// save that looked it up itself (its answer is newer than a lookup that
/// started before it). A result for other inputs than the current ones is
/// stale.
type Inputs = (Source, u64);

fn lookup_inputs(view: &View) -> Inputs {
    (public_ip_source(&view.config), view.public_ip_set)
}

/// Look up the home's public IP every [`PUBLIC_IP_EVERY`], and when a saved
/// change alters what the lookup depends on. Startup has just looked. The
/// lookup blocks for seconds, so it runs here, never on the engine thread.
async fn refresh_public_ip(tx: mpsc::UnboundedSender<Msg>, mut views: Views) {
    let mut every = tokio::time::interval(PUBLIC_IP_EVERY);
    every.set_missed_tick_behavior(MissedTickBehavior::Delay);
    every.tick().await;
    let inputs = |views: &Views| views.borrow().as_ref().map(lookup_inputs);
    let mut last = inputs(&views);
    loop {
        tokio::select! {
            _ = every.tick() => {}
            changed = views.changed() => {
                if changed.is_err() {
                    return;
                }
                let now = inputs(&views);
                if now == last {
                    continue;
                }
                last = now;
            }
        }
        let view = views.borrow().clone();
        let Some(view) = view.filter(|v| public_ip::needed(&v.config)) else {
            continue;
        };
        let asked = lookup_inputs(&view);
        let config = view.config;
        // A tick that won the race with a change has looked at it already.
        last = Some(asked.clone());
        let found =
            tokio::task::spawn_blocking(move || crate::find_public_ip(&config.server)).await;
        if let Ok(found) = found {
            if tx.send(Msg::PublicIp(asked, found)).is_err() {
                return;
            }
        }
    }
}

/// What the name lookups depend on: the names, the networks that say which
/// resolvers to ask and which answers are allowed, the home's public IP (an
/// answer may be it), and the last time a save, a restore or a new public
/// IP set the names (its answers are newer than lookups that started
/// before it).
type NameInputs = (Vec<String>, Vec<Network>, Option<Ipv4Addr>, u64);

fn name_inputs(view: &View) -> NameInputs {
    (
        names::used(&view.config)
            .into_iter()
            .map(str::to_string)
            .collect(),
        view.config.networks.clone(),
        public_ip::effective(&view.config.server, view.public_ip),
        view.names_set,
    )
}

/// Look the named hosts up right away (startup applied with what the
/// database remembered), then every [`NAMES_EVERY`], and when a change
/// alters what the lookups depend on. Blocks for seconds, so it runs here.
async fn refresh_names(tx: mpsc::UnboundedSender<Msg>, mut views: Views) {
    let mut every = tokio::time::interval(NAMES_EVERY);
    every.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let inputs = |views: &Views| views.borrow().as_ref().map(name_inputs);
    let mut last = inputs(&views);
    loop {
        tokio::select! {
            _ = every.tick() => {}
            changed = views.changed() => {
                if changed.is_err() {
                    return;
                }
                let now = inputs(&views);
                if now == last {
                    continue;
                }
                last = now;
            }
        }
        let view = views.borrow().clone();
        let Some(view) = view.filter(|v| !names::used(&v.config).is_empty()) else {
            continue;
        };
        let asked = name_inputs(&view);
        last = Some(asked.clone());
        let found = tokio::task::spawn_blocking(move || {
            let home = public_ip::effective(&view.config.server, view.public_ip);
            crate::find_names(&view.config, home)
        })
        .await;
        if let Ok(found) = found {
            if tx.send(Msg::Names(asked, found)).is_err() {
                return;
            }
        }
    }
}

/// What asking Headscale depends on: whether any peer needs it, and where
/// it is and how to reach it.
type TailnetInputs = (bool, String, PathBuf, PathBuf);

fn tailnet_inputs(config: &Config) -> TailnetInputs {
    (
        headscale::needed(config),
        config.server.headscale.server_url.clone(),
        config.server.headscale.api_key_file.clone(),
        config.server.proxy.upstream_ca.clone(),
    )
}

/// Ask Headscale every [`TAILNET_EVERY`] (startup asked before the first
/// apply), and when a change alters what asking depends on. Blocks for up
/// to seconds, so it runs here.
async fn refresh_tailnet(
    tx: mpsc::UnboundedSender<Msg>,
    mut views: Views,
    tailscale_socket: String,
) {
    let mut every = tokio::time::interval(TAILNET_EVERY);
    every.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let inputs = |views: &Views| views.borrow().as_ref().map(|v| tailnet_inputs(&v.config));
    let mut last = inputs(&views);
    loop {
        tokio::select! {
            _ = every.tick() => {}
            changed = views.changed() => {
                if changed.is_err() {
                    return;
                }
                let now = inputs(&views);
                if now == last {
                    continue;
                }
                last = now;
            }
        }
        let config = views.borrow().as_ref().map(|v| Arc::clone(&v.config));
        let Some(config) =
            config.filter(|c| headscale::needed(c) || !crate::own_tailscaled(&tailscale_socket))
        else {
            continue;
        };
        let asked = tailnet_inputs(&config);
        last = Some(asked.clone());
        let socket = tailscale_socket.clone();
        let found =
            tokio::task::spawn_blocking(move || crate::find_tailnet(&config, &socket)).await;
        if let Ok(found) = found {
            if tx.send(Msg::Tailnet(asked, found)).is_err() {
                return;
            }
        }
    }
}

/// Keep Headscale's policy and DNS settings as the last apply that worked
/// made them (ADR 0017), every [`TAILNET_EVERY`] (so a hand edit is put
/// back) and after each apply. The policy is written over none or
/// Parallax's own only. Without a Tailscale peer Headscale may not be there
/// at all: it's asked once, quietly, unless a peer was on Tailscale earlier
/// in this run. Then the policy that takes their grants away is kept trying
/// until Headscale has it. Problems are logged once.
async fn keep_headscale(mut views: Views, env_file: Option<PathBuf>) {
    let mut every = tokio::time::interval(TAILNET_EVERY);
    every.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut said: Option<String> = None;
    let mut env_said: Option<String> = None;
    // What Headscale last confirmed, and what was last asked quietly: the
    // policy and the Headscale it went to.
    let mut confirmed: Option<(String, String)> = None;
    let mut asked: Option<(String, String)> = None;
    let mut ever_needed = false;
    loop {
        tokio::select! {
            _ = every.tick() => {}
            changed = views.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
        let wanted = views.borrow().as_ref().and_then(|v| v.headscale.clone());
        let Some(wanted) = wanted else {
            continue;
        };
        if let Some(path) = &env_file {
            let note = match crate::write_if_changed(path, &wanted.dns) {
                Ok(true) => {
                    log(format!(
                        "headscale: wrote its DNS settings to {} (Headscale restarts to load them)",
                        path.display()
                    ));
                    None
                }
                Ok(false) => None,
                Err(e) => Some(format!(
                    "warning: headscale: could not write its DNS settings to {}: {e}",
                    path.display()
                )),
            };
            if note != env_said {
                note.iter().for_each(warn);
                env_said = note;
            }
        }
        let needed = headscale::needed(&wanted.config);
        ever_needed |= needed;
        let key = (
            wanted.policy.clone(),
            wanted.config.server.headscale.server_url.clone(),
        );
        if !needed {
            if confirmed.as_ref() == Some(&key) || (!ever_needed && asked.as_ref() == Some(&key)) {
                continue;
            }
            asked = Some(key.clone());
        }
        let kept = tokio::task::spawn_blocking({
            let wanted = Arc::clone(&wanted);
            move || crate::keep_policy(&wanted.config, &wanted.policy, false)
        })
        .await;
        let Ok(kept) = kept else {
            continue;
        };
        let note = match kept {
            Ok(headscale::PolicyState::Written) => {
                log("headscale: wrote its policy");
                confirmed = Some(key);
                None
            }
            Ok(headscale::PolicyState::InPlace) => {
                confirmed = Some(key);
                None
            }
            // Not confirmed: the operator's policy is looked at again.
            Ok(headscale::PolicyState::NotOurs) => Some(
                "warning: headscale: it has a policy Parallax didn't write, so Tailscale devices aren't limited to their grants there: see it with `parallax headscale policy`, replace it with `parallax headscale policy --take-over`".to_string(),
            ),
            Err(e) => Some(format!("warning: headscale: could not keep its policy: {e}")),
        };
        if !ever_needed {
            continue;
        }
        if note != said {
            match &note {
                Some(note) => warn(note),
                None if said.is_some() => log("headscale: policy in place"),
                None => {}
            }
            said = note;
        }
    }
}

/// Keep the subnet router as the configuration says, every
/// [`ROUTER_EVERY`] and when the configuration changes. Logs what it did,
/// and each problem (or what the operator still has to do) once. After a
/// failure it waits longer each time, up to [`ROUTER_BACKOFF`], so a login
/// that keeps failing doesn't mint a pre-auth key every poll.
///
/// When `stop` changes (or the engine is gone), it lets a look in flight
/// finish without changing anything more, takes Parallax's own router's
/// routes away ([`crate::withdraw_router`]) and returns whether the router
/// is known to route nothing now: only then may the caller remove the
/// firewall (#75).
async fn keep_router(mut views: Views, socket: String, mut stop: watch::Receiver<bool>) -> bool {
    let config = |views: &Views| views.borrow().as_ref().map(|v| Arc::clone(&v.config));
    let mut last = config(&views);
    let mut said: Option<String> = None;
    // A kept deadline: a publish that doesn't change the configuration
    // (a node's address, a name's answer) mustn't put the next look off (#78).
    let mut next = tokio::time::Instant::now();
    let mut pace = Pace::default();
    // The node key a look last found as Parallax's own router; kept through
    // looks that can't tell whose the router is (#119).
    let mut ours: Option<String> = None;
    'looking: loop {
        tokio::select! {
            // Stopping wins over a look that's due.
            biased;
            _ = stop.changed() => break,
            _ = tokio::time::sleep_until(next) => {}
            changed = views.changed() => {
                if changed.is_err() {
                    break;
                }
                // Every apply publishes; only a new configuration counts.
                if config(&views) == last {
                    continue;
                }
                pace = Pace::default();
            }
        }
        next = tokio::time::Instant::now() + ROUTER_EVERY;
        last = config(&views);
        let Some(looking_at) = last.clone() else {
            continue;
        };
        if !subnet_router::needed(&looking_at) {
            // Nothing to report: the machine may have no Tailscale at all.
            said = None;
        }
        // Cleared when the configuration is replaced or the daemon stops:
        // the look then changes nothing more (#82).
        let current = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mut look = tokio::task::spawn_blocking({
            let (current, socket) = (Arc::clone(&current), socket.clone());
            move || {
                let still = || current.load(std::sync::atomic::Ordering::SeqCst);
                crate::sync_router(&looking_at, &socket, &still)
            }
        });
        let mut stopping = false;
        let looked = loop {
            let watching = current.load(std::sync::atomic::Ordering::SeqCst);
            tokio::select! {
                looked = &mut look => break looked,
                _ = stop.changed(), if !stopping => {
                    stopping = true;
                    current.store(false, std::sync::atomic::Ordering::SeqCst);
                }
                changed = views.changed(), if watching => {
                    if changed.is_err() {
                        stopping = true;
                    }
                    if changed.is_err() || config(&views) != last {
                        current.store(false, std::sync::atomic::Ordering::SeqCst);
                    }
                }
            }
        };
        // Whose the client is holds whatever the look was for: even one
        // replaced or stopped meanwhile may have found Parallax's router.
        if let Ok(Ok(look)) = &looked {
            ours = look.owner.remember(ours);
        }
        if stopping {
            break;
        }
        if !current.load(std::sync::atomic::Ordering::SeqCst) {
            // Replaced meanwhile (even if changed back): look again at once.
            pace = Pace::default();
            next = tokio::time::Instant::now();
            continue;
        }
        let Ok(looked) = looked else {
            continue;
        };
        let (wait, note) = match looked {
            Ok(look) if !look.done.is_empty() => {
                look.done.iter().for_each(log);
                next = tokio::time::Instant::now() + pace.after(Looked::Changed);
                continue 'looking;
            }
            Ok(look) => (pace.after(Looked::Fine), look.note),
            Err(e) => (pace.after(Looked::Failed), Some(e)),
        };
        next = tokio::time::Instant::now() + wait;
        if note != said {
            match &note {
                Some(note) => warn(format!("subnet router: {note}")),
                None => log("subnet router: in place"),
            }
            said = note;
        }
    }
    // The latest configuration: a change that came in during the last look
    // may be what makes the router reachable.
    withdraw(&views, last, socket, ours).await
}

/// Take Parallax's own router's routes away ([`crate::withdraw_router`]),
/// as the latest configuration says, else `fallback`. True if it's known
/// to route nothing now, so the firewall may go.
async fn withdraw(
    views: &Views,
    fallback: Option<Arc<Config>>,
    socket: String,
    ours: Option<String>,
) -> bool {
    let (config, applied) = match views.borrow().as_ref() {
        Some(v) => (Some(Arc::clone(&v.config)), v.applied.clone()),
        None => (fallback, None),
    };
    let Some(config) = config else {
        return true;
    };
    let withdrawn = tokio::task::spawn_blocking(move || {
        crate::withdraw_router(&config, applied.as_deref(), &socket, ours.as_deref())
    })
    .await;
    match withdrawn {
        Ok(Ok(true)) => {
            log("subnet router: withdrew its routes");
            true
        }
        Ok(Ok(false)) => true,
        Ok(Err(e)) => {
            warn(format!(
                "warning: subnet router: could not withdraw its routes: {e}"
            ));
            false
        }
        Err(e) => {
            warn(format!(
                "warning: subnet router: could not withdraw its routes: {e}"
            ));
            false
        }
    }
}

/// What a look at the router came to, for [`Pace`].
#[derive(Debug, Clone, Copy)]
enum Looked {
    /// It changed something.
    Changed,
    /// Nothing to change.
    Fine,
    Failed,
}

/// How long the router waits after each look (#78). Starts afresh with
/// each new configuration.
#[derive(Debug, Default)]
struct Pace {
    failures: u32,
    /// The last look was the quick one after a change.
    quick: bool,
}

impl Pace {
    fn after(&mut self, looked: Looked) -> Duration {
        match looked {
            // Once more soon (a router that just logged in gets its routes
            // approved), then the usual pace. A step that worked ends a run
            // of failures.
            Looked::Changed => {
                self.failures = 0;
                self.quick = !self.quick;
                if self.quick {
                    ROUTER_SOON
                } else {
                    ROUTER_EVERY
                }
            }
            Looked::Fine => {
                *self = Pace::default();
                ROUTER_EVERY
            }
            Looked::Failed => {
                self.quick = false;
                self.failures = self.failures.saturating_add(1);
                (ROUTER_EVERY * 2u32.saturating_pow(self.failures.min(5))).min(ROUTER_BACKOFF)
            }
        }
    }
}

struct DaemonGuiBackend {
    tx: mpsc::UnboundedSender<Msg>,
    views: Views,
    logs: collector::Slot,
    events: watch::Sender<parallax_gui::StateEvent>,
}

impl std::fmt::Debug for DaemonGuiBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonGuiBackend").finish_non_exhaustive()
    }
}

fn reply_to_outcome(reply: Reply) -> Result<parallax_gui::ApplyOutcome, parallax_gui::WriteError> {
    match reply {
        Reply::Applied {
            revision,
            log,
            error,
        } => {
            let warnings = log
                .iter()
                .filter_map(|l| l.strip_prefix("warning: ").map(str::to_string))
                .collect();
            Ok(parallax_gui::ApplyOutcome {
                revision,
                lines: log,
                warnings,
                apply_error: error,
            })
        }
        Reply::Conflict { revision } => Err(parallax_gui::WriteError::Conflict {
            current_revision: revision,
        }),
        Reply::Error { message } => Err(parallax_gui::WriteError::Failed(message)),
        other => Err(parallax_gui::WriteError::Failed(format!(
            "unexpected daemon reply: {other:?}"
        ))),
    }
}

impl parallax_gui::server::GuiBackend for DaemonGuiBackend {
    fn snapshot(&self) -> Option<parallax_gui::server::SnapshotView> {
        let view = self.views.borrow().clone()?;
        Some(parallax_gui::server::SnapshotView {
            config: view.config,
            revision: view.revision,
            apply_error: view.apply_error,
            public_ip: view.public_ip,
            names: view.names,
            tailnet: view.tailnet,
            host_tailnet: view.host_tailnet,
            today: crate::today(),
        })
    }

    fn logs(&self, peer: Option<String>, limit: usize) -> parallax_gui::server::LogsFuture<'_> {
        let open = self.logs.read().ok().and_then(|l| l.clone());
        let query = parallax_store::logs::Query {
            peer,
            kinds: Vec::new(),
            since: None,
            before: None,
            limit: limit.min(u32::MAX as usize) as u32,
        };
        Box::pin(async move {
            match open {
                Some(logs) => logs
                    .query(&query)
                    .await
                    .map_err(|e| format!("reading {}: {e}", logs.path().display())),
                None => Ok(Vec::new()),
            }
        })
    }

    fn subscribe(&self) -> Option<watch::Receiver<parallax_gui::StateEvent>> {
        Some(self.events.subscribe())
    }

    fn plan(
        &self,
        candidate: Config,
        revision: u64,
        client_ip: Option<Ipv4Addr>,
    ) -> parallax_gui::server::PlanFuture<'_> {
        let view = self.views.borrow().clone();
        Box::pin(async move {
            let Some(view) = view else {
                return Err(parallax_gui::WriteError::Failed(
                    "the daemon is still starting; try again in a moment".into(),
                ));
            };
            if view.revision != revision {
                return Err(parallax_gui::WriteError::Conflict {
                    current_revision: view.revision,
                });
            }
            let today = crate::today();
            tokio::task::spawn_blocking(move || {
                let current_model = parallax_core::Model::resolve(&view.config, today)
                    .map_err(|e| {
                        parallax_gui::WriteError::Failed(format!(
                            "current configuration failed validation: {e}"
                        ))
                    })?
                    .with_public_ip(parallax_core::public_ip::effective(
                        &view.config.server,
                        view.public_ip,
                    ))
                    .with_names(view.names.clone())
                    .with_tailnet(view.tailnet.as_deref().cloned())
                    .with_host_tailnet(view.host_tailnet.clone());
                let ctx = parallax_core::gui::PlanContext {
                    today,
                    public_ip: view.public_ip,
                    names: &view.names,
                    tailnet: view.tailnet.as_deref(),
                    host_tailnet: &view.host_tailnet,
                    client_ip,
                };
                let plan = parallax_core::gui::plan_change(
                    &current_model,
                    &candidate,
                    &ctx,
                    &crate::RealFs,
                );
                Ok((view.revision, plan))
            })
            .await
            .map_err(|e| parallax_gui::WriteError::Failed(format!("plan task failed: {e}")))?
        })
    }

    fn save(&self, candidate: Config, revision: u64) -> parallax_gui::server::SaveFuture<'_> {
        let tx = self.tx.clone();
        Box::pin(async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            if tx
                .send(Msg::Request(
                    Request::Save {
                        configuration: Box::new(candidate),
                        revision,
                    },
                    reply_tx,
                ))
                .is_err()
            {
                return Err(parallax_gui::WriteError::Failed(
                    "the daemon is shutting down; nothing changed".into(),
                ));
            }
            let reply = reply_rx.await.unwrap_or_else(|_| shutting_down());
            reply_to_outcome(reply)
        })
    }

    fn apply(&self) -> parallax_gui::server::ApplyFuture<'_> {
        let tx = self.tx.clone();
        Box::pin(async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            if tx.send(Msg::Request(Request::Apply, reply_tx)).is_err() {
                return Err("the daemon is shutting down".into());
            }
            let reply = reply_rx.await.unwrap_or_else(|_| shutting_down());
            reply_to_outcome(reply).map_err(|e| match e {
                parallax_gui::WriteError::Conflict { current_revision } => {
                    format!("configuration changed (revision {current_revision})")
                }
                parallax_gui::WriteError::Failed(msg) => msg,
            })
        })
    }
}

/// Forward daemon `Views` updates into `StateEvent` broadcasts for GUI SSE clients.
async fn pump_gui_events(
    mut views: Views,
    events: watch::Sender<parallax_gui::StateEvent>,
    mut stop: watch::Receiver<bool>,
) {
    let mut seq = 1u64;
    loop {
        tokio::select! {
            biased;
            res = stop.changed() => {
                if res.is_err() || *stop.borrow() {
                    return;
                }
            }
            changed = views.changed() => {
                if changed.is_err() {
                    return;
                }
                let next = views.borrow_and_update().as_ref().map(|v| {
                    seq = seq.wrapping_add(1);
                    parallax_gui::StateEvent {
                        seq,
                        revision: v.revision,
                        apply_error: v.apply_error.clone(),
                    }
                });
                if let Some(ev) = next {
                    let _ = events.send_replace(ev);
                }
            }
        }
    }
}

/// Bind address of an enabled web GUI (`None` when `server.gui.enabled` is false).
fn gui_listen_addr(gui: &GuiServer) -> Option<SocketAddrV4> {
    gui.enabled.then(|| SocketAddrV4::new(gui.listen, gui.port))
}

/// Commands from the engine to [`supervise_gui`], processed in FIFO order.
enum GuiCommand {
    /// Start serving the GUI on `addr` once its firewall rules are live.
    Start(SocketAddrV4),
    /// Stop accepting and close every active connection, then signal `ack`.
    Stop(oneshot::Sender<()>),
}

/// Handle the engine uses to stop the GUI before firewall changes and start
/// it once the new firewall is live (#161).
#[derive(Clone)]
struct GuiControl(mpsc::UnboundedSender<GuiCommand>);

impl GuiControl {
    fn start(&self, addr: SocketAddrV4) -> bool {
        self.0.send(GuiCommand::Start(addr)).is_ok()
    }

    fn stop(&self) -> oneshot::Receiver<()> {
        let (ack, rx) = oneshot::channel();
        let _ = self.0.send(GuiCommand::Stop(ack));
        rx
    }
}

/// Supervise the embedded web GUI listener (ADR 0019). Driven explicitly by
/// the engine via [`GuiControl`] so an old listener and all of its active
/// connections close before the firewall drops the old `Rule::Gui` rule
/// (#161), and bind failures are logged and retried without tearing down the
/// gateway.
async fn supervise_gui(
    tx: mpsc::UnboundedSender<Msg>,
    views: Views,
    auth: parallax_store::gui_auth::GuiAuthStore,
    logs: collector::Slot,
    setup_token: Arc<parallax_gui::SetupToken>,
    mut cmds: mpsc::UnboundedReceiver<GuiCommand>,
    mut stop: watch::Receiver<bool>,
) {
    if !parallax_gui::server::HAS_BUNDLED_ASSETS {
        warn("warning: gui: built without bundled Tailwind/WASM assets; run ./dev/build-gui-assets.sh before building");
    }
    let initial_event = views
        .borrow()
        .as_ref()
        .map(|v| parallax_gui::StateEvent {
            seq: 1,
            revision: v.revision,
            apply_error: v.apply_error.clone(),
        })
        .unwrap_or_default();
    let (events_tx, _) = watch::channel(initial_event);
    let _event_pump = tokio::spawn(pump_gui_events(
        views.clone(),
        events_tx.clone(),
        stop.clone(),
    ));
    let backend: Arc<dyn parallax_gui::server::GuiBackend> = Arc::new(DaemonGuiBackend {
        tx,
        views,
        logs,
        events: events_tx,
    });
    let mut target: Option<SocketAddrV4> = None;
    let mut last_err: Option<String> = None;

    loop {
        if *stop.borrow() {
            return;
        }
        // Drain any already-queued commands while no listener is bound so a
        // Stop queued right behind Start is acknowledged without binding.
        while let Ok(cmd) = cmds.try_recv() {
            match cmd {
                GuiCommand::Start(addr) => target = Some(addr),
                GuiCommand::Stop(ack) => {
                    target = None;
                    last_err = None;
                    let _ = ack.send(());
                }
            }
        }
        let Some(addr) = target else {
            last_err = None;
            tokio::select! {
                biased;
                _ = stop.changed() => return,
                cmd = cmds.recv() => match cmd {
                    Some(GuiCommand::Start(addr)) => target = Some(addr),
                    Some(GuiCommand::Stop(ack)) => {
                        let _ = ack.send(());
                    }
                    None => return,
                }
            }
            continue;
        };

        let has_admin = tokio::select! {
            biased;
            _ = stop.changed() => return,
            cmd = cmds.recv() => {
                match cmd {
                    Some(GuiCommand::Start(next)) => target = Some(next),
                    Some(GuiCommand::Stop(ack)) => {
                        target = None;
                        last_err = None;
                        let _ = ack.send(());
                    }
                    None => return,
                }
                continue;
            }
            res = auth.has_admin() => res,
        };
        match has_admin {
            Ok(true) => setup_token.clear(),
            Ok(false) => match setup_token.ensure() {
                Ok(true) => {
                    if let Some(hint) = setup_token.hint() {
                        log(format!(
                            "gui: first-run setup token written to {hint} (or run `parallax gui password`)"
                        ));
                    }
                }
                Ok(false) => {}
                Err(e) => warn(format!("warning: gui: {e}")),
            },
            Err(e) => warn(format!("warning: gui: checking admin account: {e}")),
        }

        if *stop.borrow() {
            return;
        }
        while let Ok(cmd) = cmds.try_recv() {
            match cmd {
                GuiCommand::Start(next) => {
                    target = Some(next);
                }
                GuiCommand::Stop(ack) => {
                    target = None;
                    last_err = None;
                    let _ = ack.send(());
                }
            }
        }
        if target != Some(addr) {
            continue;
        }

        let listener = match parallax_gui::server::bind(addr).await {
            Ok(l) => {
                last_err = None;
                l
            }
            Err(e) => {
                let msg = format!("warning: gui: could not listen on {addr}: {e}");
                if last_err.as_deref() != Some(msg.as_str()) {
                    warn(&msg);
                    last_err = Some(msg);
                }
                tokio::select! {
                    biased;
                    _ = stop.changed() => return,
                    cmd = cmds.recv() => match cmd {
                        Some(GuiCommand::Start(next)) => target = Some(next),
                        Some(GuiCommand::Stop(ack)) => {
                            target = None;
                            last_err = None;
                            let _ = ack.send(());
                        }
                        None => return,
                    },
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
                continue;
            }
        };

        // If a Stop or different Start arrived while `bind` was running, drop
        // the socket immediately before acknowledging or looping.
        let mut listener = Some(listener);
        if *stop.borrow() {
            return;
        }
        while let Ok(cmd) = cmds.try_recv() {
            match cmd {
                GuiCommand::Start(next) => {
                    if target != Some(next) {
                        listener.take();
                    }
                    target = Some(next);
                }
                GuiCommand::Stop(ack) => {
                    listener.take();
                    target = None;
                    last_err = None;
                    let _ = ack.send(());
                }
            }
        }
        let Some(listener) = listener else {
            continue;
        };

        log(format!("gui: listening on http://{addr}"));
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let state = parallax_gui::server::GuiState::new(
            auth.clone(),
            Arc::clone(&backend),
            addr.to_string(),
            addr.ip().is_loopback(),
            Arc::clone(&setup_token),
        );
        // Run `serve` inside a one-task JoinSet so a panic in the server task
        // is caught without killing the supervisor (which would fail later
        // applies), while dropping the supervisor still aborts `serve`.
        let mut server = tokio::task::JoinSet::new();
        server.spawn(parallax_gui::server::serve(listener, state, async move {
            let _ = shutdown_rx.await;
        }));

        let mut server_finished = false;
        let mut stop_ack: Option<oneshot::Sender<()>> = None;
        let exiting = loop {
            tokio::select! {
                biased;
                _ = stop.changed() => break true,
                cmd = cmds.recv() => match cmd {
                    Some(GuiCommand::Start(next)) if next == addr => {}
                    Some(GuiCommand::Start(next)) => {
                        target = Some(next);
                        break false;
                    }
                    Some(GuiCommand::Stop(ack)) => {
                        target = None;
                        last_err = None;
                        stop_ack = Some(ack);
                        break false;
                    }
                    None => break true,
                },
                res = server.join_next() => {
                    server_finished = true;
                    match res {
                        Some(Ok(Ok(()))) | None => {}
                        Some(Ok(Err(e))) => warn(format!("warning: gui: server exited: {e}")),
                        Some(Err(e)) => warn(format!("warning: gui: task failed: {e}")),
                    }
                    break false;
                }
            }
        };

        if !server_finished {
            let _ = shutdown_tx.send(());
            while let Some(res) = server.join_next().await {
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => warn(format!("warning: gui: server exited: {e}")),
                    Err(e) => warn(format!("warning: gui: task failed: {e}")),
                }
            }
        }
        if let Some(ack) = stop_ack {
            let _ = ack.send(());
        }
        if exiting {
            return;
        }
        if server_finished {
            tokio::select! {
                biased;
                _ = stop.changed() => return,
                cmd = cmds.recv() => match cmd {
                    Some(GuiCommand::Start(next)) => target = Some(next),
                    Some(GuiCommand::Stop(ack)) => {
                        target = None;
                        last_err = None;
                        let _ = ack.send(());
                    }
                    None => return,
                },
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            }
        }
    }
}

type EngineStarted = (
    (ProxyRoutes, DnsRoutes),
    parallax_store::gui_auth::GuiAuthStore,
);

fn engine_thread(
    db: &Path,
    out: PathBuf,
    tailscale_socket: String,
    publish: watch::Sender<Option<View>>,
    mut rx: mpsc::UnboundedReceiver<Msg>,
    ready: oneshot::Sender<Result<EngineStarted, FailedStart>>,
) {
    let (jobs, queue) = std::sync::mpsc::channel::<BackupJob>();
    let writer = match std::thread::Builder::new()
        .name("parallax-backup".into())
        .spawn(move || queue.into_iter().for_each(finish_backup))
    {
        Ok(writer) => writer,
        Err(e) => {
            let _ = ready.send(Err(anyhow!("starting the backup thread: {e}").into()));
            return;
        }
    };
    let mut engine = match Engine::start(db, out, publish, jobs) {
        Ok(engine) => engine,
        Err(e) => {
            let _ = ready.send(Err(e.into()));
            return;
        }
    };
    if public_ip::needed(&engine.view.config) {
        let found = crate::find_public_ip(&engine.view.config.server);
        let from = public_ip_source(&engine.view.config);
        engine.note_public_ip(found, from);
    }
    // Before the first apply: a Tailscale peer has no address until
    // Headscale answers, so a restart mustn't wait a poll for it.
    let found = crate::find_tailnet(&engine.view.config, &tailscale_socket);
    engine.note_tailnet(found);
    // A failed first apply takes down what it set up before failing: the
    // process exits, and nothing else would ever remove a table and an
    // interface left behind (#53). What was there before it started stays,
    // whoever set it up. Docker or systemd starts it again. The caller
    // does it, once the router routes nothing (#120).
    let before = reconcile::parts_present(&engine.view.config.server, sys());
    if let Err(error) = engine.first_apply() {
        // Nothing added (it failed before touching the host): nothing to
        // take down, and the router stays as it is.
        let now = reconcile::parts_present(&engine.view.config.server, sys());
        let added = (now != before).then(|| (Arc::clone(&engine.view.config), before));
        let _ = ready.send(Err(FailedStart { error, added }));
        return;
    }
    let gui_auth = engine.store.gui_auth();
    let routes = engine
        .proxy_routes
        .clone()
        .zip(engine.dns_routes.clone())
        .map(|r| (r, gui_auth))
        .ok_or_else(|| anyhow!("the first apply made no proxy or DNS routes").into());
    let _ = ready.send(routes);
    // With its channel gone, nothing said otherwise.
    let mut teardown = true;
    while let Some(first) = rx.blocking_recv() {
        let mut batch = vec![first];
        while let Ok(msg) = rx.try_recv() {
            batch.push(msg);
        }
        if let Some(down) = engine.handle(batch) {
            teardown = down;
            break;
        }
    }
    if teardown {
        engine.teardown();
    }
    // Let a backup being written finish: the process ends when this returns.
    drop(engine);
    let _ = writer.join();
}

/// Why the engine didn't start. After a first apply that failed partway
/// and added something, also the configuration and what was on the host
/// before it: what it added comes down once the subnet router routes
/// nothing (#120).
struct FailedStart {
    error: anyhow::Error,
    added: Option<(Arc<Config>, reconcile::Parts)>,
}

impl From<anyhow::Error> for FailedStart {
    fn from(error: anyhow::Error) -> Self {
        FailedStart { error, added: None }
    }
}

/// A backup whose database copy is taken, and who asked for it (`None`:
/// the timer, which logs instead).
type BackupJob = (crate::backup::Taken, Option<oneshot::Sender<Reply>>);

/// On the backup thread: write it, then answer or log.
fn finish_backup((taken, reply): BackupJob) {
    let written = taken.write();
    match reply {
        Some(reply) => {
            let _ = reply.send(match written {
                Ok(lines) => Reply::Done { lines },
                Err(e) => Reply::Error {
                    message: format!("{e:#}"),
                },
            });
        }
        None => match written {
            Ok(lines) => lines.iter().for_each(log),
            Err(e) => warn(format!("warning: automatic backup failed: {e:#}")),
        },
    }
}

struct Engine {
    /// The store is async; the engine waits on it here, on its own thread.
    rt: tokio::runtime::Runtime,
    store: Store,
    view: View,
    publish: watch::Sender<Option<View>>,
    out: PathBuf,
    reconciler: Reconciler,
    /// What the last successful apply set up, for teardown.
    applied: Option<ServerConfig>,
    /// The backup thread's queue.
    backups: std::sync::mpsc::Sender<BackupJob>,
    /// The DNS server and the proxy, once they run.
    servers: Option<Reloaders>,
    /// The routes the proxy serves, or will next: they're taken in the
    /// order sent. Only what a good apply made, or what that and every
    /// apply since, failed ones too, all grant (issue #71).
    proxy_routes: Option<ProxyRoutes>,
    /// Whether the proxy has confirmed `proxy_routes`: in force, and no open
    /// connection on older ones. Until it has, the next apply waits for it
    /// again, even with nothing new to narrow (#103).
    proxy_confirmed: bool,
    /// What the proxy's certificate check covered at the last apply that
    /// changed the firewall, narrowed by every failed one since to what
    /// both grant: a change granting no more goes through without its CA
    /// bundle or a certificate (#116). One that held back what it adds
    /// counts only what the proxy then got (#131).
    applied_proxy: Option<ProxyRoutes>,
    /// Who may hold each tunnel address live: what a good apply set up,
    /// and what every apply since may have, failed ones too. Narrowing
    /// allows an address nothing while someone else may hold it (#115).
    holders: Holders,
    /// The routes the DNS server answers by, or will next, likewise: an
    /// address that changes hands answers neither owner's names beyond
    /// what both may see until the apply has worked (issue #37).
    dns_routes: Option<DnsRoutes>,
    /// The DNS server has confirmed `dns_routes`: no query under older
    /// routes is still to reply.
    dns_confirmed: bool,
    /// The address the web GUI supervisor was told to serve, or `None` while
    /// stopped (disabled, paused for a firewall change, or before startup).
    gui_served: Option<SocketAddrV4>,
    /// Whether the web GUI supervisor has confirmed `gui_served`: if a stop
    /// timed out, the next apply waits for confirmation again before touching
    /// the firewall (#161).
    gui_confirmed: bool,
    /// The web GUI listen address the last successful firewall apply covers,
    /// handed to the supervisor when [`Msg::Serving`] arrives after startup.
    applied_gui: Option<SocketAddrV4>,
    /// Why the last public IP lookup failed, so the same failure is
    /// logged once, not every 5 minutes.
    public_ip_problems: Option<Vec<String>>,
    /// The database holds `view.public_ip`; false after a failed write, so
    /// the next lookup writes it again.
    public_ip_saved: bool,
    /// The settings `view.public_ip` was last found from; `None` when it
    /// came from the database (before a restart) or was never found.
    public_ip_from: Option<Source>,
    /// Why the last name lookups failed, logged once.
    name_problems: Vec<String>,
    /// Why Headscale didn't answer last time, logged once.
    tailnet_problem: Option<String>,
    /// The local host router's node key that `view.host_tailnet` was learned
    /// for, so a Headscale outage still clears it if the router switches
    /// profiles (#155).
    host_tailnet_key: Option<String>,
    /// Why querying the local host `tailscaled` failed last time, logged once.
    host_tailnet_problem: Option<String>,
}

/// How long the proxy may take to serve the routes an apply needs first
/// (its own wait for open connections is shorter).
const PROXY_TAKES: Duration = Duration::from_secs(10);
/// The same for the DNS server (its own wait for queries under the old
/// routes is shorter).
const DNS_TAKES: Duration = Duration::from_secs(8);
/// How long an apply waits for the web GUI listener and its active HTTP/1
/// connections to close before changing the firewall (its own drain timeout
/// is 2 s).
const GUI_STOPS: Duration = Duration::from_secs(5);

/// Before the apply writes or changes anything, like [`narrow_proxy`] and
/// [`narrow_dns`]: when `[server.gui]` is disabled or moves to another
/// address or port, stop the old GUI listener and close every active
/// connection before the firewall removes the old `Rule::Gui` drop rule
/// (issue #161). If the supervisor doesn't confirm in time, the apply stops
/// before anything else has changed.
fn narrow_gui(
    rt: &tokio::runtime::Runtime,
    gui: Option<&GuiControl>,
    served: &mut Option<SocketAddrV4>,
    confirmed: &mut bool,
    new: Option<SocketAddrV4>,
) -> anyhow::Result<()> {
    let Some(gui) = gui else {
        return Ok(());
    };
    if *confirmed && (served.is_none() || *served == new) {
        return Ok(());
    }
    let stopped = gui.stop();
    *served = None;
    *confirmed = false;
    const LEFT: &str =
        "the firewall and WireGuard weren't changed, and the next try waits for the web GUI again";
    match rt.block_on(async { tokio::time::timeout(GUI_STOPS, stopped).await }) {
        Ok(Ok(())) => {
            *confirmed = true;
            Ok(())
        }
        Ok(Err(_)) => {
            bail!("the web GUI supervisor has stopped; the firewall and WireGuard weren't changed")
        }
        Err(_) => bail!(
            "the web GUI didn't stop within {} s; {LEFT}",
            GUI_STOPS.as_secs()
        ),
    }
}

/// After a good apply: start the GUI on `new` if enabled and not already
/// serving there. Bind failures are logged by [`supervise_gui`] without
/// failing the apply (ADR 0019).
fn widen_gui(gui: &GuiControl, served: &mut Option<SocketAddrV4>, new: Option<SocketAddrV4>) {
    let Some(addr) = new else {
        return;
    };
    if *served == Some(addr) {
        return;
    }
    if gui.start(addr) {
        *served = Some(addr);
    } else {
        warn("warning: gui: supervisor is not running; could not start listener");
    }
}

/// Before the apply writes or changes anything, like [`narrow_proxy`]: the
/// DNS server answers each member only what both its routes `served` and
/// the `new` ones give it alike (issues #37, #107), so an address that
/// changes hands answers neither owner's names beyond that while WireGuard
/// may still give it to either. Waits until it does and every query under
/// older routes has replied; if it doesn't in time, the apply stops before
/// anything else has changed. `confirmed` says whether the server has
/// confirmed `served`.
fn narrow_dns(
    rt: &tokio::runtime::Runtime,
    dns: Option<&parallax_dns::Reload>,
    served: &mut Option<DnsRoutes>,
    confirmed: &mut bool,
    new: &DnsRoutes,
) -> anyhow::Result<()> {
    // No DNS server runs before the first apply has worked.
    let (Some(dns), Some(before)) = (dns, served.as_ref()) else {
        return Ok(());
    };
    let both = parallax_dns::overlap(before, new);
    if *confirmed && both == *before {
        return Ok(());
    }
    let checked = dns.send(both.clone());
    // The server answers by them next whatever comes of the wait: routes go
    // in in the order sent, like the proxy's (#103). Its wait for queries
    // also covers every older routes still held.
    *served = Some(both);
    *confirmed = false;
    const LEFT: &str =
        "the firewall and WireGuard weren't changed, and the next try waits for the DNS server again";
    match rt.block_on(async { tokio::time::timeout(DNS_TAKES, checked).await }) {
        Ok(Ok(true)) => {
            *confirmed = true;
            Ok(())
        }
        Ok(Ok(false)) => {
            bail!("the DNS server's queries under its old routes didn't all reply in time; {LEFT}")
        }
        Ok(Err(_)) => {
            bail!("the DNS server has stopped; the firewall and WireGuard weren't changed")
        }
        Err(_) => bail!(
            "the DNS server didn't take its routes for the change within {} s; {LEFT}",
            DNS_TAKES.as_secs()
        ),
    }
}

/// After a good apply: the DNS server answers by the new routes in full.
/// Waits only until they're in force, not for queries under older routes,
/// which give no more than these (#108). When they don't load, the server
/// refuses every query, and the apply counts as failed so the next tick
/// tries again.
fn widen_dns(
    rt: &tokio::runtime::Runtime,
    dns: &parallax_dns::Reload,
    routes: &DnsRoutes,
) -> anyhow::Result<()> {
    let loaded = dns.load(routes.clone());
    match rt.block_on(async { tokio::time::timeout(DNS_TAKES, loaded).await }) {
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(why))) => bail!(
            "the DNS server couldn't load its new routes ({why}); it refuses every query until a reload works"
        ),
        Ok(Err(_)) => bail!("the DNS server has stopped"),
        Err(_) => bail!(
            "the DNS server didn't take its new routes within {} s",
            DNS_TAKES.as_secs()
        ),
    }
}

/// What a proxy serving `before` serves once routes it was handed don't
/// load: no site at all, on the listener, certificates and CA bundle it
/// had (#114).
fn nothing_served(before: &ProxyRoutes) -> ProxyRoutes {
    ProxyRoutes {
        sites: Vec::new(),
        ..before.clone()
    }
}

/// Before the apply writes or changes anything: one that fails partway can
/// leave the old firewall, the new one or (iptables) a mix, so the proxy
/// first serves only what both its routes `served` and the `new` ones grant
/// (issue #71), and nothing to an address in `moved` (#115). Waits until it
/// does; if it doesn't in time, the apply stops before anything else has
/// changed. `confirmed` says whether the proxy has confirmed `served`.
///
/// Routes that don't load leave the proxy serving nothing, which grants
/// less than either, so the apply goes on, recorded as just that (#114),
/// unless the proxy can't open a port they listen on: the firewall would
/// send connections to a port it doesn't hold, so the apply stops (#116).
fn narrow_proxy(
    rt: &tokio::runtime::Runtime,
    proxy: Option<&parallax_proxy::Reload>,
    served: &mut Option<ProxyRoutes>,
    confirmed: &mut bool,
    new: &ProxyRoutes,
    moved: &[std::net::Ipv4Addr],
) -> anyhow::Result<()> {
    // No proxy runs before the first apply has worked.
    let (Some(proxy), Some(before)) = (proxy, served.as_ref()) else {
        return Ok(());
    };
    let both = generate::proxy::overlap(before, new, moved);
    if *confirmed && both.serves_alike(before) {
        return Ok(());
    }
    let refused = nothing_served(before);
    let parallax_proxy::Taking { loaded, checked } = proxy.send(both.clone());
    // The proxy serves them next whatever comes of the wait: routes go in
    // in the order sent, even once nobody waits for them (#103). Its wait
    // for open connections also covers every older routes still held.
    *served = Some(both);
    *confirmed = false;
    const LEFT: &str =
        "the firewall and WireGuard weren't changed, and the next try waits for the proxy again";
    const STOPPED: &str = "the HTTPS proxy has stopped; the firewall and WireGuard weren't changed";
    let late = || {
        anyhow!(
            "the HTTPS proxy didn't take its routes for the change within {} s; {LEFT}",
            PROXY_TAKES.as_secs()
        )
    };
    // Inside the runtime: a timer needs its clock. One deadline for both,
    // and what loaded is recorded as soon as it's known, so a late
    // `checked` doesn't lose it (#114).
    let (loaded, checked) = rt.block_on(async {
        let deadline = tokio::time::Instant::now() + PROXY_TAKES;
        let loaded = tokio::time::timeout_at(deadline, loaded).await;
        (loaded, tokio::time::timeout_at(deadline, checked))
    });
    match loaded.map_err(|_| late())? {
        Err(_) => bail!(STOPPED),
        Ok(Ok(())) => {}
        Ok(Err(why)) => {
            *served = Some(refused);
            // The firewall would send connections to a port the proxy
            // doesn't hold, maybe another program's (#116). An address not
            // on the interface yet is fine: the full routes open it once
            // the apply has put it there.
            if why.cant_listen {
                bail!(
                    "the HTTPS proxy can't listen where the change moves it ({why}), so the firewall and WireGuard weren't changed: they would send connections to a port it doesn't hold. The proxy refuses every connection until a reload works"
                );
            }
            warn(format!(
                "the HTTPS proxy couldn't load its routes for the change ({why}); it refuses every connection until a reload works"
            ));
        }
    }
    match rt.block_on(checked).map_err(|_| late())? {
        Err(_) => bail!(STOPPED),
        Ok(false) => bail!(
            "the HTTPS proxy's open connections didn't all move on to its routes for the change in time; {LEFT}"
        ),
        Ok(true) => {
            *confirmed = true;
            Ok(())
        }
    }
}

/// The routes an apply hands the proxy, and what the certificate check
/// counts them as from then on: `new` and `checked` in full, or, when the
/// proxied access the change adds is held back (#131), only what they and
/// the last apply's `applied` both grant (nothing, with no apply before),
/// on `new`'s listeners. Firewall, WireGuard and DNS take the change in
/// full meanwhile: the proxy refuses who it doesn't serve.
fn proxy_for(
    applied: Option<&ProxyRoutes>,
    new: ProxyRoutes,
    checked: ProxyRoutes,
    held_back: bool,
) -> (ProxyRoutes, ProxyRoutes) {
    if !held_back {
        return (new, checked);
    }
    // The certificates and CA bundle stay the last apply's, as while
    // narrowing (#104); the listeners are where the firewall now sends.
    let both = |routes: &ProxyRoutes| match applied {
        Some(applied) => ProxyRoutes {
            listen: routes.listen,
            also_listen: routes.also_listen.clone(),
            ..generate::proxy::overlap(applied, routes, &[])
        },
        None => ProxyRoutes {
            sites: Vec::new(),
            ..routes.clone()
        },
    };
    let mut counted = both(&checked);
    // The last apply's placeholders (sites no one could use yet) for
    // hostnames the change keeps: they grant nothing, and dropping them
    // would hold back a change back to that configuration too.
    for a in applied.into_iter().flat_map(|a| &a.sites) {
        let kept = checked
            .sites
            .iter()
            .any(|s| s.hostname == a.hostname && s.service == a.service);
        if a.allowed.is_empty() && kept && !counted.sites.iter().any(|s| s.hostname == a.hostname) {
            counted.sites.push(a.clone());
        }
    }
    (both(&new), counted)
}

/// After a good apply: the proxy serves the new `routes` in full, recorded
/// in `served`. Waits only until they're in force, not for open
/// connections, which they grant at least as much as the narrowed ones.
/// When they don't load, the proxy refuses every connection, `served` says
/// so (#114), and the apply counts as failed so the next tick tries again
/// (#103). Not taken in time: the proxy takes them later, or refuses
/// everything, so `served` says the wider, the new routes.
fn widen_proxy(
    rt: &tokio::runtime::Runtime,
    proxy: &parallax_proxy::Reload,
    served: &mut Option<ProxyRoutes>,
    routes: ProxyRoutes,
) -> anyhow::Result<()> {
    let loaded = proxy.load(routes.clone());
    let refused = nothing_served(served.as_ref().unwrap_or(&routes));
    *served = Some(routes);
    match rt.block_on(async { tokio::time::timeout(PROXY_TAKES, loaded).await }) {
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(why))) => {
            *served = Some(refused);
            bail!(
                "the HTTPS proxy couldn't load its new routes ({why}); it refuses every connection until a reload works"
            )
        }
        Ok(Err(_)) => bail!("the HTTPS proxy has stopped"),
        Err(_) => bail!(
            "the HTTPS proxy didn't take its new routes within {} s; it will serve them, or refuse every connection, once it does",
            PROXY_TAKES.as_secs()
        ),
    }
}

impl Engine {
    fn start(
        db: &Path,
        out: PathBuf,
        publish: watch::Sender<Option<View>>,
        backups: std::sync::mpsc::Sender<BackupJob>,
    ) -> anyhow::Result<Engine> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .context("starting the engine's runtime")?;
        let mut store = rt.block_on(Store::open(db)).map_err(|e| match e {
            parallax_store::Error::InUse(_) => anyhow!(
                "the database {} is open in another process; is another daemon running?",
                db.display()
            ),
            e => e.into(),
        })?;
        let config = rt.block_on(store.load())?;
        let public_ip = rt.block_on(store.public_ip())?;
        let engine = Engine {
            rt,
            store,
            view: View {
                config: Arc::new(config),
                // Random, so a revision from before a restart never matches.
                revision: rand::random::<u64>() >> 1,
                apply_error: None,
                applied: None,
                public_ip,
                public_ip_set: 0,
                // Looked up right after the first apply: an answer from
                // before a restart may be stale.
                names: Resolved::new(),
                names_set: 0,
                // Asked before the first apply.
                tailnet: None,
                applied_tailnet: None,
                host_tailnet: HostTailnet::default(),
                headscale: None,
            },
            publish,
            out,
            reconciler: Reconciler::new(),
            applied: None,
            servers: None,
            proxy_routes: None,
            // The proxy starts on the routes the first apply made.
            proxy_confirmed: true,
            applied_proxy: None,
            // Set by the first apply that works, before the proxy starts.
            holders: Holders::default(),
            dns_routes: None,
            // Likewise.
            dns_confirmed: true,
            gui_served: None,
            gui_confirmed: true,
            applied_gui: None,
            backups,
            public_ip_problems: None,
            public_ip_saved: true,
            public_ip_from: None,
            name_problems: Vec::new(),
            tailnet_problem: None,
            host_tailnet_key: None,
            host_tailnet_problem: None,
        };
        engine.publish();
        Ok(engine)
    }

    fn publish(&self) {
        self.publish.send_replace(Some(self.view.clone()));
    }

    /// Fails only if the gateway isn't up: proxied access held back for a
    /// missing certificate (#131) is retried like any failed apply.
    fn first_apply(&mut self) -> anyhow::Result<()> {
        match self.apply("startup") {
            (_, Some(e)) if self.view.applied.is_none() => bail!("the first apply failed: {e}"),
            _ => Ok(()),
        }
    }

    /// Handle a batch of work. Returns `Some(teardown)` to shut down.
    fn handle(&mut self, batch: Vec<Msg>) -> Option<bool> {
        // Shutting down: change nothing, refuse whatever else is queued.
        let stop = batch.iter().find_map(|m| match m {
            Msg::Shutdown { teardown } => Some(*teardown),
            _ => None,
        });
        if let Some(teardown) = stop {
            for msg in batch {
                if let Msg::Request(_, reply) = msg {
                    let _ = reply.send(shutting_down());
                }
            }
            return Some(teardown);
        }
        // Requests answered after the apply, with their own lines first.
        let mut waiting: Vec<(oneshot::Sender<Reply>, Vec<String>)> = Vec::new();
        let mut why: Option<&str> = None;
        let (mut tick, mut backup_due) = (false, false);
        for msg in batch {
            match msg {
                Msg::Request(request, reply) => match request {
                    Request::Save {
                        configuration,
                        revision,
                    } => match self.save(*configuration, revision) {
                        Ok(()) => {
                            waiting.push((reply, Vec::new()));
                            why.get_or_insert("a saved change");
                        }
                        Err(refused) => {
                            let _ = reply.send(refused);
                        }
                    },
                    Request::Apply => {
                        waiting.push((reply, Vec::new()));
                        why.get_or_insert("asked by `parallax apply`");
                    }
                    Request::BackupRestore {
                        path,
                        passphrase,
                        revision,
                        contents_sha256,
                    } => match self.restore(&path, passphrase, revision, &contents_sha256) {
                        Ok(lines) => {
                            waiting.push((reply, lines));
                            why.get_or_insert("a restored backup");
                        }
                        Err(refused) => {
                            let _ = reply.send(refused);
                        }
                    },
                    Request::BackupCreate { if_due } => self.backup(if_due, Some(reply)),
                    // Answered by the socket task, from the view, logs.db or gui_auth.
                    Request::Status
                    | Request::Load
                    | Request::Logs { .. }
                    | Request::GuiSetPassword { .. } => {
                        let _ = reply.send(Reply::Error {
                            message: "status, load, logs and gui password aren't queued".into(),
                        });
                    }
                },
                Msg::Hangup => {
                    why.get_or_insert("SIGHUP");
                }
                Msg::Tick => tick = true,
                Msg::BackupTick => backup_due = true,
                Msg::Serving(reloaders) => {
                    widen_gui(&reloaders.gui, &mut self.gui_served, self.applied_gui);
                    self.servers = Some(reloaders);
                }
                // A save changed the inputs, or looked itself, while this
                // lookup ran: the lookup for the new ones is already on its way.
                Msg::PublicIp(asked, _) if asked != lookup_inputs(&self.view) => {}
                Msg::PublicIp((from, _), found) => {
                    let server = &self.view.config.server;
                    let before = public_ip::effective(server, self.view.public_ip);
                    self.note_public_ip(found, from);
                    let server = &self.view.config.server;
                    if public_ip::effective(server, self.view.public_ip) != before {
                        why.get_or_insert("the home's public IP changed");
                    }
                }
                // The names, their resolvers or the networks changed while
                // these lookups ran, or a save, a restore or a new public IP
                // set the names since: the lookups for the new ones are coming.
                Msg::Names(asked, _) if asked != name_inputs(&self.view) => {}
                Msg::Names(_, found) => {
                    if self.note_names(found) {
                        why.get_or_insert("a named host's address changed");
                    }
                }
                // Where Headscale is changed while it was asked.
                Msg::Tailnet(asked, _) if asked != tailnet_inputs(&self.view.config) => {}
                Msg::Tailnet(_, found) => {
                    if self.note_tailnet(found) {
                        why.get_or_insert("Headscale's users' nodes changed");
                    }
                }
                Msg::Shutdown { .. } => {}
            }
        }
        if let Some(why) = why {
            let (log, error) = self.apply(why);
            for (reply, mut lines) in waiting {
                lines.extend(log.iter().cloned());
                let _ = reply.send(Reply::Applied {
                    revision: self.view.revision,
                    log: lines,
                    error: error.clone(),
                });
            }
        } else if tick {
            let server = &self.view.config.server;
            let due = self
                .reconciler
                .on_tick(crate::today(), || reconcile::live_state(server, sys()));
            if let Some(reason) = due {
                self.apply(&reason.to_string());
            }
        }
        if backup_due {
            self.backup(true, None);
        }
        None
    }

    /// Apply the configuration. Returns the log, and why it failed.
    fn apply(&mut self, why: &str) -> (Vec<String>, Option<String>) {
        log(format!("applying ({why})"));
        let today = crate::today();
        let mut made = None;
        let (servers, rt) = (&self.servers, &self.rt);
        let (served, dns_served, gui_served) = (
            &mut self.proxy_routes,
            &mut self.dns_routes,
            &mut self.gui_served,
        );
        let (confirmed, dns_confirmed, gui_confirmed) = (
            &mut self.proxy_confirmed,
            &mut self.dns_confirmed,
            &mut self.gui_confirmed,
        );
        let (holders, applied_proxy) = (&self.holders, self.applied_proxy.as_ref());
        let mut headscale = None;
        let applied = crate::apply_config(
            &self.view.config,
            &self.out,
            today,
            &self.view.learned(),
            applied_proxy,
            true,
            |model, held_back| {
                let (new, checked) = proxy_for(
                    applied_proxy,
                    generate::proxy::build(model),
                    generate::proxy::certificate_check(model),
                    held_back,
                );
                let new_dns = generate::dns::build(model);
                let new_holders = Holders::of(model);
                let new_gui = gui_listen_addr(&model.config().server.gui);
                narrow_proxy(
                    rt,
                    servers.as_ref().map(|s| &s.proxy),
                    served,
                    confirmed,
                    &new,
                    &holders.moved(&new_holders),
                )?;
                narrow_dns(
                    rt,
                    servers.as_ref().map(|s| &s.dns),
                    dns_served,
                    dns_confirmed,
                    &new_dns,
                )?;
                narrow_gui(
                    rt,
                    servers.as_ref().map(|s| &s.gui),
                    gui_served,
                    gui_confirmed,
                    new_gui,
                )?;
                made = Some((new, new_dns, new_holders, checked));
                headscale = Some((
                    generate::headscale::policy(model),
                    generate::headscale::dns_env(model),
                ));
                Ok(())
            },
        );
        match applied {
            Ok(applied) => {
                let lines: Vec<String> = applied
                    .warnings
                    .into_iter()
                    .map(|w| format!("warning: {w}"))
                    .chain(applied.log)
                    .collect();
                lines.iter().for_each(log);
                let server = &self.view.config.server;
                self.reconciler
                    .applied(today, reconcile::live_state(server, sys()));
                self.applied = Some(server.clone());
                let mut failed = Vec::new();
                if let Some((routes, dns, holders, checked)) = made {
                    self.applied_proxy = Some(checked);
                    if let Some(servers) = &self.servers {
                        let dns_failed = widen_dns(&self.rt, &servers.dns, &dns).err();
                        // In force, and wider than anything older an open
                        // connection or query may still hold.
                        self.dns_confirmed = dns_failed.is_none();
                        failed.extend(dns_failed);
                        // Held back, a proxy already serving the held routes
                        // keeps them: without the CA bundle a reload fails
                        // and refuses everyone. One that isn't (its routes
                        // failed to load, or listeners to close) reloads.
                        let serving = self.proxy_confirmed
                            && self
                                .proxy_routes
                                .as_ref()
                                .is_some_and(|served| served.serves_alike(&routes));
                        if applied.held_back.is_none() || !serving {
                            let proxy_failed = widen_proxy(
                                &self.rt,
                                &servers.proxy,
                                &mut self.proxy_routes,
                                routes,
                            )
                            .err();
                            self.proxy_confirmed = proxy_failed.is_none();
                            failed.extend(proxy_failed);
                        }
                    } else {
                        self.proxy_routes = Some(routes);
                    }
                    self.dns_routes = Some(dns);
                    // WireGuard holds what this configuration says.
                    self.holders = holders;
                }
                // What the activity log attributes by from now on.
                self.view.applied = Some(Arc::clone(&self.view.config));
                self.view.applied_tailnet = self.view.tailnet.clone();
                self.applied_gui = gui_listen_addr(&self.view.config.server.gui);
                if let Some(servers) = &self.servers {
                    widen_gui(&servers.gui, &mut self.gui_served, self.applied_gui);
                }
                failed.extend(applied.held_back.map(|e| {
                    anyhow!(
                        "{e}; proxied access the last apply didn't give waits until that's fixed"
                    )
                }));
                if let Some((policy, dns)) = headscale {
                    self.view.headscale = Some(Arc::new(HeadscaleWanted {
                        config: Arc::clone(&self.view.config),
                        policy,
                        dns,
                    }));
                }
                if !failed.is_empty() {
                    let e: Vec<String> = failed.iter().map(|e| format!("{e:#}")).collect();
                    let e = e.join("; ");
                    warn(format!(
                        "apply failed after the firewall changed, trying again in a minute: {e}"
                    ));
                    self.reconciler.failed();
                    self.view.apply_error = Some(e.clone());
                    self.publish();
                    return (lines, Some(e));
                }
                self.view.apply_error = None;
                self.publish();
                (lines, None)
            }
            Err(e) => {
                // Past the narrowing, WireGuard may have changed hands.
                if let Some((_, _, holders, checked)) = made {
                    self.holders.add(holders);
                    // Either configuration's firewall may be live: a change
                    // gets past a missing CA bundle only if it grants no
                    // more than both (#116). One that only took access away
                    // is the narrower, placeholder sites and all, so its
                    // retry gets past too.
                    if let Some(applied) = &mut self.applied_proxy {
                        *applied = if checked.grants_no_more_than(applied) {
                            checked
                        } else {
                            generate::proxy::overlap(applied, &checked, &[])
                        };
                    }
                }
                let e = format!("{e:#}");
                warn(format!("apply failed, trying again in a minute: {e}"));
                self.reconciler.failed();
                self.set_apply_error(Some(e.clone()));
                (Vec::new(), Some(e))
            }
        }
    }

    /// Take a lookup's result, from the settings `from`: a new address is
    /// published and remembered in the database; a failure is logged once.
    /// Answers at the old address no longer count; the name lookups that
    /// follow ask for them again.
    fn note_public_ip(&mut self, found: Result<Found, Vec<String>>, from: Source) {
        if self.record_public_ip(found, from) {
            let config = &self.view.config;
            let ip = public_ip::effective(&config.server, self.view.public_ip);
            self.set_names_from_save(names::allowed(config, ip, &self.view.names), false);
            self.publish();
        }
    }

    /// [`Engine::note_public_ip`] without publishing. Returns whether the
    /// address changed.
    fn record_public_ip(&mut self, found: Result<Found, Vec<String>>, from: Source) -> bool {
        match found {
            Ok(found) => {
                self.public_ip_problems = None;
                self.public_ip_from = Some(from);
                let changed = self.view.public_ip != Some(found.address);
                if changed {
                    log(format!(
                        "the home's public IP is {} (from {})",
                        found.address, found.source
                    ));
                    self.view.public_ip = Some(found.address);
                }
                if changed || !self.public_ip_saved {
                    let saved = self.rt.block_on(self.store.set_public_ip(found.address));
                    if let Err(e) = &saved {
                        warn(format!(
                            "warning: could not remember the home's public IP in the database {}: {e}",
                            self.store.path().display()
                        ));
                    }
                    self.public_ip_saved = saved.is_ok();
                }
                changed
            }
            Err(problems) => {
                if self.public_ip_problems.as_ref() != Some(&problems) {
                    warn(format!(
                        "warning: {}",
                        crate::public_ip_lookup_failed(&problems, self.view.public_ip)
                    ));
                    self.public_ip_problems = Some(problems);
                }
                false
            }
        }
    }

    /// Take the name lookups' results, for the configuration as it is:
    /// what they found replaces what was there, and a name that didn't
    /// resolve grants nothing. Returns whether anything changed.
    fn note_names(&mut self, found: Refreshed) -> bool {
        if found.problems != self.name_problems {
            for problem in &found.problems {
                warn(format!("warning: {problem}"));
            }
            self.name_problems = found.problems;
        }
        self.set_names(found.resolved)
    }

    /// What a save, a restore or a new public IP left the names resolving
    /// to: newer than any lookup still running, so those are dropped when
    /// they finish (even if the inputs they were asked for come back).
    /// `asked`:
    /// it looked names up, so even an unchanged answer is newer.
    /// Doesn't publish: its caller does, once, with the rest of the change.
    fn set_names_from_save(&mut self, resolved: Resolved, asked: bool) {
        if asked || resolved != self.view.names {
            self.view.names_set = self.view.names_set.wrapping_add(1);
        }
        self.record_names(resolved);
    }

    /// Publish what the names resolve to now. Returns whether it changed.
    fn set_names(&mut self, resolved: Resolved) -> bool {
        let changed = self.record_names(resolved);
        if changed {
            self.publish();
        }
        changed
    }

    /// [`Engine::set_names`] without publishing.
    fn record_names(&mut self, resolved: Resolved) -> bool {
        if resolved == self.view.names {
            return false;
        }
        for (name, addresses) in &resolved {
            if self.view.names.get(name) != Some(addresses) {
                log(format!("{name} is {}", names::list(addresses)));
            }
        }
        for name in self
            .view
            .names
            .keys()
            .filter(|n| !resolved.contains_key(*n))
        {
            log(format!("{name} no longer grants anything"));
        }
        self.view.names = resolved;
        true
    }

    /// Take Headscale's and the local host router's answer: new addresses are
    /// published; a Headscale failure is logged once and the last peer answer
    /// stays, while local router changes (own-router mode, stopped/logged-out
    /// router, or a changed node key) still take effect immediately (#155).
    /// Returns whether access changed, so it has to be applied: a device only
    /// renamed is published for the activity log, and nothing else changes.
    fn note_tailnet(&mut self, poll: crate::TailnetPoll) -> bool {
        if let Some(problem) = poll.host_problem {
            if self.host_tailnet_problem.as_ref() != Some(&problem) {
                warn(format!(
                    "warning: could not read local tailscaled for host Tailscale input exception: {problem}; failing closed"
                ));
                self.host_tailnet_problem = Some(problem);
            }
        } else {
            self.host_tailnet_problem = None;
        }
        let (new_host, new_key) = match poll.host_tailnet {
            crate::HostTailnetPoll::Set { host, node_key } => (host, node_key),
            crate::HostTailnetPoll::KeepIfKey(key)
                if self.host_tailnet_key.as_deref() == Some(key.as_str()) =>
            {
                (self.view.host_tailnet.clone(), Some(key))
            }
            crate::HostTailnetPoll::KeepIfKey(_) => (HostTailnet::default(), None),
        };
        let host_changed = self.view.host_tailnet != new_host;
        if let Some(line) = headscale::host_tailnet_changes(&self.view.host_tailnet, &new_host) {
            log(line);
        }
        self.view.host_tailnet = new_host;
        self.host_tailnet_key = new_key;

        let new_tailnet = match poll.tailnet {
            Ok(found) => {
                if self.tailnet_problem.take().is_some() {
                    log("Headscale answers again");
                }
                Some(found)
            }
            Err(problem) => {
                if self.tailnet_problem.as_ref() != Some(&problem) {
                    let keeping = match self.view.tailnet {
                        Some(_) => "keeping the addresses it gave last",
                        None => "Tailscale peers get no access until it answers",
                    };
                    warn(format!("warning: {problem}; {keeping}"));
                    self.tailnet_problem = Some(problem);
                }
                None
            }
        };
        let Some(new_tailnet) = new_tailnet else {
            if host_changed {
                self.publish();
            }
            return host_changed;
        };
        if new_tailnet.as_ref() == self.view.tailnet.as_deref() && !host_changed {
            return false;
        }
        if let Some(after) = &new_tailnet {
            headscale::changes(self.view.tailnet.as_deref(), after)
                .iter()
                .for_each(log);
        }
        let tailnet_changed = match (self.view.tailnet.as_deref(), new_tailnet.as_ref()) {
            (Some(before), Some(after)) => !headscale::same_access(before, after),
            (None, None) => false,
            _ => true,
        };
        self.view.tailnet = new_tailnet.map(Arc::new);
        self.publish();
        tailnet_changed || host_changed
    }

    /// What Headscale said, if `config` names the same Headscale (its
    /// users and nodes mean nothing on another one) and still asks it (an
    /// answer nobody refreshes would come back stale with the next
    /// Tailscale peer).
    fn tailnet_for(&self, config: &Config) -> Option<Arc<Tailnet>> {
        let same =
            config.server.headscale.server_url == self.view.config.server.headscale.server_url;
        self.view
            .tailnet
            .clone()
            .filter(|_| same && headscale::needed(config))
    }

    fn host_tailnet_for(&self, config: &Config) -> HostTailnet {
        let same =
            config.server.headscale.server_url == self.view.config.server.headscale.server_url;
        if same {
            self.view.host_tailnet.clone()
        } else {
            HostTailnet::default()
        }
    }

    fn set_apply_error(&mut self, error: Option<String>) {
        if self.view.apply_error != error {
            self.view.apply_error = error;
            self.publish();
        }
    }

    /// The configuration changed: remember it, for the caller to publish.
    /// Addresses from another Headscale than the new one's are forgotten.
    /// A public IP found while the configuration didn't need one isn't
    /// looked after: once nothing needs it, where it came from is
    /// forgotten, so a change that needs it again looks first (#98).
    fn replace(&mut self, config: Config) {
        self.view.tailnet = self.tailnet_for(&config);
        self.view.host_tailnet = self.host_tailnet_for(&config);
        if self.view.host_tailnet.is_empty() {
            self.host_tailnet_key = None;
        }
        if !public_ip::needed(&config) {
            self.public_ip_from = None;
        }
        self.view.config = Arc::new(config);
        self.view.revision = self.view.revision.wrapping_add(1);
    }

    /// Validate, look up names it adds and generate;
    /// only then save. Returns the reply refusing the change. Warnings come
    /// with the apply that follows.
    fn save(&mut self, config: Config, revision: u64) -> Result<(), Reply> {
        if revision != self.view.revision {
            return Err(Reply::Conflict {
                revision: self.view.revision,
            });
        }
        let refuse = |e: anyhow::Error| Reply::Error {
            message: format!("{e:#}"),
        };
        crate::check(&config).map_err(refuse)?;
        let old_ip = public_ip::effective(&self.view.config.server, self.view.public_ip);
        // A name may point at the home's public IP. Look before telling
        // where a name points (a few seconds at most, and only then): when
        // this change looks names up ([`names::asked_by_save`]) and the
        // address known wasn't found from its settings (nothing looked
        // while nothing needed it, an earlier change or a restore moved the
        // endpoint, or it's from before a restart), and when this change
        // moves the endpoint of a configuration that uses names. What it
        // finds is kept only if the change is.
        let source = public_ip_source(&config);
        let asked = !names::asked_by_save(
            Some(&self.view.config),
            &config,
            public_ip::effective(&config.server, self.view.public_ip),
            &self.view.names,
        )
        .is_empty();
        let unverified = public_ip::effective(&config.server, self.view.public_ip).is_none()
            || self.public_ip_from.as_ref() != Some(&source);
        let elsewhere = public_ip_source(&self.view.config) != source;
        let found = ((asked && unverified) || (elsewhere && !names::used(&config).is_empty()))
            .then(|| crate::find_public_ip(&config.server));
        let known_ip = match &found {
            Some(Ok(found)) => Some(found.address),
            _ => self.view.public_ip,
        };
        let judged_ip = judged_public_ip(found.as_ref(), self.view.public_ip);
        // Blocks this thread for those names' lookups only, up to a few
        // seconds per resolver asked (a name nothing knows is asked through
        // the old resolvers too, when the change moved it): names with an
        // answer known and still allowed aren't asked again.
        let resolved = names::check_save(
            Some(&self.view.config),
            old_ip,
            &config,
            public_ip::effective(&config.server, judged_ip),
            &crate::lookup(&config.server),
            &self.view.names,
        )
        .map_err(|mut problems| {
            // Why a name at the home's public IP may have been refused.
            if let Some(Err(why)) = &found {
                problems.push(crate::public_ip_lookup_failed(why, judged_ip));
            }
            refuse(anyhow!("{}", problems.join("; ")))
        })?;
        let learned = crate::Learned {
            public_ip: known_ip,
            names: resolved,
            tailnet: self.tailnet_for(&config).as_deref().cloned(),
            host_tailnet: self.host_tailnet_for(&config),
        };
        crate::preview(&config, crate::today(), &learned).map_err(refuse)?;
        self.rt
            .block_on(self.store.save(&config))
            .map_err(|e| refuse(e.into()))?;
        if let Some(found) = found {
            if found.is_ok() {
                self.view.public_ip_set = self.view.public_ip_set.wrapping_add(1);
            }
            self.record_public_ip(found, source);
        }
        self.replace(config);
        self.set_names_from_save(learned.names, asked);
        self.publish();
        log(format!(
            "saved a change (configuration revision {})",
            self.view.revision
        ));
        Ok(())
    }

    fn restore(
        &mut self,
        path: &Path,
        passphrase: Option<Secret>,
        revision: u64,
        shown: &str,
    ) -> Result<Vec<String>, Reply> {
        if revision != self.view.revision {
            return Err(Reply::Conflict {
                revision: self.view.revision,
            });
        }
        match self.restore_inner(path, passphrase, shown) {
            Ok(lines) => {
                lines.iter().for_each(log);
                Ok(lines)
            }
            Err(e) => Err(Reply::Error {
                message: format!("{e:#}"),
            }),
        }
    }

    fn restore_inner(
        &mut self,
        path: &Path,
        passphrase: Option<Secret>,
        shown: &str,
    ) -> anyhow::Result<Vec<String>> {
        let manifest = backup::inspect(path)?;
        let server_file = &self.view.config.server.backup.passphrase_file;
        let key = match (&passphrase, manifest.encrypted) {
            (_, false) => None,
            (Some(given), true) => Some(given.clone()),
            (None, true) => {
                Some(crate::backup::read_passphrase(server_file)?.ok_or_else(|| {
                    anyhow!(
                        "backup {} is encrypted and no passphrase is set in {}",
                        path.display(),
                        server_file.display()
                    )
                })?)
            }
        };
        let contents = backup::open(path, key.as_ref())?;
        if contents.manifest.contents_sha256 != shown {
            bail!(
                "backup {} changed since it was shown; nothing restored. Run the restore again",
                path.display()
            );
        }
        let staging = TempDir::new_in(
            &crate::backup::private_dir_of(self.store.path())?,
            ".parallax-restore",
        )?;
        let before = Arc::clone(&self.view.config);
        let (rt, store) = (&self.rt, &mut self.store);
        let (lines, config) = rt.block_on(async {
            let (staged, restored) = crate::backup::stage(&contents, path, staging.path()).await?;
            let lines = crate::backup::restore_into(
                store,
                Some(&before),
                &contents,
                &staged,
                &restored,
                passphrase.as_ref(),
            )
            .await?;
            // The rows just copied in: what the database now holds.
            anyhow::Ok((lines, restored))
        })?;
        // What the restored configuration doesn't use, asks other resolvers
        // for, or refuses goes; the lookups for those follow.
        let resolved = names::kept_on_restore(
            &before,
            &config,
            public_ip::effective(&config.server, self.view.public_ip),
            &self.view.names,
        );
        self.replace(config);
        self.set_names_from_save(resolved, false);
        self.publish();
        Ok(lines)
    }

    /// Copy the database here, then hand the backup to the backup thread.
    /// The answer goes to `reply`, or to the log for the timer.
    fn backup(&mut self, if_due: bool, reply: Option<oneshot::Sender<Reply>>) {
        let taken = crate::backup::prepare(&self.view.config, if_due).and_then(|pending| {
            pending
                .map(|p| self.rt.block_on(p.take(&self.store)))
                .transpose()
        });
        match taken {
            // If the backup thread is gone, write it here rather than lose it.
            Ok(Some(taken)) => {
                if let Err(std::sync::mpsc::SendError(job)) = self.backups.send((taken, reply)) {
                    finish_backup(job);
                }
            }
            Ok(None) => {
                if let Some(reply) = reply {
                    let _ = reply.send(Reply::Done { lines: Vec::new() });
                }
            }
            Err(e) => match reply {
                Some(reply) => {
                    let _ = reply.send(Reply::Error {
                        message: format!("{e:#}"),
                    });
                }
                None => warn(format!("warning: automatic backup failed: {e:#}")),
            },
        }
    }

    /// Take down what the last successful apply set up; nothing if none did.
    fn teardown(&self) {
        let Some(server) = &self.applied else {
            return;
        };
        for line in reconcile::teardown(server, sys()) {
            log(line);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test")]

    use super::*;

    #[test]
    fn a_failed_lookup_leaves_the_public_ip_unknown() {
        let last = Some(Ipv4Addr::new(1, 2, 3, 4));
        let found = Found {
            address: Ipv4Addr::new(1, 2, 3, 5),
            source: "the endpoint".into(),
        };
        let failed: Result<Found, Vec<String>> = Err(vec!["no answer".into()]);
        // Not looked: the last address was found from these settings.
        assert_eq!(judged_public_ip(None, last), last);
        assert_eq!(
            judged_public_ip(Some(&Ok(found.clone())), last),
            Some(found.address)
        );
        // Looked, since the last address wasn't found from these settings.
        assert_eq!(judged_public_ip(Some(&failed), last), None);
    }

    #[test]
    fn the_router_backs_off_and_a_step_that_worked_ends_it() {
        // #78: a recovered router that changed something starts its
        // failures afresh, so one more error isn't the 15-minute wait.
        let mut pace = Pace::default();
        let waits: Vec<u64> = (0..6)
            .map(|_| pace.after(Looked::Failed).as_secs())
            .collect();
        assert_eq!(waits, [60, 120, 240, 480, 900, 900]);
        assert_eq!(pace.after(Looked::Changed), ROUTER_SOON);
        assert_eq!(pace.after(Looked::Failed).as_secs(), 60);
        // After a change: soon once, then the usual pace.
        let mut pace = Pace::default();
        assert_eq!(pace.after(Looked::Changed), ROUTER_SOON);
        assert_eq!(pace.after(Looked::Changed), ROUTER_EVERY);
        assert_eq!(pace.after(Looked::Changed), ROUTER_SOON);
        assert_eq!(pace.after(Looked::Fine), ROUTER_EVERY);
        // A new configuration starts afresh (`Pace::default()`), so the
        // look after its first change is the quick one again.
        let mut pace = Pace::default();
        assert_eq!(pace.after(Looked::Changed), ROUTER_SOON);
        pace = Pace::default();
        assert_eq!(pace.after(Looked::Changed), ROUTER_SOON);
    }
    use parallax_core::generate::proxy::ProxySite;

    /// #116: without its CA bundle, a change that takes proxied access
    /// away goes through with a warning; one that adds some, or names
    /// another bundle, is still refused, as is any with nothing applied.
    #[test]
    fn a_missing_ca_holds_back_only_changes_that_add_proxied_access() {
        use parallax_core::testing::{canonical_config, today};
        use parallax_core::Model;
        let config = |hostnames: &[&str]| {
            let mut cfg = canonical_config();
            cfg.services[0].hostnames = hostnames.iter().map(|h| h.to_string()).collect();
            cfg.server.proxy.upstream_ca = "/nonexistent/ca.pem".into();
            cfg
        };
        let wide = config(&["immich.mydomain.com", "photos.mydomain.com"]);
        let narrow = config(&["immich.mydomain.com"]);
        let (wide, narrow) = (
            Model::resolve(&wide, today()).unwrap(),
            Model::resolve(&narrow, today()).unwrap(),
        );
        let applied = generate::proxy::certificate_check(&wide);
        let warnings = crate::check_certificates(&narrow, Some(&applied)).unwrap();
        assert!(warnings[0].contains("/nonexistent/ca.pem"), "{warnings:?}");
        assert!(crate::check_certificates(&wide, Some(&applied)).is_ok());
        let fewer = generate::proxy::certificate_check(&narrow);
        assert!(crate::check_certificates(&wide, Some(&fewer)).is_err());
        assert!(crate::check_certificates(&narrow, None).is_err());
        let mut elsewhere = applied.clone();
        elsewhere.upstream_ca = "/nonexistent/other.pem".into();
        assert!(crate::check_certificates(&narrow, Some(&elsewhere)).is_err());
    }

    /// #131: without its CA bundle, a change that takes one peer's proxied
    /// access away and gives another some isn't refused whole. The proxy
    /// serves neither, and counts as serving that for the next check, so
    /// a retry is held back alike until the bundle is back.
    #[test]
    fn a_missing_ca_holds_back_the_additions_not_the_removals() {
        use parallax_core::testing::{canonical_config, keypair, today};
        use parallax_core::Model;
        let mut before = canonical_config();
        before.services[0].hostnames = vec!["immich.mydomain.com".into()];
        before.server.proxy.upstream_ca = "/nonexistent/ca.pem".into();
        let mut after = before.clone();
        let sister = after.peers.iter().position(|p| p.name == "sister-phone");
        let mut cousin = after.peers.remove(sister.unwrap());
        cousin.name = "cousin-phone".into();
        let wg = cousin.wireguard.as_mut().unwrap();
        wg.public_key = keypair(4).public;
        wg.private_key = Some(keypair(4).private);
        wg.address = Some("10.8.2.2".parse().unwrap());
        after.peers.push(cousin);
        let (before, after) = (
            Model::resolve(&before, today()).unwrap(),
            Model::resolve(&after, today()).unwrap(),
        );
        let applied = generate::proxy::certificate_check(&before);
        let allowed = |routes: &ProxyRoutes, addr: &str| {
            routes.sites.iter().any(|s| s.allows(addr.parse().unwrap()))
        };
        assert!(allowed(&applied, "10.8.2.1"));
        assert!(crate::check_certificates(&after, Some(&applied)).is_err());

        let (new, checked) = (
            generate::proxy::build(&after),
            generate::proxy::certificate_check(&after),
        );
        let (served, counted) = proxy_for(Some(&applied), new.clone(), checked.clone(), true);
        assert!(
            !allowed(&served, "10.8.2.1"),
            "the removed peer kept Immich"
        );
        assert!(!allowed(&served, "10.8.2.2"), "the added peer got Immich");
        assert!(counted.grants_no_more_than(&applied));
        assert!(crate::check_certificates(&after, Some(&counted)).is_err());
        assert_eq!(
            proxy_for(Some(&counted), new.clone(), checked.clone(), true).0,
            served
        );
        // Not held back: the change in full.
        let full = proxy_for(Some(&applied), new.clone(), checked.clone(), false).0;
        assert!(allowed(&full, "10.8.2.2"));
        // Nothing applied yet (a restart): nothing served, but listening
        // where the firewall sends.
        let (none, counted) = proxy_for(None, new.clone(), checked.clone(), true);
        assert!(none.sites.is_empty() && counted.sites.is_empty());
        assert_eq!(none.listens(), new.listens());
        // Moved to another port meanwhile: the old one isn't held open.
        let mut elsewhere = applied.clone();
        elsewhere.listen.set_port(9443);
        let (served, _) = proxy_for(Some(&elsewhere), new.clone(), checked, true);
        assert_eq!(served.listens(), new.listens());
    }

    /// #131: a held-back apply keeps the placeholder of a site no one may
    /// use yet, so going back to the last apply's configuration isn't
    /// held back too.
    #[test]
    fn a_held_back_apply_keeps_placeholders() {
        use parallax_core::testing::{canonical_config, keypair, today};
        use parallax_core::Model;
        let mut before = canonical_config();
        before.services[0].hostnames = vec!["immich.mydomain.com".into()];
        before.server.proxy.upstream_ca = "/nonexistent/ca.pem".into();
        let sister = before.peers.iter().position(|p| p.name == "sister-phone");
        let sister = &mut before.peers[sister.unwrap()];
        sister.enabled = false;
        let mut cousin = sister.clone();
        cousin.name = "cousin-phone".into();
        cousin.enabled = true;
        let wg = cousin.wireguard.as_mut().unwrap();
        wg.public_key = keypair(4).public;
        wg.private_key = Some(keypair(4).private);
        wg.address = Some("10.8.2.2".parse().unwrap());
        let mut after = before.clone();
        after.peers.push(cousin);
        let (before, after) = (
            Model::resolve(&before, today()).unwrap(),
            Model::resolve(&after, today()).unwrap(),
        );
        let applied = generate::proxy::certificate_check(&before);
        assert!(
            applied.sites.iter().all(|s| s.allowed.is_empty()),
            "{applied:?}"
        );
        assert!(!applied.sites.is_empty(), "no placeholder to keep");
        let (_, counted) = proxy_for(
            Some(&applied),
            generate::proxy::build(&after),
            generate::proxy::certificate_check(&after),
            true,
        );
        assert!(crate::check_certificates(&before, Some(&counted)).is_ok());
    }

    /// `immich.mydomain.com` for `allowed`, or no site for none; neither
    /// needs a CA bundle loaded.
    fn routes(allowed: &[&str]) -> ProxyRoutes {
        ProxyRoutes {
            listen: "127.0.0.1:0".parse().unwrap(),
            also_listen: Vec::new(),
            certificates: "/nonexistent/certs".into(),
            upstream_ca: "/nonexistent/ca.pem".into(),
            sites: (!allowed.is_empty())
                .then(|| ProxySite {
                    hostname: "immich.mydomain.com".into(),
                    service: "immich".into(),
                    upstream: "192.168.1.5:443".parse().unwrap(),
                    allowed: allowed.iter().map(|a| a.parse().unwrap()).collect(),
                })
                .into_iter()
                .collect(),
        }
    }

    fn engine_rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
    }

    /// A proxy that has stopped: anything sent to it fails.
    fn stopped() -> parallax_proxy::Reload {
        let proxy = parallax_proxy::Proxy::new(routes(&[])).unwrap();
        let reload = proxy.reloader();
        drop(proxy);
        reload
    }

    /// #71: a change that takes `immich` away has the running proxy drop it
    /// before anything live changes.
    #[test]
    fn the_proxy_takes_the_overlap_before_the_apply_goes_on() {
        let proxy_rt = tokio::runtime::Runtime::new().unwrap();
        // Sites would need a CA bundle; the engine's side is what's tested.
        let proxy = parallax_proxy::Proxy::new(routes(&[])).unwrap();
        let reload = proxy.reloader();
        let listener = proxy_rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        proxy_rt.spawn(proxy.run(listener));
        let mut served = Some(routes(&["10.8.2.1/32"]));
        let mut confirmed = true;
        narrow_proxy(
            &engine_rt(),
            Some(&reload),
            &mut served,
            &mut confirmed,
            &routes(&[]),
            &[],
        )
        .unwrap();
        assert_eq!(served, Some(routes(&[])));
    }

    /// #116: a port change has the proxy listen on both ports while the
    /// apply runs, and only on the new one once it has worked.
    #[test]
    fn a_port_change_moves_the_listener_without_a_restart() {
        let proxy_rt = tokio::runtime::Runtime::new().unwrap();
        let proxy = parallax_proxy::Proxy::new(routes(&[])).unwrap();
        let reload = proxy.reloader();
        let listener = proxy_rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let old = listener.local_addr().unwrap();
        proxy_rt.spawn(proxy.run(listener));
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let std::net::SocketAddr::V4(port) = free.local_addr().unwrap() else {
            unreachable!("bound on IPv4")
        };
        drop(free);
        let mut new = routes(&[]);
        new.listen = port;
        let mut served = Some(routes(&[]));
        let mut confirmed = true;
        narrow_proxy(
            &engine_rt(),
            Some(&reload),
            &mut served,
            &mut confirmed,
            &new,
            &[],
        )
        .unwrap();
        assert_eq!(served.as_ref().unwrap().listens().len(), 2);
        let connects = |addr: std::net::SocketAddr| std::net::TcpStream::connect(addr).is_ok();
        assert!(connects(old) && connects(port.into()));
        widen_proxy(&engine_rt(), &reload, &mut served, new.clone()).unwrap();
        assert_eq!(served, Some(new));
        // Closed once the reload is in and the accept loop has moved on.
        let mut closed = false;
        for _ in 0..100 {
            if !connects(old) {
                closed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(closed, "the old port is still open");
        assert!(connects(port.into()));
    }

    /// #116: a port another program holds stops the apply before the
    /// firewall sends connections there; the proxy refuses everything.
    /// Checked before the routes load: these have a site and no CA bundle.
    #[test]
    fn a_port_held_elsewhere_stops_the_apply() {
        let proxy_rt = tokio::runtime::Runtime::new().unwrap();
        let proxy = parallax_proxy::Proxy::new(routes(&[])).unwrap();
        let reload = proxy.reloader();
        let listener = proxy_rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        proxy_rt.spawn(proxy.run(listener));
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let std::net::SocketAddr::V4(port) = held.local_addr().unwrap() else {
            unreachable!("bound on IPv4")
        };
        let mut new = routes(&["10.8.2.1/32"]);
        new.listen = port;
        let before = routes(&["10.8.2.1/32"]);
        let mut served = Some(before.clone());
        let mut confirmed = true;
        let err = narrow_proxy(
            &engine_rt(),
            Some(&reload),
            &mut served,
            &mut confirmed,
            &new,
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("can't listen where the change moves it"),
            "{err}"
        );
        assert!(err.contains("weren't changed"), "{err}");
        assert_eq!(served, Some(nothing_served(&before)));
        assert!(!confirmed);
    }

    /// Nothing to take away: the proxy isn't asked, so a stopped one
    /// doesn't stop the apply.
    #[test]
    fn an_unchanged_proxy_is_not_asked() {
        let mut served = Some(routes(&["10.8.2.1/32"]));
        let mut confirmed = true;
        let wider = routes(&["10.8.2.1/32", "10.8.3.0/24"]);
        narrow_proxy(
            &engine_rt(),
            Some(&stopped()),
            &mut served,
            &mut confirmed,
            &wider,
            &[],
        )
        .unwrap();
        assert_eq!(served, Some(routes(&["10.8.2.1/32"])));
    }

    /// A proxy that can't take the overlap stops the apply before anything
    /// else changes. The overlap is what it's recorded to serve next: a
    /// proxy that's slow, not stopped, still puts it in (#103).
    #[test]
    fn a_stopped_proxy_stops_the_apply() {
        let mut served = Some(routes(&["10.8.2.1/32"]));
        let mut confirmed = true;
        let err = narrow_proxy(
            &engine_rt(),
            Some(&stopped()),
            &mut served,
            &mut confirmed,
            &routes(&[]),
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("the HTTPS proxy has stopped"), "{err}");
        assert!(err.contains("weren't changed"), "{err}");
        assert_eq!(served, Some(routes(&[])));
        // Unconfirmed: a retry of the same change asks again, rather than
        // taking an overlap it was never told is in force (#103).
        assert!(!confirmed);
        narrow_proxy(
            &engine_rt(),
            Some(&stopped()),
            &mut served,
            &mut confirmed,
            &routes(&[]),
            &[],
        )
        .unwrap_err();
    }

    /// #104: routes that differ only in order aren't a change to narrow.
    #[test]
    fn reordered_routes_are_not_narrowed() {
        let mut served = Some(routes(&["10.8.2.1/32", "10.8.3.0/24"]));
        let mut confirmed = true;
        let reordered = routes(&["10.8.3.0/24", "10.8.2.1/32"]);
        narrow_proxy(
            &engine_rt(),
            Some(&stopped()),
            &mut served,
            &mut confirmed,
            &reordered,
            &[],
        )
        .unwrap();
    }

    /// #103: after a good apply, routes the proxy can't load fail it (the
    /// next tick tries again), and routes it loads don't.
    #[test]
    fn the_full_routes_must_load() {
        let proxy_rt = tokio::runtime::Runtime::new().unwrap();
        let proxy = parallax_proxy::Proxy::new(routes(&[])).unwrap();
        let reload = proxy.reloader();
        let listener = proxy_rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        proxy_rt.spawn(proxy.run(listener));
        // A site needs the CA bundle, and `/nonexistent/ca.pem` isn't there.
        let mut served = Some(routes(&[]));
        let err = widen_proxy(&engine_rt(), &reload, &mut served, routes(&["10.8.2.1/32"]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("couldn't load its new routes"), "{err}");
        assert!(err.contains("ca.pem"), "{err}");
        // #114: recorded as serving nothing, not the routes that didn't load.
        assert_eq!(served, Some(routes(&[])));
        let mut empty = routes(&[]);
        empty.upstream_ca = "/elsewhere/ca.pem".into();
        widen_proxy(&engine_rt(), &reload, &mut served, empty.clone()).unwrap();
        assert_eq!(served, Some(empty));
        let err = widen_proxy(&engine_rt(), &stopped(), &mut served, routes(&[]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("stopped"), "{err}");
    }

    /// #114: narrowed routes the proxy can't load leave it serving nothing,
    /// which is what's recorded; the apply goes on, since nothing is less
    /// than either.
    #[test]
    fn narrowed_routes_that_fail_to_load_are_recorded_as_nothing() {
        let proxy_rt = tokio::runtime::Runtime::new().unwrap();
        let proxy = parallax_proxy::Proxy::new(routes(&[])).unwrap();
        let reload = proxy.reloader();
        let listener = proxy_rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        proxy_rt.spawn(proxy.run(listener));
        // The overlap keeps a site, which needs the missing CA bundle.
        let mut served = Some(routes(&["10.8.2.1/32", "10.8.3.0/24"]));
        let mut confirmed = true;
        narrow_proxy(
            &engine_rt(),
            Some(&reload),
            &mut served,
            &mut confirmed,
            &routes(&["10.8.2.1/32"]),
            &[],
        )
        .unwrap();
        assert_eq!(served, Some(routes(&[])));
        assert!(confirmed);
    }

    /// #115: an address changing hands is narrowed away, though both
    /// routes allow it.
    #[test]
    fn a_moved_address_is_narrowed_away() {
        let proxy_rt = tokio::runtime::Runtime::new().unwrap();
        let proxy = parallax_proxy::Proxy::new(routes(&[])).unwrap();
        let reload = proxy.reloader();
        let listener = proxy_rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        proxy_rt.spawn(proxy.run(listener));
        let mut served = Some(routes(&["10.8.2.1/32"]));
        let mut confirmed = true;
        narrow_proxy(
            &engine_rt(),
            Some(&reload),
            &mut served,
            &mut confirmed,
            &routes(&["10.8.2.1/32"]),
            &["10.8.2.1".parse().unwrap()],
        )
        .unwrap();
        assert_eq!(served, Some(routes(&[])));
    }

    /// The proxy task ended (the daemon aborts it on shutdown): its reloader
    /// went with it, so nothing is confirmed.
    #[test]
    fn a_proxy_task_that_ended_confirms_nothing() {
        let proxy_rt = tokio::runtime::Runtime::new().unwrap();
        let proxy = parallax_proxy::Proxy::new(routes(&[])).unwrap();
        let reload = proxy.reloader();
        let listener = proxy_rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let task = proxy_rt.spawn(proxy.run(listener));
        // Running: it confirms.
        let mut served = Some(routes(&["10.8.2.1/32"]));
        let mut confirmed = true;
        narrow_proxy(
            &engine_rt(),
            Some(&reload),
            &mut served,
            &mut confirmed,
            &routes(&[]),
            &[],
        )
        .unwrap();
        task.abort();
        let _ = proxy_rt.block_on(task);
        let mut served = Some(routes(&["10.8.2.1/32"]));
        let mut confirmed = true;
        narrow_proxy(
            &engine_rt(),
            Some(&reload),
            &mut served,
            &mut confirmed,
            &routes(&[]),
            &[],
        )
        .unwrap_err();
    }

    /// Routes where `personal` (10.8.1.1) has the whole zone and public
    /// names, and `family` (10.8.2.1) only immich, `members` of each.
    fn dns_routes(personal: &[&str], family: &[&str]) -> DnsRoutes {
        let tier =
            |name: &str, members: &[&str], whole: bool| parallax_core::generate::dns::DnsTier {
                tier: name.into(),
                members: members.iter().map(|m| m.parse().unwrap()).collect(),
                zones: if whole {
                    vec!["mydomain.com".into()]
                } else {
                    Vec::new()
                },
                names: if whole {
                    Vec::new()
                } else {
                    vec!["immich.mydomain.com".into()]
                },
                public: whole,
            };
        DnsRoutes {
            listen: "127.0.0.1:0".parse().unwrap(),
            public_resolver: "127.0.0.1".parse().unwrap(),
            unmapped: Vec::new(),
            zones: vec![parallax_core::generate::dns::DnsZone {
                name: "mydomain.com".into(),
                network: "home".into(),
                upstream: vec!["127.0.0.1".parse().unwrap()],
            }],
            mappings: Vec::new(),
            tiers: vec![
                tier("personal", personal, true),
                tier("family", family, false),
            ],
        }
    }

    /// A DNS server running on `rt`, answering by `routes`.
    fn running_dns(
        rt: &tokio::runtime::Runtime,
        routes: DnsRoutes,
    ) -> (parallax_dns::Reload, tokio::task::JoinHandle<()>) {
        let dns = parallax_dns::Dns::new(routes, 53).unwrap();
        let reload = dns.reloader();
        let (udp, tcp) = rt.block_on(async {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let tcp = TcpListener::bind(udp.local_addr().unwrap()).await.unwrap();
            (udp, tcp)
        });
        let task = rt.spawn(async move {
            let _ = dns.run(udp, tcp).await;
        });
        (reload, task)
    }

    /// #37: 10.8.1.1 moves from `personal` to `family`. Before anything
    /// live changes, the DNS server answers it only what both give it.
    #[test]
    fn the_dns_server_takes_the_overlap_before_the_apply_goes_on() {
        let dns_rt = tokio::runtime::Runtime::new().unwrap();
        let before = dns_routes(&["10.8.1.1/32"], &["10.8.2.1/32"]);
        let (reload, _task) = running_dns(&dns_rt, before.clone());
        let after = dns_routes(&[], &["10.8.1.1/32", "10.8.2.1/32"]);
        let mut served = Some(before);
        let mut confirmed = true;
        narrow_dns(
            &engine_rt(),
            Some(&reload),
            &mut served,
            &mut confirmed,
            &after,
        )
        .unwrap();
        assert!(confirmed);
        let both = served.unwrap();
        let client = "10.8.1.1".parse().unwrap();
        assert!(matches!(
            both.route(client, "immich.mydomain.com"),
            parallax_core::generate::dns::Route::Home {
                whole_zone: false,
                ..
            }
        ));
        assert_eq!(
            both.route(client, "nas.mydomain.com"),
            parallax_core::generate::dns::Route::Refused
        );
        assert_eq!(
            both.route(client, "example.org"),
            parallax_core::generate::dns::Route::Refused
        );
    }

    /// Nothing changes for anyone: a stopped DNS server isn't asked.
    #[test]
    fn unchanged_dns_routes_are_not_handed_over() {
        let dns_rt = tokio::runtime::Runtime::new().unwrap();
        let before = dns_routes(&["10.8.1.1/32"], &["10.8.2.1/32"]);
        let (reload, task) = running_dns(&dns_rt, before.clone());
        task.abort();
        let _ = dns_rt.block_on(task);
        let mut served = Some(before.clone());
        let mut confirmed = true;
        narrow_dns(
            &engine_rt(),
            Some(&reload),
            &mut served,
            &mut confirmed,
            &before,
        )
        .unwrap();
        assert_eq!(served, Some(before));
    }

    /// A DNS server that stopped (its task ended) confirms nothing: the
    /// apply stops before anything changes. The overlap is what it's
    /// recorded to answer by next: a server that's slow, not stopped, still
    /// puts it in.
    #[test]
    fn a_stopped_dns_server_stops_the_apply() {
        let dns_rt = tokio::runtime::Runtime::new().unwrap();
        let before = dns_routes(&["10.8.1.1/32"], &["10.8.2.1/32"]);
        let (reload, task) = running_dns(&dns_rt, before.clone());
        task.abort();
        let _ = dns_rt.block_on(task);
        let after = dns_routes(&[], &["10.8.1.1/32", "10.8.2.1/32"]);
        let mut served = Some(before.clone());
        let mut confirmed = true;
        let err = narrow_dns(
            &engine_rt(),
            Some(&reload),
            &mut served,
            &mut confirmed,
            &after,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("the DNS server has stopped"), "{err}");
        assert!(err.contains("weren't changed"), "{err}");
        let both = parallax_dns::overlap(&before, &after);
        assert_eq!(served.as_ref(), Some(&both));
        // Unconfirmed: a retry of the same change asks again, rather than
        // taking an overlap it was never told is in force.
        assert!(!confirmed);
        narrow_dns(
            &engine_rt(),
            Some(&reload),
            &mut served,
            &mut confirmed,
            &after,
        )
        .unwrap_err();
    }

    /// #108: after a good apply, routes the DNS server can't load fail it
    /// (the next tick tries again), and routes it loads don't.
    #[test]
    fn the_full_dns_routes_must_load() {
        let dns_rt = tokio::runtime::Runtime::new().unwrap();
        let before = dns_routes(&["10.8.1.1/32"], &["10.8.2.1/32"]);
        let (reload, task) = running_dns(&dns_rt, before.clone());
        let mut broken = before.clone();
        // Prefixes of different lengths: no mapping can be made of them.
        broken
            .mappings
            .push(parallax_core::generate::dns::DnsMapping {
                real: "192.168.1.0/24".parse().unwrap(),
                virt: "198.18.0.0/16".parse().unwrap(),
            });
        let err = widen_dns(&engine_rt(), &reload, &broken)
            .unwrap_err()
            .to_string();
        assert!(err.contains("couldn't load its new routes"), "{err}");
        assert!(err.contains("prefix lengths"), "{err}");
        widen_dns(&engine_rt(), &reload, &before).unwrap();
        task.abort();
        let _ = dns_rt.block_on(task);
        let err = widen_dns(&engine_rt(), &reload, &before)
            .unwrap_err()
            .to_string();
        assert!(err.contains("stopped"), "{err}");
    }

    fn running_gui(
        rt: &tokio::runtime::Runtime,
        dir: &TempDir,
    ) -> (
        GuiControl,
        watch::Sender<Option<View>>,
        watch::Sender<bool>,
        JoinHandle<()>,
    ) {
        let db_path = dir.path().join("parallax.db");
        let auth = rt.block_on(async {
            let mut store = Store::create(&db_path).await.unwrap();
            let cfg = parallax_core::testing::canonical_config();
            store.save(&cfg).await.unwrap();
            store.gui_auth()
        });
        let (msg_tx, _msg_rx) = mpsc::unbounded_channel();
        let (publish, views) = watch::channel(None);
        let (stop_tx, stop_rx) = watch::channel(false);
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let setup_token = Arc::new(parallax_gui::SetupToken::new(None));
        let logs = collector::Slot::default();
        let task = rt.spawn(supervise_gui(
            msg_tx,
            views,
            auth,
            logs,
            setup_token,
            cmd_rx,
            stop_rx,
        ));
        (GuiControl(cmd_tx), publish, stop_tx, task)
    }

    fn free_loopback_v4() -> SocketAddrV4 {
        let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        match sock.local_addr().unwrap() {
            std::net::SocketAddr::V4(v4) => v4,
            std::net::SocketAddr::V6(_) => unreachable!("bound on IPv4"),
        }
    }

    fn wait_connect(addr: SocketAddrV4) -> std::net::TcpStream {
        for _ in 0..100 {
            if let Ok(s) = std::net::TcpStream::connect(addr) {
                return s;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("GUI did not start listening on {addr} in time");
    }

    /// #161: before an apply changes the firewall for a disabled or moved GUI,
    /// `narrow_gui` waits for the old listener and every active HTTP/1
    /// keep-alive connection to close.
    #[test]
    fn gui_stops_and_closes_keep_alive_before_apply_changes_firewall() {
        use std::io::{Read as _, Write as _};

        let dir = TempDir::new_in(&std::env::temp_dir(), "parallax-daemon-gui").unwrap();
        let gui_rt = tokio::runtime::Runtime::new().unwrap();
        let (ctl, _publish, stop_tx, task) = running_gui(&gui_rt, &dir);
        let addr1 = free_loopback_v4();
        let mut served = None;
        let mut confirmed = true;

        widen_gui(&ctl, &mut served, Some(addr1));
        assert_eq!(served, Some(addr1));

        let mut ka = wait_connect(addr1);
        ka.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let req = b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n";
        ka.write_all(req).unwrap();
        let mut first = Vec::new();
        let mut buf = [0u8; 512];
        while !first.ends_with(b"\r\n\r\nok") {
            let n = ka.read(&mut buf).unwrap();
            assert!(n > 0, "EOF before full first response");
            first.extend_from_slice(&buf[..n]);
        }
        assert!(
            String::from_utf8_lossy(&first).starts_with("HTTP/1.1 200 OK"),
            "first keep-alive request failed"
        );

        // Disable GUI: `narrow_gui` must not return until the socket and
        // keep-alive connection are already closed.
        narrow_gui(&engine_rt(), Some(&ctl), &mut served, &mut confirmed, None).unwrap();
        assert_eq!(served, None);
        assert!(confirmed);
        assert!(
            std::net::TcpStream::connect(addr1).is_err(),
            "old GUI listener still accepted connections after narrow_gui"
        );
        if ka.write_all(req).is_ok() {
            let mut reply = [0u8; 256];
            match ka.read(&mut reply) {
                Ok(0) => {}
                Ok(m) => panic!(
                    "keep-alive connection still answered after narrow_gui: {}",
                    String::from_utf8_lossy(&reply[..m])
                ),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    panic!("keep-alive connection stayed open past narrow_gui: {e}");
                }
                Err(_) => {}
            }
        }

        // Rebind to a second port, then move back: `narrow_gui` closes the
        // retired port immediately too.
        let addr2 = free_loopback_v4();
        widen_gui(&ctl, &mut served, Some(addr2));
        let _conn2 = wait_connect(addr2);
        narrow_gui(
            &engine_rt(),
            Some(&ctl),
            &mut served,
            &mut confirmed,
            Some(addr1),
        )
        .unwrap();
        assert_eq!(served, None);
        assert!(confirmed);
        assert!(
            std::net::TcpStream::connect(addr2).is_err(),
            "rebound GUI listener still accepted connections after narrow_gui"
        );

        let _ = stop_tx.send(true);
        let _ = gui_rt.block_on(task);
    }

    /// #161: an unchanged GUI (or enabling from disabled) is not stopped by
    /// `narrow_gui`.
    #[test]
    fn unchanged_gui_is_not_stopped_by_narrow_gui() {
        let (tx, rx) = mpsc::unbounded_channel();
        drop(rx);
        let stopped_ctl = GuiControl(tx);
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 20568);

        let mut served = Some(addr);
        let mut confirmed = true;
        narrow_gui(
            &engine_rt(),
            Some(&stopped_ctl),
            &mut served,
            &mut confirmed,
            Some(addr),
        )
        .unwrap();
        assert_eq!(served, Some(addr));
        assert!(confirmed);

        // Disabled -> enabled: nothing running to stop before apply.
        let mut served = None;
        let mut confirmed = true;
        narrow_gui(
            &engine_rt(),
            Some(&stopped_ctl),
            &mut served,
            &mut confirmed,
            Some(addr),
        )
        .unwrap();
        assert_eq!(served, None);
        assert!(confirmed);
    }

    /// #161: if the GUI supervisor has stopped while an old listener was
    /// running, `narrow_gui` refuses to let the apply touch the firewall and
    /// keeps `confirmed = false` so retries wait again.
    #[test]
    fn stopped_gui_supervisor_stops_apply_before_firewall_changes() {
        let (tx, rx) = mpsc::unbounded_channel();
        drop(rx);
        let stopped_ctl = GuiControl(tx);
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 20568);

        let mut served = Some(addr);
        let mut confirmed = true;
        let err = narrow_gui(
            &engine_rt(),
            Some(&stopped_ctl),
            &mut served,
            &mut confirmed,
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("the web GUI supervisor has stopped"), "{err}");
        assert!(err.contains("weren't changed"), "{err}");
        assert_eq!(served, None);
        assert!(!confirmed);

        // Unconfirmed: retrying with `served == None` still asks and fails.
        narrow_gui(
            &engine_rt(),
            Some(&stopped_ctl),
            &mut served,
            &mut confirmed,
            None,
        )
        .unwrap_err();
    }

    /// #161: if the GUI is stuck in its bind-retry backoff on an occupied
    /// port, `narrow_gui` cancels it immediately rather than waiting 5 s.
    #[test]
    fn bind_retry_stops_immediately_on_narrow_gui() {
        let dir = TempDir::new_in(&std::env::temp_dir(), "parallax-daemon-gui-retry").unwrap();
        let gui_rt = tokio::runtime::Runtime::new().unwrap();
        let (ctl, _publish, stop_tx, task) = running_gui(&gui_rt, &dir);

        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let std::net::SocketAddr::V4(addr) = held.local_addr().unwrap() else {
            unreachable!("bound on IPv4")
        };
        let mut served = None;
        let mut confirmed = true;
        widen_gui(&ctl, &mut served, Some(addr));
        std::thread::sleep(Duration::from_millis(80));

        let start = std::time::Instant::now();
        narrow_gui(&engine_rt(), Some(&ctl), &mut served, &mut confirmed, None).unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "narrow_gui waited for bind-retry sleep ({:?})",
            start.elapsed()
        );
        assert_eq!(served, None);
        assert!(confirmed);

        drop(held);
        let _ = stop_tx.send(true);
        let _ = gui_rt.block_on(task);
    }

    /// #161: after `narrow_gui` pauses the GUI for a firewall change that
    /// fails, reverting the saved view back to the old GUI address does not
    /// rebind it until `widen_gui` confirms a successful apply.
    #[test]
    fn failed_apply_does_not_restart_gui_until_widen_gui() {
        let dir = TempDir::new_in(&std::env::temp_dir(), "parallax-daemon-gui-fail").unwrap();
        let gui_rt = tokio::runtime::Runtime::new().unwrap();
        let (ctl, publish, stop_tx, task) = running_gui(&gui_rt, &dir);
        let addr = free_loopback_v4();
        let mut served = None;
        let mut confirmed = true;

        widen_gui(&ctl, &mut served, Some(addr));
        drop(wait_connect(addr));

        narrow_gui(&engine_rt(), Some(&ctl), &mut served, &mut confirmed, None).unwrap();
        assert!(std::net::TcpStream::connect(addr).is_err());

        // Publish a view whose `config` and `applied` both name `addr`
        // (simulating a reverted save after a failed apply): the supervisor
        // must stay stopped because only `widen_gui` starts it again.
        let mut cfg = parallax_core::testing::canonical_config();
        cfg.server.gui.enabled = true;
        cfg.server.gui.listen = *addr.ip();
        cfg.server.gui.port = addr.port();
        let cfg = Arc::new(cfg);
        publish.send_replace(Some(View {
            config: Arc::clone(&cfg),
            revision: 2,
            apply_error: Some("simulated apply failure".into()),
            applied: Some(cfg),
            public_ip: None,
            public_ip_set: 0,
            names: Resolved::new(),
            names_set: 0,
            tailnet: None,
            applied_tailnet: None,
            host_tailnet: HostTailnet::default(),
            headscale: None,
        }));
        std::thread::sleep(Duration::from_millis(80));
        assert!(
            std::net::TcpStream::connect(addr).is_err(),
            "GUI restarted before widen_gui after a failed apply"
        );

        widen_gui(&ctl, &mut served, Some(addr));
        drop(wait_connect(addr));

        let _ = stop_tx.send(true);
        let _ = gui_rt.block_on(task);
    }

    /// #161 review: a `Stop` followed immediately by `Start` for the same
    /// address in the command queue must still leave the GUI listening there.
    #[test]
    fn stop_followed_by_same_address_start_rebinds() {
        let dir = TempDir::new_in(&std::env::temp_dir(), "parallax-daemon-gui-restart").unwrap();
        let gui_rt = tokio::runtime::Runtime::new().unwrap();
        let (ctl, _publish, stop_tx, task) = running_gui(&gui_rt, &dir);
        let addr = free_loopback_v4();

        // Queue Start -> Stop -> Start(same addr) back to back so they can be
        // observed in one drain pass.
        assert!(ctl.start(addr));
        let stopped = ctl.stop();
        assert!(ctl.start(addr));
        engine_rt()
            .block_on(async { tokio::time::timeout(Duration::from_secs(2), stopped).await })
            .expect("stop ack timed out")
            .unwrap();
        drop(wait_connect(addr));

        let _ = stop_tx.send(true);
        let _ = gui_rt.block_on(task);
    }
}
