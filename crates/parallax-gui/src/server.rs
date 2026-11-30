//! Axum 0.8 + Dioxus 0.7 SSR server hosted inside `parallax daemon` (ADR 0019).

use std::future::Future;
use std::io::Write as _;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, COOKIE, HOST, ORIGIN, SET_COOKIE};
use axum::http::{Extensions, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use dioxus::prelude::*;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use parallax_core::date::Date;
use parallax_core::gui::{self, AccessMode, EdgeKind, TargetKind};
use parallax_core::headscale::Tailnet;
use parallax_core::logging::{self, Record};
use parallax_core::model::{FirewallBackend, TransportKind};
use parallax_core::names::Resolved;
use parallax_core::secret::Secret;
use parallax_core::{Config, Model};
use parallax_store::gui_auth::{
    hash_password, verify_password, GuiAuthStore, ADMIN_USER, SESSION_TTL_SECS,
};
use rand::Rng;
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tower_service::Service as _;

use crate::types::{
    ActivityRow, AuthStatus, DashboardSnapshot, ErrorReply, GatewayOverview, GrantRow,
    HeadscaleNodeRow, ListenerRow, LogsResponse, NetworkRow, PasswordRequest, PeerRow, ReachRow,
    ServiceRow, TopoEdge, TopoGrant, TopoPeer, TopoTarget, TopologyDto,
};
use crate::ui::SsrApp;

const SESSION_COOKIE: &str = "parallax_session";
const MAX_LOG_LIMIT: usize = 500;
const MAX_ARGON2_CONCURRENT: usize = 2;
const MAX_CONNECTIONS: usize = 64;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const ARGON2_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const LOGIN_FREE_ATTEMPTS: u32 = 5;
const LOGIN_BASE_BACKOFF_SECS: u64 = 5;
const LOGIN_MAX_BACKOFF_SECS: u64 = 60;

include!(concat!(env!("OUT_DIR"), "/assets_manifest.rs"));

const ASSET_BOOT_JS: &str =
    "import init from '/assets/parallax_gui_web.js';\ninit({ module_or_path: '/assets/parallax_gui_web_bg.wasm' });\n";

/// True when the binary was compiled with the full Tailwind CSS + WASM bundle.
pub const HAS_BUNDLED_ASSETS: bool = cfg!(parallax_gui_bundle);

/// Peer TCP socket address attached to each request by [`serve`].
#[derive(Debug, Clone, Copy)]
struct PeerAddr(SocketAddr);

/// One-time setup token guarding `POST /api/auth/setup` until an admin exists.
///
/// Written `0600` to `token_path` (when configured) so only the daemon owner
/// or root can read it, and deleted once an admin account is created via the
/// web UI or `parallax gui password`.
pub struct SetupToken {
    token_path: Option<PathBuf>,
    current: Mutex<Option<Secret>>,
}

impl std::fmt::Debug for SetupToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetupToken")
            .field("token_path", &self.token_path)
            .finish_non_exhaustive()
    }
}

impl SetupToken {
    /// Create a setup token holder, optionally persisting the active token to
    /// `token_path` (mode `0600`).
    pub fn new(token_path: Option<PathBuf>) -> Self {
        Self {
            token_path,
            current: Mutex::new(None),
        }
    }

    /// Ensure an active one-time token exists and is written `0600` to disk.
    /// Returns `true` if a fresh token was just generated.
    pub fn ensure(&self) -> Result<bool, String> {
        let mut guard = self
            .current
            .lock()
            .map_err(|_| "setup token lock poisoned".to_string())?;
        if guard.is_some() {
            return Ok(false);
        }
        let mut raw = [0u8; 16];
        rand::rng().fill_bytes(&mut raw);
        let token = hex_encode(&raw);
        if let Some(path) = &self.token_path {
            write_private_file(path, &format!("{token}\n"))
                .map_err(|e| format!("writing setup token {}: {e}", path.display()))?;
        }
        *guard = Some(Secret::new(token));
        Ok(true)
    }

    /// Constant-time check against the currently active setup token.
    pub fn verify(&self, candidate: &str) -> bool {
        let Ok(guard) = self.current.lock() else {
            return false;
        };
        let Some(expected) = guard.as_ref() else {
            return false;
        };
        constant_time_eq(expected.expose().as_bytes(), candidate.trim().as_bytes())
    }

    /// Clear the in-memory token and remove the on-disk token file if present.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.current.lock() {
            *guard = None;
        }
        if let Some(path) = &self.token_path {
            let _ = std::fs::remove_file(path);
        }
    }

    /// Display path for the operator hint (never returns the token itself).
    pub fn hint(&self) -> Option<String> {
        self.token_path.as_ref().map(|p| p.display().to_string())
    }

    #[cfg(test)]
    fn expose_for_test(&self) -> Option<String> {
        self.current
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.expose().to_string()))
    }
}

#[derive(Debug, Default)]
struct LoginThrottle {
    failures: u32,
    locked_until: Option<Instant>,
}

impl LoginThrottle {
    fn check(&self, now: Instant) -> Option<u64> {
        let until = self.locked_until?;
        if until > now {
            Some(until.duration_since(now).as_secs().max(1))
        } else {
            None
        }
    }

    fn record_failure(&mut self, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        if self.failures >= LOGIN_FREE_ATTEMPTS {
            let shift = (self.failures - LOGIN_FREE_ATTEMPTS).min(4);
            let secs = (LOGIN_BASE_BACKOFF_SECS << shift).min(LOGIN_MAX_BACKOFF_SECS);
            self.locked_until = Some(now + Duration::from_secs(secs));
        }
    }

    fn reset(&mut self) {
        self.failures = 0;
        self.locked_until = None;
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = (a.len() ^ b.len()) as u64;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= u64::from(x ^ y);
    }
    diff == 0
}

fn write_private_file(path: &std::path::Path, contents: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, contents)?;
    }
    Ok(())
}

/// Daemon snapshot handed to the GUI on read (zero-copy Arcs from memory).
#[derive(Debug, Clone)]
pub struct SnapshotView {
    pub config: Arc<Config>,
    pub revision: u64,
    pub apply_error: Option<String>,
    pub public_ip: Option<Ipv4Addr>,
    pub names: Resolved,
    pub tailnet: Option<Arc<Tailnet>>,
    pub today: Date,
}

/// Boxed future returned by [`GuiBackend::logs`].
pub type LogsFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<(i64, Record)>, String>> + Send + 'a>>;

/// Bridge between the Axum GUI server and the host daemon (or an in-memory test fake).
pub trait GuiBackend: Send + Sync + std::fmt::Debug {
    fn snapshot(&self) -> Option<SnapshotView>;
    fn logs(&self, peer: Option<String>, limit: usize) -> LogsFuture<'_>;
}

/// Shared state for every Axum route handler.
#[derive(Clone)]
pub struct GuiState {
    pub auth: GuiAuthStore,
    pub backend: Arc<dyn GuiBackend>,
    pub listen_label: String,
    pub listen_is_loopback: bool,
    pub setup_token: Arc<SetupToken>,
    argon2_slots: Arc<Semaphore>,
    login_throttle: Arc<Mutex<LoginThrottle>>,
}

impl GuiState {
    /// Build a new [`GuiState`] with bounded Argon2 concurrency and login backoff.
    pub fn new(
        auth: GuiAuthStore,
        backend: Arc<dyn GuiBackend>,
        listen_label: String,
        listen_is_loopback: bool,
        setup_token: Arc<SetupToken>,
    ) -> Self {
        Self {
            auth,
            backend,
            listen_label,
            listen_is_loopback,
            setup_token,
            argon2_slots: Arc::new(Semaphore::new(MAX_ARGON2_CONCURRENT)),
            login_throttle: Arc::new(Mutex::new(LoginThrottle::default())),
        }
    }
}

impl std::fmt::Debug for GuiState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuiState")
            .field("listen_label", &self.listen_label)
            .field("listen_is_loopback", &self.listen_is_loopback)
            .finish_non_exhaustive()
    }
}

/// Build the Axum router for the GUI (also used directly in unit tests).
pub fn router(state: GuiState) -> Router {
    Router::new()
        .route("/", get(index_page))
        .route("/overview", get(index_page))
        .route("/topology", get(index_page))
        .route("/peers", get(index_page))
        .route("/grants", get(index_page))
        .route("/networks", get(index_page))
        .route("/logs", get(index_page))
        .route("/healthz", get(healthz))
        .route("/assets/boot.js", get(asset_boot_js))
        .route("/assets/{*path}", get(asset_embedded))
        .route("/api/auth/status", get(api_auth_status))
        .route("/api/auth/setup", post(api_auth_setup))
        .route("/api/auth/login", post(api_auth_login))
        .route("/api/auth/logout", post(api_auth_logout))
        .route("/api/snapshot", get(api_snapshot))
        .route("/api/logs", get(api_logs))
        .with_state(state)
}

/// Serve the GUI on `listener` until `shutdown` resolves, with a bounded
/// concurrent connection cap and HTTP/1 header read timeout.
///
/// When `shutdown` resolves, stops accepting immediately, drops `listener`,
/// signals every active HTTP/1 connection to shut down gracefully, and aborts
/// any connection still open after [`SHUTDOWN_DRAIN_TIMEOUT`] before returning.
pub async fn serve(
    listener: TcpListener,
    state: GuiState,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    serve_with_drain_timeout(listener, state, shutdown, SHUTDOWN_DRAIN_TIMEOUT).await
}

async fn serve_with_drain_timeout(
    listener: TcpListener,
    state: GuiState,
    shutdown: impl Future<Output = ()> + Send + 'static,
    drain_timeout: Duration,
) -> std::io::Result<()> {
    let app = router(state);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let (conn_stop_tx, _) = tokio::sync::watch::channel(false);
    let mut conns = tokio::task::JoinSet::new();
    tokio::pin!(shutdown);

    loop {
        let accepted = tokio::select! {
            biased;
            _ = &mut shutdown => break,
            Some(_) = conns.join_next(), if !conns.is_empty() => continue,
            res = listener.accept() => res,
        };
        let (stream, peer_addr) = match accepted {
            Ok(pair) => pair,
            Err(_) => {
                tokio::select! {
                    biased;
                    _ = &mut shutdown => break,
                    _ = tokio::time::sleep(Duration::from_millis(50)) => continue,
                }
            }
        };
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let app = app.clone();
        let mut conn_stop = conn_stop_tx.subscribe();
        conns.spawn(async move {
            let _permit = permit;
            if *conn_stop.borrow() {
                return;
            }
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                let mut app = app.clone();
                async move {
                    let (mut parts, body) = req.into_parts();
                    parts.extensions.insert(PeerAddr(peer_addr));
                    let axum_req =
                        axum::http::Request::from_parts(parts, axum::body::Body::new(body));
                    app.call(axum_req).await
                }
            });
            let conn = http1::Builder::new()
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .timer(TokioTimer::new())
                .serve_connection(io, svc);
            tokio::pin!(conn);
            let shutdown_requested = tokio::select! {
                biased;
                _ = async {
                    let _ = conn_stop.wait_for(|&stopped| stopped).await;
                } => true,
                _ = conn.as_mut() => false,
            };
            if shutdown_requested {
                conn.as_mut().graceful_shutdown();
                let _ = conn.await;
            }
        });
    }

    // Stop accepting immediately and release the bound socket before draining.
    drop(listener);
    let _ = conn_stop_tx.send(true);

    if !conns.is_empty() {
        let drained = tokio::time::timeout(drain_timeout, async {
            while conns.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        }
    }
    Ok(())
}

/// Bind a TCP listener for `addr` (`server.gui.listen:port`).
pub async fn bind(addr: SocketAddrV4) -> std::io::Result<TcpListener> {
    TcpListener::bind(addr).await
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn security_headers(headers: &mut HeaderMap, cache_control: &'static str) {
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        ),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static(cache_control));
}

fn with_security(mut resp: Response, cache_control: &'static str) -> Response {
    security_headers(resp.headers_mut(), cache_control);
    resp
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    with_security(
        (
            status,
            Json(ErrorReply {
                error: message.into(),
            }),
        )
            .into_response(),
        "no-store",
    )
}

fn extract_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    for raw in headers.get_all(COOKIE) {
        let Ok(s) = raw.to_str() else { continue };
        for part in s.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == name {
                    return Some(v.trim());
                }
            }
        }
    }
    None
}

fn is_loopback_peer(state: &GuiState, ext: &Extensions) -> bool {
    match ext.get::<PeerAddr>() {
        Some(PeerAddr(addr)) => addr.ip().is_loopback(),
        None => state.listen_is_loopback,
    }
}

/// Verify browser same-origin headers on state-changing POST routes to block
/// cross-site CSRF and DNS-rebinding form submissions.
fn check_same_origin(
    state: &GuiState,
    headers: &HeaderMap,
    ext: &Extensions,
) -> Result<(), &'static str> {
    let sfs = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    if let Some(val) = sfs {
        if !val.eq_ignore_ascii_case("same-origin") && !val.eq_ignore_ascii_case("none") {
            return Err("Cross-site request rejected.");
        }
    }
    if let Some(origin) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) {
        let origin = origin.trim();
        // Embedded webviews and strict privacy settings can send `Origin: null`
        // on same-origin fetches. Accept that only when accompanied by our
        // non-CORS-safelisted UI header (unforgeable by cross-site forms and
        // blocked by CORS preflight from any cross-origin script) or an
        // explicit `Sec-Fetch-Site: same-origin` / `none`.
        if origin.is_empty() || origin.eq_ignore_ascii_case("null") {
            let has_ui_header = headers
                .get("x-parallax-ui")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.trim() == "1");
            let same_site = sfs.is_some_and(|v| {
                v.eq_ignore_ascii_case("same-origin") || v.eq_ignore_ascii_case("none")
            });
            if has_ui_header || same_site {
                return Ok(());
            }
            return Err("Origin header is not permitted.");
        }
        let Some((_, rest)) = origin.split_once("://") else {
            return Err("Origin header is not permitted.");
        };
        let origin_auth = rest.split('/').next().unwrap_or("");
        let host = headers
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        let fwd_host = is_loopback_peer(state, ext)
            .then(|| {
                headers
                    .get("x-forwarded-host")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.split(',').next())
                    .map(str::trim)
            })
            .flatten()
            .unwrap_or("");
        let matches_host = !host.is_empty() && origin_auth.eq_ignore_ascii_case(host);
        let matches_fwd = !fwd_host.is_empty() && origin_auth.eq_ignore_ascii_case(fwd_host);
        if !matches_host && !matches_fwd {
            return Err("Cross-origin request rejected.");
        }
    }
    Ok(())
}

/// Trust `X-Forwarded-Proto: https` only when the connection came from a local
/// loopback reverse proxy (or when bound exclusively to loopback).
fn is_https_request(state: &GuiState, headers: &HeaderMap, ext: &Extensions) -> bool {
    if !is_loopback_peer(state, ext) {
        return false;
    }
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',')
                .next()
                .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"))
        })
}

fn session_cookie_header(token: &str, max_age: i64, secure: bool) -> Option<HeaderValue> {
    let secure_attr = if secure { "; Secure" } else { "" };
    let val = format!(
        "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}{secure_attr}"
    );
    HeaderValue::from_str(&val).ok()
}

async fn resolve_auth(state: &GuiState, headers: &HeaderMap) -> Result<AuthStatus, String> {
    let has_admin = state
        .auth
        .has_admin()
        .await
        .map_err(|e| format!("checking admin account: {e}"))?;
    let (username, setup_token_hint) = if has_admin {
        state.setup_token.clear();
        let u = match extract_cookie(headers, SESSION_COOKIE) {
            Some(tok) => state
                .auth
                .validate_session(tok, now_unix_secs())
                .await
                .map_err(|e| format!("checking session: {e}"))?,
            None => None,
        };
        (u, None)
    } else {
        let _ = state.setup_token.ensure();
        (None, state.setup_token.hint())
    };
    Ok(AuthStatus {
        needs_setup: !has_admin,
        authenticated: username.is_some(),
        username,
        listen_label: state.listen_label.clone(),
        setup_token_hint,
    })
}

async fn healthz() -> Response {
    with_security((StatusCode::OK, "ok").into_response(), "no-store")
}

async fn asset_boot_js() -> Response {
    let mut resp = (
        StatusCode::OK,
        [(CONTENT_TYPE, "text/javascript; charset=utf-8")],
        ASSET_BOOT_JS,
    )
        .into_response();
    security_headers(resp.headers_mut(), "no-cache");
    resp
}

async fn asset_embedded(AxumPath(path): AxumPath<String>) -> Response {
    let clean = path.trim_start_matches('/');
    if let Ok(idx) = EMBEDDED_ASSETS.binary_search_by_key(&clean, |&(p, _, _)| p) {
        let (_, mime, bytes) = EMBEDDED_ASSETS[idx];
        let mut resp = (StatusCode::OK, [(CONTENT_TYPE, mime)], bytes).into_response();
        security_headers(resp.headers_mut(), "no-cache");
        return resp;
    }
    with_security(
        (StatusCode::NOT_FOUND, "not found").into_response(),
        "no-store",
    )
}

async fn index_page(State(state): State<GuiState>, headers: HeaderMap) -> Response {
    let auth = match resolve_auth(&state, &headers).await {
        Ok(st) => st,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let snapshot = if auth.authenticated {
        state
            .backend
            .snapshot()
            .and_then(|v| build_snapshot(&v).ok())
    } else {
        None
    };
    let rendered = dioxus_ssr::render_element(rsx! {
        SsrApp { auth, snapshot }
    });
    let boot_tag = if HAS_BUNDLED_ASSETS {
        r#"<script type="module" src="/assets/boot.js"></script>"#
    } else {
        ""
    };
    let html = format!(
        "<!DOCTYPE html>\
         <html lang=\"en\">\
         <head>\
           <meta charset=\"utf-8\">\
           <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
           <title>Parallax</title>\
           <link rel=\"stylesheet\" href=\"/assets/app.css\">\
         </head>\
         <body>\
           <div id=\"main\">{rendered}</div>\
           {boot_tag}\
         </body>\
         </html>"
    );
    with_security(Html(html).into_response(), "no-store")
}

async fn api_auth_status(State(state): State<GuiState>, headers: HeaderMap) -> Response {
    match resolve_auth(&state, &headers).await {
        Ok(st) => with_security(Json(st).into_response(), "no-store"),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn api_auth_setup(
    State(state): State<GuiState>,
    headers: HeaderMap,
    ext: Extensions,
    Json(body): Json<PasswordRequest>,
) -> Response {
    if let Err(msg) = check_same_origin(&state, &headers, &ext) {
        return json_error(StatusCode::FORBIDDEN, msg);
    }
    // Fail fast before doing Argon2 work if an admin already exists.
    match state.auth.has_admin().await {
        Ok(true) => {
            state.setup_token.clear();
            return json_error(
                StatusCode::CONFLICT,
                "An admin password is already configured; sign in instead.",
            );
        }
        Ok(false) => {
            if let Err(e) = state.setup_token.ensure() {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, e);
            }
        }
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }

    let provided_token = body.setup_token.as_deref().unwrap_or("");
    if !state.setup_token.verify(provided_token) {
        return json_error(
            StatusCode::FORBIDDEN,
            "Invalid or missing setup token. Read the token from the gateway host or run `parallax gui password`.",
        );
    }

    let Ok(Ok(_permit)) = tokio::time::timeout(
        ARGON2_WAIT_TIMEOUT,
        Arc::clone(&state.argon2_slots).acquire_owned(),
    )
    .await
    else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Authentication service is busy; try again shortly.",
        );
    };

    let pw = Secret::new(body.password);
    let hash_res = tokio::task::spawn_blocking(move || hash_password(&pw)).await;
    let password_hash = match hash_res {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => return json_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("hashing task failed: {e}"),
            )
        }
    };
    let now = now_unix_secs();
    let created = match state.auth.setup_admin_if_empty(&password_hash, now).await {
        Ok(c) => c,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let Some((uid, gen)) = created else {
        state.setup_token.clear();
        return json_error(
            StatusCode::CONFLICT,
            "An admin password is already configured; sign in instead.",
        );
    };
    state.setup_token.clear();
    let token = match state
        .auth
        .create_session_for_gen(uid, gen, now, SESSION_TTL_SECS)
        .await
    {
        Ok(Some(t)) => t,
        Ok(None) => {
            return json_error(
                StatusCode::CONFLICT,
                "Credentials changed during setup; sign in instead.",
            )
        }
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let status = AuthStatus {
        needs_setup: false,
        authenticated: true,
        username: Some(ADMIN_USER.to_string()),
        listen_label: state.listen_label.clone(),
        setup_token_hint: None,
    };
    let mut resp = Json(status).into_response();
    if let Some(cookie) = session_cookie_header(
        token.expose(),
        SESSION_TTL_SECS,
        is_https_request(&state, &headers, &ext),
    ) {
        resp.headers_mut().insert(SET_COOKIE, cookie);
    }
    with_security(resp, "no-store")
}

async fn api_auth_login(
    State(state): State<GuiState>,
    headers: HeaderMap,
    ext: Extensions,
    Json(body): Json<PasswordRequest>,
) -> Response {
    if let Err(msg) = check_same_origin(&state, &headers, &ext) {
        return json_error(StatusCode::FORBIDDEN, msg);
    }
    if let Ok(throttle) = state.login_throttle.lock() {
        if let Some(wait_secs) = throttle.check(Instant::now()) {
            let mut resp = json_error(
                StatusCode::TOO_MANY_REQUESTS,
                format!("Too many failed sign-in attempts; try again in {wait_secs}s."),
            );
            if let Ok(val) = HeaderValue::from_str(&wait_secs.to_string()) {
                resp.headers_mut()
                    .insert(HeaderName::from_static("retry-after"), val);
            }
            return resp;
        }
    }

    let creds = match state.auth.user_credentials(ADMIN_USER).await {
        Ok(c) => c,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let Some((uid, stored_hash, expected_gen)) = creds else {
        return json_error(
            StatusCode::CONFLICT,
            "No admin password set yet; complete first-run setup.",
        );
    };

    let Ok(Ok(_permit)) = tokio::time::timeout(
        ARGON2_WAIT_TIMEOUT,
        Arc::clone(&state.argon2_slots).acquire_owned(),
    )
    .await
    else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Authentication service is busy; try again shortly.",
        );
    };

    let pw = Secret::new(body.password);
    let ok = tokio::task::spawn_blocking(move || verify_password(&pw, &stored_hash))
        .await
        .unwrap_or(false);
    if !ok {
        if let Ok(mut throttle) = state.login_throttle.lock() {
            throttle.record_failure(Instant::now());
        }
        return json_error(StatusCode::UNAUTHORIZED, "Invalid admin password.");
    }
    if let Ok(mut throttle) = state.login_throttle.lock() {
        throttle.reset();
    }
    let token = match state
        .auth
        .create_session_for_gen(uid, expected_gen, now_unix_secs(), SESSION_TTL_SECS)
        .await
    {
        Ok(Some(t)) => t,
        Ok(None) => {
            return json_error(
                StatusCode::UNAUTHORIZED,
                "Credentials changed during sign-in; try again.",
            )
        }
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let status = AuthStatus {
        needs_setup: false,
        authenticated: true,
        username: Some(ADMIN_USER.to_string()),
        listen_label: state.listen_label.clone(),
        setup_token_hint: None,
    };
    let mut resp = Json(status).into_response();
    if let Some(cookie) = session_cookie_header(
        token.expose(),
        SESSION_TTL_SECS,
        is_https_request(&state, &headers, &ext),
    ) {
        resp.headers_mut().insert(SET_COOKIE, cookie);
    }
    with_security(resp, "no-store")
}

async fn api_auth_logout(
    State(state): State<GuiState>,
    headers: HeaderMap,
    ext: Extensions,
) -> Response {
    if let Err(msg) = check_same_origin(&state, &headers, &ext) {
        return json_error(StatusCode::FORBIDDEN, msg);
    }
    if let Some(tok) = extract_cookie(&headers, SESSION_COOKIE) {
        let _ = state.auth.delete_session(tok).await;
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    if let Some(cookie) = session_cookie_header("", 0, is_https_request(&state, &headers, &ext)) {
        resp.headers_mut().insert(SET_COOKIE, cookie);
    }
    with_security(resp, "no-store")
}

async fn api_snapshot(State(state): State<GuiState>, headers: HeaderMap) -> Response {
    let auth = match resolve_auth(&state, &headers).await {
        Ok(st) => st,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if !auth.authenticated {
        return json_error(StatusCode::UNAUTHORIZED, "Sign in required.");
    }
    let Some(view) = state.backend.snapshot() else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Gateway configuration is still loading.",
        );
    };
    match build_snapshot(&view) {
        Ok(snap) => with_security(Json(snap).into_response(), "no-store"),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

#[derive(Debug, Deserialize)]
struct LogsParams {
    peer: Option<String>,
    limit: Option<usize>,
}

async fn api_logs(
    State(state): State<GuiState>,
    headers: HeaderMap,
    Query(params): Query<LogsParams>,
) -> Response {
    let auth = match resolve_auth(&state, &headers).await {
        Ok(st) => st,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if !auth.authenticated {
        return json_error(StatusCode::UNAUTHORIZED, "Sign in required.");
    }
    let limit = params.limit.unwrap_or(100).clamp(1, MAX_LOG_LIMIT);
    let peer = params.peer.filter(|p| !p.trim().is_empty());
    match state.backend.logs(peer, limit).await {
        Ok(rows) => {
            let records = rows
                .into_iter()
                .rev()
                .map(|(id, rec)| format_activity_row(id, rec))
                .collect();
            with_security(
                Json(LogsResponse {
                    records,
                    note: None,
                })
                .into_response(),
                "no-store",
            )
        }
        Err(msg) => with_security(
            Json(LogsResponse {
                records: Vec::new(),
                note: Some(msg),
            })
            .into_response(),
            "no-store",
        ),
    }
}

fn format_activity_row(id: i64, rec: Record) -> ActivityRow {
    let transport = if rec.device_id.is_some() {
        "tailscale"
    } else {
        "wireguard"
    }
    .to_string();
    let kind = rec.kind.as_str().to_string();
    let dst = match rec.port {
        Some(p) => format!("{}:{p}", rec.destination),
        None => rec.destination.to_string(),
    };
    let target = rec.hostname.clone().unwrap_or(dst);
    let mut detail = match (&rec.query_type, &rec.method) {
        (Some(qt), _) => qt.clone(),
        (None, Some(m)) => m.clone(),
        (None, None) => rec.protocol.clone(),
    };
    if let Some(real) = rec.real_destination {
        detail.push_str(&format!(" → {real}"));
    }
    if let (Some(bi), Some(bo)) = (rec.bytes_in, rec.bytes_out) {
        detail.push_str(&format!(" · in {bi}B / out {bo}B"));
    }
    let verdict = match rec.kind {
        logging::RecordKind::Opened => "opened".to_string(),
        logging::RecordKind::Closed => "closed".to_string(),
        logging::RecordKind::Blocked => "denied".to_string(),
        logging::RecordKind::BlockedGateway => "denied (gateway)".to_string(),
        logging::RecordKind::Request => rec
            .status
            .map(|c| format!("HTTP {c}"))
            .unwrap_or_else(|| "forwarded".to_string()),
        logging::RecordKind::Refused => rec
            .outcome
            .map(|r| format!("refused ({r})"))
            .unwrap_or_else(|| "refused".to_string()),
        logging::RecordKind::Query => rec.outcome.unwrap_or_else(|| "answered".to_string()),
    };
    ActivityRow {
        id,
        at: rec.time as i64,
        peer: rec.peer,
        transport,
        device: rec.device,
        kind,
        target,
        detail,
        verdict,
    }
}

/// Convert the daemon's validated configuration and learned runtime state into
/// the read-only JSON snapshot for the GUI.
pub fn build_snapshot(view: &SnapshotView) -> Result<DashboardSnapshot, String> {
    let model = Model::resolve(&view.config, view.today)
        .map_err(|e| format!("configuration validation failed: {e}"))?
        .with_public_ip(view.public_ip)
        .with_names(view.names.clone())
        .with_tailnet(view.tailnet.as_deref().cloned());

    let cfg = model.config();
    let srv = &cfg.server;

    let wg_peer_count = cfg
        .peers
        .iter()
        .filter(|p| p.transport == TransportKind::WireGuard)
        .count();
    let ts_peer_count = cfg
        .peers
        .iter()
        .filter(|p| p.transport == TransportKind::Tailscale)
        .count();

    let firewall_backend = match srv.firewall.backend {
        FirewallBackend::Nftables => "nftables",
        FirewallBackend::IptablesNft => "iptables-nft",
    }
    .to_string();

    let listeners = vec![
        ListenerRow {
            name: srv.wireguard.interface.clone(),
            address: format!(
                "{}:{}",
                srv.wireguard.gateway_address(),
                srv.wireguard.listen_port
            ),
            status: "active".into(),
            badge: "WireGuard".into(),
        },
        ListenerRow {
            name: srv.headscale.interface.clone(),
            address: srv.headscale.subnet_router_node.clone(),
            status: if view.tailnet.is_some() {
                "connected".into()
            } else {
                "waiting".into()
            },
            badge: "Tailscale".into(),
        },
        ListenerRow {
            name: "dns".into(),
            address: format!("{}:{}", model.shim_address(), srv.dns.port),
            status: "active".into(),
            badge: "built-in".into(),
        },
        ListenerRow {
            name: "proxy".into(),
            address: format!("{}:{}", model.proxy_address(), srv.proxy.port),
            status: "active".into(),
            badge: "HTTPS".into(),
        },
        ListenerRow {
            name: "gui".into(),
            address: format!("{}:{}", srv.gui.listen, srv.gui.port),
            status: if srv.gui.enabled {
                "active".into()
            } else {
                "off".into()
            },
            badge: if srv.gui.listen.is_loopback() {
                "localhost".into()
            } else {
                "explicit gui".into()
            },
        },
    ];

    let backup_summary = if srv.backup.automatic {
        format!(
            "every {} · keep {} · {}",
            srv.backup.interval,
            srv.backup.keep,
            if srv.backup.encrypt {
                "age encrypted"
            } else {
                "unencrypted"
            }
        )
    } else {
        "automatic off".into()
    };

    let overview = GatewayOverview {
        revision: view.revision,
        apply_error: view.apply_error.clone(),
        firewall_backend,
        public_ip: view.public_ip.map(|ip| ip.to_string()),
        headscale_url: srv.headscale.server_url.clone(),
        headscale_connected: view.tailnet.is_some(),
        peer_count: cfg.peers.len(),
        wg_peer_count,
        ts_peer_count,
        grant_count: cfg.grants.len(),
        tier_count: model.tiers().len(),
        network_count: cfg.networks.len(),
        service_count: cfg.services.len(),
        log_level: format!("{:?}", srv.logs.level).to_ascii_lowercase(),
        log_dns: srv.logs.dns,
        backup_summary,
        listeners,
    };

    let networks = cfg
        .networks
        .iter()
        .map(|n| NetworkRow {
            name: n.name.clone(),
            interface: n.interface.clone(),
            subnet: n.subnet.to_string(),
            mapped_to: n.mapped_to.map(|m| m.to_string()),
            gateway_address: n.gateway_address.map(|g| g.to_string()),
            domains: n.domains.clone(),
            upstream_dns: n.upstream_dns.iter().map(ToString::to_string).collect(),
            masquerade: n.masquerade,
        })
        .collect();

    let services = cfg
        .services
        .iter()
        .map(|s| ServiceRow {
            name: s.name.clone(),
            host: s.host.to_string(),
            resolved: model
                .addresses(&s.host)
                .into_iter()
                .map(|a| a.to_string())
                .collect(),
            ports: s.ports.iter().map(ToString::to_string).collect(),
            proxied: s.is_proxied(),
            hostnames: s.hostnames.clone(),
        })
        .collect();

    let grants = cfg
        .grants
        .iter()
        .map(|g| {
            let peers = cfg
                .peers
                .iter()
                .filter(|p| g.everyone || p.grants.contains(&g.name))
                .map(|p| p.name.clone())
                .collect();
            GrantRow {
                name: g.name.clone(),
                everyone: g.everyone,
                direct: g.name.starts_with("direct:"),
                has_gui: g.rules.contains(&parallax_core::Rule::Gui),
                log: g.log.map(|l| format!("{l:?}").to_ascii_lowercase()),
                log_dns: g.log_dns,
                rules: g.rules.iter().map(ToString::to_string).collect(),
                peers,
            }
        })
        .collect();

    let peers = gui::peer_access_list(&model)
        .into_iter()
        .map(|pa| PeerRow {
            name: pa.peer,
            transport: match pa.transport {
                TransportKind::WireGuard => "wireguard".into(),
                TransportKind::Tailscale => "tailscale".into(),
            },
            active: pa.active,
            enabled: pa.enabled,
            expires: pa.expires,
            identity: pa.identity,
            addresses: pa.addresses,
            tier_label: pa.tier_label,
            grants: pa.grants,
            everyone_grants: pa.everyone_grants,
            log_level: format!("{:?}", pa.log_level).to_ascii_lowercase(),
            log_dns: pa.log_dns,
            can_reach_gui: pa.can_reach_gui,
            public_dns: pa.public_dns,
            internet: pa.internet,
            dns_zones: pa.dns_zones,
            dns_hostnames: pa.dns_hostnames,
            reaches: pa
                .reaches
                .into_iter()
                .map(|r| ReachRow {
                    label: r.label,
                    target: r.target,
                    real: r.real,
                    ports: r.ports,
                    mode: match r.mode {
                        AccessMode::Direct => "direct".into(),
                        AccessMode::Proxied => "proxied".into(),
                        AccessMode::HomePublic => "public".into(),
                        AccessMode::Internet => "internet".into(),
                    },
                })
                .collect(),
        })
        .collect();

    let headscale_nodes = view
        .tailnet
        .as_ref()
        .map(|tn| {
            tn.iter()
                .map(|(&id, m)| {
                    let mapped_peer = cfg
                        .peers
                        .iter()
                        .find(|p| {
                            p.transport == TransportKind::Tailscale
                                && p.tailscale.as_ref().is_some_and(|t| t.user == m.user)
                        })
                        .map(|p| p.name.clone());
                    HeadscaleNodeRow {
                        id,
                        name: m.name.clone(),
                        user: m.user.clone(),
                        address: m.address.to_string(),
                        routes: m.routes.iter().map(ToString::to_string).collect(),
                        mapped_peer,
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    let graph = gui::topology(&model);
    let topology = TopologyDto {
        peers: graph
            .peers
            .into_iter()
            .map(|p| TopoPeer {
                id: p.id,
                name: p.name,
                transport: match p.transport {
                    TransportKind::WireGuard => "wireguard".into(),
                    TransportKind::Tailscale => "tailscale".into(),
                },
                active: p.active,
                subtitle: p.subtitle,
            })
            .collect(),
        grants: graph
            .grants
            .into_iter()
            .map(|g| TopoGrant {
                id: g.id,
                name: g.name,
                everyone: g.everyone,
                direct: g.direct,
                has_gui: g.has_gui,
                attached_count: g.attached_count,
                subtitle: g.subtitle,
            })
            .collect(),
        targets: graph
            .targets
            .into_iter()
            .map(|t| TopoTarget {
                id: t.id,
                name: t.name,
                kind: match t.kind {
                    TargetKind::Network => "network".into(),
                    TargetKind::Service => "service".into(),
                    TargetKind::Host => "host".into(),
                    TargetKind::Internet => "internet".into(),
                    TargetKind::PublicDns => "dns".into(),
                    TargetKind::Gui => "gui".into(),
                },
                subtitle: t.subtitle,
            })
            .collect(),
        edges: graph
            .edges
            .into_iter()
            .map(|e| TopoEdge {
                from: e.from,
                to: e.to,
                kind: match e.kind {
                    EdgeKind::WireGuard => "wireguard".into(),
                    EdgeKind::Tailscale => "tailscale".into(),
                    EdgeKind::Direct => "direct".into(),
                    EdgeKind::Everyone => "everyone".into(),
                    EdgeKind::Gui => "gui".into(),
                },
            })
            .collect(),
    };

    Ok(DashboardSnapshot {
        overview,
        networks,
        services,
        grants,
        peers,
        headscale_nodes,
        topology,
        warnings: model.warnings().to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use parallax_core::testing::{canonical_config, today};
    use parallax_store::{Store, TempDir};
    use tower_service::Service;

    #[derive(Debug)]
    struct FakeBackend(SnapshotView);

    impl GuiBackend for FakeBackend {
        fn snapshot(&self) -> Option<SnapshotView> {
            Some(self.0.clone())
        }
        fn logs(&self, _peer: Option<String>, _limit: usize) -> LogsFuture<'_> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    async fn call(app: &mut Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
        let resp = app.call(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    #[tokio::test]
    async fn full_auth_ssr_and_snapshot_lifecycle() {
        let dir = TempDir::new_in(&std::env::temp_dir(), "parallax-gui-srv").unwrap();
        let db_path = dir.path().join("parallax.db");
        let token_path = dir.path().join("gui-setup.token");
        let mut store = Store::create(&db_path).await.unwrap();
        let cfg = canonical_config();
        store.save(&cfg).await.unwrap();

        let setup_token = Arc::new(SetupToken::new(Some(token_path.clone())));
        let state = GuiState::new(
            store.gui_auth(),
            Arc::new(FakeBackend(SnapshotView {
                config: Arc::new(cfg),
                revision: 7,
                apply_error: None,
                public_ip: None,
                names: Resolved::new(),
                tailnet: None,
                today: today(),
            })),
            "127.0.0.1:20568".into(),
            true,
            Arc::clone(&setup_token),
        );
        let mut app = router(state);

        // Unauthenticated SSR shows first-run setup and writes the 0600 token file.
        let (st, hdrs, html) = call(
            &mut app,
            Request::builder().uri("/").body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(hdrs.get("x-frame-options").unwrap(), "DENY");
        assert!(html.contains("Set Up Parallax Admin"), "{html}");
        assert!(token_path.exists(), "setup token file should be created");
        let on_disk_token = std::fs::read_to_string(&token_path)
            .unwrap()
            .trim()
            .to_string();
        assert_eq!(
            setup_token.expose_for_test().as_deref(),
            Some(on_disk_token.as_str())
        );

        // Snapshot is rejected while unauthenticated.
        let (st, _, _) = call(
            &mut app,
            Request::builder()
                .uri("/api/snapshot")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // Setup without token or with wrong token is rejected with 403.
        let (st, _, _) = call(
            &mut app,
            Request::builder()
                .method("POST")
                .uri("/api/auth/setup")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"password":"super-secret-password"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Cross-origin POST is rejected with 403.
        let (st, _, _) = call(
            &mut app,
            Request::builder()
                .method("POST")
                .uri("/api/auth/setup")
                .header(CONTENT_TYPE, "application/json")
                .header(HOST, "127.0.0.1:20568")
                .header(ORIGIN, "https://evil.example")
                .body(Body::from(format!(
                    r#"{{"password":"super-secret-password","setup_token":"{on_disk_token}"}}"#
                )))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Setup with valid one-time token creates admin, deletes token file, sets cookie.
        let (st, hdrs, body) = call(
            &mut app,
            Request::builder()
                .method("POST")
                .uri("/api/auth/setup")
                .header(CONTENT_TYPE, "application/json")
                .header(HOST, "127.0.0.1:20568")
                .header(ORIGIN, "http://127.0.0.1:20568")
                .body(Body::from(format!(
                    r#"{{"password":"super-secret-password","setup_token":"{on_disk_token}"}}"#
                )))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert!(
            !token_path.exists(),
            "setup token file must be deleted after setup"
        );
        let set_cookie = hdrs.get(SET_COOKIE).unwrap().to_str().unwrap().to_string();
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Lax"));
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

        // Second setup attempt is refused with 409 (fast path, before hashing).
        let (st, _, _) = call(
            &mut app,
            Request::builder()
                .method("POST")
                .uri("/api/auth/setup")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"password":"another-password"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);

        // Snapshot works with session cookie and includes canonical peers & topology.
        let (st, _, body) = call(
            &mut app,
            Request::builder()
                .uri("/api/snapshot")
                .header(COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let snap: DashboardSnapshot = serde_json::from_str(&body).unwrap();
        assert_eq!(snap.overview.revision, 7);
        assert_eq!(snap.peers.len(), 3);
        assert_eq!(snap.topology.grants.len(), 2);

        // Authenticated SSR renders the Topology workspace directly.
        let (st, _, html) = call(
            &mut app,
            Request::builder()
                .uri("/")
                .header(COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(html.contains("sister-phone"), "{html}");
        assert!(html.contains("What can this peer reach?"), "{html}");

        // Cross-site logout is rejected.
        let (st, _, _) = call(
            &mut app,
            Request::builder()
                .method("POST")
                .uri("/api/auth/logout")
                .header("sec-fetch-site", "cross-site")
                .header(COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Same-origin logout invalidates the session.
        let (st, _, _) = call(
            &mut app,
            Request::builder()
                .method("POST")
                .uri("/api/auth/logout")
                .header("sec-fetch-site", "same-origin")
                .header(COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        let (st, _, _) = call(
            &mut app,
            Request::builder()
                .uri("/api/snapshot")
                .header(COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // Wrong password returns 401; right password returns 200 with Secure behind loopback proxy.
        let (st, _, _) = call(
            &mut app,
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"password":"wrong-password"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        let (st, hdrs, _) = call(
            &mut app,
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .header("x-forwarded-proto", "https")
                .body(Body::from(r#"{"password":"super-secret-password"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(hdrs
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Secure"));

        // Spoofed X-Forwarded-Proto from a non-loopback peer does NOT set Secure.
        let mut req = Request::builder()
            .method("POST")
            .uri("/api/auth/login")
            .header(CONTENT_TYPE, "application/json")
            .header("x-forwarded-proto", "https")
            .body(Body::from(r#"{"password":"super-secret-password"}"#))
            .unwrap();
        req.extensions_mut()
            .insert(PeerAddr("192.168.1.99:55555".parse().unwrap()));
        let (st, hdrs, _) = call(&mut app, req).await;
        assert_eq!(st, StatusCode::OK);
        assert!(!hdrs
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Secure"));

        // `Origin: null` without `X-Parallax-Ui` or `Sec-Fetch-Site: same-origin` is rejected,
        // while `Origin: null` from our same-origin UI (`X-Parallax-Ui: 1`) is accepted
        // (e.g. embedded webviews / privacy settings), unless `Sec-Fetch-Site` says `cross-site`.
        let (st, _, _) = call(
            &mut app,
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .header(ORIGIN, "null")
                .body(Body::from(r#"{"password":"super-secret-password"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        let (st, _, _) = call(
            &mut app,
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .header(ORIGIN, "null")
                .header("sec-fetch-site", "cross-site")
                .header("x-parallax-ui", "1")
                .body(Body::from(r#"{"password":"super-secret-password"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        let (st, _, _) = call(
            &mut app,
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .header(ORIGIN, "null")
                .header("x-parallax-ui", "1")
                .body(Body::from(r#"{"password":"super-secret-password"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // When compiled with bundled assets, every JS import in parallax_gui_web.js resolves 200.
        if HAS_BUNDLED_ASSETS {
            let (st, hdrs, glue) = call(
                &mut app,
                Request::builder()
                    .uri("/assets/parallax_gui_web.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(hdrs.get(CACHE_CONTROL).unwrap(), "no-cache");
            let mut imports = 0usize;
            for line in glue.lines() {
                let t = line.trim();
                if let Some(idx) = t.find("from './") {
                    let rest = &t[idx + 8..];
                    if let Some(end) = rest.find('\'') {
                        let rel = &rest[..end];
                        let (ist, ihdrs, ibody) = call(
                            &mut app,
                            Request::builder()
                                .uri(format!("/assets/{rel}"))
                                .body(Body::empty())
                                .unwrap(),
                        )
                        .await;
                        assert_eq!(ist, StatusCode::OK, "missing snippet import /assets/{rel}");
                        assert_eq!(ihdrs.get(CACHE_CONTROL).unwrap(), "no-cache");
                        assert!(!ibody.is_empty(), "empty snippet /assets/{rel}");
                        imports += 1;
                    }
                }
            }
            assert!(imports > 0, "expected wasm-bindgen snippet imports in glue");
        }
    }

    async fn test_gui_state(dir: &TempDir) -> GuiState {
        let db_path = dir.path().join("parallax.db");
        let mut store = Store::create(&db_path).await.unwrap();
        let cfg = canonical_config();
        store.save(&cfg).await.unwrap();
        GuiState::new(
            store.gui_auth(),
            Arc::new(FakeBackend(SnapshotView {
                config: Arc::new(cfg),
                revision: 1,
                apply_error: None,
                public_ip: None,
                names: Resolved::new(),
                tailnet: None,
                today: today(),
            })),
            "127.0.0.1:0".into(),
            true,
            Arc::new(SetupToken::new(None)),
        )
    }

    /// #161: once `serve` shuts down, both the listening socket and any already
    /// open HTTP/1 keep-alive connections must stop answering requests.
    #[tokio::test]
    async fn shutdown_closes_idle_keep_alive_connections_and_listener() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let dir = TempDir::new_in(&std::env::temp_dir(), "parallax-gui-ka").unwrap();
        let state = test_gui_state(&dir).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(serve(listener, state, async move {
            let _ = shutdown_rx.await;
        }));

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n";
        stream.write_all(req).await.unwrap();
        let mut first = Vec::new();
        let mut buf = [0u8; 1024];
        while !first.ends_with(b"\r\n\r\nok") {
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
                .await
                .expect("timed out reading first response")
                .unwrap();
            assert!(n > 0, "EOF before full first response");
            first.extend_from_slice(&buf[..n]);
        }
        let first = String::from_utf8_lossy(&first);
        assert!(
            first.starts_with("HTTP/1.1 200 OK"),
            "first request failed: {first}"
        );

        let _ = shutdown_tx.send(());
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("serve did not finish within 2s")
            .unwrap()
            .unwrap();

        assert!(
            TcpStream::connect(addr).await.is_err(),
            "listener accepted new connection after shutdown"
        );

        // Sending another request on the already-open keep-alive socket must
        // not receive a response once `serve` has returned.
        let write_ok = stream.write_all(req).await.is_ok();
        if write_ok {
            let mut reply = [0u8; 256];
            match tokio::time::timeout(Duration::from_millis(500), stream.read(&mut reply)).await {
                Ok(Ok(0)) | Ok(Err(_)) => {}
                Ok(Ok(m)) => {
                    panic!(
                        "keep-alive connection still answered after serve() returned: {}",
                        String::from_utf8_lossy(&reply[..m])
                    );
                }
                Err(_) => panic!("keep-alive connection stayed open past serve() return"),
            }
        }
    }

    /// #161: a client stalled mid-request cannot hold shutdown open indefinitely;
    /// once the drain timeout elapses, `serve` aborts the connection task and
    /// closes the socket before returning.
    #[tokio::test]
    async fn shutdown_aborts_stalled_connections_after_drain_timeout() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let dir = TempDir::new_in(&std::env::temp_dir(), "parallax-gui-stall").unwrap();
        let state = test_gui_state(&dir).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(serve_with_drain_timeout(
            listener,
            state,
            async move {
                let _ = shutdown_rx.await;
            },
            Duration::from_millis(150),
        ));

        let mut stream = TcpStream::connect(addr).await.unwrap();
        // Incomplete HTTP/1 headers (no terminating CRLF) keep hyper waiting
        // past graceful_shutdown() until the drain timeout forces an abort.
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            .await
            .unwrap();
        // Give the server task a moment to accept and start parsing headers.
        tokio::time::sleep(Duration::from_millis(30)).await;

        let _ = shutdown_tx.send(());
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("serve did not finish after drain timeout")
            .unwrap()
            .unwrap();

        assert!(
            TcpStream::connect(addr).await.is_err(),
            "listener accepted new connection after shutdown"
        );
        let mut buf = [0u8; 64];
        let res = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf))
            .await
            .expect("stalled connection stayed open after serve() returned");
        assert!(
            matches!(res, Ok(0) | Err(_)),
            "expected EOF/error on aborted connection, got {res:?}"
        );
    }
}
