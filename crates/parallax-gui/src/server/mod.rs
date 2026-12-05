//! Axum 0.8 + Dioxus 0.7 SSR server hosted inside `parallax daemon` (ADR 0019).

pub(crate) mod auth;
pub(crate) mod events;
pub(crate) mod logs;
pub mod mutate;
pub(crate) mod pages;
pub(crate) mod security;
pub(crate) mod snapshot;

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::middleware;
use axum::routing::{get, post};
use axum::Router;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use parallax_core::date::Date;
use parallax_core::gui::ChangePlan;
use parallax_core::headscale::{HostTailnet, Tailnet};
use parallax_core::logging::Record;
use parallax_core::names::Resolved;
use parallax_core::Config;
use parallax_store::gui_auth::GuiAuthStore;
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tower_service::Service as _;

pub use security::SetupToken;
pub use snapshot::build_snapshot;

use security::{LoginThrottle, PeerAddr};

pub(crate) const MAX_LOG_LIMIT: usize = 500;
const MAX_ARGON2_CONCURRENT: usize = 2;
const MAX_CONNECTIONS: usize = 64;
const MAX_SSE_CONNECTIONS: usize = 16;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
pub(crate) const ARGON2_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

include!(concat!(env!("OUT_DIR"), "/assets_manifest.rs"));

/// True when the binary was compiled with the full Tailwind CSS + WASM bundle.
pub const HAS_BUNDLED_ASSETS: bool = cfg!(parallax_gui_bundle);

/// Daemon snapshot handed to the GUI on read (zero-copy Arcs from memory).
#[derive(Debug, Clone)]
pub struct SnapshotView {
    pub config: Arc<Config>,
    pub revision: u64,
    pub apply_error: Option<String>,
    pub public_ip: Option<Ipv4Addr>,
    pub names: Resolved,
    pub tailnet: Option<Arc<Tailnet>>,
    pub host_tailnet: HostTailnet,
    pub today: Date,
}

/// Live state change published by the daemon for `GET /api/events` (SSE).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StateEvent {
    pub seq: u64,
    pub revision: u64,
    pub apply_error: Option<String>,
}

/// Outcome of a daemon save or re-apply initiated by the GUI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyOutcome {
    pub revision: u64,
    pub lines: Vec<String>,
    pub warnings: Vec<String>,
    pub apply_error: Option<String>,
}

/// Failure from planning or saving a candidate configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteError {
    /// Another writer updated the configuration before this request completed.
    Conflict { current_revision: u64 },
    /// Validation, resolution, generation, or daemon apply error.
    Failed(String),
}

/// Boxed future returned by [`GuiBackend::logs`].
pub type LogsFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<(i64, Record)>, String>> + Send + 'a>>;

/// Boxed future returned by [`GuiBackend::plan`].
pub type PlanFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(u64, ChangePlan), WriteError>> + Send + 'a>>;

/// Boxed future returned by [`GuiBackend::save`].
pub type SaveFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ApplyOutcome, WriteError>> + Send + 'a>>;

/// Boxed future returned by [`GuiBackend::apply`].
pub type ApplyFuture<'a> = Pin<Box<dyn Future<Output = Result<ApplyOutcome, String>> + Send + 'a>>;

/// Bridge between the Axum GUI server and the host daemon (or an in-memory test fake).
pub trait GuiBackend: Send + Sync + std::fmt::Debug {
    fn snapshot(&self) -> Option<SnapshotView>;
    fn logs(&self, peer: Option<String>, limit: usize) -> LogsFuture<'_>;

    /// Subscribe to live daemon state transitions for `GET /api/events`.
    fn subscribe(&self) -> Option<watch::Receiver<StateEvent>> {
        None
    }

    /// Validate a candidate configuration at `revision` and produce redacted
    /// config + artifact diffs and GUI self-lockout warnings without saving.
    fn plan(
        &self,
        _candidate: Config,
        _revision: u64,
        _client_ip: Option<Ipv4Addr>,
    ) -> PlanFuture<'_> {
        Box::pin(async {
            Err(WriteError::Failed(
                "configuration planning is not available on this backend".into(),
            ))
        })
    }

    /// Persist and apply a validated candidate configuration at `revision`.
    fn save(&self, _candidate: Config, _revision: u64) -> SaveFuture<'_> {
        Box::pin(async {
            Err(WriteError::Failed(
                "configuration saving is not available on this backend".into(),
            ))
        })
    }

    /// Re-apply the currently saved configuration on the gateway.
    fn apply(&self) -> ApplyFuture<'_> {
        Box::pin(async { Err("gateway apply is not available on this backend".into()) })
    }
}

/// Shared state for every Axum route handler.
#[derive(Clone)]
pub struct GuiState {
    pub auth: GuiAuthStore,
    pub backend: Arc<dyn GuiBackend>,
    pub listen_label: String,
    pub listen_is_loopback: bool,
    pub setup_token: Arc<SetupToken>,
    pub(crate) argon2_slots: Arc<Semaphore>,
    pub(crate) sse_slots: Arc<Semaphore>,
    pub(crate) login_throttle: Arc<Mutex<LoginThrottle>>,
}

impl GuiState {
    /// Build a new [`GuiState`] with bounded Argon2 concurrency, SSE stream
    /// limits, and login backoff.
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
            sse_slots: Arc::new(Semaphore::new(MAX_SSE_CONNECTIONS)),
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
    let csrf_state = state.clone();
    Router::new()
        .route("/", get(pages::index_page))
        .route("/overview", get(pages::index_page))
        .route("/topology", get(pages::index_page))
        .route("/peers", get(pages::index_page))
        .route("/grants", get(pages::index_page))
        .route("/networks", get(pages::index_page))
        .route("/logs", get(pages::index_page))
        .route("/settings", get(pages::index_page))
        .route("/healthz", get(pages::healthz))
        .route("/favicon.ico", get(pages::gateway_icon))
        .route("/favicon-32.png", get(pages::gateway_icon))
        .route("/favicon-180.png", get(pages::gateway_icon))
        .route("/favicon.svg", get(pages::gateway_icon))
        .route("/apple-touch-icon.png", get(pages::gateway_icon))
        .route("/icon-192.png", get(pages::gateway_icon))
        .route("/icon-512.png", get(pages::gateway_icon))
        .route("/icon-maskable-512.png", get(pages::gateway_icon))
        .route("/favicon-connected.svg", get(pages::gateway_icon))
        .route("/favicon-connected-32.png", get(pages::gateway_icon))
        .route("/favicon-connecting.svg", get(pages::gateway_icon))
        .route("/favicon-connecting-32.png", get(pages::gateway_icon))
        .route("/favicon-disconnected.svg", get(pages::gateway_icon))
        .route("/favicon-disconnected-32.png", get(pages::gateway_icon))
        .route("/favicon-attention.svg", get(pages::gateway_icon))
        .route("/favicon-attention-32.png", get(pages::gateway_icon))
        .route("/brand/{name}", get(pages::brand_asset))
        .route("/manifest.webmanifest", get(pages::manifest_webmanifest))
        .route("/assets/boot.js", get(pages::asset_boot_js))
        .route("/assets/theme.js", get(pages::asset_theme_js))
        .route("/assets/bead.js", get(pages::asset_bead_js))
        .route("/assets/signin.js", get(pages::asset_signin_js))
        .route(
            "/assets/fonts/Allo-latin.woff2",
            get(pages::asset_allo_woff2),
        )
        .route("/assets/kubai/{*path}", get(pages::asset_kubai))
        .route("/assets/{*path}", get(pages::asset_embedded))
        .route("/api/auth/status", get(auth::api_auth_status))
        .route("/api/auth/setup", post(auth::api_auth_setup))
        .route("/api/auth/login", post(auth::api_auth_login))
        .route("/api/auth/logout", post(auth::api_auth_logout))
        .route("/api/auth/password", post(auth::api_auth_password))
        .route("/api/auth/sessions", get(auth::api_auth_sessions))
        .route(
            "/api/auth/sessions/revoke",
            post(auth::api_auth_revoke_session),
        )
        .route(
            "/api/auth/sessions/revoke-others",
            post(auth::api_auth_revoke_others),
        )
        .route(
            "/api/peer-icons",
            get(auth::api_peer_icons).post(auth::api_set_peer_icon),
        )
        .route("/api/snapshot", get(snapshot::api_snapshot))
        .route("/api/logs", get(logs::api_logs))
        .route("/api/events", get(events::api_events))
        .route("/api/apply", post(mutate::api_apply))
        .layer(middleware::from_fn_with_state(
            csrf_state,
            security::csrf_middleware,
        ))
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, COOKIE, HOST, ORIGIN, SET_COOKIE};
    use axum::http::{HeaderMap, Request, StatusCode};
    use http_body_util::BodyExt;
    use parallax_core::gui::{plan_change, PlanContext};
    use parallax_core::io::memory::MemoryFs;
    use parallax_core::io::FileSystem;
    use parallax_core::secret::PrivateKey;
    use parallax_core::testing::{canonical_config, today};
    use parallax_core::{Model, Rule};
    use parallax_store::{Store, TempDir};
    use tower_service::Service;

    use crate::types::{DashboardSnapshot, ErrorReply, PlanPreview, SaveApplyResponse};

    #[derive(Debug)]
    struct FakeBackend {
        view: Mutex<SnapshotView>,
        events: watch::Sender<StateEvent>,
        fs: Mutex<MemoryFs>,
    }

    impl FakeBackend {
        fn new(mut cfg: Config, revision: u64) -> Self {
            let priv_key = PrivateKey::from_bytes([7u8; 32]);
            cfg.server.wireguard.public_key = priv_key.public_key();
            let fs = MemoryFs::new();
            fs.write(
                &cfg.server.wireguard.private_key_file,
                &format!("{}\n", priv_key.expose_base64()),
                true,
            )
            .unwrap();
            let (events, _) = watch::channel(StateEvent {
                seq: 1,
                revision,
                apply_error: None,
            });
            Self {
                view: Mutex::new(SnapshotView {
                    config: Arc::new(cfg),
                    revision,
                    apply_error: None,
                    public_ip: None,
                    names: Resolved::new(),
                    tailnet: None,
                    host_tailnet: HostTailnet::default(),
                    today: today(),
                }),
                events,
                fs: Mutex::new(fs),
            }
        }
    }

    impl GuiBackend for FakeBackend {
        fn snapshot(&self) -> Option<SnapshotView> {
            self.view.lock().ok().map(|v| v.clone())
        }

        fn logs(&self, _peer: Option<String>, _limit: usize) -> LogsFuture<'_> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn subscribe(&self) -> Option<watch::Receiver<StateEvent>> {
            Some(self.events.subscribe())
        }

        fn plan(
            &self,
            candidate: Config,
            revision: u64,
            client_ip: Option<Ipv4Addr>,
        ) -> PlanFuture<'_> {
            let view = self.view.lock().unwrap().clone();
            if view.revision != revision {
                return Box::pin(async move {
                    Err(WriteError::Conflict {
                        current_revision: view.revision,
                    })
                });
            }
            let current_model = Model::resolve(&view.config, view.today)
                .unwrap()
                .with_public_ip(view.public_ip)
                .with_names(view.names.clone())
                .with_tailnet(view.tailnet.as_deref().cloned())
                .with_host_tailnet(view.host_tailnet.clone());
            let ctx = PlanContext {
                today: view.today,
                public_ip: view.public_ip,
                names: &view.names,
                tailnet: view.tailnet.as_deref(),
                host_tailnet: &view.host_tailnet,
                client_ip,
            };
            let fs_guard = self.fs.lock().unwrap();
            let plan = plan_change(&current_model, &candidate, &ctx, &*fs_guard);
            Box::pin(async move { Ok((view.revision, plan)) })
        }

        fn save(&self, candidate: Config, revision: u64) -> SaveFuture<'_> {
            let mut guard = self.view.lock().unwrap();
            if guard.revision != revision {
                let cur = guard.revision;
                return Box::pin(async move {
                    Err(WriteError::Conflict {
                        current_revision: cur,
                    })
                });
            }
            guard.config = Arc::new(candidate);
            guard.revision += 1;
            let new_rev = guard.revision;
            let next_seq = self.events.borrow().seq + 1;
            let _ = self.events.send_replace(StateEvent {
                seq: next_seq,
                revision: new_rev,
                apply_error: None,
            });
            Box::pin(async move {
                Ok(ApplyOutcome {
                    revision: new_rev,
                    lines: vec!["applied".into()],
                    warnings: Vec::new(),
                    apply_error: None,
                })
            })
        }

        fn apply(&self) -> ApplyFuture<'_> {
            let rev = self.view.lock().unwrap().revision;
            Box::pin(async move {
                Ok(ApplyOutcome {
                    revision: rev,
                    lines: vec!["re-applied".into()],
                    warnings: Vec::new(),
                    apply_error: None,
                })
            })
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
        let backend = Arc::new(FakeBackend::new(cfg, 7));
        let state = GuiState::new(
            store.gui_auth(),
            backend.clone(),
            "127.0.0.1:20568".into(),
            true,
            Arc::clone(&setup_token),
        );
        let mut app = router(state.clone());

        // Unauthenticated SSR shows first-run setup and writes the 0600 token file.
        let (st, hdrs, html) = call(
            &mut app,
            Request::builder().uri("/").body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(hdrs.get("x-frame-options").unwrap(), "DENY");
        assert!(html.contains("Set up Parallax"), "{html}");
        assert!(html.contains("/assets/theme.js"), "{html}");
        assert!(html.contains("/manifest.webmanifest"), "{html}");
        assert!(token_path.exists(), "setup token file should be created");
        let on_disk_token = std::fs::read_to_string(&token_path)
            .unwrap()
            .trim()
            .to_string();
        assert_eq!(
            setup_token.expose_for_test().as_deref(),
            Some(on_disk_token.as_str())
        );

        // Snapshot, apply, and SSE events are rejected while unauthenticated.
        for (method, uri) in [
            ("GET", "/api/snapshot"),
            ("GET", "/api/events"),
            ("POST", "/api/apply"),
        ] {
            let (st, _, _) = call(
                &mut app,
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::UNAUTHORIZED, "{method} {uri}");
        }

        // Setup without token is rejected with 403.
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

        // Cross-origin POST is rejected by the CSRF middleware with 403.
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

        // Authenticated SSR renders the requested URL route directly.
        // `/` lands on Overview by default, includes PWA meta tags and mobile
        // navigation, and never auto-opens the inspector on load.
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
        assert!(
            html.contains("<title>Overview · Parallax</title>"),
            "{html}"
        );
        // (the server render has no live connection yet, so the banner says it is connecting)
        assert!(html.contains("Connecting to the gateway"), "{html}");
        assert!(html.contains("viewport-fit=cover"), "{html}");
        assert!(html.contains("apple-mobile-web-app-capable"), "{html}");
        assert!(html.contains("href=\"/brand/mark-color.svg\""), "{html}");
        assert!(html.contains("href=\"/apple-touch-icon.png\""), "{html}");
        assert!(html.contains("Open navigation menu"), "{html}");
        assert!(html.contains("Expand sidebar"), "{html}");
        assert!(html.contains("Pane tabs"), "{html}");
        assert!(html.contains("Notifications"), "{html}");
        assert!(
            !html.contains("What can this peer reach?"),
            "inspector must not auto-open on initial load"
        );

        let (st, _, html) = call(
            &mut app,
            Request::builder()
                .uri("/settings")
                .header(COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            html.contains("<title>Settings · Parallax</title>"),
            "{html}"
        );
        assert!(html.contains("Settings sections"), "{html}");
        assert!(html.contains("Change password"), "{html}");

        // Brand & gateway icon routes serve the embedded official assets.
        for (uri, expected_ct) in [
            ("/favicon.ico", "image/x-icon"),
            ("/favicon-32.png", "image/png"),
            ("/favicon-180.png", "image/png"),
            ("/favicon.svg", "image/svg+xml"),
            ("/apple-touch-icon.png", "image/png"),
            ("/icon-192.png", "image/png"),
            ("/icon-512.png", "image/png"),
            ("/icon-maskable-512.png", "image/png"),
            ("/favicon-connected.svg", "image/svg+xml"),
            ("/favicon-connecting.svg", "image/svg+xml"),
            ("/favicon-disconnected.svg", "image/svg+xml"),
            ("/favicon-attention.svg", "image/svg+xml"),
            ("/favicon-connected-32.png", "image/png"),
            ("/brand/mark.svg", "image/svg+xml"),
            ("/brand/mark-color.svg", "image/svg+xml"),
            ("/brand/mark-color-32.png", "image/png"),
            ("/brand/wordmark-dark.svg", "image/svg+xml"),
            ("/brand/wordmark-light.svg", "image/svg+xml"),
            ("/brand/lockup-dark.svg", "image/svg+xml"),
            ("/brand/lockup-light.svg", "image/svg+xml"),
            ("/brand/lockup-stacked-dark.svg", "image/svg+xml"),
            ("/brand/lockup-stacked-light.svg", "image/svg+xml"),
        ] {
            let (st, hdrs, body) = call(
                &mut app,
                Request::builder().uri(uri).body(Body::empty()).unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "GET {uri}");
            assert!(!body.is_empty(), "GET {uri} returned empty body");
            let ct = hdrs
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(
                ct.starts_with(expected_ct),
                "GET {uri}: expected {expected_ct}, got {ct}"
            );
        }

        let (st, _, html) = call(
            &mut app,
            Request::builder()
                .uri("/topology")
                .header(COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            html.contains("<title>Topology · Parallax</title>"),
            "{html}"
        );
        assert!(html.contains("sister-phone"), "{html}");
        assert!(html.contains("Topology stages"), "{html}");
        assert!(
            !html.contains("What can this peer reach?"),
            "inspector must not auto-open on topology load"
        );

        let (st, _, html) = call(
            &mut app,
            Request::builder()
                .uri("/peers")
                .header(COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            html.contains("<title>Peers & Users · Parallax</title>"),
            "{html}"
        );
        assert!(html.contains("sister-phone"), "{html}");
        assert!(
            !html.contains("What can this peer reach?"),
            "inspector must not auto-open on peers load"
        );

        let (st, _, html) = call(
            &mut app,
            Request::builder()
                .uri("/grants")
                .header(COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(html.contains("<title>Grants · Parallax</title>"), "{html}");
        assert!(html.contains("Peers with this grant"), "{html}");

        // Cross-site POST /api/apply is rejected by the global CSRF middleware.
        let (st, _, _) = call(
            &mut app,
            Request::builder()
                .method("POST")
                .uri("/api/apply")
                .header("sec-fetch-site", "cross-site")
                .header(COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Same-origin POST /api/apply succeeds and returns SaveApplyResponse.
        let (st, _, body) = call(
            &mut app,
            Request::builder()
                .method("POST")
                .uri("/api/apply")
                .header("sec-fetch-site", "same-origin")
                .header(COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let applied: SaveApplyResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(applied.revision, 7);
        assert_eq!(applied.lines, vec!["re-applied"]);

        // plan_mutation + save_mutation handle preview, lockout, save, and revision conflict.
        let mut req_headers = HeaderMap::new();
        req_headers.insert(COOKIE, cookie_pair.parse().unwrap());
        let ext = axum::http::Extensions::new();

        let resp = mutate::plan_mutation(&state, &req_headers, &ext, 7, |c| {
            c.server.gui.enabled = false;
            Ok(())
        })
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let plan_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let preview: PlanPreview = serde_json::from_slice(&plan_bytes).unwrap();
        assert!(preview.valid);
        assert!(preview.has_changes);
        assert!(preview
            .lockout_warnings
            .iter()
            .any(|w| w.contains("Disabling the web GUI")));

        // Stale revision returns 409 with current_revision.
        let resp = mutate::plan_mutation(&state, &req_headers, &ext, 6, |_| Ok(())).await;
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let err_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let err: ErrorReply = serde_json::from_slice(&err_bytes).unwrap();
        assert_eq!(err.current_revision, Some(7));

        // Saving advances revision from 7 to 8.
        let resp = mutate::save_mutation(&state, &req_headers, 7, |c| {
            c.grants[0].rules.push(Rule::Gui);
            Ok(())
        })
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let save_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let saved: SaveApplyResponse = serde_json::from_slice(&save_bytes).unwrap();
        assert_eq!(saved.revision, 8);

        // SSE /api/events streams initial retry + state frame and pushes live updates.
        let sse_resp = app
            .call(
                Request::builder()
                    .uri("/api/events")
                    .header(COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sse_resp.status(), StatusCode::OK);
        assert_eq!(
            sse_resp
                .headers()
                .get(CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap(),
            "text/event-stream; charset=utf-8"
        );
        assert_eq!(sse_resp.headers().get("x-accel-buffering").unwrap(), "no");
        let mut body_stream = sse_resp.into_body();
        let f1 = body_stream
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert_eq!(&f1[..], b"retry: 3000\n\n");
        let f2 = body_stream
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        let s2 = String::from_utf8_lossy(&f2);
        assert!(
            s2.contains("event: state") && s2.contains("\"revision\":8"),
            "{s2}"
        );
        // Trigger another live update and verify the stream delivers it immediately.
        let _ = backend.events.send(StateEvent {
            seq: 3,
            revision: 9,
            apply_error: None,
        });
        let f3 = body_stream
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        let s3 = String::from_utf8_lossy(&f3);
        assert!(s3.contains("\"revision\":9"), "{s3}");
        drop(body_stream);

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

        // `Origin: null` checks.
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

        // CSRF middleware also rejects mismatched Origin schemes (both direct HTTP
        // and behind a loopback HTTPS reverse proxy).
        let (st, _, _) = call(
            &mut app,
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .header(HOST, "127.0.0.1:20568")
                .header(ORIGIN, "https://127.0.0.1:20568")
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
                .header(HOST, "127.0.0.1:20568")
                .header("x-forwarded-proto", "https")
                .header("x-forwarded-host", "parallax.example.test")
                .header(ORIGIN, "http://parallax.example.test")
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
                .header(HOST, "127.0.0.1:20568")
                .header("x-forwarded-proto", "https")
                .header("x-forwarded-host", "parallax.example.test")
                .header(ORIGIN, "https://parallax.example.test")
                .body(Body::from(r#"{"password":"super-secret-password"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // Password change: two browsers signed in, A changes the password.
        let login = |pw: &'static str| {
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(format!(r#"{{"password":"{pw}"}}"#)))
                .unwrap()
        };
        let cookie_of = |h: &HeaderMap| {
            h.get(SET_COOKIE)
                .unwrap()
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_string()
        };
        let change = |cookie: &str, body: &str| {
            Request::builder()
                .method("POST")
                .uri("/api/auth/password")
                .header(CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .header(COOKIE, cookie)
                .body(Body::from(body.to_string()))
                .unwrap()
        };
        let snapshot_with = |cookie: &str| {
            Request::builder()
                .uri("/api/snapshot")
                .header(COOKIE, cookie)
                .body(Body::empty())
                .unwrap()
        };
        let (st, hdrs, _) = call(&mut app, login("super-secret-password")).await;
        assert_eq!(st, StatusCode::OK);
        let cookie_a = cookie_of(&hdrs);
        let (st, hdrs, _) = call(&mut app, login("super-secret-password")).await;
        assert_eq!(st, StatusCode::OK);
        let cookie_b = cookie_of(&hdrs);

        // Not signed in: 401.
        let (st, _, _) = call(
            &mut app,
            change("parallax_session=nope", r#"{"current_password":"super-secret-password","new_password":"brand-new-password"}"#),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        // From another site: 403.
        let mut req = change(
            &cookie_a,
            r#"{"current_password":"super-secret-password","new_password":"brand-new-password"}"#,
        );
        req.headers_mut().insert(
            "sec-fetch-site",
            axum::http::HeaderValue::from_static("cross-site"),
        );
        let (st, _, _) = call(&mut app, req).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        // Wrong current password: 401, nothing changes.
        let (st, _, body) = call(
            &mut app,
            change(
                &cookie_a,
                r#"{"current_password":"wrong-password","new_password":"brand-new-password"}"#,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
        assert!(body.contains("Current password is wrong"), "{body}");
        // Too short: 400.
        let (st, _, _) = call(
            &mut app,
            change(
                &cookie_a,
                r#"{"current_password":"super-secret-password","new_password":"short"}"#,
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Change keeping other browsers signed in: A gets a new session, B keeps working.
        let (st, hdrs, body) = call(
            &mut app,
            change(&cookie_a, r#"{"current_password":"super-secret-password","new_password":"brand-new-password","sign_out_others":false}"#),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let cookie_a2 = cookie_of(&hdrs);
        assert_ne!(cookie_a2, cookie_a);
        assert_eq!(
            call(&mut app, snapshot_with(&cookie_a)).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&mut app, snapshot_with(&cookie_a2)).await.0,
            StatusCode::OK
        );
        assert_eq!(
            call(&mut app, snapshot_with(&cookie_b)).await.0,
            StatusCode::OK
        );
        assert_eq!(
            call(&mut app, login("brand-new-password")).await.0,
            StatusCode::OK
        );

        // Change signing everyone else out (the default): B is signed out, A stays in.
        let (st, hdrs, body) = call(
            &mut app,
            change(&cookie_a2, r#"{"current_password":"brand-new-password","new_password":"super-secret-password"}"#),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let cookie_a3 = cookie_of(&hdrs);
        assert_eq!(
            call(&mut app, snapshot_with(&cookie_b)).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&mut app, snapshot_with(&cookie_a3)).await.0,
            StatusCode::OK
        );

        // Sessions: two more browsers sign in; the list names each and marks this one.
        let mut req = login("super-secret-password");
        req.headers_mut().insert(
            axum::http::header::USER_AGENT,
            axum::http::HeaderValue::from_static(
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1",
            ),
        );
        let (st, hdrs, _) = call(&mut app, req).await;
        assert_eq!(st, StatusCode::OK);
        let cookie_phone = cookie_of(&hdrs);
        let (_, hdrs, _) = call(&mut app, login("super-secret-password")).await;
        let cookie_c = cookie_of(&hdrs);
        let sessions_with = |cookie: &str| {
            Request::builder()
                .uri("/api/auth/sessions")
                .header(COOKIE, cookie)
                .body(Body::empty())
                .unwrap()
        };
        let (st, _, body) = call(&mut app, sessions_with(&cookie_a3)).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let list: crate::types::SessionsResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(list.sessions.len(), 3, "{body}");
        assert_eq!(list.sessions.iter().filter(|s| s.current).count(), 1);
        assert!(
            list.sessions.iter().any(|s| s.device == "Safari on iPhone"),
            "{body}"
        );
        let phone_id = list
            .sessions
            .iter()
            .find(|s| s.device == "Safari on iPhone")
            .unwrap()
            .id
            .clone();
        let this_id = list.sessions.iter().find(|s| s.current).unwrap().id.clone();
        assert_eq!(
            call(&mut app, sessions_with("parallax_session=nope"))
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );

        let revoke = |cookie: &str, body: String| {
            Request::builder()
                .method("POST")
                .uri("/api/auth/sessions/revoke")
                .header(CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .header(COOKIE, cookie)
                .body(Body::from(body))
                .unwrap()
        };
        // This browser can't revoke itself here; the phone can be signed out.
        let (st, _, _) = call(
            &mut app,
            revoke(&cookie_a3, format!(r#"{{"id":"{this_id}"}}"#)),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _, _) = call(
            &mut app,
            revoke(&cookie_a3, format!(r#"{{"id":"{phone_id}"}}"#)),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            call(&mut app, snapshot_with(&cookie_phone)).await.0,
            StatusCode::UNAUTHORIZED
        );
        let (st, _, _) = call(
            &mut app,
            revoke(&cookie_a3, format!(r#"{{"id":"{phone_id}"}}"#)),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        // From another site: refused.
        let mut req = revoke(&cookie_a3, format!(r#"{{"id":"{phone_id}"}}"#));
        req.headers_mut().insert(
            "sec-fetch-site",
            axum::http::HeaderValue::from_static("cross-site"),
        );
        assert_eq!(call(&mut app, req).await.0, StatusCode::FORBIDDEN);

        // Sign out everywhere else: C is out, this browser stays in.
        let (st, _, _) = call(
            &mut app,
            Request::builder()
                .method("POST")
                .uri("/api/auth/sessions/revoke-others")
                .header("sec-fetch-site", "same-origin")
                .header(COOKIE, &cookie_a3)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            call(&mut app, snapshot_with(&cookie_c)).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&mut app, snapshot_with(&cookie_a3)).await.0,
            StatusCode::OK
        );
        let (_, _, body) = call(&mut app, sessions_with(&cookie_a3)).await;
        let list: crate::types::SessionsResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(list.sessions.len(), 1, "{body}");

        // Favicon, manifest, and theme boot script serve cleanly with security headers.
        for (uri, ct) in [
            ("/favicon.svg", "image/svg+xml"),
            ("/manifest.webmanifest", "application/manifest+json"),
            ("/assets/theme.js", "text/javascript"),
        ] {
            let (st, hdrs, body) = call(
                &mut app,
                Request::builder().uri(uri).body(Body::empty()).unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{uri}");
            assert!(
                hdrs.get(CONTENT_TYPE)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains(ct),
                "{uri}"
            );
            assert!(!body.is_empty(), "{uri}");
        }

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
            Arc::new(FakeBackend::new(cfg, 1)),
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
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            .await
            .unwrap();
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
