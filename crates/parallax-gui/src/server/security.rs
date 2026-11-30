//! Security headers, CSRF same-origin middleware, session cookie helpers,
//! setup token persistence, and login throttling.

use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, COOKIE, HOST, ORIGIN};
use axum::http::{Extensions, HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use parallax_core::secret::Secret;
use rand::Rng;

use crate::types::ErrorReply;

use super::GuiState;

pub(crate) const SESSION_COOKIE: &str = "parallax_session";
pub(crate) const LOGIN_FREE_ATTEMPTS: u32 = 5;
pub(crate) const LOGIN_BASE_BACKOFF_SECS: u64 = 5;
pub(crate) const LOGIN_MAX_BACKOFF_SECS: u64 = 60;

/// Peer TCP socket address attached to each request by [`super::serve`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct PeerAddr(pub(crate) SocketAddr);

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
    pub(crate) fn expose_for_test(&self) -> Option<String> {
        self.current
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.expose().to_string()))
    }
}

#[derive(Debug, Default)]
pub(crate) struct LoginThrottle {
    failures: u32,
    locked_until: Option<Instant>,
}

impl LoginThrottle {
    pub(crate) fn check(&self, now: Instant) -> Option<u64> {
        let until = self.locked_until?;
        if until > now {
            Some(until.duration_since(now).as_secs().max(1))
        } else {
            None
        }
    }

    pub(crate) fn record_failure(&mut self, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        if self.failures >= LOGIN_FREE_ATTEMPTS {
            let shift = (self.failures - LOGIN_FREE_ATTEMPTS).min(4);
            let secs = (LOGIN_BASE_BACKOFF_SECS << shift).min(LOGIN_MAX_BACKOFF_SECS);
            self.locked_until = Some(now + Duration::from_secs(secs));
        }
    }

    pub(crate) fn reset(&mut self) {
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

pub(crate) fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub(crate) fn security_headers(headers: &mut HeaderMap, cache_control: &'static str) {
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

pub(crate) fn with_security(mut resp: Response, cache_control: &'static str) -> Response {
    security_headers(resp.headers_mut(), cache_control);
    resp
}

pub(crate) fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    with_security(
        (
            status,
            Json(ErrorReply {
                error: message.into(),
                current_revision: None,
            }),
        )
            .into_response(),
        "no-store",
    )
}

pub(crate) fn json_conflict(current_revision: u64) -> Response {
    with_security(
        (
            StatusCode::CONFLICT,
            Json(ErrorReply {
                error: format!(
                    "Configuration changed on the gateway (now at revision {current_revision}); reload and try again."
                ),
                current_revision: Some(current_revision),
            }),
        )
            .into_response(),
        "no-store",
    )
}

pub(crate) fn extract_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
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

pub(crate) fn is_loopback_peer(state: &GuiState, ext: &Extensions) -> bool {
    match ext.get::<PeerAddr>() {
        Some(PeerAddr(addr)) => addr.ip().is_loopback(),
        None => state.listen_is_loopback,
    }
}

/// Extract the connected client's IPv4 address (including IPv4-mapped IPv6), if known.
pub(crate) fn peer_ipv4(ext: &Extensions) -> Option<Ipv4Addr> {
    let PeerAddr(addr) = ext.get::<PeerAddr>()?;
    match addr.ip() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }
}

/// Axum middleware enforcing [`check_same_origin`] on every non-`GET`/`HEAD`/`OPTIONS`
/// request so all mutating endpoints receive uniform CSRF protection.
pub(crate) async fn csrf_middleware(
    State(state): State<GuiState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        if let Err(msg) = check_same_origin(&state, req.headers(), req.extensions()) {
            return json_error(StatusCode::FORBIDDEN, msg);
        }
    }
    next.run(req).await
}

/// Verify browser same-origin headers on state-changing routes to block
/// cross-site CSRF requests.
pub(crate) fn check_same_origin(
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
        let Some((origin_scheme, rest)) = origin.split_once("://") else {
            return Err("Origin header is not permitted.");
        };
        let expected_scheme = if is_https_request(state, headers, ext) {
            "https"
        } else {
            "http"
        };
        if !origin_scheme.eq_ignore_ascii_case(expected_scheme) {
            return Err("Cross-origin request rejected.");
        }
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
pub(crate) fn is_https_request(state: &GuiState, headers: &HeaderMap, ext: &Extensions) -> bool {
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

pub(crate) fn session_cookie_header(
    token: &str,
    max_age: i64,
    secure: bool,
) -> Option<HeaderValue> {
    let secure_attr = if secure { "; Secure" } else { "" };
    let val = format!(
        "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}{secure_attr}"
    );
    HeaderValue::from_str(&val).ok()
}
