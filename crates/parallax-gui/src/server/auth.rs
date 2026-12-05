//! Authentication endpoints (`/api/auth/*`) and session validation helper.

use std::sync::Arc;
use std::time::Instant;

use axum::extract::State;
use axum::http::header::SET_COOKIE;
use axum::http::{Extensions, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use parallax_core::secret::Secret;
use parallax_store::gui_auth::{
    hash_password, verify_password, GuiAuthStore, ADMIN_USER, SESSION_TTL_SECS,
};

use crate::types::{
    AuthStatus, ChangePasswordRequest, PasswordRequest, PeerIconRequest, PeerIcons,
    RevokeSessionRequest, SessionRow, SessionsResponse,
};

use super::security::{
    extract_cookie, is_https_request, json_error, now_unix_secs, session_cookie_header,
    with_security, SESSION_COOKIE,
};
use super::{GuiState, ARGON2_WAIT_TIMEOUT};

pub(crate) async fn resolve_auth(
    state: &GuiState,
    headers: &HeaderMap,
) -> Result<AuthStatus, String> {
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

/// Resolve and require an authenticated session, returning a `401` or `500`
/// JSON error response when not signed in.
#[allow(clippy::result_large_err)]
pub(crate) async fn require_auth(
    state: &GuiState,
    headers: &HeaderMap,
) -> Result<AuthStatus, Response> {
    let auth = resolve_auth(state, headers)
        .await
        .map_err(|e| json_error(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if !auth.authenticated {
        return Err(json_error(StatusCode::UNAUTHORIZED, "Sign in required."));
    }
    Ok(auth)
}

pub(crate) async fn api_auth_status(State(state): State<GuiState>, headers: HeaderMap) -> Response {
    match resolve_auth(&state, &headers).await {
        Ok(st) => with_security(Json(st).into_response(), "no-store"),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

pub(crate) async fn api_auth_setup(
    State(state): State<GuiState>,
    headers: HeaderMap,
    ext: Extensions,
    Json(body): Json<PasswordRequest>,
) -> Response {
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
    let _ = state
        .auth
        .label_session(token.expose(), &device_label(&headers))
        .await;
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

pub(crate) async fn api_auth_login(
    State(state): State<GuiState>,
    headers: HeaderMap,
    ext: Extensions,
    Json(body): Json<PasswordRequest>,
) -> Response {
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
    let _ = state
        .auth
        .label_session(token.expose(), &device_label(&headers))
        .await;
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

/// `POST /api/auth/password`: change the admin password from a signed-in browser. The current
/// password is checked first (under the sign-in throttle), so an open session alone can't take
/// the account. This browser gets a fresh session; other browsers are signed out unless
/// `sign_out_others` is false.
pub(crate) async fn api_auth_password(
    State(state): State<GuiState>,
    headers: HeaderMap,
    ext: Extensions,
    Json(body): Json<ChangePasswordRequest>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }
    let Some(current_token) = extract_cookie(&headers, SESSION_COOKIE).map(str::to_owned) else {
        return json_error(StatusCode::UNAUTHORIZED, "Sign in required.");
    };
    if let Ok(throttle) = state.login_throttle.lock() {
        if let Some(wait_secs) = throttle.check(Instant::now()) {
            return json_error(
                StatusCode::TOO_MANY_REQUESTS,
                format!("Too many wrong passwords; try again in {wait_secs}s."),
            );
        }
    }
    let creds = match state.auth.user_credentials(ADMIN_USER).await {
        Ok(Some(c)) => c,
        Ok(None) => return json_error(StatusCode::CONFLICT, "No admin account exists."),
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let (uid, stored_hash, expected_gen) = creds;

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

    let current = Secret::new(body.current_password);
    let ok = tokio::task::spawn_blocking(move || verify_password(&current, &stored_hash))
        .await
        .unwrap_or(false);
    if !ok {
        if let Ok(mut throttle) = state.login_throttle.lock() {
            throttle.record_failure(Instant::now());
        }
        return json_error(StatusCode::UNAUTHORIZED, "Current password is wrong.");
    }
    if let Ok(mut throttle) = state.login_throttle.lock() {
        throttle.reset();
    }

    let new_pw = Secret::new(body.new_password);
    let password_hash = match tokio::task::spawn_blocking(move || hash_password(&new_pw)).await {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => return json_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("hashing task failed: {e}"),
            )
        }
    };
    let token = match state
        .auth
        .change_admin_password(
            uid,
            expected_gen,
            &password_hash,
            &current_token,
            body.sign_out_others,
            now_unix_secs(),
            SESSION_TTL_SECS,
        )
        .await
    {
        Ok(Some(t)) => t,
        Ok(None) => {
            return json_error(
                StatusCode::CONFLICT,
                "The password was changed somewhere else meanwhile; sign in again.",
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
    let _ = state
        .auth
        .label_session(token.expose(), &device_label(&headers))
        .await;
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

/// "Chrome on Windows" from a User-Agent header; "Unknown browser" when it can't tell.
pub(crate) fn device_label(headers: &HeaderMap) -> String {
    let ua = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let browser = if ua.contains("Edg/") {
        Some("Edge")
    } else if ua.contains("OPR/") {
        Some("Opera")
    } else if ua.contains("Firefox/") {
        Some("Firefox")
    } else if ua.contains("Chrome/") || ua.contains("CriOS/") {
        Some("Chrome")
    } else if ua.contains("Safari/") {
        Some("Safari")
    } else if ua.contains("curl/") {
        Some("curl")
    } else {
        None
    };
    let os = if ua.contains("iPhone") {
        Some("iPhone")
    } else if ua.contains("iPad") {
        Some("iPad")
    } else if ua.contains("Android") {
        Some("Android")
    } else if ua.contains("Windows") {
        Some("Windows")
    } else if ua.contains("Mac OS X") || ua.contains("Macintosh") {
        Some("Mac")
    } else if ua.contains("CrOS") {
        Some("ChromeOS")
    } else if ua.contains("Linux") {
        Some("Linux")
    } else {
        None
    };
    match (browser, os) {
        (Some(b), Some(o)) => format!("{b} on {o}"),
        (Some(b), None) => b.to_string(),
        (None, Some(o)) => format!("A browser on {o}"),
        (None, None) => "Unknown browser".to_string(),
    }
}

/// "just now", "5 min ago", "3 h ago", "2 days ago".
fn ago(secs: i64) -> String {
    let s = secs.max(0);
    if s < 60 {
        "just now".into()
    } else if s < 3600 {
        format!("{} min ago", s / 60)
    } else if s < 86_400 {
        format!("{} h ago", s / 3600)
    } else {
        let d = s / 86_400;
        format!("{d} {} ago", if d == 1 { "day" } else { "days" })
    }
}

/// `GET /api/auth/sessions`: every signed-in admin browser, this one marked.
pub(crate) async fn api_auth_sessions(
    State(state): State<GuiState>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }
    sessions_json(&state, &headers).await
}

/// The sessions list as JSON, this browser marked.
async fn sessions_json(state: &GuiState, headers: &HeaderMap) -> Response {
    let current = extract_cookie(headers, SESSION_COOKIE)
        .map(GuiAuthStore::session_id)
        .unwrap_or_default();
    let now = now_unix_secs();
    let list = match state.auth.list_sessions(now).await {
        Ok(l) => l,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let sessions = list
        .into_iter()
        .map(|s| SessionRow {
            current: s.id == current,
            id: s.id,
            device: s.device.unwrap_or_else(|| "Unknown browser".into()),
            signed_in: ago(now - s.created_at),
        })
        .collect();
    with_security(
        Json(SessionsResponse { sessions }).into_response(),
        "no-store",
    )
}

/// `POST /api/auth/sessions/revoke`: sign one other browser out, answering with the new list.
/// This browser signs out with `/api/auth/logout` instead.
pub(crate) async fn api_auth_revoke_session(
    State(state): State<GuiState>,
    headers: HeaderMap,
    Json(body): Json<RevokeSessionRequest>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }
    let current = extract_cookie(&headers, SESSION_COOKIE)
        .map(GuiAuthStore::session_id)
        .unwrap_or_default();
    if body.id == current {
        return json_error(
            StatusCode::BAD_REQUEST,
            "That's this browser; use Sign out instead.",
        );
    }
    match state.auth.delete_session_by_id(&body.id).await {
        Ok(true) => sessions_json(&state, &headers).await,
        Ok(false) => json_error(StatusCode::NOT_FOUND, "That session has already ended."),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// `POST /api/auth/sessions/revoke-others`: sign out every browser but this one, answering
/// with the new list.
pub(crate) async fn api_auth_revoke_others(
    State(state): State<GuiState>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }
    let Some(current) = extract_cookie(&headers, SESSION_COOKIE) else {
        return json_error(StatusCode::UNAUTHORIZED, "Sign in required.");
    };
    match state.auth.delete_other_sessions(current).await {
        Ok(_) => sessions_json(&state, &headers).await,
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(crate) async fn api_auth_logout(
    State(state): State<GuiState>,
    headers: HeaderMap,
    ext: Extensions,
) -> Response {
    if let Some(tok) = extract_cookie(&headers, SESSION_COOKIE) {
        let _ = state.auth.delete_session(tok).await;
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    if let Some(cookie) = session_cookie_header("", 0, is_https_request(&state, &headers, &ext)) {
        resp.headers_mut().insert(SET_COOKIE, cookie);
    }
    with_security(resp, "no-store")
}

async fn peer_icons_json(state: &GuiState) -> Response {
    match state.auth.peer_icons().await {
        Ok(list) => with_security(
            Json(list.into_iter().collect::<PeerIcons>()).into_response(),
            "no-store",
        ),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// `GET /api/peer-icons`: the device icon chosen for each peer.
pub(crate) async fn api_peer_icons(State(state): State<GuiState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }
    peer_icons_json(&state).await
}

/// `POST /api/peer-icons`: choose a peer's device icon (or clear it), answering with the new
/// set. Only the GUI's own picture of the peer changes; the gateway's configuration does not.
pub(crate) async fn api_set_peer_icon(
    State(state): State<GuiState>,
    headers: HeaderMap,
    Json(body): Json<PeerIconRequest>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }
    if let Some(icon) = body.icon.as_deref() {
        let known = crate::ui::device_icons::DEVICE_ICONS
            .iter()
            .any(|(key, _, _)| *key == icon);
        if !known {
            return json_error(StatusCode::BAD_REQUEST, "Unknown device icon.");
        }
    }
    let is_peer = state
        .backend
        .snapshot()
        .is_some_and(|view| view.config.peers.iter().any(|p| p.name == body.peer));
    if !is_peer {
        return json_error(StatusCode::NOT_FOUND, "No such peer.");
    }
    match state
        .auth
        .set_peer_icon(&body.peer, body.icon.as_deref())
        .await
    {
        Ok(()) => peer_icons_json(&state).await,
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
