//! Authentication endpoints (`/api/auth/*`) and session validation helper.

use std::sync::Arc;
use std::time::Instant;

use axum::extract::State;
use axum::http::header::SET_COOKIE;
use axum::http::{Extensions, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use parallax_core::secret::Secret;
use parallax_store::gui_auth::{hash_password, verify_password, ADMIN_USER, SESSION_TTL_SECS};

use crate::types::{AuthStatus, PasswordRequest};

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
