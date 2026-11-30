//! SSR HTML entrypoints, embedded static assets, anti-FOWT theme boot script,
//! health check, and PWA manifest/favicon hooks.

use axum::extract::{Path as AxumPath, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{Html, IntoResponse, Response};
use dioxus::prelude::*;

use crate::ui::{NavView, SsrApp};

use super::auth::resolve_auth;
use super::security::{json_error, security_headers, with_security};
use super::snapshot::build_snapshot;
use super::{GuiState, EMBEDDED_ASSETS, HAS_BUNDLED_ASSETS};

const ASSET_BOOT_JS: &str =
    "import init from '/assets/parallax_gui_web.js';\ninit({ module_or_path: '/assets/parallax_gui_web_bg.wasm' });\n";

/// Tiny synchronous `<head>` script (same-origin `'self'`, no inline CSP
/// exception needed) that restores the persisted Light Pearl / Dark Slate class
/// before first paint to prevent a flash of the wrong theme.
const ASSET_THEME_JS: &str =
    "try{if(localStorage.getItem('parallax-theme')==='light'){document.documentElement.classList.add('light');}}catch(_){}\n";

const FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none"><rect width="64" height="64" rx="15" fill="#171c26" stroke="#2c3548" stroke-width="2"/><path d="M4 22 L28 31 L26 36 L4 30 Z" fill="#e8263c"/><path d="M27 60 L31 37 L36 39 L35 60 Z" fill="#e8263c"/><circle cx="33" cy="32" r="8.5" fill="#eef1f6"/></svg>"##;

const MANIFEST_JSON: &str = r##"{"name":"Parallax","short_name":"Parallax","start_url":"/","display":"standalone","background_color":"#0b0e13","theme_color":"#0b0e13","icons":[{"src":"/favicon.svg","sizes":"any","type":"image/svg+xml"}]}"##;

pub(crate) async fn healthz() -> Response {
    with_security((StatusCode::OK, "ok").into_response(), "no-store")
}

pub(crate) async fn favicon_svg() -> Response {
    let mut resp = (
        StatusCode::OK,
        [(CONTENT_TYPE, "image/svg+xml; charset=utf-8")],
        FAVICON_SVG,
    )
        .into_response();
    security_headers(resp.headers_mut(), "no-cache");
    resp
}

pub(crate) async fn manifest_webmanifest() -> Response {
    let mut resp = (
        StatusCode::OK,
        [(CONTENT_TYPE, "application/manifest+json; charset=utf-8")],
        MANIFEST_JSON,
    )
        .into_response();
    security_headers(resp.headers_mut(), "no-cache");
    resp
}

pub(crate) async fn asset_boot_js() -> Response {
    let mut resp = (
        StatusCode::OK,
        [(CONTENT_TYPE, "text/javascript; charset=utf-8")],
        ASSET_BOOT_JS,
    )
        .into_response();
    security_headers(resp.headers_mut(), "no-cache");
    resp
}

pub(crate) async fn asset_theme_js() -> Response {
    let mut resp = (
        StatusCode::OK,
        [(CONTENT_TYPE, "text/javascript; charset=utf-8")],
        ASSET_THEME_JS,
    )
        .into_response();
    security_headers(resp.headers_mut(), "no-cache");
    resp
}

pub(crate) async fn asset_embedded(AxumPath(path): AxumPath<String>) -> Response {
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

pub(crate) async fn index_page(
    State(state): State<GuiState>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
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
    let initial_view = NavView::from_path(uri.path());
    let title = format!("{} · Parallax", initial_view.title());
    let rendered = dioxus_ssr::render_element(rsx! {
        SsrApp { auth, snapshot, initial_view }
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
           <meta name=\"viewport\" content=\"width=device-width, initial-scale=1, viewport-fit=cover\">\
           <meta name=\"theme-color\" content=\"#0b0e13\">\
           <title>{title}</title>\
           <link rel=\"icon\" type=\"image/svg+xml\" href=\"/favicon.svg\">\
           <link rel=\"manifest\" href=\"/manifest.webmanifest\">\
           <script src=\"/assets/theme.js\"></script>\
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
