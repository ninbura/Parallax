//! Browser HTTP, History routing, `localStorage` theme, clipboard, and SSE
//! helpers for the WASM bundle, using `web-sys` directly with no extra crates.

use serde::de::DeserializeOwned;
use serde::Serialize;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{Headers, Request, RequestCredentials, RequestInit, RequestMode, Response};

use crate::types::ErrorReply;

const THEME_STORAGE_KEY: &str = "parallax-theme";
const SIDEBAR_STORAGE_KEY: &str = "parallax-sidebar";
const TABS_STORAGE_KEY: &str = "parallax-tabs";
const WORKSPACE_STORAGE_KEY: &str = "parallax-workspace";
/// Bump when the workspace's saved shape changes in a way old saves can't be read as.
const WORKSPACE_VERSION: u32 = 1;

/// The open tabs and splits as kept in `localStorage`, with the version they were written under.
#[derive(serde::Serialize, serde::Deserialize)]
struct StoredWorkspace {
    v: u32,
    workspace: crate::ui::workspace::WorkspaceState,
}
const SIDEBAR_AUTO_STORAGE_KEY: &str = "parallax-sidebar-auto";
const LAYOUTS_STORAGE_KEY: &str = "parallax-layouts";
const DARK_THEME_COLOR: &str = "#0c0c0c";
const LIGHT_THEME_COLOR: &str = "#f4f5f7";

/// Structured client error returned by API helpers so callers can handle
/// HTTP 401 (expired session) and HTTP 409 (revision conflict) specifically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub status: u16,
    pub message: String,
    pub current_revision: Option<u64>,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

pub async fn get_json<T: DeserializeOwned>(url: &str) -> Result<T, ApiError> {
    send_json::<(), T>("GET", url, None).await
}

pub async fn post_json<B: Serialize, T: DeserializeOwned>(
    url: &str,
    body: &B,
) -> Result<T, ApiError> {
    send_json("POST", url, Some(body)).await
}

pub async fn post_no_body_json<T: DeserializeOwned>(url: &str) -> Result<T, ApiError> {
    send_json::<(), T>("POST", url, None).await
}

pub async fn post_empty(url: &str) -> Result<(), ApiError> {
    let window = web_sys::window().ok_or_else(|| net_err("browser window unavailable"))?;
    let opts = RequestInit::new();
    opts.set_method("POST");
    opts.set_mode(RequestMode::SameOrigin);
    opts.set_credentials(RequestCredentials::SameOrigin);

    let headers = Headers::new().map_err(|_| net_err("creating headers failed"))?;
    let _ = headers.set("X-Parallax-Ui", "1");
    opts.set_headers(&headers);

    let req = Request::new_with_str_and_init(url, &opts)
        .map_err(|_| net_err("building POST request failed"))?;
    let resp_val = JsFuture::from(window.fetch_with_request(&req))
        .await
        .map_err(|_| {
            net_err("Can't reach the gateway. It may be restarting; this clears when it's back.")
        })?;
    let resp: Response = resp_val
        .dyn_into()
        .map_err(|_| net_err("unexpected fetch response"))?;
    if !resp.ok() {
        return Err(read_error(resp).await);
    }
    Ok(())
}

async fn send_json<B: Serialize, T: DeserializeOwned>(
    method: &str,
    url: &str,
    body: Option<&B>,
) -> Result<T, ApiError> {
    let window = web_sys::window().ok_or_else(|| net_err("browser window unavailable"))?;
    let opts = RequestInit::new();
    opts.set_method(method);
    opts.set_mode(RequestMode::SameOrigin);
    opts.set_credentials(RequestCredentials::SameOrigin);

    let headers = Headers::new().map_err(|_| net_err("creating headers failed"))?;
    let _ = headers.set("Accept", "application/json");
    let _ = headers.set("X-Parallax-Ui", "1");
    if let Some(payload) = body {
        let json = serde_json::to_string(payload)
            .map_err(|e| net_err(format!("encoding request body: {e}")))?;
        let _ = headers.set("Content-Type", "application/json");
        opts.set_body(&wasm_bindgen::JsValue::from_str(&json));
    }
    opts.set_headers(&headers);

    let req = Request::new_with_str_and_init(url, &opts)
        .map_err(|_| net_err("building request failed"))?;
    let resp_val = JsFuture::from(window.fetch_with_request(&req))
        .await
        .map_err(|_| {
            net_err("Can't reach the gateway. It may be restarting; this clears when it's back.")
        })?;
    let resp: Response = resp_val
        .dyn_into()
        .map_err(|_| net_err("unexpected fetch response"))?;

    if !resp.ok() {
        return Err(read_error(resp).await);
    }

    let text_promise = resp
        .text()
        .map_err(|_| net_err("reading response text failed"))?;
    let text_val = JsFuture::from(text_promise)
        .await
        .map_err(|_| net_err("awaiting response body failed"))?;
    let text = text_val.as_string().unwrap_or_default();
    serde_json::from_str(&text).map_err(|e| net_err(format!("parsing server reply: {e}")))
}

fn net_err(msg: impl Into<String>) -> ApiError {
    ApiError {
        status: 0,
        message: msg.into(),
        current_revision: None,
    }
}

async fn read_error(resp: Response) -> ApiError {
    let status = resp.status();
    if let Ok(promise) = resp.text() {
        if let Ok(val) = JsFuture::from(promise).await {
            if let Some(text) = val.as_string() {
                if let Ok(parsed) = serde_json::from_str::<ErrorReply>(&text) {
                    return ApiError {
                        status,
                        message: parsed.error,
                        current_revision: parsed.current_revision,
                    };
                }
                if !text.trim().is_empty() {
                    return ApiError {
                        status,
                        message: text,
                        current_revision: None,
                    };
                }
            }
        }
    }
    ApiError {
        status,
        message: format!("request failed (HTTP {status})"),
        current_revision: None,
    }
}

/// Read the current browser pathname (e.g. `"/peers"`).
pub fn current_pathname() -> String {
    web_sys::window()
        .and_then(|w| w.location().pathname().ok())
        .unwrap_or_else(|| "/".to_string())
}

/// Put `path` in the address bar without adding a step to the browser's history (for changes the user did not
/// ask for as navigation, such as the pointer moving onto another pane).
#[cfg(feature = "web")]
pub fn replace_path(path: &str) {
    if let Some(window) = web_sys::window() {
        if let Ok(history) = window.history() {
            let _ = history.replace_state_with_url(&wasm_bindgen::JsValue::NULL, "", Some(path));
        }
    }
}

/// Push a new same-origin path onto `window.history` when it differs from the
/// current pathname.
pub fn push_path(path: &str) {
    let Some(window) = web_sys::window() else {
        return;
    };
    if window.location().pathname().ok().as_deref() == Some(path) {
        return;
    }
    if let Ok(history) = window.history() {
        let _ = history.push_state_with_url(&wasm_bindgen::JsValue::NULL, "", Some(path));
    }
}

/// Update `document.title` when navigating between views.
pub fn set_document_title(title: &str) {
    if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
        doc.set_title(title);
    }
}

/// Swap the browser tab favicon to reflect non-nominal gateway states
/// (`"connecting"`, `"disconnected"`, `"attention"`), or pass `None` to
/// display the crisp vector colored Parallax Bead favicon.
pub fn set_gateway_favicon(state: Option<&str>) {
    let Some(doc) = web_sys::window().and_then(|w| w.document()) else {
        return;
    };
    let (png32_href, svg_href) = match state {
        Some(s) => (format!("/favicon-{s}-32.png"), format!("/favicon-{s}.svg")),
        None => (
            "/brand/mark-color-32.png".to_string(),
            "/brand/mark-color.svg".to_string(),
        ),
    };
    for (id, href) in [
        ("px-fav-32", png32_href.as_str()),
        ("px-fav-svg", svg_href.as_str()),
    ] {
        if let Some(el) = doc.get_element_by_id(id) {
            let _ = el.set_attribute("href", href);
        }
    }
}

/// Read the persisted Light Pearl preference from `localStorage`.
pub fn load_theme_light() -> bool {
    let Some(window) = web_sys::window() else {
        return false;
    };
    window
        .document()
        .and_then(|d| d.document_element())
        .is_some_and(|el| el.class_list().contains("light"))
}

/// The saved theme choice: "light", "dark" or "system" (nothing saved means system).
pub fn load_theme_mode() -> &'static str {
    let stored = web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(THEME_STORAGE_KEY).ok().flatten());
    match stored.as_deref() {
        Some("light") => "light",
        Some("dark") => "dark",
        _ => "system",
    }
}

/// Save a theme choice ("light", "dark" or "system") and set the `.light` class on `<html>`
/// to match. Returns whether the page is now light.
pub fn apply_theme_mode(mode: &str) -> bool {
    let Some(window) = web_sys::window() else {
        return false;
    };
    if let Ok(Some(storage)) = window.local_storage() {
        let _ = storage.set_item(THEME_STORAGE_KEY, mode);
    }
    let light = match mode {
        "light" => true,
        "dark" => false,
        _ => window
            .match_media("(prefers-color-scheme: light)")
            .ok()
            .flatten()
            .is_some_and(|q| q.matches()),
    };
    let Some(doc) = window.document() else {
        return light;
    };
    if let Some(root) = doc.document_element() {
        let list = root.class_list();
        if light {
            let _ = list.add_1("light");
        } else {
            let _ = list.remove_1("light");
        }
    }
    if let Ok(Some(meta)) = doc.query_selector(r#"meta[name="theme-color"]"#) {
        let _ = meta.set_attribute(
            "content",
            if light {
                LIGHT_THEME_COLOR
            } else {
                DARK_THEME_COLOR
            },
        );
    }
    light
}

/// Toggle the `.light` class on `<html>`, update `<meta name="theme-color">`, and persist the selection in
/// localStorage (an explicit choice, so it stops following the system).
pub fn apply_theme_class(light: bool) {
    apply_theme_mode(if light { "light" } else { "dark" });
}

/// The arrangement of tabs and splits left open last time, if one was saved under the current version.
pub fn load_workspace() -> Option<crate::ui::workspace::WorkspaceState> {
    let raw = web_sys::window()?
        .local_storage()
        .ok()
        .flatten()?
        .get_item(WORKSPACE_STORAGE_KEY)
        .ok()
        .flatten()?;
    let stored = serde_json::from_str::<StoredWorkspace>(&raw).ok()?;
    (stored.v == WORKSPACE_VERSION).then(|| {
        let mut ws = stored.workspace;
        ws.normalize();
        ws
    })
}

/// Remember the current arrangement of tabs and splits in `localStorage`.
pub fn save_workspace(ws: &crate::ui::workspace::WorkspaceState) {
    let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) else {
        return;
    };
    let stored = StoredWorkspace {
        v: WORKSPACE_VERSION,
        workspace: ws.clone(),
    };
    if let Ok(json) = serde_json::to_string(&stored) {
        let _ = storage.set_item(WORKSPACE_STORAGE_KEY, &json);
    }
}

/// Whether tabs and split panes are turned on (the default; "off" is the only saved value that turns them off).
pub fn load_tabs_enabled() -> bool {
    web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(TABS_STORAGE_KEY).ok().flatten())
        .is_none_or(|v| v != "off")
}

/// Persist the tabs-and-splits preference in `localStorage`.
pub fn save_tabs_enabled(on: bool) {
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        let _ = storage.set_item(TABS_STORAGE_KEY, if on { "on" } else { "off" });
    }
}

/// Read the persisted desktop sidebar expansion preference from `localStorage`.
pub fn load_sidebar_expanded() -> bool {
    let Some(window) = web_sys::window() else {
        return false;
    };
    if let Ok(Some(storage)) = window.local_storage() {
        if let Ok(Some(val)) = storage.get_item(SIDEBAR_STORAGE_KEY) {
            return val == "expanded";
        }
    }
    false
}

/// Persist the desktop sidebar expansion preference in `localStorage`.
pub fn save_sidebar_expanded(expanded: bool) {
    let Some(window) = web_sys::window() else {
        return;
    };
    if let Ok(Some(storage)) = window.local_storage() {
        let _ = storage.set_item(
            SIDEBAR_STORAGE_KEY,
            if expanded { "expanded" } else { "collapsed" },
        );
    }
}

/// Read the persisted sidebar auto-expand configuration from `localStorage`.
/// Defaults to enabled at `XL` (`>= 1920px`).
pub fn load_sidebar_auto_expand() -> crate::ui::settings::SidebarAutoExpandConfig {
    let Some(window) = web_sys::window() else {
        return crate::ui::settings::SidebarAutoExpandConfig::default();
    };
    let Ok(Some(storage)) = window.local_storage() else {
        return crate::ui::settings::SidebarAutoExpandConfig::default();
    };
    let Ok(Some(raw)) = storage.get_item(SIDEBAR_AUTO_STORAGE_KEY) else {
        return crate::ui::settings::SidebarAutoExpandConfig::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

/// Persist the sidebar auto-expand configuration in `localStorage`.
pub fn save_sidebar_auto_expand(cfg: crate::ui::settings::SidebarAutoExpandConfig) {
    let Some(window) = web_sys::window() else {
        return;
    };
    if let Ok(Some(storage)) = window.local_storage() {
        if let Ok(json) = serde_json::to_string(&cfg) {
            let _ = storage.set_item(SIDEBAR_AUTO_STORAGE_KEY, &json);
        }
    }
}

/// Current browser viewport width in CSS pixels (`window.innerWidth`).
pub fn viewport_width() -> Option<u32> {
    let w = web_sys::window()?.inner_width().ok()?.as_f64()?;
    if w.is_finite() && w >= 0.0 {
        Some(w.round() as u32)
    } else {
        None
    }
}

/// Load saved workspace split layouts from `localStorage`.
pub fn load_saved_layouts() -> Vec<crate::ui::workspace::SavedLayout> {
    let Some(window) = web_sys::window() else {
        return Vec::new();
    };
    let Ok(Some(storage)) = window.local_storage() else {
        return Vec::new();
    };
    let Ok(Some(raw)) = storage.get_item(LAYOUTS_STORAGE_KEY) else {
        return Vec::new();
    };
    let mut layouts =
        serde_json::from_str::<Vec<crate::ui::workspace::SavedLayout>>(&raw).unwrap_or_default();
    for layout in &mut layouts {
        layout.workspace.normalize();
    }
    layouts
}

/// Persist saved workspace split layouts in `localStorage`.
pub fn save_saved_layouts(layouts: &[crate::ui::workspace::SavedLayout]) {
    let Some(window) = web_sys::window() else {
        return;
    };
    if let Ok(Some(storage)) = window.local_storage() {
        if let Ok(json) = serde_json::to_string(layouts) {
            let _ = storage.set_item(LAYOUTS_STORAGE_KEY, &json);
        }
    }
}

/// Copy `text` to the browser clipboard using the async Clipboard API.
pub async fn copy_to_clipboard(text: &str) -> Result<(), String> {
    let window = web_sys::window().ok_or_else(|| "browser window unavailable".to_string())?;
    let clipboard = window.navigator().clipboard();
    let promise = clipboard.write_text(text);
    JsFuture::from(promise)
        .await
        .map(|_| ())
        .map_err(|_| "clipboard write blocked by browser".to_string())
}

/// Sleep asynchronously for `ms` milliseconds using `window.setTimeout`.
pub async fn sleep_ms(ms: i32) {
    let Some(window) = web_sys::window() else {
        return;
    };
    let promise = js_sys::Promise::new(&mut |resolve, _reject| {
        let _ = window.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms);
    });
    let _ = JsFuture::from(promise).await;
}

/// Measure a split container's pixel width (horizontal) or height (vertical)
/// via its `data-split-id` attribute so drag-resizing updates ratios smoothly.
pub fn measure_split_extent(split_id: u64, vertical: bool) -> Option<f64> {
    let doc = web_sys::window()?.document()?;
    let sel = format!(r#"[data-split-id="{split_id}"]"#);
    let el = doc.query_selector(&sel).ok()??;
    let size = if vertical {
        f64::from(el.client_height())
    } else {
        f64::from(el.client_width())
    };
    (size > 1.0).then_some(size)
}
