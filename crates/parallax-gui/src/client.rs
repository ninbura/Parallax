//! Browser HTTP, History routing, `localStorage` theme, clipboard, and SSE
//! helpers for the WASM bundle, using `web-sys` directly with no extra crates.

use serde::de::DeserializeOwned;
use serde::Serialize;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{Headers, Request, RequestCredentials, RequestInit, RequestMode, Response};

use crate::types::ErrorReply;

const THEME_STORAGE_KEY: &str = "parallax-theme";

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
        .map_err(|_| net_err("network request failed"))?;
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
        .map_err(|_| net_err("network request failed"))?;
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

/// Read the persisted Light Pearl preference from `localStorage`.
pub fn load_theme_light() -> bool {
    let Some(window) = web_sys::window() else {
        return false;
    };
    if let Ok(Some(storage)) = window.local_storage() {
        if let Ok(Some(val)) = storage.get_item(THEME_STORAGE_KEY) {
            return val == "light";
        }
    }
    window
        .document()
        .and_then(|d| d.document_element())
        .is_some_and(|el| el.class_list().contains("light"))
}

/// Toggle the `.light` class on `<html>` and persist the selection in
/// `localStorage`.
pub fn apply_theme_class(light: bool) {
    let Some(window) = web_sys::window() else {
        return;
    };
    if let Ok(Some(storage)) = window.local_storage() {
        let _ = storage.set_item(THEME_STORAGE_KEY, if light { "light" } else { "dark" });
    }
    let Some(doc) = window.document() else {
        return;
    };
    let Some(root) = doc.document_element() else {
        return;
    };
    let list = root.class_list();
    if light {
        let _ = list.add_1("light");
    } else {
        let _ = list.remove_1("light");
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
