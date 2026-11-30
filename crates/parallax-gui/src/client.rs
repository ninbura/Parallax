//! Browser HTTP client for the WASM bundle, using `web-sys` `fetch` directly
//! so no extra HTTP client crate is needed.

use serde::de::DeserializeOwned;
use serde::Serialize;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{Headers, Request, RequestCredentials, RequestInit, RequestMode, Response};

use crate::types::ErrorReply;

pub async fn get_json<T: DeserializeOwned>(url: &str) -> Result<T, String> {
    send_json::<(), T>("GET", url, None).await
}

pub async fn post_json<B: Serialize, T: DeserializeOwned>(
    url: &str,
    body: &B,
) -> Result<T, String> {
    send_json("POST", url, Some(body)).await
}

pub async fn post_empty(url: &str) -> Result<(), String> {
    let window = web_sys::window().ok_or_else(|| "browser window unavailable".to_string())?;
    let opts = RequestInit::new();
    opts.set_method("POST");
    opts.set_mode(RequestMode::SameOrigin);
    opts.set_credentials(RequestCredentials::SameOrigin);

    let headers = Headers::new().map_err(|_| "creating headers failed".to_string())?;
    let _ = headers.set("X-Parallax-Ui", "1");
    opts.set_headers(&headers);

    let req = Request::new_with_str_and_init(url, &opts)
        .map_err(|_| "building POST request failed".to_string())?;
    let resp_val = JsFuture::from(window.fetch_with_request(&req))
        .await
        .map_err(|_| "network request failed".to_string())?;
    let resp: Response = resp_val
        .dyn_into()
        .map_err(|_| "unexpected fetch response".to_string())?;
    if !resp.ok() {
        return Err(read_error(resp).await);
    }
    Ok(())
}

async fn send_json<B: Serialize, T: DeserializeOwned>(
    method: &str,
    url: &str,
    body: Option<&B>,
) -> Result<T, String> {
    let window = web_sys::window().ok_or_else(|| "browser window unavailable".to_string())?;
    let opts = RequestInit::new();
    opts.set_method(method);
    opts.set_mode(RequestMode::SameOrigin);
    opts.set_credentials(RequestCredentials::SameOrigin);

    let headers = Headers::new().map_err(|_| "creating headers failed".to_string())?;
    let _ = headers.set("Accept", "application/json");
    let _ = headers.set("X-Parallax-Ui", "1");
    if let Some(payload) = body {
        let json =
            serde_json::to_string(payload).map_err(|e| format!("encoding request body: {e}"))?;
        let _ = headers.set("Content-Type", "application/json");
        opts.set_body(&wasm_bindgen::JsValue::from_str(&json));
    }
    opts.set_headers(&headers);

    let req = Request::new_with_str_and_init(url, &opts)
        .map_err(|_| "building request failed".to_string())?;
    let resp_val = JsFuture::from(window.fetch_with_request(&req))
        .await
        .map_err(|_| "network request failed".to_string())?;
    let resp: Response = resp_val
        .dyn_into()
        .map_err(|_| "unexpected fetch response".to_string())?;

    if !resp.ok() {
        return Err(read_error(resp).await);
    }

    let text_promise = resp
        .text()
        .map_err(|_| "reading response text failed".to_string())?;
    let text_val = JsFuture::from(text_promise)
        .await
        .map_err(|_| "awaiting response body failed".to_string())?;
    let text = text_val.as_string().unwrap_or_default();
    serde_json::from_str(&text).map_err(|e| format!("parsing server reply: {e}"))
}

async fn read_error(resp: Response) -> String {
    let status = resp.status();
    if let Ok(promise) = resp.text() {
        if let Ok(val) = JsFuture::from(promise).await {
            if let Some(text) = val.as_string() {
                if let Ok(parsed) = serde_json::from_str::<ErrorReply>(&text) {
                    return parsed.error;
                }
                if !text.trim().is_empty() {
                    return text;
                }
            }
        }
    }
    format!("request failed (HTTP {status})")
}

/// Toggle the `.light` class on `<html>` to switch between Aperture Dark Slate
/// and Light Pearl.
pub fn apply_theme_class(light: bool) {
    let Some(window) = web_sys::window() else {
        return;
    };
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
