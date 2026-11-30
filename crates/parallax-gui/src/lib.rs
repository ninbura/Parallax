//! Parallax built-in Dioxus 0.7 fullstack web GUI (ADR 0019).
//!
//! Shares the same Dioxus `rsx!` UI tree between server-side rendering
//! (`server` feature, hosted inside `parallax daemon` via Axum) and the
//! compiled WebAssembly browser client (`web` feature, embedded into the
//! single `parallax` binary).

#![warn(missing_debug_implementations, rust_2018_idioms)]

#[cfg(feature = "web")]
mod client;
#[cfg(feature = "server")]
pub mod server;
pub mod types;
pub mod ui;

#[cfg(feature = "server")]
pub use server::{
    serve, ApplyOutcome, GuiBackend, GuiState, SetupToken, SnapshotView, StateEvent, WriteError,
};

/// Boot the Dioxus browser runtime on `#main`, clearing the SSR fallback first
/// so the interactive client replaces it rather than appending a second tree.
#[cfg(feature = "web")]
pub fn launch_web() {
    if let Some(el) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.get_element_by_id("main"))
    {
        el.set_inner_html("");
    }
    dioxus_web::launch::launch_cfg(ui::App, dioxus_web::Config::new());
}
