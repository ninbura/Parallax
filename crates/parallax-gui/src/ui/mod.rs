//! Dioxus 0.7 UI components styled with Tailwind CSS v4 (Aperture dark-first
//! palette, UniFi OS-inspired slim icon rail + slide-over inspector drawer).
//!
//! Compiled for both server-side rendering (`dioxus-ssr`) and the browser
//! WebAssembly bundle (`dioxus-web`).

pub mod auth;
pub mod components;
pub mod grants;
pub mod icons;
pub mod inspector;
pub mod logs;
pub mod networks;
pub mod overview;
pub mod peers;
pub mod plan_modal;
pub mod shell;
pub mod topology;

use dioxus::prelude::*;

use crate::types::{AuthStatus, DashboardSnapshot};

use shell::AppShell;

/// Top-level navigation views and their canonical URL paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavView {
    Overview,
    Topology,
    Peers,
    Grants,
    Networks,
    Logs,
}

impl NavView {
    pub fn title(self) -> &'static str {
        match self {
            NavView::Overview => "Overview",
            NavView::Topology => "Topology",
            NavView::Peers => "Peers & Users",
            NavView::Grants => "Grants",
            NavView::Networks => "Networks & Services",
            NavView::Logs => "Activity Logs",
        }
    }

    pub fn path(self) -> &'static str {
        match self {
            NavView::Overview => "/overview",
            NavView::Topology => "/topology",
            NavView::Peers => "/peers",
            NavView::Grants => "/grants",
            NavView::Networks => "/networks",
            NavView::Logs => "/logs",
        }
    }

    pub fn from_path(path: &str) -> Self {
        match path.trim_end_matches('/') {
            "/overview" => NavView::Overview,
            "/peers" => NavView::Peers,
            "/grants" => NavView::Grants,
            "/networks" => NavView::Networks,
            "/logs" => NavView::Logs,
            "" | "/topology" => NavView::Topology,
            _ => NavView::Topology,
        }
    }
}

/// Interactive browser entrypoint component (mounts on `#main`).
#[component]
pub fn App() -> Element {
    rsx! {
        AppShell {
            initial_auth: None,
            initial_snapshot: None,
            initial_view: NavView::Topology,
        }
    }
}

/// Server-side rendered shell with pre-populated auth, snapshot, and initial
/// route so the first paint matches the requested URL before WASM loads.
#[component]
pub fn SsrApp(
    auth: AuthStatus,
    snapshot: Option<DashboardSnapshot>,
    initial_view: NavView,
) -> Element {
    rsx! {
        AppShell {
            initial_auth: Some(auth),
            initial_snapshot: snapshot,
            initial_view,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::NavView;

    #[test]
    fn nav_view_round_trips_paths() {
        for view in [
            NavView::Overview,
            NavView::Topology,
            NavView::Peers,
            NavView::Grants,
            NavView::Networks,
            NavView::Logs,
        ] {
            assert_eq!(NavView::from_path(view.path()), view);
            assert_eq!(NavView::from_path(&format!("{}/", view.path())), view);
        }
        assert_eq!(NavView::from_path("/"), NavView::Topology);
        assert_eq!(NavView::from_path("/unknown"), NavView::Topology);
    }
}
