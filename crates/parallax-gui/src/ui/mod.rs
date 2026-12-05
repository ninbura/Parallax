//! Dioxus 0.7 UI components styled with Tailwind CSS v4 (Parallax dark-first
//! palette, UniFi OS-inspired slim icon rail + slide-over inspector drawer).
//!
//! Compiled for both server-side rendering (`dioxus-ssr`) and the browser
//! WebAssembly bundle (`dioxus-web`).

pub mod auth;
pub mod components;
pub mod device_icons;
pub mod figures;
pub mod grants;
pub mod icons;
pub mod inspector;
pub mod logs;
pub mod networks;
pub mod overview;
pub mod peers;
pub mod plan_modal;
pub mod settings;
pub mod shell;
pub mod topology;
pub mod workspace;

use dioxus::prelude::*;
use serde::{Deserialize, Serialize};

use crate::types::{AuthStatus, DashboardSnapshot};

use shell::AppShell;

/// Top-level navigation views and their canonical URL paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NavView {
    Overview,
    Topology,
    Peers,
    Grants,
    Networks,
    Logs,
    Settings,
}

/// Logical sidebar sections so the expandable rail scales cleanly as later PRs
/// add Headscale, Backups, and Diagnostics. Settings lives in the bottom rail
/// utility area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavSection {
    Monitor,
    Access,
    Network,
    System,
}

impl NavSection {
    pub const ALL: [NavSection; 4] = [
        NavSection::Monitor,
        NavSection::Access,
        NavSection::Network,
        NavSection::System,
    ];

    pub fn label(self) -> &'static str {
        match self {
            NavSection::Monitor => "Monitor",
            NavSection::Access => "Access",
            NavSection::Network => "Network",
            NavSection::System => "System",
        }
    }
}

impl NavView {
    /// Every view that can be opened in a workspace tab.
    pub const ALL: [NavView; 7] = [
        NavView::Overview,
        NavView::Topology,
        NavView::Peers,
        NavView::Grants,
        NavView::Networks,
        NavView::Logs,
        NavView::Settings,
    ];

    /// Four primary tabs pinned to the mobile bottom navigation bar.
    pub const PRIMARY_MOBILE: [NavView; 4] = [
        NavView::Overview,
        NavView::Topology,
        NavView::Peers,
        NavView::Grants,
    ];

    /// Secondary views surfaced inside the mobile "More" sheet.
    pub const MORE_MOBILE: [NavView; 3] = [NavView::Networks, NavView::Logs, NavView::Settings];

    /// Ordered views belonging to a given sidebar section.
    pub fn in_section(section: NavSection) -> &'static [NavView] {
        match section {
            NavSection::Monitor => &[NavView::Overview, NavView::Topology],
            NavSection::Access => &[NavView::Peers, NavView::Grants],
            NavSection::Network => &[NavView::Networks],
            NavSection::System => &[NavView::Logs],
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            NavView::Overview => "Overview",
            NavView::Topology => "Topology",
            NavView::Peers => "Peers & Users",
            NavView::Grants => "Grants",
            NavView::Networks => "Networks & Services",
            NavView::Logs => "Activity Logs",
            NavView::Settings => "Settings",
        }
    }

    pub fn short_title(self) -> &'static str {
        match self {
            NavView::Overview => "Overview",
            NavView::Topology => "Topology",
            NavView::Peers => "Peers",
            NavView::Grants => "Grants",
            NavView::Networks => "Networks",
            NavView::Logs => "Logs",
            NavView::Settings => "Settings",
        }
    }

    pub fn is_in_mobile_more(self) -> bool {
        Self::MORE_MOBILE.contains(&self)
    }

    pub fn path(self) -> &'static str {
        match self {
            NavView::Overview => "/overview",
            NavView::Topology => "/topology",
            NavView::Peers => "/peers",
            NavView::Grants => "/grants",
            NavView::Networks => "/networks",
            NavView::Logs => "/logs",
            NavView::Settings => "/settings",
        }
    }

    pub fn from_path(path: &str) -> Self {
        match path.trim_end_matches('/') {
            "" | "/overview" => NavView::Overview,
            "/topology" => NavView::Topology,
            "/peers" => NavView::Peers,
            "/grants" => NavView::Grants,
            "/networks" => NavView::Networks,
            "/logs" => NavView::Logs,
            "/settings" => NavView::Settings,
            _ => NavView::Overview,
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
            initial_view: NavView::Overview,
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
    use super::{NavSection, NavView};

    #[test]
    fn nav_view_round_trips_paths() {
        for view in NavView::ALL {
            assert_eq!(NavView::from_path(view.path()), view);
            assert_eq!(NavView::from_path(&format!("{}/", view.path())), view);
        }
        assert_eq!(NavView::from_path("/"), NavView::Overview);
        assert_eq!(NavView::from_path("/unknown"), NavView::Overview);
    }

    #[test]
    fn mobile_and_section_partitions_cover_every_view() {
        let mobile_count = NavView::PRIMARY_MOBILE.len() + NavView::MORE_MOBILE.len();
        let section_count: usize = NavSection::ALL
            .iter()
            .map(|s| NavView::in_section(*s).len())
            .sum();
        assert_eq!(mobile_count, NavView::ALL.len());
        // Sidebar sections hold all views except Settings (which lives in the rail footer).
        assert_eq!(section_count + 1, NavView::ALL.len());
        assert!(NavView::Networks.is_in_mobile_more());
        assert!(NavView::Logs.is_in_mobile_more());
        assert!(NavView::Settings.is_in_mobile_more());
        assert!(!NavView::Overview.is_in_mobile_more());
    }
}
