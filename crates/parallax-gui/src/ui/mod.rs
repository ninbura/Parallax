//! Dioxus 0.7 UI components styled with Tailwind CSS v4 (Aperture dark-first
//! palette, UniFi OS-inspired slim icon rail + slide-over inspector drawer).
//!
//! Compiled for both server-side rendering (`dioxus-ssr`) and the browser
//! WebAssembly bundle (`dioxus-web`).

use std::collections::HashSet;

use dioxus::prelude::*;

use crate::types::{AuthStatus, DashboardSnapshot, GrantRow, LogsResponse, PeerRow, TopologyDto};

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
    fn title(self) -> &'static str {
        match self {
            NavView::Overview => "Overview",
            NavView::Topology => "Topology",
            NavView::Peers => "Peers & Users",
            NavView::Grants => "Grants",
            NavView::Networks => "Networks & Services",
            NavView::Logs => "Activity Logs",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerFilter {
    All,
    WireGuard,
    Tailscale,
}

/// Interactive browser entrypoint component (mounts on `#main`).
#[component]
pub fn App() -> Element {
    rsx! {
        AppShell { initial_auth: None, initial_snapshot: None }
    }
}

/// Server-side rendered shell with pre-populated auth and snapshot state so the
/// first paint carries real content before WebAssembly finishes loading.
#[component]
pub fn SsrApp(auth: AuthStatus, snapshot: Option<DashboardSnapshot>) -> Element {
    rsx! {
        AppShell {
            initial_auth: Some(auth),
            initial_snapshot: snapshot,
        }
    }
}

#[component]
fn AppShell(
    initial_auth: Option<AuthStatus>,
    initial_snapshot: Option<DashboardSnapshot>,
) -> Element {
    #[allow(unused_mut)]
    let mut auth = use_signal(move || initial_auth);
    #[allow(unused_mut)]
    let mut snapshot = use_signal(move || initial_snapshot);
    #[allow(unused_mut)]
    let mut logs = use_signal(|| Option::<LogsResponse>::None);
    let mut active_view = use_signal(|| NavView::Topology);
    let mut selected_node = use_signal(|| Option::<String>::None);
    let mut selected_peer = use_signal(|| Option::<String>::None);
    let mut peer_filter = use_signal(|| PeerFilter::All);
    let log_peer_filter = use_signal(String::new);
    #[allow(unused_mut)]
    let log_req_seq = use_signal(|| 0u64);
    let mut light_mode = use_signal(|| false);
    let mut error_banner = use_signal(|| Option::<String>::None);
    #[allow(unused_mut)]
    let mut loading = use_signal(|| false);

    // On browser mount, fetch live auth status and (if signed in) the snapshot.
    #[cfg(feature = "web")]
    use_effect(move || {
        spawn(async move {
            loading.set(true);
            match crate::client::get_json::<AuthStatus>("/api/auth/status").await {
                Ok(status) => {
                    let authed = status.authenticated;
                    auth.set(Some(status));
                    if authed {
                        match crate::client::get_json::<DashboardSnapshot>("/api/snapshot").await {
                            Ok(snap) => {
                                if selected_peer.read().is_none() {
                                    if let Some(first) = snap.peers.first() {
                                        selected_peer.set(Some(first.name.clone()));
                                        selected_node.set(Some(format!("peer:{}", first.name)));
                                    }
                                }
                                snapshot.set(Some(snap));
                            }
                            Err(e) => error_banner.set(Some(e)),
                        }
                    }
                }
                Err(e) => error_banner.set(Some(e)),
            }
            loading.set(false);
        });
    });

    let current_auth = auth.read().clone();
    match current_auth {
        None => rsx! {
            div { class: "min-h-screen bg-px-canvas text-px-ink flex items-center justify-center p-6",
                div { class: "flex items-center gap-3 text-sm text-px-ink-2",
                    ApertureLogo { size: 28 }
                    span { "Loading Parallax..." }
                }
            }
        },
        Some(status) if !status.authenticated => rsx! {
            AuthScreen {
                status: status.clone(),
                on_authenticated: move |_new_status: AuthStatus| {
                    #[cfg(feature = "web")]
                    {
                        auth.set(Some(_new_status));
                        spawn(async move {
                            match crate::client::get_json::<DashboardSnapshot>("/api/snapshot").await
                            {
                                Ok(snap) => {
                                    if let Some(first) = snap.peers.first() {
                                        selected_peer.set(Some(first.name.clone()));
                                        selected_node.set(Some(format!("peer:{}", first.name)));
                                    }
                                    snapshot.set(Some(snap));
                                }
                                Err(e) => error_banner.set(Some(e)),
                            }
                        });
                    }
                }
            }
        },
        Some(status) => {
            let snap_opt = snapshot.read().clone();
            let view = *active_view.read();
            let is_light = *light_mode.read();
            let show_drawer = matches!(view, NavView::Topology | NavView::Peers);
            let rev_text = snap_opt
                .as_ref()
                .map(|s| {
                    format!(
                        "rev {} · {}",
                        s.overview.revision, s.overview.firewall_backend
                    )
                })
                .unwrap_or_else(|| "connecting…".into());
            let has_apply_err = snap_opt
                .as_ref()
                .and_then(|s| s.overview.apply_error.as_ref())
                .is_some();

            let load_logs = move |peer_name: Option<String>| {
                let mut log_peer_filter = log_peer_filter;
                let mut active_view = active_view;
                let mut logs = logs;
                let mut log_req_seq = log_req_seq;
                let target = peer_name.unwrap_or_default();
                let next_seq = (*log_req_seq.read()).wrapping_add(1);
                log_req_seq.set(next_seq);
                log_peer_filter.set(target.clone());
                logs.set(None);
                active_view.set(NavView::Logs);
                #[cfg(feature = "web")]
                {
                    let mut error_banner = error_banner;
                    spawn(async move {
                        let url = if target.is_empty() {
                            "/api/logs?limit=100".to_string()
                        } else {
                            format!("/api/logs?limit=100&peer={}", url_encode(&target))
                        };
                        match crate::client::get_json::<LogsResponse>(&url).await {
                            Ok(res) => {
                                if *log_req_seq.read() == next_seq {
                                    logs.set(Some(res));
                                }
                            }
                            Err(e) => {
                                if *log_req_seq.read() == next_seq {
                                    error_banner.set(Some(e));
                                }
                            }
                        }
                    });
                }
            };

            let refresh_all = move |_| {
                #[cfg(feature = "web")]
                spawn(async move {
                    loading.set(true);
                    error_banner.set(None);
                    match crate::client::get_json::<DashboardSnapshot>("/api/snapshot").await {
                        Ok(snap) => snapshot.set(Some(snap)),
                        Err(e) => error_banner.set(Some(e)),
                    }
                    if *active_view.read() == NavView::Logs {
                        let mut log_req_seq = log_req_seq;
                        let next_seq = (*log_req_seq.read()).wrapping_add(1);
                        log_req_seq.set(next_seq);
                        let peer = log_peer_filter.read().clone();
                        let url = if peer.is_empty() {
                            "/api/logs?limit=100".to_string()
                        } else {
                            format!("/api/logs?limit=100&peer={}", url_encode(&peer))
                        };
                        if let Ok(res) = crate::client::get_json::<LogsResponse>(&url).await {
                            if *log_req_seq.read() == next_seq {
                                logs.set(Some(res));
                            }
                        }
                    }
                    loading.set(false);
                });
            };

            let do_logout = move |_| {
                #[cfg(feature = "web")]
                spawn(async move {
                    let _ = crate::client::post_empty("/api/auth/logout").await;
                    snapshot.set(None);
                    logs.set(None);
                    if let Ok(st) = crate::client::get_json::<AuthStatus>("/api/auth/status").await
                    {
                        auth.set(Some(st));
                    }
                });
            };

            let toggle_theme = move |_| {
                let next = !*light_mode.read();
                light_mode.set(next);
                #[cfg(feature = "web")]
                crate::client::apply_theme_class(next);
            };

            let theme_label = if is_light {
                "Switch to Dark Slate"
            } else {
                "Switch to Light Pearl"
            };
            let dot_cls = if has_apply_err {
                "w-1.5 h-1.5 rounded-full bg-px-crimson"
            } else {
                "w-1.5 h-1.5 rounded-full bg-px-wg"
            };
            let refresh_label = if *loading.read() {
                "Refreshing…"
            } else {
                "Refresh"
            };
            let page_title = view.title();
            let listen_label = status.listen_label.clone();

            rsx! {
                div { class: "min-h-screen bg-px-canvas text-px-ink flex",
                    // UniFi-inspired slim icon rail
                    nav { class: "w-13 shrink-0 bg-px-rail border-r border-px-border flex flex-col items-center justify-between py-3 select-none",
                        div { class: "flex flex-col items-center gap-1.5 w-full",
                            div { class: "mb-3", title: "Parallax Gateway",
                                ApertureLogo { size: 30 }
                            }
                            RailButton {
                                label: "Overview",
                                active: view == NavView::Overview,
                                onclick: move |_| active_view.set(NavView::Overview),
                                IconGrid {}
                            }
                            RailButton {
                                label: "Topology",
                                active: view == NavView::Topology,
                                onclick: move |_| active_view.set(NavView::Topology),
                                IconTopology {}
                            }
                            RailButton {
                                label: "Peers & Users",
                                active: view == NavView::Peers,
                                onclick: move |_| active_view.set(NavView::Peers),
                                IconDevices {}
                            }
                            RailButton {
                                label: "Grants",
                                active: view == NavView::Grants,
                                onclick: move |_| active_view.set(NavView::Grants),
                                IconShield {}
                            }
                            RailButton {
                                label: "Networks & Services",
                                active: view == NavView::Networks,
                                onclick: move |_| active_view.set(NavView::Networks),
                                IconGlobe {}
                            }
                            RailButton {
                                label: "Activity Logs",
                                active: view == NavView::Logs,
                                onclick: move |_| load_logs(None),
                                IconActivity {}
                            }
                        }

                        div { class: "flex flex-col items-center gap-1.5 w-full",
                            RailButton {
                                label: theme_label,
                                active: false,
                                onclick: toggle_theme,
                                IconTheme {}
                            }
                            RailButton {
                                label: "Sign out",
                                active: false,
                                onclick: do_logout,
                                IconLogout {}
                            }
                        }
                    }

                    // Main workspace column
                    div { class: "flex-1 min-w-0 flex flex-col",
                        // Top bar
                        header { class: "h-12 px-5 bg-px-surface border-b border-px-border flex items-center justify-between gap-3 shrink-0",
                            div { class: "flex items-center gap-2 min-w-0",
                                span { class: "font-semibold text-sm tracking-tight text-px-ink", "Parallax" }
                                span { class: "text-px-muted", "/" }
                                span { class: "text-sm font-medium text-px-ink-2 truncate", "{page_title}" }
                                span { class: "hidden sm:inline-flex text-[10px] font-medium uppercase tracking-wider px-2 py-0.5 rounded-full bg-px-elevated border border-px-border text-px-muted",
                                    "read-only"
                                }
                            }
                            div { class: "flex items-center gap-2",
                                span { class: "inline-flex items-center gap-1.5 text-[11px] tabular-mono px-2.5 py-1 rounded-full bg-px-elevated border border-px-border text-px-ink-2",
                                    span { class: "{dot_cls}" }
                                    "{rev_text}"
                                }
                                span { class: "hidden md:inline-flex text-[11px] tabular-mono px-2.5 py-1 rounded-full bg-px-elevated border border-px-border text-px-muted",
                                    "{listen_label}"
                                }
                                button {
                                    class: "text-xs font-medium px-2.5 py-1 rounded-md bg-px-elevated border border-px-border text-px-ink hover:bg-px-hover transition cursor-pointer",
                                    onclick: refresh_all,
                                    "{refresh_label}"
                                }
                            }
                        }

                        if let Some(err) = error_banner.read().as_ref() {
                            div { class: "mx-5 mt-3 px-3.5 py-2 rounded-lg bg-px-crimson-soft border border-px-crimson-ring text-xs text-px-ink flex items-center justify-between",
                                span { "{err}" }
                                button {
                                    class: "text-px-ink-2 hover:text-px-ink cursor-pointer ml-4",
                                    onclick: move |_| error_banner.set(None),
                                    "Dismiss"
                                }
                            }
                        }

                        // Body + optional UniFi right-hand slide-over inspector
                        div { class: "flex-1 min-h-0 flex",
                            main { class: "flex-1 min-w-0 p-5 overflow-y-auto",
                                {
                                    match snap_opt.as_ref() {
                                        None => rsx! {
                                            div { class: "text-sm text-px-ink-2 py-8",
                                                "Waiting for gateway snapshot…"
                                            }
                                        },
                                        Some(snap) => match view {
                                            NavView::Overview => rsx! {
                                                OverviewPanel {
                                                    snap: snap.clone(),
                                                    on_open_logs: move |_| load_logs(None),
                                                }
                                            },
                                            NavView::Topology => rsx! {
                                                TopologyPanel {
                                                    topology: snap.topology.clone(),
                                                    selected_node: selected_node.read().clone(),
                                                    on_select: move |id: Option<String>| {
                                                        if let Some(ref node_id) = id {
                                                            if let Some(name) = node_id.strip_prefix("peer:") {
                                                                selected_peer.set(Some(name.to_string()));
                                                            }
                                                        }
                                                        selected_node.set(id);
                                                    },
                                                }
                                            },
                                            NavView::Peers => rsx! {
                                                PeersPanel {
                                                    snap: snap.clone(),
                                                    filter: *peer_filter.read(),
                                                    selected_peer: selected_peer.read().clone(),
                                                    on_filter: move |f| peer_filter.set(f),
                                                    on_select_peer: move |name: String| {
                                                        selected_peer.set(Some(name.clone()));
                                                        selected_node.set(Some(format!("peer:{name}")));
                                                    },
                                                }
                                            },
                                            NavView::Grants => rsx! {
                                                GrantsPanel { grants: snap.grants.clone() }
                                            },
                                            NavView::Networks => rsx! {
                                                NetworksServicesPanel { snap: snap.clone() }
                                            },
                                            NavView::Logs => rsx! {
                                                LogsPanel {
                                                    logs: logs.read().clone(),
                                                    peer_filter: log_peer_filter.read().clone(),
                                                    on_clear_filter: move |_| load_logs(None),
                                                }
                                            },
                                        },
                                    }
                                }
                            }

                            if show_drawer {
                                if let Some(snap) = snap_opt.as_ref() {
                                    InspectorDrawer {
                                        snap: snap.clone(),
                                        selected_node: selected_node.read().clone(),
                                        selected_peer: selected_peer.read().clone(),
                                        on_jump_logs: move |peer: String| load_logs(Some(peer)),
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn AuthScreen(status: AuthStatus, on_authenticated: EventHandler<AuthStatus>) -> Element {
    let mut setup_token = use_signal(String::new);
    let mut password = use_signal(String::new);
    let mut confirm = use_signal(String::new);
    let mut err_msg = use_signal(|| Option::<String>::None);
    #[cfg(feature = "web")]
    let mut busy = use_signal(|| false);
    #[cfg(not(feature = "web"))]
    let busy = use_signal(|| false);

    let needs_setup = status.needs_setup;
    let listen_label = status.listen_label.clone();
    let token_hint = status.setup_token_hint.clone();

    let submit = move |ev: FormEvent| {
        ev.prevent_default();
        let tok = setup_token.read().trim().to_string();
        let pw = password.read().clone();
        let cf = confirm.read().clone();
        if needs_setup {
            if tok.is_empty() {
                err_msg.set(Some(
                    "Enter the one-time setup token from the gateway host.".into(),
                ));
                return;
            }
            if pw.chars().count() < 8 {
                err_msg.set(Some("Password must be at least 8 characters.".into()));
                return;
            }
            if pw != cf {
                err_msg.set(Some("Passwords do not match.".into()));
                return;
            }
        } else if pw.is_empty() {
            err_msg.set(Some("Enter your admin password.".into()));
            return;
        }
        #[cfg(feature = "web")]
        {
            let endpoint = if needs_setup {
                "/api/auth/setup"
            } else {
                "/api/auth/login"
            };
            let setup_token_val = needs_setup.then_some(tok);
            spawn(async move {
                busy.set(true);
                err_msg.set(None);
                let body = crate::types::PasswordRequest {
                    password: pw,
                    setup_token: setup_token_val,
                };
                match crate::client::post_json::<_, AuthStatus>(endpoint, &body).await {
                    Ok(st) => on_authenticated.call(st),
                    Err(e) => err_msg.set(Some(e)),
                }
                busy.set(false);
            });
        }
        #[cfg(not(feature = "web"))]
        {
            let _ = (&on_authenticated, &busy, &tok);
        }
    };

    rsx! {
        div { class: "min-h-screen bg-px-canvas text-px-ink flex items-center justify-center p-6",
            div { class: "w-full max-w-sm bg-px-surface border border-px-border rounded-xl p-6 shadow-2xl space-y-5",
                div { class: "flex items-center gap-3",
                    ApertureLogo { size: 34 }
                    div {
                        h1 { class: "text-base font-semibold tracking-tight",
                            if needs_setup { "Set Up Parallax Admin" } else { "Sign in to Parallax" }
                        }
                        p { class: "text-xs text-px-muted tabular-mono",
                            if needs_setup { "First start · local Argon2id account" } else { "{listen_label}" }
                        }
                    }
                }

                if let Some(msg) = err_msg.read().as_ref() {
                    div { class: "px-3 py-2 rounded-lg bg-px-crimson-soft border border-px-crimson-ring text-xs text-px-ink",
                        "{msg}"
                    }
                }

                form { class: "space-y-3.5", onsubmit: submit,
                    if needs_setup {
                        div { class: "space-y-1",
                            label { class: "block text-xs text-px-ink-2", r#for: "px-tok", "One-time setup token" }
                            input {
                                id: "px-tok",
                                r#type: "password",
                                autocomplete: "off",
                                placeholder: "32-char hex token from gateway host",
                                class: "w-full px-3 py-2 rounded-lg bg-px-canvas border border-px-border text-sm tabular-mono text-px-ink focus:outline-none focus:border-px-crimson",
                                value: "{setup_token}",
                                oninput: move |e| setup_token.set(e.value()),
                            }
                            if let Some(path) = &token_hint {
                                p { class: "text-[11px] text-px-muted tabular-mono break-all",
                                    "Read from {path}"
                                }
                            }
                        }
                    }
                    div { class: "space-y-1",
                        label { class: "block text-xs text-px-ink-2", r#for: "px-pw",
                            if needs_setup { "New admin password (min 8 chars)" } else { "Admin password" }
                        }
                        input {
                            id: "px-pw",
                            r#type: "password",
                            autocomplete: if needs_setup { "new-password" } else { "current-password" },
                            class: "w-full px-3 py-2 rounded-lg bg-px-canvas border border-px-border text-sm text-px-ink focus:outline-none focus:border-px-crimson",
                            value: "{password}",
                            oninput: move |e| password.set(e.value()),
                        }
                    }
                    if needs_setup {
                        div { class: "space-y-1",
                            label { class: "block text-xs text-px-ink-2", r#for: "px-pw2", "Confirm password" }
                            input {
                                id: "px-pw2",
                                r#type: "password",
                                autocomplete: "new-password",
                                class: "w-full px-3 py-2 rounded-lg bg-px-canvas border border-px-border text-sm text-px-ink focus:outline-none focus:border-px-crimson",
                                value: "{confirm}",
                                oninput: move |e| confirm.set(e.value()),
                            }
                        }
                    }
                    button {
                        r#type: "submit",
                        disabled: *busy.read(),
                        class: "w-full py-2 px-4 rounded-lg bg-px-crimson text-white text-sm font-medium hover:brightness-110 transition cursor-pointer disabled:opacity-50",
                        if *busy.read() {
                            "Working…"
                        } else if needs_setup {
                            "Create Admin Password"
                        } else {
                            "Sign In"
                        }
                    }
                }

                if needs_setup {
                    div { class: "pt-3 border-t border-px-border text-xs text-px-muted",
                        "You can also initialize or reset the password from the host with "
                        code { class: "tabular-mono text-px-ink-2", "parallax gui password" }
                        " or restore a backup with "
                        code { class: "tabular-mono text-px-ink-2", "parallax backup restore <file>" }
                        "."
                    }
                }
            }
        }
    }
}

#[component]
fn OverviewPanel(snap: DashboardSnapshot, on_open_logs: EventHandler<()>) -> Element {
    let ov = &snap.overview;
    rsx! {
        div { class: "space-y-5 max-w-5xl",
            if let Some(err) = &ov.apply_error {
                div { class: "p-3.5 rounded-lg bg-px-crimson-soft border border-px-crimson-ring text-xs text-px-ink",
                    strong { class: "block mb-0.5", "Last apply failed" }
                    span { class: "tabular-mono", "{err}" }
                }
            }

            if !snap.warnings.is_empty() {
                div { class: "p-3.5 rounded-lg bg-px-amber-soft border border-px-border text-xs space-y-1",
                    div { class: "font-semibold text-px-amber uppercase tracking-wider text-[10px]",
                        "Validation Warnings ({snap.warnings.len()})"
                    }
                    for w in &snap.warnings {
                        div { class: "text-px-ink-2", "• {w}" }
                    }
                }
            }

            // Metrics strip
            div { class: "grid grid-cols-2 lg:grid-cols-4 gap-3",
                MetricCard {
                    label: "Peers",
                    value: ov.peer_count.to_string(),
                    sub: format!("{} WG · {} Tailscale", ov.wg_peer_count, ov.ts_peer_count),
                }
                MetricCard {
                    label: "Grants & Tiers",
                    value: ov.grant_count.to_string(),
                    sub: format!("{} active tier(s)", ov.tier_count),
                }
                MetricCard {
                    label: "Networks & Services",
                    value: format!("{} / {}", ov.network_count, ov.service_count),
                    sub: ov.public_ip.clone().map(|ip| format!("Public IP {ip}")).unwrap_or_else(|| "Public IP n/a".into()),
                }
                MetricCard {
                    label: "Headscale",
                    value: if ov.headscale_connected { "Connected".to_string() } else { "Idle / Waiting".to_string() },
                    sub: format!("{} node(s) seen", snap.headscale_nodes.len()),
                }
            }

            div { class: "grid grid-cols-1 lg:grid-cols-2 gap-4",
                // Listeners table
                div { class: "bg-px-surface border border-px-border rounded-xl p-4",
                    div { class: "flex items-center justify-between mb-3",
                        h2 { class: "text-xs font-semibold uppercase tracking-wider text-px-muted", "Runtime Listeners" }
                        span { class: "text-[10px] tabular-mono px-2 py-0.5 rounded-full bg-px-wg-soft text-px-wg", "{ov.firewall_backend}" }
                    }
                    div { class: "divide-y divide-px-border",
                        for l in &ov.listeners {
                            div { class: "py-2 flex items-center justify-between text-xs gap-2",
                                span { class: "tabular-mono text-px-ink-2", "{l.name}" }
                                span { class: "tabular-mono text-px-ink", "{l.address}" }
                                span { class: "text-[10px] px-2 py-0.5 rounded-full bg-px-elevated border border-px-border text-px-ink-2", "{l.badge}" }
                            }
                        }
                    }
                }

                // Logging & Backups card
                div { class: "bg-px-surface border border-px-border rounded-xl p-4 flex flex-col justify-between gap-3",
                    div { class: "space-y-3",
                        h2 { class: "text-xs font-semibold uppercase tracking-wider text-px-muted", "Logging & Backups" }
                        div { class: "divide-y divide-px-border text-xs",
                            div { class: "py-2 flex justify-between",
                                span { class: "text-px-ink-2", "Global log level" }
                                span { class: "tabular-mono text-px-ink", "{ov.log_level}" }
                            }
                            div { class: "py-2 flex justify-between",
                                span { class: "text-px-ink-2", "DNS query logging" }
                                span { class: "tabular-mono text-px-ink", if ov.log_dns { "enabled" } else { "off" } }
                            }
                            div { class: "py-2 flex justify-between",
                                span { class: "text-px-ink-2", "Headscale URL" }
                                span { class: "tabular-mono text-px-ink truncate max-w-[220px]", "{ov.headscale_url}" }
                            }
                            div { class: "py-2 flex justify-between",
                                span { class: "text-px-ink-2", "Backups" }
                                span { class: "text-px-ink", "{ov.backup_summary}" }
                            }
                        }
                    }
                    button {
                        class: "w-full py-1.5 px-3 rounded-lg bg-px-elevated border border-px-border text-xs font-medium text-px-ink hover:bg-px-hover transition cursor-pointer",
                        onclick: move |_| on_open_logs.call(()),
                        "Open Activity Logs →"
                    }
                }
            }
        }
    }
}

#[component]
fn MetricCard(label: &'static str, value: String, sub: String) -> Element {
    rsx! {
        div { class: "bg-px-surface border border-px-border rounded-xl p-3.5",
            div { class: "text-[10px] font-semibold uppercase tracking-wider text-px-muted", "{label}" }
            div { class: "text-xl font-semibold mt-1 tracking-tight text-px-ink", "{value}" }
            div { class: "text-[11px] text-px-ink-2 mt-0.5 truncate", "{sub}" }
        }
    }
}

/// Three-column Loopback/PipeWire-style access topology with deterministic
/// pixel-aligned SVG bezier wires between Peers -> Grants -> Targets.
#[component]
fn TopologyPanel(
    topology: TopologyDto,
    selected_node: Option<String>,
    on_select: EventHandler<Option<String>>,
) -> Element {
    const ROW_H: i32 = 62;
    const ROW_GAP: i32 = 10;
    const STEP: i32 = ROW_H + ROW_GAP;
    const HALF: i32 = ROW_H / 2;

    let max_rows = topology
        .peers
        .len()
        .max(topology.grants.len())
        .max(topology.targets.len())
        .max(1);
    let svg_height = (max_rows as i32) * STEP - ROW_GAP;

    let connected = compute_connected(&topology, selected_node.as_deref());

    let peer_idx = |id: &str| topology.peers.iter().position(|p| p.id == id);
    let grant_idx = |id: &str| topology.grants.iter().position(|g| g.id == id);
    let target_idx = |id: &str| topology.targets.iter().position(|t| t.id == id);

    let left_wires: Vec<(String, &'static str, bool, bool, bool)> = topology
        .edges
        .iter()
        .filter_map(|e| {
            let y1 = (peer_idx(&e.from)? as i32) * STEP + HALF;
            let y2 = (grant_idx(&e.to)? as i32) * STEP + HALF;
            let path = format!("M 0 {y1} C 28 {y1}, 28 {y2}, 56 {y2}");
            let lit = connected
                .as_ref()
                .is_some_and(|s| s.contains(&e.from) && s.contains(&e.to));
            let dim = connected.is_some() && !lit;
            let dashed = e.kind == "direct" || e.kind == "everyone";
            let color = wire_color(&e.kind, lit, connected.is_none());
            Some((path, color, lit, dim, dashed))
        })
        .collect();

    let right_wires: Vec<(String, &'static str, bool, bool, bool)> = topology
        .edges
        .iter()
        .filter_map(|e| {
            let y1 = (grant_idx(&e.from)? as i32) * STEP + HALF;
            let y2 = (target_idx(&e.to)? as i32) * STEP + HALF;
            let path = format!("M 0 {y1} C 28 {y1}, 28 {y2}, 56 {y2}");
            let lit = connected
                .as_ref()
                .is_some_and(|s| s.contains(&e.from) && s.contains(&e.to));
            let dim = connected.is_some() && !lit;
            let dashed = e.kind == "direct";
            let color = wire_color(&e.kind, lit, connected.is_none());
            Some((path, color, lit, dim, dashed))
        })
        .collect();

    rsx! {
        div { class: "space-y-3",
            div { class: "flex items-center justify-between gap-2 flex-wrap",
                p { class: "text-xs text-px-ink-2",
                    "Click any peer, grant, or target to trace effective access in the slide-over inspector."
                }
                if selected_node.is_some() {
                    button {
                        class: "text-xs px-2.5 py-1 rounded-md bg-px-elevated border border-px-border text-px-ink-2 hover:text-px-ink cursor-pointer",
                        onclick: move |_| on_select.call(None),
                        "Clear Selection"
                    }
                }
            }

            div { class: "bg-px-surface border border-px-border rounded-xl p-4 overflow-x-auto",
                div { class: "min-w-[660px] grid grid-cols-[minmax(0,1fr)_56px_minmax(0,1fr)_56px_minmax(0,1fr)] items-start",
                    // Column headers
                    div { class: "text-[10px] font-semibold uppercase tracking-wider text-px-muted mb-2.5 flex justify-between",
                        span { "Peers" }
                        span { class: "tabular-mono", "{topology.peers.len()}" }
                    }
                    div {}
                    div { class: "text-[10px] font-semibold uppercase tracking-wider text-px-muted mb-2.5 flex justify-between",
                        span { "Grants (buses)" }
                        span { class: "tabular-mono", "{topology.grants.len()}" }
                    }
                    div {}
                    div { class: "text-[10px] font-semibold uppercase tracking-wider text-px-muted mb-2.5 flex justify-between",
                        span { "Targets" }
                        span { class: "tabular-mono", "{topology.targets.len()}" }
                    }

                    // Peers column
                    div { class: "space-y-[10px]",
                        for p in &topology.peers {
                            {
                                let id = p.id.clone();
                                let is_sel = selected_node.as_deref() == Some(id.as_str());
                                let is_dim = connected.as_ref().is_some_and(|s| !s.contains(&id));
                                let border = if is_sel {
                                    "border-px-crimson bg-px-hover"
                                } else {
                                    "border-px-border bg-px-elevated hover:border-px-border-strong"
                                };
                                let opacity = if is_dim { "opacity-35" } else { "opacity-100" };
                                let badge_cls = if p.transport == "tailscale" {
                                    "bg-px-ts-soft text-px-ts"
                                } else {
                                    "bg-px-wg-soft text-px-wg"
                                };
                                let badge_txt = if p.transport == "tailscale" { "TS" } else { "WG" };
                                rsx! {
                                    button {
                                        key: "{id}",
                                        class: "relative w-full h-[62px] text-left rounded-lg border px-3 py-2 transition cursor-pointer flex flex-col justify-center {border} {opacity}",
                                        onclick: move |_| on_select.call(Some(id.clone())),
                                        div { class: "flex items-center justify-between gap-2",
                                            span { class: "font-semibold text-xs text-px-ink truncate", "{p.name}" }
                                            span { class: "text-[10px] font-medium px-1.5 py-0.5 rounded-full {badge_cls}", "{badge_txt}" }
                                        }
                                        div { class: "text-[10.5px] text-px-muted tabular-mono truncate mt-0.5", "{p.subtitle}" }
                                        span { class: "absolute -right-1 top-1/2 -translate-y-1/2 w-2 h-2 rounded-full bg-px-surface border-2 border-px-border-strong" }
                                    }
                                }
                            }
                        }
                    }

                    // SVG Gutter 1 (Peers -> Grants)
                    svg {
                        class: "w-[56px] overflow-visible",
                        width: "56",
                        height: "{svg_height}",
                        view_box: "0 0 56 {svg_height}",
                        for (i, (d, color, lit, dim, dashed)) in left_wires.iter().enumerate() {
                            path {
                                key: "lw-{i}",
                                d: "{d}",
                                fill: "none",
                                stroke: "{color}",
                                stroke_width: if *lit { "2.5" } else { "1.6" },
                                stroke_dasharray: if *dashed { "4 3" } else { "" },
                                opacity: if *dim { "0.14" } else { "1" },
                            }
                        }
                    }

                    // Grants column
                    div { class: "space-y-[10px]",
                        for g in &topology.grants {
                            {
                                let id = g.id.clone();
                                let is_sel = selected_node.as_deref() == Some(id.as_str());
                                let is_dim = connected.as_ref().is_some_and(|s| !s.contains(&id));
                                let border = if is_sel {
                                    "border-px-crimson bg-px-hover"
                                } else if g.direct {
                                    "border-dashed border-px-amber bg-px-elevated hover:bg-px-hover"
                                } else {
                                    "border-px-border bg-px-elevated hover:border-px-border-strong"
                                };
                                let opacity = if is_dim { "opacity-35" } else { "opacity-100" };
                                rsx! {
                                    button {
                                        key: "{id}",
                                        class: "relative w-full h-[62px] text-left rounded-lg border px-3 py-2 transition cursor-pointer flex flex-col justify-center {border} {opacity}",
                                        onclick: move |_| on_select.call(Some(id.clone())),
                                        span { class: "absolute -left-1 top-1/2 -translate-y-1/2 w-2 h-2 rounded-full bg-px-surface border-2 border-px-border-strong" }
                                        div { class: "flex items-center justify-between gap-2",
                                            span { class: "font-semibold text-xs text-px-ink truncate", "{g.name}" }
                                            if g.has_gui {
                                                span { class: "text-[10px] font-medium px-1.5 py-0.5 rounded-full bg-px-crimson-soft text-px-crimson border border-px-crimson-ring", "GUI" }
                                            } else if g.everyone {
                                                span { class: "text-[10px] font-medium px-1.5 py-0.5 rounded-full bg-px-amber-soft text-px-amber", "everyone" }
                                            } else if g.direct {
                                                span { class: "text-[10px] font-medium px-1.5 py-0.5 rounded-full bg-px-amber-soft text-px-amber", "direct" }
                                            } else {
                                                span { class: "text-[10px] tabular-mono px-1.5 py-0.5 rounded-full bg-px-surface border border-px-border text-px-ink-2", "{g.attached_count}" }
                                            }
                                        }
                                        div { class: "text-[10.5px] text-px-muted truncate mt-0.5", "{g.subtitle}" }
                                        span { class: "absolute -right-1 top-1/2 -translate-y-1/2 w-2 h-2 rounded-full bg-px-surface border-2 border-px-border-strong" }
                                    }
                                }
                            }
                        }
                    }

                    // SVG Gutter 2 (Grants -> Targets)
                    svg {
                        class: "w-[56px] overflow-visible",
                        width: "56",
                        height: "{svg_height}",
                        view_box: "0 0 56 {svg_height}",
                        for (i, (d, color, lit, dim, dashed)) in right_wires.iter().enumerate() {
                            path {
                                key: "rw-{i}",
                                d: "{d}",
                                fill: "none",
                                stroke: "{color}",
                                stroke_width: if *lit { "2.5" } else { "1.6" },
                                stroke_dasharray: if *dashed { "4 3" } else { "" },
                                opacity: if *dim { "0.14" } else { "1" },
                            }
                        }
                    }

                    // Targets column
                    div { class: "space-y-[10px]",
                        for t in &topology.targets {
                            {
                                let id = t.id.clone();
                                let is_sel = selected_node.as_deref() == Some(id.as_str());
                                let is_dim = connected.as_ref().is_some_and(|s| !s.contains(&id));
                                let border = if is_sel {
                                    "border-px-crimson bg-px-hover"
                                } else {
                                    "border-px-border bg-px-elevated hover:border-px-border-strong"
                                };
                                let opacity = if is_dim { "opacity-35" } else { "opacity-100" };
                                let pill_cls = if t.kind == "gui" {
                                    "bg-px-crimson-soft text-px-crimson border border-px-crimson-ring"
                                } else {
                                    "bg-px-surface border border-px-border text-px-ink-2"
                                };
                                rsx! {
                                    button {
                                        key: "{id}",
                                        class: "relative w-full h-[62px] text-left rounded-lg border px-3 py-2 transition cursor-pointer flex flex-col justify-center {border} {opacity}",
                                        onclick: move |_| on_select.call(Some(id.clone())),
                                        span { class: "absolute -left-1 top-1/2 -translate-y-1/2 w-2 h-2 rounded-full bg-px-surface border-2 border-px-border-strong" }
                                        div { class: "flex items-center justify-between gap-2",
                                            span { class: "font-semibold text-xs text-px-ink truncate", "{t.name}" }
                                            span { class: "text-[10px] font-medium px-1.5 py-0.5 rounded-full {pill_cls}", "{t.kind}" }
                                        }
                                        div { class: "text-[10.5px] text-px-muted tabular-mono truncate mt-0.5", "{t.subtitle}" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn PeersPanel(
    snap: DashboardSnapshot,
    filter: PeerFilter,
    selected_peer: Option<String>,
    on_filter: EventHandler<PeerFilter>,
    on_select_peer: EventHandler<String>,
) -> Element {
    let filtered: Vec<&PeerRow> = snap
        .peers
        .iter()
        .filter(|p| match filter {
            PeerFilter::All => true,
            PeerFilter::WireGuard => p.transport == "wireguard",
            PeerFilter::Tailscale => p.transport == "tailscale",
        })
        .collect();

    rsx! {
        div { class: "space-y-5",
            div { class: "flex items-center justify-between gap-2 flex-wrap",
                div { class: "flex items-center gap-1.5",
                    FilterChip { label: "All", active: filter == PeerFilter::All, onclick: move |_| on_filter.call(PeerFilter::All) }
                    FilterChip { label: "WireGuard", active: filter == PeerFilter::WireGuard, onclick: move |_| on_filter.call(PeerFilter::WireGuard) }
                    FilterChip { label: "Tailscale", active: filter == PeerFilter::Tailscale, onclick: move |_| on_filter.call(PeerFilter::Tailscale) }
                }
                span { class: "text-xs text-px-muted", "Select any row to inspect effective reach on the right." }
            }

            div { class: "bg-px-surface border border-px-border rounded-xl overflow-hidden",
                table { class: "w-full text-left border-collapse text-xs",
                    thead { class: "bg-px-elevated border-b border-px-border text-[10px] uppercase tracking-wider text-px-muted",
                        tr {
                            th { class: "py-2.5 px-3.5", "Peer" }
                            th { class: "py-2.5 px-3.5", "Transport" }
                            th { class: "py-2.5 px-3.5", "Identity / IP" }
                            th { class: "py-2.5 px-3.5", "Grants" }
                            th { class: "py-2.5 px-3.5", "Logging" }
                            th { class: "py-2.5 px-3.5", "Status" }
                        }
                    }
                    tbody { class: "divide-y divide-px-border",
                        for p in filtered {
                            {
                                let name = p.name.clone();
                                let active_row = selected_peer.as_deref() == Some(p.name.as_str());
                                let row_cls = if active_row {
                                    "bg-px-crimson-soft cursor-pointer"
                                } else {
                                    "hover:bg-px-hover cursor-pointer"
                                };
                                let t_cls = if p.transport == "tailscale" {
                                    "bg-px-ts-soft text-px-ts"
                                } else {
                                    "bg-px-wg-soft text-px-wg"
                                };
                                rsx! {
                                    tr {
                                        key: "{p.name}",
                                        class: "{row_cls}",
                                        onclick: move |_| on_select_peer.call(name.clone()),
                                        td { class: "py-2.5 px-3.5 font-semibold text-px-ink", "{p.name}" }
                                        td { class: "py-2.5 px-3.5",
                                            span { class: "text-[10px] font-medium px-2 py-0.5 rounded-full {t_cls}", "{p.transport}" }
                                        }
                                        td { class: "py-2.5 px-3.5 tabular-mono text-px-ink-2", "{p.identity}" }
                                        td { class: "py-2.5 px-3.5",
                                            div { class: "flex flex-wrap gap-1",
                                                for g in &p.grants {
                                                    span { class: "text-[10px] px-2 py-0.5 rounded-full bg-px-elevated border border-px-border text-px-ink-2", "{g}" }
                                                }
                                            }
                                        }
                                        td { class: "py-2.5 px-3.5 tabular-mono text-px-ink-2",
                                            if p.log_dns { "{p.log_level} + dns" } else { "{p.log_level}" }
                                        }
                                        td { class: "py-2.5 px-3.5",
                                            if p.active {
                                                span { class: "text-[10px] px-2 py-0.5 rounded-full bg-px-wg-soft text-px-wg",
                                                    if let Some(exp) = &p.expires { "exp {exp}" } else { "active" }
                                                }
                                            } else {
                                                span { class: "text-[10px] px-2 py-0.5 rounded-full bg-px-crimson-soft text-px-crimson",
                                                    if !p.enabled { "disabled" } else { "expired" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if !snap.headscale_nodes.is_empty() {
                div { class: "bg-px-surface border border-px-border rounded-xl overflow-hidden",
                    div { class: "px-4 py-2.5 border-b border-px-border flex items-center justify-between",
                        h3 { class: "text-[11px] font-semibold uppercase tracking-wider text-px-muted", "Headscale Nodes" }
                        span { class: "text-[11px] tabular-mono text-px-muted", "{snap.headscale_nodes.len()} node(s)" }
                    }
                    table { class: "w-full text-left border-collapse text-xs",
                        thead { class: "bg-px-elevated border-b border-px-border text-[10px] uppercase tracking-wider text-px-muted",
                            tr {
                                th { class: "py-2 px-3.5", "Node" }
                                th { class: "py-2 px-3.5", "User" }
                                th { class: "py-2 px-3.5", "Tailnet IP" }
                                th { class: "py-2 px-3.5", "Parallax Peer" }
                                th { class: "py-2 px-3.5", "Routes" }
                            }
                        }
                        tbody { class: "divide-y divide-px-border",
                            for n in &snap.headscale_nodes {
                                tr { key: "node-{n.id}",
                                    td { class: "py-2 px-3.5 font-medium text-px-ink", "{n.name}" }
                                    td { class: "py-2 px-3.5 tabular-mono text-px-ink-2", "{n.user}@" }
                                    td { class: "py-2 px-3.5 tabular-mono text-px-ink", "{n.address}" }
                                    td { class: "py-2 px-3.5 text-px-ink-2",
                                        "{n.mapped_peer.as_deref().unwrap_or(\"unmanaged\")}"
                                    }
                                    td { class: "py-2 px-3.5 tabular-mono text-px-muted",
                                        if n.routes.is_empty() { "—" } else { "{n.routes.join(\", \")}" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn GrantsPanel(grants: Vec<GrantRow>) -> Element {
    rsx! {
        div { class: "grid grid-cols-1 md:grid-cols-2 gap-4 max-w-5xl",
            for g in &grants {
                div {
                    key: "{g.name}",
                    class: if g.direct {
                        "bg-px-surface border border-dashed border-px-amber rounded-xl p-4 space-y-3"
                    } else {
                        "bg-px-surface border border-px-border rounded-xl p-4 space-y-3"
                    },
                    div { class: "flex items-center justify-between gap-2",
                        h3 { class: "text-sm font-semibold text-px-ink", "{g.name}" }
                        div { class: "flex items-center gap-1.5",
                            if g.has_gui {
                                span { class: "text-[10px] font-medium px-2 py-0.5 rounded-full bg-px-crimson-soft text-px-crimson border border-px-crimson-ring", "GUI" }
                            }
                            if g.everyone {
                                span { class: "text-[10px] font-medium px-2 py-0.5 rounded-full bg-px-amber-soft text-px-amber", "everyone" }
                            }
                            if g.direct {
                                span { class: "text-[10px] font-medium px-2 py-0.5 rounded-full bg-px-amber-soft text-px-amber", "direct" }
                            }
                            if let Some(lvl) = &g.log {
                                span { class: "text-[10px] tabular-mono px-2 py-0.5 rounded-full bg-px-elevated border border-px-border text-px-ink-2", "log: {lvl}" }
                            }
                        }
                    }
                    div { class: "space-y-1",
                        div { class: "text-[10px] font-semibold uppercase tracking-wider text-px-muted", "Rules ({g.rules.len()})" }
                        if g.rules.is_empty() {
                            div { class: "text-xs text-px-muted", "No rules (grants nothing)" }
                        } else {
                            div { class: "flex flex-wrap gap-1.5",
                                for r in &g.rules {
                                    span { class: "text-[11px] tabular-mono px-2 py-0.5 rounded-md bg-px-elevated border border-px-border text-px-ink", "{r}" }
                                }
                            }
                        }
                    }
                    div { class: "pt-2 border-t border-px-border space-y-1",
                        div { class: "text-[10px] font-semibold uppercase tracking-wider text-px-muted",
                            "Peers with this grant ({g.peers.len()})"
                        }
                        if g.peers.is_empty() {
                            div { class: "text-xs text-px-muted", "Inactive (no peer attached)" }
                        } else {
                            div { class: "flex flex-wrap gap-1.5",
                                for p in &g.peers {
                                    span { class: "text-[11px] tabular-mono px-2 py-0.5 rounded-full bg-px-canvas border border-px-border text-px-ink-2", "{p}" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn NetworksServicesPanel(snap: DashboardSnapshot) -> Element {
    rsx! {
        div { class: "space-y-5 max-w-5xl",
            div { class: "bg-px-surface border border-px-border rounded-xl overflow-hidden",
                div { class: "px-4 py-2.5 border-b border-px-border flex items-center justify-between",
                    h2 { class: "text-xs font-semibold uppercase tracking-wider text-px-muted", "Networks" }
                    span { class: "text-xs tabular-mono text-px-muted", "{snap.networks.len()}" }
                }
                table { class: "w-full text-left border-collapse text-xs",
                    thead { class: "bg-px-elevated border-b border-px-border text-[10px] uppercase tracking-wider text-px-muted",
                        tr {
                            th { class: "py-2 px-3.5", "Name" }
                            th { class: "py-2 px-3.5", "Interface" }
                            th { class: "py-2 px-3.5", "Real Subnet" }
                            th { class: "py-2 px-3.5", "Mapped Prefix" }
                            th { class: "py-2 px-3.5", "Domains" }
                            th { class: "py-2 px-3.5", "Mode" }
                        }
                    }
                    tbody { class: "divide-y divide-px-border",
                        for n in &snap.networks {
                            tr { key: "{n.name}",
                                td { class: "py-2.5 px-3.5 font-semibold text-px-ink", "{n.name}" }
                                td { class: "py-2.5 px-3.5 tabular-mono text-px-ink-2", "{n.interface}" }
                                td { class: "py-2.5 px-3.5 tabular-mono text-px-ink", "{n.subnet}" }
                                td { class: "py-2.5 px-3.5 tabular-mono text-px-wg",
                                    "{n.mapped_to.as_deref().unwrap_or(\"unmapped\")}"
                                }
                                td { class: "py-2.5 px-3.5 tabular-mono text-px-ink-2",
                                    if n.domains.is_empty() { "—" } else { "{n.domains.join(\", \")}" }
                                }
                                td { class: "py-2.5 px-3.5",
                                    span { class: "text-[10px] px-2 py-0.5 rounded-full bg-px-elevated border border-px-border text-px-ink-2",
                                        if n.masquerade { "masquerade" } else { "routed" }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            div { class: "bg-px-surface border border-px-border rounded-xl overflow-hidden",
                div { class: "px-4 py-2.5 border-b border-px-border flex items-center justify-between",
                    h2 { class: "text-xs font-semibold uppercase tracking-wider text-px-muted", "Services" }
                    span { class: "text-xs tabular-mono text-px-muted", "{snap.services.len()}" }
                }
                table { class: "w-full text-left border-collapse text-xs",
                    thead { class: "bg-px-elevated border-b border-px-border text-[10px] uppercase tracking-wider text-px-muted",
                        tr {
                            th { class: "py-2 px-3.5", "Name" }
                            th { class: "py-2 px-3.5", "Host" }
                            th { class: "py-2 px-3.5", "Ports" }
                            th { class: "py-2 px-3.5", "Hostnames / Proxy" }
                        }
                    }
                    tbody { class: "divide-y divide-px-border",
                        for s in &snap.services {
                            tr { key: "{s.name}",
                                td { class: "py-2.5 px-3.5 font-semibold text-px-ink", "{s.name}" }
                                td { class: "py-2.5 px-3.5 tabular-mono text-px-ink-2", "{s.host}" }
                                td { class: "py-2.5 px-3.5 tabular-mono text-px-ink", "{s.ports.join(\", \")}" }
                                td { class: "py-2.5 px-3.5",
                                    if s.proxied {
                                        div { class: "flex flex-wrap gap-1 items-center",
                                            span { class: "text-[10px] px-2 py-0.5 rounded-full bg-px-crimson-soft text-px-crimson", "HTTPS proxy" }
                                            for h in &s.hostnames {
                                                span { class: "text-[11px] tabular-mono text-px-ink", "{h}" }
                                            }
                                        }
                                    } else {
                                        span { class: "text-px-muted", "direct" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn LogsPanel(
    logs: Option<LogsResponse>,
    peer_filter: String,
    on_clear_filter: EventHandler<()>,
) -> Element {
    rsx! {
        div { class: "space-y-4 max-w-5xl",
            div { class: "flex items-center justify-between gap-2",
                div { class: "flex items-center gap-2 text-xs text-px-ink-2",
                    span { "Recent records from logs.db" }
                    if !peer_filter.is_empty() {
                        span { class: "inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-px-crimson-soft border border-px-crimson-ring text-px-ink tabular-mono",
                            "peer: {peer_filter}"
                            button {
                                class: "text-px-crimson hover:underline cursor-pointer",
                                onclick: move |_| on_clear_filter.call(()),
                                "×"
                            }
                        }
                    }
                }
            }

            match logs {
                None => rsx! {
                    div { class: "text-xs text-px-muted py-6", "Loading activity logs…" }
                },
                Some(res) => rsx! {
                    if let Some(note) = &res.note {
                        div { class: "p-3 rounded-lg bg-px-surface border border-px-border text-xs text-px-ink-2", "{note}" }
                    }
                    div { class: "bg-px-surface border border-px-border rounded-xl overflow-hidden",
                        if res.records.is_empty() {
                            div { class: "p-6 text-xs text-px-muted text-center",
                                "No activity records yet. Enable logging on a peer, grant, or globally to see events here."
                            }
                        } else {
                            table { class: "w-full text-left border-collapse text-xs",
                                thead { class: "bg-px-elevated border-b border-px-border text-[10px] uppercase tracking-wider text-px-muted",
                                    tr {
                                        th { class: "py-2 px-3", "Peer" }
                                        th { class: "py-2 px-3", "Kind" }
                                        th { class: "py-2 px-3", "Target" }
                                        th { class: "py-2 px-3", "Detail" }
                                        th { class: "py-2 px-3", "Verdict" }
                                    }
                                }
                                tbody { class: "divide-y divide-px-border",
                                    for r in &res.records {
                                        tr { key: "log-{r.id}",
                                            td { class: "py-2 px-3 font-medium text-px-ink",
                                                "{r.peer}"
                                                if let Some(dev) = &r.device {
                                                    span { class: "text-[10px] text-px-muted ml-1 tabular-mono", "({dev})" }
                                                }
                                            }
                                            td { class: "py-2 px-3 tabular-mono text-px-ink-2", "{r.kind}" }
                                            td { class: "py-2 px-3 tabular-mono text-px-ink", "{r.target}" }
                                            td { class: "py-2 px-3 tabular-mono text-px-muted", "{r.detail}" }
                                            td { class: "py-2 px-3",
                                                span {
                                                    class: if r.verdict.contains("denied") || r.verdict.contains("refused") {
                                                        "text-[10px] px-2 py-0.5 rounded-full bg-px-crimson-soft text-px-crimson"
                                                    } else {
                                                        "text-[10px] px-2 py-0.5 rounded-full bg-px-wg-soft text-px-wg"
                                                    },
                                                    "{r.verdict}"
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// UniFi OS-inspired right-hand slide-over inspector drawer showing
/// "What can this peer reach?" or details for a selected grant/target.
#[component]
fn InspectorDrawer(
    snap: DashboardSnapshot,
    selected_node: Option<String>,
    selected_peer: Option<String>,
    on_jump_logs: EventHandler<String>,
) -> Element {
    let target_peer_name = selected_node
        .as_deref()
        .and_then(|id| id.strip_prefix("peer:"))
        .map(str::to_string)
        .or(selected_peer);

    // If a grant node is explicitly selected in Topology, inspect that grant.
    if let Some(grant_name) = selected_node
        .as_deref()
        .and_then(|id| id.strip_prefix("grant:"))
    {
        if let Some(g) = snap.grants.iter().find(|g| g.name == grant_name) {
            return rsx! {
                aside { class: "w-72 shrink-0 bg-px-surface border-l border-px-border p-4 flex flex-col gap-4 overflow-y-auto",
                    div { class: "pb-3 border-b border-px-border flex items-start justify-between gap-2",
                        div {
                            div { class: "text-sm font-semibold text-px-ink", "{g.name}" }
                            div { class: "text-[11px] text-px-muted", "Grant bus" }
                        }
                        if g.has_gui {
                            span { class: "text-[10px] px-2 py-0.5 rounded-full bg-px-crimson-soft text-px-crimson border border-px-crimson-ring", "GUI" }
                        }
                    }
                    div { class: "space-y-1.5",
                        div { class: "text-[10px] font-semibold uppercase tracking-wider text-px-muted", "Rules" }
                        for r in &g.rules {
                            div { class: "text-xs tabular-mono px-2.5 py-1.5 rounded-md bg-px-canvas border border-px-border text-px-ink", "{r}" }
                        }
                    }
                    div { class: "space-y-1.5",
                        div { class: "text-[10px] font-semibold uppercase tracking-wider text-px-muted", "Attached Peers ({g.peers.len()})" }
                        for p in &g.peers {
                            div { class: "text-xs tabular-mono text-px-ink-2", "• {p}" }
                        }
                    }
                }
            };
        }
    }

    // If the GUI target node is selected, explain firewall gating.
    if selected_node.as_deref() == Some("target:gui") {
        let allowed: Vec<&str> = snap
            .peers
            .iter()
            .filter(|p| p.can_reach_gui)
            .map(|p| p.name.as_str())
            .collect();
        return rsx! {
            aside { class: "w-72 shrink-0 bg-px-surface border-l border-px-border p-4 flex flex-col gap-4 overflow-y-auto",
                div { class: "pb-3 border-b border-px-border flex items-start justify-between gap-2",
                    div {
                        div { class: "text-sm font-semibold text-px-ink", "Parallax GUI" }
                        div { class: "text-[11px] text-px-muted tabular-mono", "INPUT · explicit gui rule" }
                    }
                    span { class: "text-[10px] px-2 py-0.5 rounded-full bg-px-crimson-soft text-px-crimson", "GUI" }
                }
                p { class: "text-xs text-px-ink-2",
                    "Tunnel peers on wg0 and tailscale0 are dropped on the GUI port unless one of their grants carries an explicit gui rule."
                }
                div { class: "space-y-1.5",
                    div { class: "text-[10px] font-semibold uppercase tracking-wider text-px-muted", "Peers with tunnel GUI access ({allowed.len()})" }
                    if allowed.is_empty() {
                        div { class: "text-xs text-px-muted", "None (loopback / reverse proxy only, or no peer holds a gui rule)" }
                    } else {
                        for name in allowed {
                            div { class: "text-xs tabular-mono px-2.5 py-1 rounded-md bg-px-canvas border border-px-border text-px-ink", "{name}" }
                        }
                    }
                }
            }
        };
    }

    if let Some(tid) = selected_node
        .as_deref()
        .filter(|id| id.starts_with("target:"))
    {
        if let Some(target) = snap.topology.targets.iter().find(|t| t.id == tid) {
            let grant_ids: Vec<&str> = snap
                .topology
                .edges
                .iter()
                .filter(|e| e.to == tid)
                .map(|e| e.from.as_str())
                .collect();
            let reaching_grants: Vec<&str> = snap
                .topology
                .grants
                .iter()
                .filter(|g| grant_ids.contains(&g.id.as_str()))
                .map(|g| g.name.as_str())
                .collect();
            let reaching_peers: Vec<&str> = snap
                .topology
                .peers
                .iter()
                .filter(|p| {
                    snap.topology
                        .edges
                        .iter()
                        .any(|e| e.from == p.id && grant_ids.contains(&e.to.as_str()))
                })
                .map(|p| p.name.as_str())
                .collect();
            return rsx! {
                aside { class: "w-72 shrink-0 bg-px-surface border-l border-px-border p-4 flex flex-col gap-4 overflow-y-auto",
                    div { class: "pb-3 border-b border-px-border flex items-start justify-between gap-2",
                        div { class: "min-w-0",
                            div { class: "text-sm font-semibold text-px-ink truncate", "{target.name}" }
                            div { class: "text-[11px] text-px-muted tabular-mono truncate", "{target.subtitle}" }
                        }
                        span { class: "text-[10px] uppercase px-2 py-0.5 rounded-full bg-px-elevated border border-px-border text-px-ink-2", "{target.kind}" }
                    }
                    div { class: "space-y-1.5",
                        div { class: "text-[10px] font-semibold uppercase tracking-wider text-px-muted", "Grants reaching target ({reaching_grants.len()})" }
                        if reaching_grants.is_empty() {
                            div { class: "text-xs text-px-muted", "No grant currently points here." }
                        } else {
                            for gname in reaching_grants {
                                div { class: "text-xs tabular-mono px-2.5 py-1 rounded-md bg-px-canvas border border-px-border text-px-ink", "{gname}" }
                            }
                        }
                    }
                    div { class: "space-y-1.5",
                        div { class: "text-[10px] font-semibold uppercase tracking-wider text-px-muted", "Peers reaching target ({reaching_peers.len()})" }
                        if reaching_peers.is_empty() {
                            div { class: "text-xs text-px-muted", "No active peer currently reaches this target." }
                        } else {
                            for pname in reaching_peers {
                                div { class: "text-xs tabular-mono px-2.5 py-1 rounded-md bg-px-canvas border border-px-border text-px-ink", "{pname}" }
                            }
                        }
                    }
                }
            };
        }
    }

    let peer = target_peer_name
        .as_deref()
        .and_then(|name| snap.peers.iter().find(|p| p.name == name))
        .or_else(|| snap.peers.first());

    let Some(p) = peer else {
        return rsx! {
            aside { class: "w-72 shrink-0 bg-px-surface border-l border-px-border p-4 text-xs text-px-muted",
                "No peers configured yet."
            }
        };
    };

    let jump_name = p.name.clone();
    let badge_cls = if p.transport == "tailscale" {
        "bg-px-ts-soft text-px-ts"
    } else {
        "bg-px-wg-soft text-px-wg"
    };

    rsx! {
        aside { class: "w-72 shrink-0 bg-px-surface border-l border-px-border p-4 flex flex-col gap-4 overflow-y-auto",
            div { class: "pb-3 border-b border-px-border flex items-start justify-between gap-2",
                div { class: "min-w-0",
                    div { class: "text-sm font-semibold text-px-ink truncate", "{p.name}" }
                    div { class: "text-[11px] text-px-muted tabular-mono truncate", "{p.identity}" }
                }
                span { class: "text-[10px] font-medium px-2 py-0.5 rounded-full {badge_cls}",
                    if p.transport == "tailscale" { "TS" } else { "WG" }
                }
            }

            // What can this peer reach?
            div { class: "space-y-1.5",
                div { class: "text-[10px] font-semibold uppercase tracking-wider text-px-muted", "What can this peer reach?" }
                if p.reaches.is_empty() {
                    div { class: "text-xs text-px-muted bg-px-canvas border border-px-border rounded-lg p-2.5",
                        "Nothing granted (default deny)."
                    }
                } else {
                    div { class: "space-y-1.5",
                        for r in &p.reaches {
                            div { class: "bg-px-canvas border border-px-border rounded-lg p-2 space-y-0.5",
                                div { class: "flex items-center justify-between gap-1",
                                    span { class: "text-xs font-medium text-px-ink truncate", "{r.label}" }
                                    span { class: "text-[9.5px] uppercase px-1.5 py-0.5 rounded bg-px-elevated text-px-ink-2", "{r.mode}" }
                                }
                                div { class: "text-[10.5px] tabular-mono text-px-ink-2", "{r.target} · {r.ports}" }
                                if let Some(real) = &r.real {
                                    div { class: "text-[10px] tabular-mono text-px-muted", "↳ real {real}" }
                                }
                            }
                        }
                    }
                }
            }

            // Gateway & DNS policy
            div { class: "space-y-1",
                div { class: "text-[10px] font-semibold uppercase tracking-wider text-px-muted mb-1", "Gateway & DNS" }
                div { class: "flex items-center justify-between text-xs py-1 border-b border-px-border",
                    span { class: "text-px-ink-2", "Parallax GUI" }
                    if p.can_reach_gui {
                        span { class: "text-[10px] px-2 py-0.5 rounded-full bg-px-wg-soft text-px-wg", "allowed" }
                    } else {
                        span { class: "text-[10px] px-2 py-0.5 rounded-full bg-px-crimson-soft text-px-crimson", "denied" }
                    }
                }
                div { class: "flex items-center justify-between text-xs py-1 border-b border-px-border",
                    span { class: "text-px-ink-2", "Public DNS" }
                    span { class: "tabular-mono text-px-ink", if p.public_dns { "allowed" } else { "refused" } }
                }
                div { class: "flex items-center justify-between text-xs py-1",
                    span { class: "text-px-ink-2", "Activity Log" }
                    span { class: "tabular-mono text-px-ink", "{p.log_level}" }
                }
            }

            if !p.dns_zones.is_empty() || !p.dns_hostnames.is_empty() {
                div { class: "space-y-1",
                    div { class: "text-[10px] font-semibold uppercase tracking-wider text-px-muted", "DNS Names Answered" }
                    div { class: "flex flex-wrap gap-1",
                        for z in &p.dns_zones {
                            span { class: "text-[10.5px] tabular-mono px-2 py-0.5 rounded bg-px-elevated border border-px-border text-px-ink", "*.{z}" }
                        }
                        for h in &p.dns_hostnames {
                            span { class: "text-[10.5px] tabular-mono px-2 py-0.5 rounded bg-px-elevated border border-px-border text-px-ink", "{h}" }
                        }
                    }
                }
            }

            div { class: "space-y-1",
                div { class: "text-[10px] font-semibold uppercase tracking-wider text-px-muted", "Effective Grants" }
                div { class: "flex flex-wrap gap-1",
                    for g in &p.grants {
                        span { class: "text-[10.5px] px-2 py-0.5 rounded-full bg-px-elevated border border-px-border text-px-ink-2", "{g}" }
                    }
                }
            }

            div { class: "mt-auto pt-2",
                button {
                    class: "w-full py-2 px-3 rounded-lg bg-px-elevated border border-px-border text-xs font-medium text-px-ink hover:bg-px-hover transition cursor-pointer",
                    onclick: move |_| on_jump_logs.call(jump_name.clone()),
                    "Jump to Activity Logs →"
                }
            }
        }
    }
}

#[component]
fn FilterChip(label: &'static str, active: bool, onclick: EventHandler<MouseEvent>) -> Element {
    let cls = if active {
        "bg-px-crimson-soft border-px-crimson-ring text-px-ink font-semibold"
    } else {
        "bg-px-surface border-px-border text-px-ink-2 hover:bg-px-hover"
    };
    rsx! {
        button {
            class: "text-xs px-3 py-1 rounded-full border transition cursor-pointer {cls}",
            onclick: move |e| onclick.call(e),
            "{label}"
        }
    }
}

#[component]
fn RailButton(
    label: &'static str,
    active: bool,
    onclick: EventHandler<MouseEvent>,
    children: Element,
) -> Element {
    let cls = if active {
        "bg-px-crimson-soft text-px-crimson border-px-crimson-ring"
    } else {
        "text-px-muted border-transparent hover:bg-px-hover hover:text-px-ink"
    };
    rsx! {
        button {
            title: "{label}",
            "aria-label": "{label}",
            class: "relative w-9 h-9 rounded-lg border flex items-center justify-center transition cursor-pointer {cls}",
            onclick: move |e| onclick.call(e),
            if active {
                span { class: "absolute -left-2 top-1.5 bottom-1.5 w-0.5 rounded-r bg-px-crimson" }
            }
            {children}
        }
    }
}

#[component]
fn ApertureLogo(size: u32) -> Element {
    rsx! {
        svg {
            width: "{size}",
            height: "{size}",
            view_box: "0 0 64 64",
            fill: "none",
            rect { width: "64", height: "64", rx: "15", fill: "#171c26", stroke: "#2c3548", stroke_width: "2" }
            path { d: "M4 22 L28 31 L26 36 L4 30 Z", fill: "#e8263c" }
            path { d: "M27 60 L31 37 L36 39 L35 60 Z", fill: "#e8263c" }
            circle { cx: "33", cy: "32", r: "8.5", fill: "#eef1f6" }
        }
    }
}

#[component]
fn IconGrid() -> Element {
    rsx! {
        svg { width: "16", height: "16", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            rect { x: "3", y: "3", width: "7", height: "7", rx: "1.5" }
            rect { x: "14", y: "3", width: "7", height: "7", rx: "1.5" }
            rect { x: "3", y: "14", width: "7", height: "7", rx: "1.5" }
            rect { x: "14", y: "14", width: "7", height: "7", rx: "1.5" }
        }
    }
}

#[component]
fn IconTopology() -> Element {
    rsx! {
        svg { width: "16", height: "16", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            circle { cx: "5", cy: "6", r: "2.5" }
            circle { cx: "5", cy: "18", r: "2.5" }
            circle { cx: "19", cy: "12", r: "2.5" }
            path { d: "M7.5 6 C12 6 12 12 16.5 12" }
            path { d: "M7.5 18 C12 18 12 12 16.5 12" }
        }
    }
}

#[component]
fn IconDevices() -> Element {
    rsx! {
        svg { width: "16", height: "16", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            rect { x: "3", y: "4", width: "18", height: "12", rx: "2" }
            path { d: "M8 20h8M12 16v4" }
        }
    }
}

#[component]
fn IconShield() -> Element {
    rsx! {
        svg { width: "16", height: "16", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            path { d: "M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6l7-3z" }
        }
    }
}

#[component]
fn IconGlobe() -> Element {
    rsx! {
        svg { width: "16", height: "16", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            circle { cx: "12", cy: "12", r: "9" }
            path { d: "M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" }
        }
    }
}

#[component]
fn IconActivity() -> Element {
    rsx! {
        svg { width: "16", height: "16", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            path { d: "M3 12h4l3-7 4 14 3-7h4" }
        }
    }
}

#[component]
fn IconTheme() -> Element {
    rsx! {
        svg { width: "15", height: "15", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            circle { cx: "12", cy: "12", r: "4" }
            path { d: "M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" }
        }
    }
}

#[component]
fn IconLogout() -> Element {
    rsx! {
        svg { width: "15", height: "15", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            path { d: "M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" }
            path { d: "M16 17l5-5-5-5M21 12H9" }
        }
    }
}

fn compute_connected(topology: &TopologyDto, selected: Option<&str>) -> Option<HashSet<String>> {
    let id = selected?;
    let mut set = HashSet::new();
    set.insert(id.to_string());
    if id.starts_with("peer:") {
        for e in &topology.edges {
            if e.from == id {
                set.insert(e.to.clone());
                for e2 in &topology.edges {
                    if e2.from == e.to {
                        set.insert(e2.to.clone());
                    }
                }
            }
        }
    } else if id.starts_with("grant:") {
        for e in &topology.edges {
            if e.to == id {
                set.insert(e.from.clone());
            }
            if e.from == id {
                set.insert(e.to.clone());
            }
        }
    } else if id.starts_with("target:") {
        for e in &topology.edges {
            if e.to == id {
                set.insert(e.from.clone());
                for e2 in &topology.edges {
                    if e2.to == e.from {
                        set.insert(e2.from.clone());
                    }
                }
            }
        }
    }
    Some(set)
}

fn wire_color(kind: &str, lit: bool, idle_all: bool) -> &'static str {
    if lit {
        match kind {
            "direct" | "everyone" => "var(--px-amber)",
            "tailscale" => "var(--px-ts)",
            _ => "var(--px-crimson)",
        }
    } else if idle_all {
        match kind {
            "direct" => "var(--px-amber)",
            "gui" => "var(--px-crimson)",
            _ => "var(--px-wire-idle)",
        }
    } else {
        "var(--px-wire-idle)"
    }
}

#[cfg(feature = "web")]
fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
