//! Overview view: is the gateway working (one line), what it holds (cards that
//! lead to each page), then its listeners and its logging/backup settings.
//! Apply failures and validation warnings surface in the top-bar notification bell.

use dioxus::prelude::*;

use crate::types::{DashboardSnapshot, ListenerRow};

use super::components::plural;
use super::NavView;

/// Whether the page's live connection to the gateway is up, and whether it has been up at all yet, provided by
/// the shell. Only a connection that was up and then dropped counts as lost.
#[derive(Clone, Copy, Debug)]
pub struct LiveConn(pub Signal<bool>, pub Signal<bool>);

/// Bead, standing for this node, large and rising from the bottom edge of the gateway card, with the status as a
/// glowing orb beside him. pages.rs renders a cached static chrome image for every Overview card and animates a
/// single live WebGL instance on the active pane while the browser tab is focused (flat mark kept as no-WebGL fallback).
#[component]
fn NodeBead(tone: &'static str, tone_name: &'static str) -> Element {
    rsx! {
        div { class: "px-ov-bead {tone}", "aria-hidden": "true", "data-bead-chrome": "", "data-tone": "{tone_name}",
            span { class: "px-ov-bead-flat", "data-bead": "",
                super::icons::BeadFlat { size: 170, eye: "var(--px-surface)" }
            }
            span { class: "px-ov-orb" }
        }
    }
}

// Line icons for this page, as one path each on a 24 box.
const G_MONITOR: &str =
    "M5 4h14a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM9 20h6M12 16v4";
const G_SHIELD: &str = "M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z";
const G_GLOBE: &str =
    "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM3 12h18M12 3c3 3.3 3 14.7 0 18M12 3c-3 3.3-3 14.7 0 18";
const G_SHARE: &str = "M18 7.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5zM6 14.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5zM18 21.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5zM8.2 10.8l7.6-4.4M8.2 13.2l7.6 4.4";
const G_LOCK: &str = "M7 11h10a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2zM8 11V8a4 4 0 0 1 8 0v3";
const G_AT: &str = "M12 15.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zM15.5 8.5v5a2.5 2.5 0 0 0 5 0V12a8.5 8.5 0 1 0-3.4 6.8";
const G_SERVER: &str = "M6 4h12a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM6 13h12a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2zM8 7.5h.01M8 16.5h.01";
const G_LAYOUT: &str =
    "M5 4h14a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM3 9h18M9 9v11";
const G_FILE: &str =
    "M7 3h7l5 5v11a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2zM14 3v5h5M9 13h6M9 17h4";
const G_ARCHIVE: &str = "M4.5 4h15A1.5 1.5 0 0 1 21 5.5v2A1.5 1.5 0 0 1 19.5 9h-15A1.5 1.5 0 0 1 3 7.5v-2A1.5 1.5 0 0 1 4.5 4zM5 9v9a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V9M10 13h4";
const G_CHEVRON: &str = "M9 6l6 6-6 6";

/// One of the line icons above, in a small rounded tile (`plain`: no tile).
#[component]
fn Glyph(
    d: &'static str,
    #[props(default)] tone: &'static str,
    #[props(default)] plain: bool,
) -> Element {
    let cls = if plain {
        "px-ov-glyph px-ov-glyph-plain"
    } else {
        "px-ov-glyph"
    };
    rsx! {
        span { class: "{cls} {tone}", "aria-hidden": "true",
            svg { view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.75", stroke_linecap: "round", stroke_linejoin: "round",
                path { d: "{d}" }
            }
        }
    }
}

/// A count card. With `to`, the whole card is a button that opens that page.
#[component]
fn StatCard(
    d: &'static str,
    value: String,
    label: &'static str,
    sub: String,
    #[props(default)] small: bool,
    #[props(default)] onclick: Option<EventHandler<()>>,
) -> Element {
    let inner = rsx! {
        span { class: "min-w-0 flex-1 text-left",
            span { class: "block mb-2.5", Glyph { d } }
            span { class: if small { "block text-base font-semibold text-px-ink leading-7" } else { "block text-xl font-semibold text-px-ink px-figure leading-7" }, "{value}" }
            span { class: "block text-xs text-px-ink", "{label}" }
            span { class: "block text-xs text-px-muted md:truncate", "{sub}" }
        }
    };
    match onclick {
        Some(go) => rsx! {
            button { r#type: "button", class: "px-panel px-ov-card px-ov-card-link px-press", onclick: move |_| go.call(()),
                {inner}
                Glyph { d: G_CHEVRON, plain: true }
            }
        },
        None => rsx! { div { class: "px-panel px-ov-card", {inner} } },
    }
}

/// A row in one of the two lists: icon, name, a line of plain words under it, and whatever sits at the right.
#[component]
fn OvRow(
    d: &'static str,
    title: String,
    sub: String,
    #[props(default)] mono: bool,
    children: Element,
) -> Element {
    rsx! {
        div { class: "px-ov-row",
            Glyph { d }
            div { class: "min-w-0 flex-1",
                div { class: "text-xs text-px-ink truncate", "{title}" }
                div { class: if mono { "text-xs text-px-muted tabular-mono break-all" } else { "text-xs text-px-muted break-words" }, "{sub}" }
            }
            {children}
        }
    }
}

/// How a listener reads on this page: icon, a human name, and the line under it.
fn listener_face(l: &ListenerRow) -> (&'static str, String, String, bool) {
    match (l.name.as_str(), l.badge.as_str()) {
        (_, "WireGuard") => (G_LOCK, "WireGuard".into(), l.name.clone(), true),
        (_, "Tailscale") => (G_SHARE, "Tailscale".into(), l.name.clone(), true),
        ("dns", _) => (G_AT, "DNS".into(), "Built in".into(), false),
        ("proxy", _) => (
            G_SERVER,
            "HTTPS proxy".into(),
            "For proxied services".into(),
            false,
        ),
        ("gui", "localhost") => (G_LAYOUT, "This GUI".into(), "Localhost only".into(), false),
        ("gui", _) => (
            G_LAYOUT,
            "This GUI".into(),
            "Peers need a gui rule".into(),
            false,
        ),
        _ => (G_SERVER, l.name.clone(), l.badge.clone(), false),
    }
}

fn listener_up(l: &ListenerRow) -> bool {
    matches!(l.status.as_str(), "active" | "connected")
}

#[component]
pub fn OverviewPanel(snap: DashboardSnapshot, on_open_logs: EventHandler<()>) -> Element {
    // the shell provides navigation by context (see shell.rs), so the cards can open their pages
    let on_navigate = use_context::<Callback<NavView>>();
    let ov = &snap.overview;
    let total = ov.listeners.len();
    let up = ov.listeners.iter().filter(|l| listener_up(l)).count();
    let healthy = ov.apply_error.is_none();
    let conn = try_use_context::<LiveConn>();
    let live = conn.is_none_or(|l| *l.0.read());
    // not connected yet (the page has only just loaded), as against connected and then lost
    let first_connect = conn.is_some_and(|l| !*l.0.read() && !*l.1.read());
    // (how many listeners are up is on the Listeners card just below)
    let (status_title, status_line) = if !healthy {
        (
            "Gateway needs attention",
            "The last change was not applied.",
        )
    } else if live {
        ("Gateway is running", "Last change applied cleanly.")
    } else if first_connect {
        ("Connecting to the gateway", "Waiting for live updates.")
    } else {
        (
            "Reconnecting to the gateway",
            "This page lost its live connection.",
        )
    };
    let public_ip = ov.public_ip.clone().unwrap_or_else(|| "not set".into());
    let net_names: Vec<&str> = snap
        .networks
        .iter()
        .map(|n| n.name.as_str())
        .chain(snap.services.iter().map(|s| s.name.as_str()))
        .collect();
    let logging_on = ov.log_level != "off";
    let backups_on = ov.backup_summary != "automatic off";
    // conditional text for component props, worked out here so each prop gets a plain String
    let hero_tone_name = if !healthy {
        "err"
    } else if live {
        "ok"
    } else {
        "warn"
    };
    let hero_tone = if !healthy {
        "px-node-err"
    } else if live {
        "px-node-ok"
    } else if first_connect {
        "px-node-wait"
    } else {
        "px-node-warn"
    };
    let net_sub = if net_names.is_empty() {
        "None yet".to_string()
    } else {
        net_names.join(", ")
    };
    let hs_value = if ov.headscale_connected {
        "Connected"
    } else {
        "Waiting"
    }
    .to_string();
    let log_sub = if logging_on {
        "Traffic is being recorded"
    } else {
        "Nothing is being recorded"
    }
    .to_string();
    let dns_sub = if ov.log_dns {
        "Lookups are recorded"
    } else {
        "Lookups are not kept"
    }
    .to_string();

    rsx! {
        div { class: "space-y-3.5 px-page",
            // The one-line answer
            div { class: "px-panel px-ov-hero {hero_tone}",
                NodeBead { tone: hero_tone, tone_name: hero_tone_name }
                div { class: "px-ov-text relative z-10 min-w-0",
                    h2 { class: "text-lg font-semibold text-px-ink leading-6", "{status_title}" }
                    div { class: "text-xs text-px-ink-2 mt-0.5", "{status_line}" }
                    div { class: "px-ov-facts",
                        span { "Firewall " span { class: "tabular-mono text-px-ink-2", "{ov.firewall_backend}" } }
                        span { "Public IP " span { class: "tabular-mono text-px-ink-2", "{public_ip}" } }
                    }
                }
            }

            // What it holds; each card opens its page
            div { class: "grid grid-cols-2 lg:grid-cols-4 gap-3",
                StatCard {
                    d: G_MONITOR,
                    value: ov.peer_count.to_string(),
                    label: "Peers",
                    sub: format!("{} WireGuard · {} Tailscale", ov.wg_peer_count, ov.ts_peer_count),
                    onclick: move |_| on_navigate.call(NavView::Peers),
                }
                StatCard {
                    d: G_SHIELD,
                    value: ov.grant_count.to_string(),
                    label: "Grants",
                    sub: format!("{} active", plural(ov.tier_count, "tier", "tiers")),
                    onclick: move |_| on_navigate.call(NavView::Grants),
                }
                StatCard {
                    d: G_GLOBE,
                    value: format!("{} / {}", ov.network_count, ov.service_count),
                    label: "Networks / services",
                    sub: net_sub,
                    onclick: move |_| on_navigate.call(NavView::Networks),
                }
                StatCard {
                    d: G_SHARE,
                    value: hs_value,
                    label: "Headscale",
                    sub: format!("{} seen", plural(snap.headscale_nodes.len(), "node", "nodes")),
                    small: true,
                }
            }

            div { class: "grid grid-cols-1 lg:grid-cols-2 gap-3.5 items-start",
                div { class: "px-panel px-ov-list overflow-hidden",
                    div { class: "px-panel-head",
                        h2 { class: "px-label-lg", "Listeners" }
                        span { class: if total > 0 && up == total { "px-status px-status-ok" } else { "px-status px-status-off" },
                            "{up} of {total} up"
                        }
                    }
                    for l in &ov.listeners {
                        {
                            let (d, title, sub, mono) = listener_face(l);
                            // its state as a status (a dot and a word), in a column of its own (the same place on every
                            // row), then the address at the right edge
                            let (pill, word) = match l.status.as_str() {
                                "active" | "connected" => ("px-status px-status-ok", "up".to_string()),
                                "waiting" => ("px-status px-status-wait", "waiting".to_string()),
                                other => ("px-status px-status-off", other.to_string()),
                            };
                            let meaning = match l.status.as_str() {
                                "active" | "connected" => "Up and accepting connections",
                                "waiting" => "Started, but not connected yet",
                                _ => "Not running",
                            };
                            rsx! {
                                OvRow { key: "{l.name}", d, title, sub, mono,
                                    span { class: "px-ov-status",
                                        span { class: "{pill}", title: "{meaning}",
                                            "{word}"
                                        }
                                    }
                                    span { class: "px-ov-addr text-xs tabular-mono text-px-ink", "{l.address}" }
                                }
                            }
                        }
                    }
                }

                div { class: "px-panel overflow-hidden",
                    div { class: "px-panel-head",
                        h2 { class: "px-label-lg", "Logging & Backups" }
                        button {
                            r#type: "button",
                            class: "px-go min-h-[44px] md:min-h-7 md:px-2 md:-mr-2 md:-my-1.5 rounded-md text-xs text-px-ink-2 hover:text-px-ink cursor-pointer",
                            onclick: move |_| on_open_logs.call(()),
                            "Open activity logs"
                            super::icons::IconArrowRight {}
                        }
                    }
                    OvRow {
                        d: G_FILE,
                        title: "Activity logging",
                        sub: log_sub,
                        span { class: if logging_on { "px-status px-status-ok" } else { "px-status px-status-off" }, "{ov.log_level}" }
                    }
                    OvRow {
                        d: G_AT,
                        title: "DNS query logging",
                        sub: dns_sub,
                        span { class: if ov.log_dns { "px-status px-status-ok" } else { "px-status px-status-off" },
                            if ov.log_dns { "on" } else { "off" }
                        }
                    }
                    OvRow {
                        d: G_ARCHIVE,
                        title: "Backups",
                        sub: ov.backup_summary.clone(),
                        span { class: if backups_on { "px-status px-status-ok" } else { "px-status px-status-off" },
                            if backups_on { "on" } else { "off" }
                        }
                    }
                    OvRow {
                        d: G_SHARE,
                        title: "Headscale server",
                        sub: ov.headscale_url.clone(),
                        mono: true,
                        span { class: if ov.headscale_connected { "px-status px-status-ok" } else { "px-status px-status-wait" },
                            if ov.headscale_connected { "connected" } else { "waiting" }
                        }
                    }
                }
            }
        }
    }
}
