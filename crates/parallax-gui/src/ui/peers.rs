//! Peers & Headscale Users view with responsive desktop tables and stacked
//! mobile cards.

use dioxus::html::input_data::keyboard_types::Key;
use dioxus::prelude::*;
use serde::{Deserialize, Serialize};

use crate::types::{DashboardSnapshot, PeerRow};

use super::components::{CopyCommand, DeviceIcon, EmptyState, FilterChip, ResponsiveList};
use super::figures::FIG_DEVICE;
use super::icons::IconChevronRight;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerFilter {
    All,
    WireGuard,
    Tailscale,
}

#[component]
pub fn PeersPanel(
    snap: DashboardSnapshot,
    filter: PeerFilter,
    selected_peer: Option<String>,
    on_filter: EventHandler<PeerFilter>,
    on_select_peer: EventHandler<String>,
) -> Element {
    let icons = use_context::<Signal<crate::types::PeerIcons>>();
    let filtered: Vec<&PeerRow> = snap
        .peers
        .iter()
        .filter(|p| match filter {
            PeerFilter::All => true,
            PeerFilter::WireGuard => p.transport == "wireguard",
            PeerFilter::Tailscale => p.transport == "tailscale",
        })
        .collect();

    let peers_table = rsx! {
        div { class: "px-panel overflow-x-auto",
            table { class: "px-table",
                thead { class: "px-thead",
                    tr {
                        th { class: "px-th", "Peer" }
                        th { class: "px-th", "Transport" }
                        th { class: "px-th", "Identity / IP" }
                        th { class: "px-th", "Grants" }
                        th { class: "px-th", "Logging" }
                        th { class: "px-th", "Status" }
                        th { class: "px-th w-8", span { class: "sr-only", "Open" } }
                    }
                }
                tbody { class: "divide-y divide-px-border",
                    for p in &filtered {
                        {
                            let name = p.name.clone();
                            let name_key = p.name.clone();
                            let active_row = selected_peer.as_deref() == Some(p.name.as_str());
                            let row_cls = if active_row {
                                "bg-px-hover cursor-pointer"
                            } else {
                                "hover:bg-px-hover cursor-pointer"
                            };
                            rsx! {
                                tr {
                                    key: "{p.name}",
                                    class: "{row_cls}",
                                    // a row opens the peer's panel: by click, or Enter when it has keyboard focus
                                    tabindex: "0",
                                    onclick: move |_| on_select_peer.call(name.clone()),
                                    onkeydown: move |ev: KeyboardEvent| {
                                        if ev.key() == Key::Enter {
                                            ev.prevent_default();
                                            on_select_peer.call(name_key.clone());
                                        }
                                    },
                                    td { class: "px-td font-semibold text-px-ink",
                                        span { class: "flex items-center gap-2.5",
                                            DeviceIcon { icon: icons.read().get(&p.name).cloned() }
                                            "{p.name}"
                                        }
                                    }
                                    td { class: "px-td",
                                        span { class: "px-tag", "{p.transport}" }
                                    }
                                    td { class: "px-td tabular-mono text-px-ink-2 break-all", "{p.identity}" }
                                    td { class: "px-td",
                                        if p.grants.is_empty() {
                                            span { class: "text-px-muted", "—" }
                                        } else {
                                            div { class: "flex flex-wrap gap-1",
                                                for g in &p.grants {
                                                    span { class: "px-tag", "{g}" }
                                                }
                                            }
                                        }
                                    }
                                    td { class: "px-td tabular-mono text-px-ink-2",
                                        if p.log_dns { "{p.log_level} + dns" } else { "{p.log_level}" }
                                    }
                                    td { class: "px-td",
                                        if p.active {
                                            span { class: "px-status px-status-ok",
                                                if let Some(exp) = &p.expires { "exp {exp}" } else { "active" }
                                            }
                                        } else {
                                            span { class: if !p.enabled { "px-status px-status-off" } else { "px-status px-status-err" },
                                                if !p.enabled { "disabled" } else { "expired" }
                                            }
                                        }
                                    }
                                    td { class: "px-td w-8 text-px-muted", "aria-hidden": "true", IconChevronRight {} }
                                }
                            }
                        }
                    }
                }
            }
        }
    };

    let peers_cards = rsx! {
        div { class: "px-panel overflow-hidden divide-y divide-px-border",
            for p in &filtered {
                {
                    let name = p.name.clone();
                    let active_card = selected_peer.as_deref() == Some(p.name.as_str());
                    let card_cls = if active_card { "bg-px-hover" } else { "hover:bg-px-hover" };
                    let t_short = if p.transport == "tailscale" { "TS" } else { "WG" };
                    rsx! {
                        button {
                            key: "card-{p.name}",
                            r#type: "button",
                            class: "w-full min-h-[64px] text-left p-3.5 transition cursor-pointer flex flex-col gap-2 {card_cls}",
                            onclick: move |_| on_select_peer.call(name.clone()),
                            div { class: "flex items-center justify-between gap-2 w-full",
                                div { class: "flex items-center gap-2 min-w-0",
                                    DeviceIcon { icon: icons.read().get(&p.name).cloned() }
                                    span { class: "text-sm font-semibold text-px-ink truncate", "{p.name}" }
                                    span { class: "px-tag shrink-0", "{t_short}" }
                                }
                                div { class: "flex items-center gap-1.5 shrink-0",
                                    if p.active {
                                        span { class: "px-status px-status-ok",
                                            if let Some(exp) = &p.expires { "exp {exp}" } else { "active" }
                                        }
                                    } else {
                                        span { class: if !p.enabled { "px-status px-status-off" } else { "px-status px-status-err" },
                                            if !p.enabled { "disabled" } else { "expired" }
                                        }
                                    }
                                    span { class: "text-px-muted", IconChevronRight {} }
                                }
                            }
                            div { class: "flex flex-wrap items-center justify-between gap-2 text-xs tabular-mono text-px-ink-2 w-full",
                                span { class: "break-all", "{p.identity}" }
                                span { class: "text-px-muted shrink-0",
                                    if p.log_dns { "log: {p.log_level} + dns" } else { "log: {p.log_level}" }
                                }
                            }
                            if !p.grants.is_empty() {
                                div { class: "flex flex-wrap gap-1 pt-0.5",
                                    for g in &p.grants {
                                        span { class: "px-tag", "{g}" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    };

    let nodes_table = rsx! {
        table { class: "px-table",
            thead { class: "px-thead",
                tr {
                    th { class: "px-th", "Node" }
                    th { class: "px-th", "User" }
                    th { class: "px-th", "Tailnet IP" }
                    th { class: "px-th", "Parallax Peer" }
                    th { class: "px-th", "Routes" }
                }
            }
            tbody { class: "divide-y divide-px-border",
                for n in &snap.headscale_nodes {
                    tr { key: "node-{n.id}",
                        td { class: "px-td font-medium text-px-ink", "{n.name}" }
                        td { class: "px-td tabular-mono text-px-ink-2", "{n.user}@" }
                        td { class: "px-td tabular-mono text-px-ink", "{n.address}" }
                        td { class: "px-td text-px-ink-2",
                            "{n.mapped_peer.as_deref().unwrap_or(\"unmanaged\")}"
                        }
                        td { class: "px-td tabular-mono text-px-muted break-words max-w-[36ch]",
                            if n.routes.is_empty() { "—" } else { "{n.routes.join(\", \")}" }
                        }
                    }
                }
            }
        }
    };

    let nodes_cards = rsx! {
        div { class: "divide-y divide-px-border",
            for n in &snap.headscale_nodes {
                div { key: "node-card-{n.id}", class: "p-3.5 space-y-1.5 text-xs",
                    div { class: "flex items-center justify-between gap-2",
                        span { class: "font-semibold text-px-ink truncate", "{n.name}" }
                        span { class: "px-value shrink-0",
                            "{n.mapped_peer.as_deref().unwrap_or(\"unmanaged\")}"
                        }
                    }
                    div { class: "flex flex-wrap items-center justify-between gap-2 text-xs tabular-mono",
                        span { class: "text-px-ink-2", "{n.user}@" }
                        span { class: "text-px-ink", "{n.address}" }
                    }
                    if !n.routes.is_empty() {
                        div { class: "text-xs tabular-mono text-px-muted break-all",
                            "Routes: {n.routes.join(\", \")}"
                        }
                    }
                }
            }
        }
    };

    rsx! {
        div { class: "space-y-5 px-page",
            div { class: "flex items-center justify-between gap-2 flex-wrap",
                div { class: "flex items-center gap-1 flex-wrap select-none",
                    FilterChip { label: "All", active: filter == PeerFilter::All, onclick: move |_| on_filter.call(PeerFilter::All) }
                    FilterChip { label: "WireGuard", active: filter == PeerFilter::WireGuard, onclick: move |_| on_filter.call(PeerFilter::WireGuard) }
                    FilterChip { label: "Tailscale", active: filter == PeerFilter::Tailscale, onclick: move |_| on_filter.call(PeerFilter::Tailscale) }
                }
            }

            ResponsiveList {
                is_empty: filtered.is_empty(),
                empty: Some(rsx! {
                    div { class: "px-panel overflow-hidden",
                        EmptyState {
                            title: if snap.peers.is_empty() { "No peers yet" } else { "No peers of this kind" },
                            detail: if snap.peers.is_empty() {
                                "Peers are added on the gateway itself. Run this there, with your own name and grant:"
                            } else {
                                "The other filters have the rest."
                            },
                            svg: FIG_DEVICE,
                            if snap.peers.is_empty() {
                                CopyCommand { cmd: "parallax peer add NAME --grant GRANT" }
                            } else {
                                button {
                                    r#type: "button",
                                    class: "px-empty-btn px-press",
                                    onclick: move |_| on_filter.call(PeerFilter::All),
                                    "Show all peers"
                                }
                            }
                        }
                    }
                }),
                table: peers_table,
                cards: peers_cards,
            }

            if !snap.headscale_nodes.is_empty() {
                div { class: "px-panel overflow-hidden",
                    div { class: "px-panel-head",
                        h3 { class: "px-label-lg", "Headscale Nodes" }
                        span { class: "text-xs tabular-mono text-px-muted", {crate::ui::components::plural(snap.headscale_nodes.len(), "node", "nodes")} }
                    }
                    ResponsiveList {
                        table: nodes_table,
                        cards: nodes_cards,
                    }
                }
            }
        }
    }
}
