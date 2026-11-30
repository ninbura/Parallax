//! Peers & Headscale Users view.

use dioxus::prelude::*;

use crate::types::{DashboardSnapshot, PeerRow};

use super::components::FilterChip;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
