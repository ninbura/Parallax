//! UniFi OS-inspired right-hand slide-over inspector drawer showing
//! "What can this peer reach?" or details for a selected grant/target.

use dioxus::prelude::*;

use crate::types::DashboardSnapshot;

#[component]
pub fn InspectorDrawer(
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
                    r#type: "button",
                    class: "w-full py-2 px-3 rounded-lg bg-px-elevated border border-px-border text-xs font-medium text-px-ink hover:bg-px-hover transition cursor-pointer",
                    onclick: move |_| on_jump_logs.call(jump_name.clone()),
                    "Jump to Activity Logs →"
                }
            }
        }
    }
}
