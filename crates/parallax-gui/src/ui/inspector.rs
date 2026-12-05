//! On-demand inspector showing "What can this peer reach?" or details for a
//! selected grant or target.
//!
//! In a pane it is a column on the pane's right side, or slides over that side when
//! the pane is narrow (see `.px-insp-pane`). On a phone it is a slide-up bottom
//! sheet with backdrop dismiss. Never auto-opens on initial load.

use dioxus::prelude::*;

use crate::types::DashboardSnapshot;

use super::icons::IconClose;

/// Provided by a pane: the inspector under it is drawn as part of that pane, not as the phone sheet.
#[derive(Clone, Copy, Debug)]
pub struct InspectorInPane;

#[component]
pub fn InspectorDrawer(
    snap: DashboardSnapshot,
    selected_node: Option<String>,
    selected_peer: Option<String>,
    on_close: EventHandler<()>,
    on_jump_logs: EventHandler<String>,
) -> Element {
    // hooks first: the early returns below must not change their order
    #[allow(unused_mut)]
    let mut icons = use_context::<Signal<crate::types::PeerIcons>>();
    let mut picking = use_signal(|| false);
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
            let badge = if g.has_gui {
                Some(("GUI", "px-tag"))
            } else if g.everyone {
                Some(("everyone", "px-tag"))
            } else if g.direct {
                Some(("direct", "px-tag"))
            } else {
                None
            };
            return rsx! {
                InspectorFrame {
                    title: g.name.clone(),
                    subtitle: "Grant bus".to_string(),
                    badge: badge.map(|(t, c)| (t.to_string(), c)),
                    on_close,
                    div { class: "space-y-1.5",
                        div { class: "px-label", "Rules ({g.rules.len()})" }
                        if g.rules.is_empty() {
                            div { class: "text-xs text-px-muted", "No rules, so it reaches nothing." }
                        } else {
                            for r in &g.rules {
                                div { class: "px-value break-words", "{r}" }
                            }
                        }
                    }
                    div { class: "space-y-1.5",
                        div { class: "px-label", "Attached Peers ({g.peers.len()})" }
                        if g.peers.is_empty() {
                            div { class: "text-xs text-px-muted", "No peer has it yet." }
                        } else {
                            for p in &g.peers {
                                div { class: "text-xs tabular-mono text-px-ink-2", "• {p}" }
                            }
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
            InspectorFrame {
                title: "Parallax GUI".to_string(),
                subtitle: "INPUT · explicit gui rule".to_string(),
                badge: Some(("GUI".to_string(), "px-tag")),
                on_close,
                p { class: "text-xs text-px-ink-2 leading-relaxed",
                    "Peers coming in over WireGuard or Tailscale are dropped on the GUI port unless one of their grants carries an explicit gui rule."
                }
                div { class: "space-y-1.5",
                    div { class: "px-label", "Peers with tunnel GUI access ({allowed.len()})" }
                    if allowed.is_empty() {
                        div { class: "text-xs text-px-muted", "None (loopback / reverse proxy only, or no peer holds a gui rule)" }
                    } else {
                        for name in allowed {
                            div { class: "px-value", "{name}" }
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
                InspectorFrame {
                    title: target.name.clone(),
                    subtitle: target.subtitle.clone(),
                    badge: Some((target.kind.clone(), "px-tag")),
                    on_close,
                    div { class: "space-y-1.5",
                        div { class: "px-label", "Grants reaching target ({reaching_grants.len()})" }
                        if reaching_grants.is_empty() {
                            div { class: "text-xs text-px-muted", "No grant currently points here." }
                        } else {
                            for gname in reaching_grants {
                                div { class: "px-value", "{gname}" }
                            }
                        }
                    }
                    div { class: "space-y-1.5",
                        div { class: "px-label", "Peers reaching target ({reaching_peers.len()})" }
                        if reaching_peers.is_empty() {
                            div { class: "text-xs text-px-muted", "No active peer currently reaches this target." }
                        } else {
                            for pname in reaching_peers {
                                div { class: "px-value", "{pname}" }
                            }
                        }
                    }
                }
            };
        }
    }

    let Some(p) = target_peer_name
        .as_deref()
        .and_then(|name| snap.peers.iter().find(|p| p.name == name))
    else {
        return rsx! {};
    };

    let jump_name = p.name.clone();
    let (badge_txt, badge_cls) = if p.transport == "tailscale" {
        ("TS", "px-tag")
    } else {
        ("WG", "px-tag")
    };

    let icon_peer = p.name.clone();
    let current_icon = icons.read().get(&p.name).cloned();
    let chosen_key = current_icon
        .clone()
        .unwrap_or_else(|| super::device_icons::DEFAULT_DEVICE_ICON.to_string());
    let icon_label = format!("Change {}'s icon", p.name);

    rsx! {
        InspectorFrame {
            title: p.name.clone(),
            subtitle: p.identity.clone(),
            badge: Some((badge_txt.to_string(), badge_cls)),
            on_close,
            // the peer's device icon: press it to choose another
            lead: rsx! {
                button {
                    r#type: "button",
                    class: "px-device-btn",
                    "aria-label": "{icon_label}",
                    "aria-expanded": if *picking.read() { "true" } else { "false" },
                    onclick: move |_| { let open = *picking.read(); picking.set(!open); },
                    super::components::DeviceIcon { icon: current_icon.clone() }
                }
            },
            if *picking.read() {
                div { class: "px-device-grid", role: "group", "aria-label": "Device icon",
                    for (key , name , svg) in super::device_icons::DEVICE_ICONS {
                        button {
                            r#type: "button",
                            key: "{key}",
                            class: if chosen_key == key { "px-device-opt px-device-opt-on" } else { "px-device-opt" },
                            "aria-pressed": if chosen_key == key { "true" } else { "false" },
                            title: "{name}",
                            onclick: {
                                let peer = icon_peer.clone();
                                move |_| {
                                    picking.set(false);
                                    let peer = peer.clone();
                                    #[cfg(feature = "web")]
                                    spawn(async move {
                                        let body = crate::types::PeerIconRequest { peer, icon: Some(key.to_string()) };
                                        if let Ok(all) = crate::client::post_json::<_, crate::types::PeerIcons>("/api/peer-icons", &body).await {
                                            icons.set(all);
                                        }
                                    });
                                    #[cfg(not(feature = "web"))]
                                    {
                                        let _ = (&peer, key);
                                    }
                                }
                            },
                            span { class: "px-device-art", aria_hidden: "true", dangerous_inner_html: svg }
                            span { "{name}" }
                        }
                    }
                }
            }
            // What can this peer reach?
            div { class: "space-y-1.5",
                div { class: "px-label", "What can this peer reach?" }
                if p.reaches.is_empty() {
                    div { class: "px-well text-xs text-px-muted",
                        "Nothing granted (default deny)."
                    }
                } else {
                    div { class: "space-y-1.5",
                        for r in &p.reaches {
                            div { class: "px-well space-y-0.5",
                                div { class: "flex items-center justify-between gap-1",
                                    span { class: "text-xs font-medium text-px-ink truncate", "{r.label}" }
                                    span { class: "px-tag lowercase shrink-0", "{r.mode}" }
                                }
                                div { class: "text-xs tabular-mono text-px-ink-2 break-all", "{r.target} · {r.ports}" }
                                if let Some(real) = &r.real {
                                    div { class: "text-xs tabular-mono text-px-muted break-all", "↳ real {real}" }
                                }
                            }
                        }
                    }
                }
            }

            // Gateway & DNS policy
            div { class: "space-y-1",
                div { class: "px-label mb-1", "Gateway & DNS" }
                div { class: "flex items-center justify-between text-xs py-1 border-b border-px-border",
                    span { class: "text-px-ink-2", "Parallax GUI" }
                    if p.can_reach_gui {
                        span { class: "px-status px-status-ok", "allowed" }
                    } else {
                        // the default for a peer, not a fault: no alarm colour
                        span { class: "px-status px-status-err", "denied" }
                    }
                }
                div { class: "flex items-center justify-between text-xs py-1 border-b border-px-border",
                    span { class: "text-px-ink-2", "Public DNS" }
                    if p.public_dns {
                        span { class: "px-status px-status-ok", "allowed" }
                    } else {
                        span { class: "px-status px-status-err", "refused" }
                    }
                }
                div { class: "flex items-center justify-between text-xs py-1",
                    span { class: "text-px-ink-2", "Activity logging" }
                    span { class: "px-tag", "{p.log_level}" }
                }
            }

            if !p.dns_zones.is_empty() || !p.dns_hostnames.is_empty() {
                div { class: "space-y-1",
                    div { class: "px-label", "DNS Names Answered" }
                    div { class: "flex flex-wrap gap-1",
                        for z in &p.dns_zones {
                            span { class: "px-value", "*.{z}" }
                        }
                        for h in &p.dns_hostnames {
                            span { class: "px-value", "{h}" }
                        }
                    }
                }
            }

            div { class: "space-y-1",
                div { class: "px-label", "Effective Grants" }
                div { class: "flex flex-wrap gap-1",
                    for g in &p.grants {
                        span { class: "text-xs px-2 py-0.5 rounded-full bg-px-elevated border border-px-border text-px-ink-2", "{g}" }
                    }
                }
            }

            div { class: "mt-auto pt-2",
                button {
                    r#type: "button",
                    class: "w-full min-h-[44px] lg:min-h-0 py-2.5 lg:py-2 px-3 rounded-lg bg-px-elevated border border-px-border text-xs font-medium text-px-ink hover:bg-px-hover px-press px-go cursor-pointer",
                    onclick: move |_| on_jump_logs.call(jump_name.clone()),
                    "Jump to activity logs"
                    super::icons::IconArrowRight {}
                }
            }
        }
    }
}

#[component]
fn InspectorFrame(
    title: String,
    subtitle: String,
    badge: Option<(String, &'static str)>,
    #[props(default)] lead: Option<Element>,
    on_close: EventHandler<()>,
    children: Element,
) -> Element {
    let in_pane = try_use_context::<InspectorInPane>().is_some();
    let (root_cls, card_cls) = if in_pane {
        (
            "px-insp px-insp-pane",
            "px-insp-card flex-1 rounded-md bg-px-surface border border-px-border flex flex-col overflow-hidden",
        )
    } else {
        (
            "px-insp fixed inset-0 z-40 flex flex-col justify-end px-scrim-bg",
            "px-insp-card w-full max-h-[85dvh] rounded-t-2xl bg-px-surface border-t border-px-border shadow-px-overlay flex flex-col overflow-hidden pb-safe",
        )
    };
    rsx! {
        div {
            class: "{root_cls}",
            role: "dialog",
            "aria-label": "Inspector: {title}",
            // on a phone, a tap on the backdrop closes it; in a pane there is no backdrop
            onclick: move |_| {
                if !in_pane {
                    on_close.call(());
                }
            },
            aside {
                class: "{card_cls}",
                onclick: move |e| e.stop_propagation(),
                if !in_pane {
                    div { class: "flex justify-center pt-2.5 pb-0.5 shrink-0",
                        span { class: "w-9 h-1 rounded-full bg-px-border-strong" }
                    }
                }
                div { class: "px-4 py-3 border-b border-px-border flex items-start justify-between gap-2 shrink-0",
                    if let Some(lead) = lead {
                        {lead}
                    }
                    div { class: "min-w-0 flex-1",
                        div { class: "flex items-center gap-2 min-w-0",
                            div { class: "text-sm font-semibold text-px-ink truncate", "{title}" }
                            if let Some((badge_txt, badge_cls)) = badge {
                                span { class: "shrink-0 {badge_cls}", "{badge_txt}" }
                            }
                        }
                        div { class: "text-xs text-px-muted tabular-mono break-all mt-0.5", "{subtitle}" }
                    }
                    button {
                        r#type: "button",
                        "aria-label": "Close inspector",
                        class: "px-close -mr-1.5 -mt-1",
                        onclick: move |_| on_close.call(()),
                        IconClose {}
                    }
                }
                div { class: "p-4 flex-1 overflow-y-auto overscroll-contain flex flex-col gap-4",
                    {children}
                }
            }
        }
    }
}
