//! Access topology. Desktop (`>= md`): peers and targets in two columns with the
//! grants as pills on the SVG bezier wires between them (direct grants have no pill:
//! their wires run straight from peer to target), plus a mobile
//! tap-to-trace segmented view (`< md`) that requires no horizontal scrolling.

use std::collections::HashSet;

use dioxus::prelude::*;

use crate::types::TopologyDto;

use super::components::plural;
use super::icons::IconChevronRight;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MobileStage {
    Peers,
    Grants,
    Targets,
}

#[component]
pub fn TopologyPanel(
    topology: TopologyDto,
    selected_node: Option<String>,
    #[props(default)] inspector_open: bool,
    on_select: EventHandler<Option<String>>,
    on_open_inspector: EventHandler<()>,
) -> Element {
    let icons = use_context::<Signal<crate::types::PeerIcons>>();
    const ROW_H: i32 = 62;
    const ROW_GAP: i32 = 10;
    const STEP: i32 = ROW_H + ROW_GAP;
    const HALF: i32 = ROW_H / 2;
    // the lane between peers and targets, with the grant pills in its middle
    const LANE_W: i32 = 260;
    const HUB_X0: i32 = 64;
    const HUB_X1: i32 = LANE_W - HUB_X0;
    const HUB_H: i32 = 28;
    const HUB_GAP: i32 = 10;

    let mut mobile_stage = use_signal(|| MobileStage::Peers);

    let max_rows = topology.peers.len().max(topology.targets.len()).max(1);
    let rows_height = (max_rows as i32) * STEP - ROW_GAP;

    let connected = compute_connected(&topology, selected_node.as_deref());

    let peer_idx = |id: &str| topology.peers.iter().position(|p| p.id == id);
    let target_idx = |id: &str| topology.targets.iter().position(|t| t.id == id);
    let row_y = |i: usize| (i as i32) * STEP + HALF;
    let is_direct = |id: &str| topology.grants.iter().any(|g| g.id == id && g.direct);

    // Each shared grant sits in the lane level with the middle of what it joins, pushed down so no two
    // overlap. Direct grants get no pill: their wires run straight from peer to target.
    let mut hubs: Vec<(usize, i32)> = topology
        .grants
        .iter()
        .enumerate()
        .filter(|(_, g)| !g.direct)
        .map(|(gi, g)| {
            let ys: Vec<i32> = topology
                .edges
                .iter()
                .filter_map(|e| {
                    if e.to == g.id {
                        peer_idx(&e.from).map(row_y)
                    } else if e.from == g.id {
                        target_idx(&e.to).map(row_y)
                    } else {
                        None
                    }
                })
                .collect();
            let pref = if ys.is_empty() {
                row_y(gi)
            } else {
                ys.iter().sum::<i32>() / ys.len() as i32
            };
            (gi, pref)
        })
        .collect();
    hubs.sort_by_key(|(_, y)| *y);
    let mut next_free = HUB_H / 2;
    for hub in hubs.iter_mut() {
        hub.1 = hub.1.max(next_free);
        next_free = hub.1 + HUB_H + HUB_GAP;
    }
    let hub_y = |id: &str| {
        hubs.iter()
            .find(|(gi, _)| topology.grants[*gi].id == id)
            .map(|(_, y)| *y)
    };
    let lane_height = hubs.last().map(|(_, y)| y + HUB_H / 2).unwrap_or(0);
    let svg_height = rows_height.max(lane_height);

    let lit_dim = |ids: &[&str]| {
        let lit = connected
            .as_ref()
            .is_some_and(|s| ids.iter().all(|id| s.contains(*id)));
        (lit, connected.is_some() && !lit)
    };
    // (path, colour, lit, dim, dash pattern)
    let mut wires: Vec<(String, &'static str, bool, bool, &'static str)> = Vec::new();
    for e in &topology.edges {
        if is_direct(&e.to) {
            // peer -> direct grant -> each of its targets, drawn as one wire per target
            let Some(pi) = peer_idx(&e.from) else {
                continue;
            };
            for e2 in topology.edges.iter().filter(|e2| e2.from == e.to) {
                let Some(ti) = target_idx(&e2.to) else {
                    continue;
                };
                let (y1, y2) = (row_y(pi), row_y(ti));
                let (lit, dim) = lit_dim(&[&e.from, &e.to, &e2.to]);
                let mid = LANE_W / 2;
                wires.push((
                    format!("M 0 {y1} C {mid} {y1}, {mid} {y2}, {LANE_W} {y2}"),
                    if lit {
                        wire_color(true)
                    } else {
                        "var(--px-wg)"
                    },
                    lit,
                    dim,
                    "1.5 4.5",
                ));
            }
        } else if let (Some(pi), Some(gy)) = (peer_idx(&e.from), hub_y(&e.to)) {
            let y1 = row_y(pi);
            let c = HUB_X0 / 2;
            let (lit, dim) = lit_dim(&[&e.from, &e.to]);
            let dash = if e.kind == "everyone" { "4 3" } else { "" };
            wires.push((
                format!("M 0 {y1} C {c} {y1}, {c} {gy}, {HUB_X0} {gy}"),
                wire_color(lit),
                lit,
                dim,
                dash,
            ));
        } else if let (Some(gy), Some(ti)) = (hub_y(&e.from), target_idx(&e.to)) {
            let y2 = row_y(ti);
            let c = HUB_X1 + (LANE_W - HUB_X1) / 2;
            let (lit, dim) = lit_dim(&[&e.from, &e.to]);
            wires.push((
                format!("M {HUB_X1} {gy} C {c} {gy}, {c} {y2}, {LANE_W} {y2}"),
                wire_color(lit),
                lit,
                dim,
                "",
            ));
        }
    }
    let shared_count = topology.grants.iter().filter(|g| !g.direct).count();

    let trace_summary = selected_node
        .as_deref()
        .and_then(|sel| summarize_trace(&topology, sel, connected.as_ref()));

    let stage = *mobile_stage.read();
    let traced_peers_count = connected
        .as_ref()
        .map(|s| topology.peers.iter().filter(|p| s.contains(&p.id)).count());
    let traced_grants_count = connected
        .as_ref()
        .map(|s| topology.grants.iter().filter(|g| s.contains(&g.id)).count());
    let traced_targets_count = connected.as_ref().map(|s| {
        topology
            .targets
            .iter()
            .filter(|t| s.contains(&t.id))
            .count()
    });

    rsx! {
        // a click anywhere off the nodes clears the selection
        div { class: "space-y-3 min-h-full", onclick: move |_| on_select.call(None),
            // Toolbar / trace status strip
            div { class: "flex items-center justify-between gap-2 flex-wrap", onclick: move |e| e.stop_propagation(),
                if let Some((label, summary)) = trace_summary {
                    div { class: "flex items-center gap-2 min-w-0 flex-wrap",
                        span { class: "px-status px-status-trace",
                            "Tracing"
                        }
                        span { class: "text-xs font-medium text-px-ink truncate", "{label}" }
                        span { class: "text-xs text-px-muted", "· {summary}" }
                    }
                    div { class: "flex items-center gap-1.5 shrink-0",
                        if !inspector_open {
                            button {
                                r#type: "button",
                                class: "min-h-[40px] md:min-h-0 text-xs font-medium px-3 md:px-2.5 py-1.5 md:py-1 rounded-lg md:rounded-md bg-px-crimson text-white hover:brightness-110 transition cursor-pointer",
                                onclick: move |_| on_open_inspector.call(()),
                                "Inspect"
                            }
                        }
                        button {
                            r#type: "button",
                            class: "min-h-[40px] md:min-h-0 text-xs px-3 md:px-2.5 py-1.5 md:py-1 rounded-lg md:rounded-md bg-px-elevated border border-px-border text-px-ink-2 hover:text-px-ink cursor-pointer",
                            onclick: move |_| on_select.call(None),
                            "Clear"
                        }
                    }
                } else {
                    p { class: "text-xs text-px-ink-2",
                        "Tap or click any peer, grant, or target to trace effective access and open the inspector."
                    }
                }
            }

            // Mobile Tap-to-Trace segmented topology (< md)
            div { class: "md:hidden space-y-3", onclick: move |e| e.stop_propagation(),
                div {
                    class: "px-seg grid grid-cols-3",
                    role: "tablist",
                    "aria-label": "Topology stages",
                    button {
                        r#type: "button",
                        role: "tab",
                        "aria-selected": if stage == MobileStage::Peers { "true" } else { "false" },
                        class: if stage == MobileStage::Peers {
                            "px-seg-on min-h-[40px] text-xs font-semibold px-2"
                        } else {
                            "min-h-[40px] text-xs font-medium px-2"
                        },
                        onclick: move |_| mobile_stage.set(MobileStage::Peers),
                        if let Some(n) = traced_peers_count {
                            "Peers ({n}/{topology.peers.len()})"
                        } else {
                            "Peers ({topology.peers.len()})"
                        }
                    }
                    button {
                        r#type: "button",
                        role: "tab",
                        "aria-selected": if stage == MobileStage::Grants { "true" } else { "false" },
                        class: if stage == MobileStage::Grants {
                            "px-seg-on min-h-[40px] text-xs font-semibold px-2"
                        } else {
                            "min-h-[40px] text-xs font-medium px-2"
                        },
                        onclick: move |_| mobile_stage.set(MobileStage::Grants),
                        if let Some(n) = traced_grants_count {
                            "Grants ({n}/{topology.grants.len()})"
                        } else {
                            "Grants ({topology.grants.len()})"
                        }
                    }
                    button {
                        r#type: "button",
                        role: "tab",
                        "aria-selected": if stage == MobileStage::Targets { "true" } else { "false" },
                        class: if stage == MobileStage::Targets {
                            "px-seg-on min-h-[40px] text-xs font-semibold px-2"
                        } else {
                            "min-h-[40px] text-xs font-medium px-2"
                        },
                        onclick: move |_| mobile_stage.set(MobileStage::Targets),
                        if let Some(n) = traced_targets_count {
                            "Targets ({n}/{topology.targets.len()})"
                        } else {
                            "Targets ({topology.targets.len()})"
                        }
                    }
                }

                match stage {
                    MobileStage::Peers => rsx! {
                        div { class: "space-y-2",
                            for p in &topology.peers {
                                {
                                    let id = p.id.clone();
                                    let is_sel = selected_node.as_deref() == Some(id.as_str());
                                    let is_linked = connected.as_ref().is_some_and(|s| s.contains(&id));
                                    let is_dim = connected.is_some() && !is_linked;
                                    let card_cls = if is_sel {
                                        "border-px-crimson bg-px-crimson-soft"
                                    } else if is_linked {
                                        "border-px-crimson-ring bg-px-elevated"
                                    } else {
                                        "border-px-border bg-px-elevated hover:border-px-border-strong"
                                    };
                                    let opacity = if is_dim { "opacity-45" } else { "opacity-100" };
                                    let badge_txt = if p.transport == "tailscale" { "TS" } else { "WG" };
                                    let grant_count = topology.edges.iter().filter(|e| e.from == id).count();
                                    rsx! {
                                        button {
                                            key: "mp-{id}",
                                            r#type: "button",
                                            class: "w-full min-h-[60px] text-left rounded-lg border px-3 py-2.5 transition cursor-pointer flex items-center justify-between gap-3 {card_cls} {opacity}",
                                            onclick: move |e| {
                                            e.stop_propagation();
                                            on_select.call(Some(id.clone()));
                                        },
                                            div { class: "min-w-0 space-y-0.5",
                                                div { class: "flex items-center gap-2 min-w-0",
                                                    span { class: "text-sm font-semibold text-px-ink truncate", "{p.name}" }
                                                    span { class: "px-tag shrink-0", "{badge_txt}" }
                                                    if is_linked && !is_sel {
                                                        span { class: "px-status px-status-trace shrink-0", "traced" }
                                                    }
                                                }
                                                div { class: "text-xs tabular-mono text-px-muted break-all",
                                                    "{p.subtitle} · "
                                                    {plural(grant_count, "grant", "grants")}
                                                }
                                            }
                                            span { class: "text-px-muted shrink-0", IconChevronRight {} }
                                        }
                                    }
                                }
                            }
                        }
                    },
                    MobileStage::Grants => rsx! {
                        div { class: "space-y-2",
                            for g in &topology.grants {
                                {
                                    let id = g.id.clone();
                                    let is_sel = selected_node.as_deref() == Some(id.as_str());
                                    let is_linked = connected.as_ref().is_some_and(|s| s.contains(&id));
                                    let is_dim = connected.is_some() && !is_linked;
                                    let card_cls = if is_sel {
                                        "border-px-crimson bg-px-crimson-soft"
                                    } else if is_linked {
                                        "border-px-crimson-ring bg-px-elevated"
                                    } else if g.direct {
                                        "border-dashed border-px-amber bg-px-surface hover:bg-px-hover"
                                    } else {
                                        "border-px-border bg-px-elevated hover:border-px-border-strong"
                                    };
                                    let opacity = if is_dim { "opacity-45" } else { "opacity-100" };
                                    rsx! {
                                        button {
                                            key: "mg-{id}",
                                            r#type: "button",
                                            class: "w-full min-h-[60px] text-left rounded-lg border px-3 py-2.5 transition cursor-pointer flex items-center justify-between gap-3 {card_cls} {opacity}",
                                            onclick: move |e| {
                                            e.stop_propagation();
                                            on_select.call(Some(id.clone()));
                                        },
                                            div { class: "min-w-0 space-y-0.5",
                                                div { class: "flex items-center gap-1.5 flex-wrap",
                                                    span { class: "text-sm font-semibold text-px-ink truncate", "{g.name}" }
                                                    if g.has_gui {
                                                        span { class: "px-tag", "GUI" }
                                                    } else if g.everyone {
                                                        span { class: "px-tag", "everyone" }
                                                    } else if g.direct {
                                                        span { class: "px-tag", "direct" }
                                                    } else {
                                                        span { class: "px-tag", "{g.attached_count} peer(s)" }
                                                    }
                                                    if is_linked && !is_sel {
                                                        span { class: "px-status px-status-trace", "traced" }
                                                    }
                                                }
                                                div { class: "text-xs text-px-muted truncate", "{g.subtitle}" }
                                            }
                                            span { class: "text-px-muted shrink-0", IconChevronRight {} }
                                        }
                                    }
                                }
                            }
                        }
                    },
                    MobileStage::Targets => rsx! {
                        div { class: "space-y-2",
                            for t in &topology.targets {
                                {
                                    let id = t.id.clone();
                                    let is_sel = selected_node.as_deref() == Some(id.as_str());
                                    let is_linked = connected.as_ref().is_some_and(|s| s.contains(&id));
                                    let is_dim = connected.is_some() && !is_linked;
                                    let card_cls = if is_sel {
                                        "border-px-crimson bg-px-crimson-soft"
                                    } else if is_linked {
                                        "border-px-crimson-ring bg-px-elevated"
                                    } else {
                                        "border-px-border bg-px-elevated hover:border-px-border-strong"
                                    };
                                    let opacity = if is_dim { "opacity-45" } else { "opacity-100" };
                                    rsx! {
                                        button {
                                            key: "mt-{id}",
                                            r#type: "button",
                                            class: "w-full min-h-[60px] text-left rounded-lg border px-3 py-2.5 transition cursor-pointer flex items-center justify-between gap-3 {card_cls} {opacity}",
                                            onclick: move |e| {
                                            e.stop_propagation();
                                            on_select.call(Some(id.clone()));
                                        },
                                            div { class: "min-w-0 space-y-0.5",
                                                div { class: "flex items-center gap-1.5 flex-wrap",
                                                    span { class: "text-sm font-semibold text-px-ink truncate", "{t.name}" }
                                                    span { class: "px-tag", "{t.kind}" }
                                                    if is_linked && !is_sel {
                                                        span { class: "px-status px-status-trace", "traced" }
                                                    }
                                                }
                                                super::components::MidClip { class: "text-xs tabular-mono text-px-muted", text: t.subtitle.clone() }
                                            }
                                            span { class: "text-px-muted shrink-0", IconChevronRight {} }
                                        }
                                    }
                                }
                            }
                        }
                    },
                }
            }

            // Desktop (>= md): peers | the grants as pills on the wires | targets
            // straight on the page, not in a card of its own: the nodes are the cards
            div { class: "hidden md:block",
                div { class: "min-w-[720px] grid grid-cols-[minmax(0,1fr)_260px_minmax(0,1fr)] items-start",
                    // Column headers
                    div { class: "px-label mb-2.5 flex justify-between",
                        span { "Peers" }
                        span { class: "tabular-mono", "{topology.peers.len()}" }
                    }
                    div { class: "px-label mb-2.5 flex justify-center gap-1.5",
                        span { "Grants" }
                        span { class: "tabular-mono", "{shared_count}" }
                    }
                    div { class: "px-label mb-2.5 flex justify-between",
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
                                let badge_txt = if p.transport == "tailscale" { "TS" } else { "WG" };
                                rsx! {
                                    button {
                                        r#type: "button",
                                        key: "{id}",
                                        class: "px-node {border} {opacity}",
                                        onclick: move |e| {
                                            e.stop_propagation();
                                            on_select.call(Some(id.clone()));
                                        },
                                        div { class: "flex items-center justify-between gap-2",
                                            span { class: "flex items-center gap-2 min-w-0",
                                                super::components::DeviceIcon { icon: icons.read().get(&p.name).cloned() }
                                                span { class: "font-semibold text-xs text-px-ink truncate", "{p.name}" }
                                            }
                                            span { class: "px-tag", "{badge_txt}" }
                                        }
                                        super::components::MidClip { class: "text-[10.5px] text-px-muted tabular-mono mt-0.5", text: p.subtitle.clone() }
                                        span { class: "absolute -right-1 top-1/2 -translate-y-1/2 w-2 h-2 rounded-full bg-px-surface border-2 border-px-border-strong" }
                                    }
                                }
                            }
                        }
                    }

                    // The lane: every wire, and the shared grants as pills on them. Drawing a line across wires
                    // zip-ties them together there (pages.rs); each wire keeps its untied shape in data-d.
                    div { class: "px-wires relative", style: "height: {svg_height}px;",
                        svg {
                            class: "absolute inset-0 overflow-visible",
                            width: "{LANE_W}",
                            height: "{svg_height}",
                            view_box: "0 0 {LANE_W} {svg_height}",
                            // the lit path is drawn last, over the others
                            for (i, (d, color, lit, dim, dash)) in wires.iter().enumerate().filter(|(_, w)| !w.2).chain(wires.iter().enumerate().filter(|(_, w)| w.2)) {
                                path {
                                    key: "w-{i}",
                                    d: "{d}",
                                    "data-d": "{d}",
                                    fill: "none",
                                    stroke: "{color}",
                                    stroke_width: if *lit { "2.5" } else { "1.6" },
                                    stroke_dasharray: "{dash}",
                                    stroke_linecap: "round",
                                    opacity: if *dim { "0.14" } else { "1" },
                                }
                            }
                        }
                        for (gi, y) in hubs.iter().copied() {
                            {
                                let g = &topology.grants[gi];
                                let id = g.id.clone();
                                let is_sel = selected_node.as_deref() == Some(id.as_str());
                                let is_linked = connected.as_ref().is_some_and(|s| s.contains(&id));
                                let is_dim = connected.is_some() && !is_linked;
                                let cls = if is_sel {
                                    "border-px-crimson bg-px-crimson-soft"
                                } else if is_linked {
                                    "border-px-crimson-ring bg-px-elevated"
                                } else {
                                    "border-px-border-strong bg-px-elevated hover:bg-px-hover"
                                };
                                let opacity = if is_dim { "opacity-35" } else { "opacity-100" };
                                let dot = if is_linked { "bg-px-crimson" } else { "bg-px-muted" };
                                let top = y - HUB_H / 2;
                                let width = HUB_X1 - HUB_X0;
                                rsx! {
                                    button {
                                        r#type: "button",
                                        key: "{id}",
                                        title: "{g.subtitle}",
                                        class: "absolute h-7 rounded-full border px-2.5 flex items-center gap-1.5 text-xs font-semibold text-px-ink transition cursor-pointer {cls} {opacity}",
                                        style: "top: {top}px; left: {HUB_X0}px; width: {width}px;",
                                        onclick: move |e| {
                                            e.stop_propagation();
                                            on_select.call(Some(id.clone()));
                                        },
                                        span { class: "w-1.5 h-1.5 rounded-full shrink-0 {dot}" }
                                        span { class: "truncate", "{g.name}" }
                                        span { class: "ml-auto text-[10.5px] font-medium text-px-muted tabular-mono shrink-0",
                                            if g.has_gui {
                                                "GUI"
                                            } else if g.everyone {
                                                "everyone"
                                            } else {
                                                "{g.attached_count}"
                                            }
                                        }
                                    }
                                }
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
                                rsx! {
                                    button {
                                        r#type: "button",
                                        key: "{id}",
                                        class: "px-node {border} {opacity}",
                                        onclick: move |e| {
                                            e.stop_propagation();
                                            on_select.call(Some(id.clone()));
                                        },
                                        span { class: "absolute -left-1 top-1/2 -translate-y-1/2 w-2 h-2 rounded-full bg-px-surface border-2 border-px-border-strong" }
                                        div { class: "flex items-center justify-between gap-2",
                                            span { class: "font-semibold text-xs text-px-ink truncate", "{t.name}" }
                                            span { class: "px-tag", "{t.kind}" }
                                        }
                                        super::components::MidClip { class: "text-[10.5px] text-px-muted tabular-mono mt-0.5", text: t.subtitle.clone() }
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

fn summarize_trace(
    topology: &TopologyDto,
    selected: &str,
    connected: Option<&HashSet<String>>,
) -> Option<(String, String)> {
    let set = connected?;
    if let Some(p) = topology.peers.iter().find(|p| p.id == selected) {
        let grants = topology
            .grants
            .iter()
            .filter(|g| set.contains(&g.id))
            .count();
        let targets = topology
            .targets
            .iter()
            .filter(|t| set.contains(&t.id))
            .count();
        return Some((
            p.name.clone(),
            format!(
                "{} → {}",
                plural(grants, "grant", "grants"),
                plural(targets, "target", "targets")
            ),
        ));
    }
    if let Some(g) = topology.grants.iter().find(|g| g.id == selected) {
        let peers = topology
            .peers
            .iter()
            .filter(|p| set.contains(&p.id))
            .count();
        let targets = topology
            .targets
            .iter()
            .filter(|t| set.contains(&t.id))
            .count();
        return Some((
            g.name.clone(),
            format!(
                "{} → {}",
                plural(peers, "peer", "peers"),
                plural(targets, "target", "targets")
            ),
        ));
    }
    if let Some(t) = topology.targets.iter().find(|t| t.id == selected) {
        let grants = topology
            .grants
            .iter()
            .filter(|g| set.contains(&g.id))
            .count();
        let peers = topology
            .peers
            .iter()
            .filter(|p| set.contains(&p.id))
            .count();
        return Some((
            t.name.clone(),
            format!(
                "{} via {}",
                plural(peers, "peer", "peers"),
                plural(grants, "grant", "grants")
            ),
        ));
    }
    None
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

fn wire_color(lit: bool) -> &'static str {
    // one colour for the selected path, grey otherwise; what kind of link it is shows in the line itself
    // (dashed for the routes that skip a grant), not in its colour
    if lit {
        "var(--px-crimson)"
    } else {
        "var(--px-wire-idle)"
    }
}
