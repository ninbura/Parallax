//! Three-column Loopback/PipeWire-style access topology with deterministic
//! pixel-aligned SVG bezier wires between Peers -> Grants -> Targets.

use std::collections::HashSet;

use dioxus::prelude::*;

use crate::types::TopologyDto;

#[component]
pub fn TopologyPanel(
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
                        r#type: "button",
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
                                        r#type: "button",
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
                                        r#type: "button",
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
                                        r#type: "button",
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
