//! Named grants view.

use dioxus::prelude::*;

use crate::types::GrantRow;

#[component]
pub fn GrantsPanel(grants: Vec<GrantRow>) -> Element {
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
