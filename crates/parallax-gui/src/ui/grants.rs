//! Named grants view.

use dioxus::prelude::*;

use crate::types::GrantRow;

use super::components::{CopyCommand, EmptyState};
use super::figures::FIG_ROUTER;

#[component]
pub fn GrantsPanel(grants: Vec<GrantRow>) -> Element {
    if grants.is_empty() {
        return rsx! {
            div { class: "px-page",
                div { class: "px-panel",
                    EmptyState {
                        title: "No grants yet",
                        detail: "A grant is a named set of rules (which networks, services and hosts it reaches) that peers are given. Create one on the gateway:",
                        svg: FIG_ROUTER,
                        CopyCommand { cmd: "parallax grant create <name> all_networks" }
                    }
                }
            }
        };
    }
    rsx! {
        div { class: "grid grid-cols-1 md:grid-cols-2 gap-4 px-page",
            for g in &grants {
                div {
                    key: "{g.name}",
                    class: if g.direct {
                        "px-panel px-panel-dashed p-4 space-y-3"
                    } else {
                        "px-panel p-4 space-y-3"
                    },
                    div { class: "flex flex-wrap items-center justify-between gap-2",
                        h3 { class: "text-sm font-semibold text-px-ink truncate", "{g.name}" }
                        div { class: "flex flex-wrap items-center gap-1.5",
                            if g.has_gui {
                                span { class: "px-tag", "GUI" }
                            }
                            if g.everyone {
                                span { class: "px-tag", "everyone" }
                            }
                            if g.direct {
                                span { class: "px-tag", "direct" }
                            }
                            if let Some(lvl) = &g.log {
                                span { class: "px-tag", "log: {lvl}" }
                            }
                        }
                    }
                    div { class: "space-y-1",
                        div { class: "px-label", "Rules ({g.rules.len()})" }
                        if g.rules.is_empty() {
                            div { class: "text-xs text-px-muted", "No rules, so it reaches nothing." }
                        } else {
                            div { class: "flex flex-wrap gap-1.5",
                                for r in &g.rules {
                                    span { class: "px-value", "{r}" }
                                }
                            }
                        }
                    }
                    div { class: "pt-2 border-t border-px-border space-y-1",
                        div { class: "px-label",
                            "Peers with this grant ({g.peers.len()})"
                        }
                        if g.peers.is_empty() {
                            div { class: "text-xs text-px-muted", "No peer has it yet." }
                        } else {
                            div { class: "flex flex-wrap gap-1.5",
                                for p in &g.peers {
                                    span { class: "px-value", "{p}" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
