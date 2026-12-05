//! Activity Logs view with responsive desktop table and stacked mobile cards.

use dioxus::prelude::*;

use crate::types::LogsResponse;

use super::components::{CopyCommand, EmptyState, Loading, ResponsiveList};
use super::figures::FIG_ROUTER;
use super::icons::IconRefresh;

#[component]
pub fn LogsPanel(
    logs: Option<LogsResponse>,
    peer_filter: String,
    refreshing: bool,
    on_clear_filter: EventHandler<()>,
    on_refresh: EventHandler<()>,
) -> Element {
    let refresh_label = if refreshing {
        "Refreshing…"
    } else {
        "Refresh"
    };

    rsx! {
        div { class: "space-y-4 px-page",
            div { class: "flex items-center justify-between gap-2 flex-wrap",
                div { class: "flex items-center gap-2 text-xs text-px-ink-2 flex-wrap",
                    if !peer_filter.is_empty() {
                        span { class: "inline-flex items-center gap-1.5 pl-2.5 pr-1 py-0.5 rounded-full bg-px-crimson-soft border border-px-crimson-ring text-px-ink tabular-mono",
                            "peer: {peer_filter}"
                            button {
                                r#type: "button",
                                "aria-label": "Clear peer filter",
                                class: "min-w-[28px] min-h-[28px] rounded-full text-px-crimson hover:bg-px-crimson-soft inline-flex items-center justify-center cursor-pointer",
                                onclick: move |_| on_clear_filter.call(()),
                                "×"
                            }
                        }
                    }
                }
                button {
                    r#type: "button",
                    title: "Reload recent activity logs",
                    "aria-label": "{refresh_label}",
                    class: "min-h-[36px] sm:min-h-0 inline-flex items-center gap-1.5 text-xs font-medium px-2.5 py-1 rounded-md bg-px-elevated border border-px-border text-px-ink hover:bg-px-hover transition cursor-pointer shrink-0",
                    onclick: move |_| on_refresh.call(()),
                    span { class: if refreshing { "animate-spin flex" } else { "flex" },
                        IconRefresh {}
                    }
                    span { "{refresh_label}" }
                }
            }

            match logs {
                None => rsx! {
                    Loading { text: "Loading activity…" }
                },
                Some(res) => {
                    let logs_table = rsx! {
                        table { class: "px-table",
                            thead { class: "px-thead",
                                tr {
                                    th { class: "px-th", "Peer" }
                                    th { class: "px-th", "Kind" }
                                    th { class: "px-th", "Target" }
                                    th { class: "px-th", "Detail" }
                                    th { class: "px-th", "Verdict" }
                                }
                            }
                            tbody { class: "divide-y divide-px-border",
                                for r in &res.records {
                                    tr { key: "log-{r.id}",
                                        td { class: "px-td font-medium text-px-ink",
                                            "{r.peer}"
                                            if let Some(dev) = &r.device {
                                                span { class: "text-xs text-px-muted ml-1 tabular-mono", "({dev})" }
                                            }
                                        }
                                        td { class: "px-td tabular-mono text-px-ink-2", "{r.kind}" }
                                        td { class: "px-td tabular-mono text-px-ink break-all", "{r.target}" }
                                        td { class: "px-td tabular-mono text-px-muted break-words max-w-[44ch]",
                                            if r.detail.is_empty() { "—" } else { "{r.detail}" }
                                        }
                                        td { class: "px-td",
                                            span {
                                                class: if r.verdict.contains("denied") || r.verdict.contains("refused") {
                                                    "px-status px-status-err"
                                                } else {
                                                    "px-status px-status-ok"
                                                },
                                                "{r.verdict}"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    };

                    let logs_cards = rsx! {
                        div { class: "divide-y divide-px-border",
                            for r in &res.records {
                                div { key: "log-card-{r.id}", class: "p-3.5 space-y-1 text-xs",
                                    div { class: "flex items-center justify-between gap-2",
                                        div { class: "min-w-0 truncate",
                                            span { class: "font-semibold text-px-ink", "{r.peer}" }
                                            if let Some(dev) = &r.device {
                                                span { class: "text-xs text-px-muted ml-1 tabular-mono", "({dev})" }
                                            }
                                        }
                                        span {
                                            class: if r.verdict.contains("denied") || r.verdict.contains("refused") {
                                                "px-status px-status-err shrink-0"
                                            } else {
                                                "px-status px-status-ok shrink-0"
                                            },
                                            "{r.verdict}"
                                        }
                                    }
                                    div { class: "flex items-baseline gap-2 text-xs tabular-mono",
                                        span { class: "text-px-muted uppercase text-xs shrink-0", "{r.kind}" }
                                        span { class: "text-px-ink break-all", "{r.target}" }
                                    }
                                    if !r.detail.is_empty() {
                                        div { class: "text-xs tabular-mono text-px-muted break-all", "{r.detail}" }
                                    }
                                }
                            }
                        }
                    };

                    rsx! {
                        if let Some(note) = &res.note {
                            div { class: "px-well text-xs text-px-ink-2", "{note}" }
                        }
                        div { class: "px-panel overflow-hidden",
                            ResponsiveList {
                                is_empty: res.records.is_empty(),
                                empty: Some(rsx! {
                                    if peer_filter.is_empty() {
                                        EmptyState {
                                            title: "No activity yet",
                                            detail: "Nothing has been recorded. Logging is switched on from the gateway, not from this page. To record every connection, for everyone, run:",
                                            svg: FIG_ROUTER,
                                            CopyCommand { cmd: "parallax log level connections" }
                                        }
                                    } else {
                                        EmptyState {
                                            title: "No activity for {peer_filter}",
                                            detail: "Nothing has been recorded for this peer. Its logging may be off, or it hasn't connected since it was switched on.",
                                            svg: FIG_ROUTER,
                                            button {
                                                r#type: "button",
                                                class: "px-empty-btn px-press",
                                                onclick: move |_| on_clear_filter.call(()),
                                                "Show all peers' activity"
                                            }
                                        }
                                    }
                                }),
                                table: logs_table,
                                cards: logs_cards,
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(feature = "web")]
pub(crate) fn url_encode(s: &str) -> String {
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
