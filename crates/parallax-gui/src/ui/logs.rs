//! Activity Logs view.

use dioxus::prelude::*;

use crate::types::LogsResponse;

#[component]
pub fn LogsPanel(
    logs: Option<LogsResponse>,
    peer_filter: String,
    on_clear_filter: EventHandler<()>,
) -> Element {
    rsx! {
        div { class: "space-y-4 max-w-5xl",
            div { class: "flex items-center justify-between gap-2",
                div { class: "flex items-center gap-2 text-xs text-px-ink-2",
                    span { "Recent records from logs.db" }
                    if !peer_filter.is_empty() {
                        span { class: "inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-px-crimson-soft border border-px-crimson-ring text-px-ink tabular-mono",
                            "peer: {peer_filter}"
                            button {
                                r#type: "button",
                                class: "text-px-crimson hover:underline cursor-pointer",
                                onclick: move |_| on_clear_filter.call(()),
                                "×"
                            }
                        }
                    }
                }
            }

            match logs {
                None => rsx! {
                    div { class: "text-xs text-px-muted py-6", "Loading activity logs…" }
                },
                Some(res) => rsx! {
                    if let Some(note) = &res.note {
                        div { class: "p-3 rounded-lg bg-px-surface border border-px-border text-xs text-px-ink-2", "{note}" }
                    }
                    div { class: "bg-px-surface border border-px-border rounded-xl overflow-hidden",
                        if res.records.is_empty() {
                            div { class: "p-6 text-xs text-px-muted text-center",
                                "No activity records yet. Enable logging on a peer, grant, or globally to see events here."
                            }
                        } else {
                            table { class: "w-full text-left border-collapse text-xs",
                                thead { class: "bg-px-elevated border-b border-px-border text-[10px] uppercase tracking-wider text-px-muted",
                                    tr {
                                        th { class: "py-2 px-3", "Peer" }
                                        th { class: "py-2 px-3", "Kind" }
                                        th { class: "py-2 px-3", "Target" }
                                        th { class: "py-2 px-3", "Detail" }
                                        th { class: "py-2 px-3", "Verdict" }
                                    }
                                }
                                tbody { class: "divide-y divide-px-border",
                                    for r in &res.records {
                                        tr { key: "log-{r.id}",
                                            td { class: "py-2 px-3 font-medium text-px-ink",
                                                "{r.peer}"
                                                if let Some(dev) = &r.device {
                                                    span { class: "text-[10px] text-px-muted ml-1 tabular-mono", "({dev})" }
                                                }
                                            }
                                            td { class: "py-2 px-3 tabular-mono text-px-ink-2", "{r.kind}" }
                                            td { class: "py-2 px-3 tabular-mono text-px-ink", "{r.target}" }
                                            td { class: "py-2 px-3 tabular-mono text-px-muted", "{r.detail}" }
                                            td { class: "py-2 px-3",
                                                span {
                                                    class: if r.verdict.contains("denied") || r.verdict.contains("refused") {
                                                        "text-[10px] px-2 py-0.5 rounded-full bg-px-crimson-soft text-px-crimson"
                                                    } else {
                                                        "text-[10px] px-2 py-0.5 rounded-full bg-px-wg-soft text-px-wg"
                                                    },
                                                    "{r.verdict}"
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
