//! Networks & Services view.

use dioxus::prelude::*;

use crate::types::DashboardSnapshot;

#[component]
pub fn NetworksServicesPanel(snap: DashboardSnapshot) -> Element {
    rsx! {
        div { class: "space-y-5 max-w-5xl",
            div { class: "bg-px-surface border border-px-border rounded-xl overflow-hidden",
                div { class: "px-4 py-2.5 border-b border-px-border flex items-center justify-between",
                    h2 { class: "text-xs font-semibold uppercase tracking-wider text-px-muted", "Networks" }
                    span { class: "text-xs tabular-mono text-px-muted", "{snap.networks.len()}" }
                }
                table { class: "w-full text-left border-collapse text-xs",
                    thead { class: "bg-px-elevated border-b border-px-border text-[10px] uppercase tracking-wider text-px-muted",
                        tr {
                            th { class: "py-2 px-3.5", "Name" }
                            th { class: "py-2 px-3.5", "Interface" }
                            th { class: "py-2 px-3.5", "Real Subnet" }
                            th { class: "py-2 px-3.5", "Mapped Prefix" }
                            th { class: "py-2 px-3.5", "Domains" }
                            th { class: "py-2 px-3.5", "Mode" }
                        }
                    }
                    tbody { class: "divide-y divide-px-border",
                        for n in &snap.networks {
                            tr { key: "{n.name}",
                                td { class: "py-2.5 px-3.5 font-semibold text-px-ink", "{n.name}" }
                                td { class: "py-2.5 px-3.5 tabular-mono text-px-ink-2", "{n.interface}" }
                                td { class: "py-2.5 px-3.5 tabular-mono text-px-ink", "{n.subnet}" }
                                td { class: "py-2.5 px-3.5 tabular-mono text-px-wg",
                                    "{n.mapped_to.as_deref().unwrap_or(\"unmapped\")}"
                                }
                                td { class: "py-2.5 px-3.5 tabular-mono text-px-ink-2",
                                    if n.domains.is_empty() { "—" } else { "{n.domains.join(\", \")}" }
                                }
                                td { class: "py-2.5 px-3.5",
                                    span { class: "text-[10px] px-2 py-0.5 rounded-full bg-px-elevated border border-px-border text-px-ink-2",
                                        if n.masquerade { "masquerade" } else { "routed" }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            div { class: "bg-px-surface border border-px-border rounded-xl overflow-hidden",
                div { class: "px-4 py-2.5 border-b border-px-border flex items-center justify-between",
                    h2 { class: "text-xs font-semibold uppercase tracking-wider text-px-muted", "Services" }
                    span { class: "text-xs tabular-mono text-px-muted", "{snap.services.len()}" }
                }
                table { class: "w-full text-left border-collapse text-xs",
                    thead { class: "bg-px-elevated border-b border-px-border text-[10px] uppercase tracking-wider text-px-muted",
                        tr {
                            th { class: "py-2 px-3.5", "Name" }
                            th { class: "py-2 px-3.5", "Host" }
                            th { class: "py-2 px-3.5", "Ports" }
                            th { class: "py-2 px-3.5", "Hostnames / Proxy" }
                        }
                    }
                    tbody { class: "divide-y divide-px-border",
                        for s in &snap.services {
                            tr { key: "{s.name}",
                                td { class: "py-2.5 px-3.5 font-semibold text-px-ink", "{s.name}" }
                                td { class: "py-2.5 px-3.5 tabular-mono text-px-ink-2", "{s.host}" }
                                td { class: "py-2.5 px-3.5 tabular-mono text-px-ink", "{s.ports.join(\", \")}" }
                                td { class: "py-2.5 px-3.5",
                                    if s.proxied {
                                        div { class: "flex flex-wrap gap-1 items-center",
                                            span { class: "text-[10px] px-2 py-0.5 rounded-full bg-px-crimson-soft text-px-crimson", "HTTPS proxy" }
                                            for h in &s.hostnames {
                                                span { class: "text-[11px] tabular-mono text-px-ink", "{h}" }
                                            }
                                        }
                                    } else {
                                        span { class: "text-px-muted", "direct" }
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
