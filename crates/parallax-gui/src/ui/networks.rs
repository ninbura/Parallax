//! Networks & Services view with responsive desktop tables and stacked mobile
//! cards.

use dioxus::prelude::*;

use crate::types::DashboardSnapshot;

use super::components::{EmptyState, ResponsiveList};
use super::figures::FIG_ROUTER;

#[component]
pub fn NetworksServicesPanel(snap: DashboardSnapshot) -> Element {
    let networks_table = rsx! {
        table { class: "px-table",
            thead { class: "px-thead",
                tr {
                    th { class: "px-th", "Name" }
                    th { class: "px-th", "Interface" }
                    th { class: "px-th", "Real Subnet" }
                    th { class: "px-th", "Mapped Prefix" }
                    th { class: "px-th", "Domains" }
                    th { class: "px-th", "Mode" }
                }
            }
            tbody { class: "divide-y divide-px-border",
                for n in &snap.networks {
                    tr { key: "{n.name}",
                        td { class: "px-td font-semibold text-px-ink", "{n.name}" }
                        td { class: "px-td tabular-mono text-px-ink-2", "{n.interface}" }
                        td { class: "px-td tabular-mono text-px-ink", "{n.subnet}" }
                        td { class: "px-td tabular-mono text-px-wg",
                            "{n.mapped_to.as_deref().unwrap_or(\"unmapped\")}"
                        }
                        td { class: "px-td tabular-mono text-px-ink-2 break-words max-w-[36ch]",
                            if n.domains.is_empty() { "—" } else { "{n.domains.join(\", \")}" }
                        }
                        td { class: "px-td",
                            span { class: "px-tag",
                                if n.masquerade { "masquerade" } else { "routed" }
                            }
                        }
                    }
                }
            }
        }
    };

    let networks_cards = rsx! {
        div { class: "divide-y divide-px-border",
            for n in &snap.networks {
                div { key: "net-card-{n.name}", class: "p-3.5 space-y-1.5 text-xs",
                    div { class: "flex items-center justify-between gap-2",
                        div { class: "flex items-center gap-2 min-w-0",
                            span { class: "font-semibold text-px-ink truncate", "{n.name}" }
                            span { class: "text-xs tabular-mono text-px-muted shrink-0", "{n.interface}" }
                        }
                        span { class: "px-tag shrink-0",
                            if n.masquerade { "masquerade" } else { "routed" }
                        }
                    }
                    div { class: "flex flex-wrap items-center gap-1.5 text-xs tabular-mono",
                        span { class: "text-px-ink", "{n.subnet}" }
                        span { class: "text-px-muted", "⇄" }
                        span { class: "text-px-wg", "{n.mapped_to.as_deref().unwrap_or(\"unmapped\")}" }
                    }
                    if !n.domains.is_empty() {
                        div { class: "text-xs tabular-mono text-px-ink-2 break-all",
                            "{n.domains.join(\", \")}"
                        }
                    }
                }
            }
        }
    };

    let services_table = rsx! {
        table { class: "px-table",
            thead { class: "px-thead",
                tr {
                    th { class: "px-th", "Name" }
                    th { class: "px-th", "Host" }
                    th { class: "px-th", "Ports" }
                    th { class: "px-th", "Hostnames / Proxy" }
                }
            }
            tbody { class: "divide-y divide-px-border",
                for s in &snap.services {
                    tr { key: "{s.name}",
                        td { class: "px-td font-semibold text-px-ink", "{s.name}" }
                        td { class: "px-td tabular-mono text-px-ink-2 break-all", "{s.host}" }
                        td { class: "px-td tabular-mono text-px-ink",
                            if s.ports.is_empty() { "—" } else { "{s.ports.join(\", \")}" }
                        }
                        td { class: "px-td",
                            if s.proxied {
                                div { class: "flex flex-wrap gap-1 items-center",
                                    span { class: "px-tag", "HTTPS proxy" }
                                    for h in &s.hostnames {
                                        span { class: "text-xs tabular-mono text-px-ink break-all", "{h}" }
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
    };

    let services_cards = rsx! {
        div { class: "divide-y divide-px-border",
            for s in &snap.services {
                div { key: "svc-card-{s.name}", class: "p-3.5 space-y-1.5 text-xs",
                    div { class: "flex items-center justify-between gap-2",
                        span { class: "font-semibold text-px-ink truncate", "{s.name}" }
                        if s.proxied {
                            span { class: "px-tag shrink-0", "HTTPS proxy" }
                        } else {
                            span { class: "px-tag shrink-0", "direct" }
                        }
                    }
                    div { class: "text-xs tabular-mono text-px-ink-2 break-all",
                        "{s.host} · {s.ports.join(\", \")}"
                    }
                    if s.proxied && !s.hostnames.is_empty() {
                        div { class: "flex flex-wrap gap-1 pt-0.5",
                            for h in &s.hostnames {
                                span { class: "px-value", "{h}" }
                            }
                        }
                    }
                }
            }
        }
    };

    rsx! {
        div { class: "space-y-5 px-page",
            div { class: "px-panel overflow-hidden",
                div { class: "px-panel-head",
                    h2 { class: "px-label-lg", "Networks" }
                    span { class: "text-xs tabular-mono text-px-muted", "{snap.networks.len()}" }
                }
                ResponsiveList {
                    is_empty: snap.networks.is_empty(),
                    empty: Some(rsx! {
                        EmptyState {
                            title: "No networks configured".to_string(),
                            detail: "Configure a LAN network to map and route home traffic.".to_string(),
                            svg: FIG_ROUTER,
                        }
                    }),
                    table: networks_table,
                    cards: networks_cards,
                }
            }

            div { class: "px-panel overflow-hidden",
                div { class: "px-panel-head",
                    h2 { class: "px-label-lg", "Services" }
                    span { class: "text-xs tabular-mono text-px-muted", "{snap.services.len()}" }
                }
                ResponsiveList {
                    is_empty: snap.services.is_empty(),
                    empty: Some(rsx! {
                        EmptyState {
                            title: "No services configured".to_string(),
                            detail: "Add direct or HTTPS-proxied services to target specific hosts and ports.".to_string(),
                        }
                    }),
                    table: services_table,
                    cards: services_cards,
                }
            }
        }
    }
}
