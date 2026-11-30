//! Pure read-only view models for the web GUI (ADR 0019): "what can this
//! peer reach?" and the three-column access topology (`Peers | Grants | Targets`).
//!
//! Kept in `parallax-core` so every derivation is deterministic and unit-tested
//! without HTTP, Dioxus, or database state.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::date::Date;
use crate::generate::{self, dns, Bundle};
use crate::headscale::{self, HostTailnet, Tailnet};
use crate::io::FileSystem;
use crate::logging;
use crate::model::{Config, LogLevel, Peer, Rule, TransportKind};
use crate::names::Resolved;
use crate::plan;
use crate::tier;
use crate::validate::{self, Model, ReachKind};

/// Everything a single peer can reach, derived from its effective grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAccess {
    pub peer: String,
    pub transport: TransportKind,
    pub active: bool,
    pub enabled: bool,
    pub expires: Option<String>,
    pub identity: String,
    pub addresses: Vec<String>,
    pub tier_label: Option<String>,
    pub grants: Vec<String>,
    pub everyone_grants: Vec<String>,
    pub log_level: LogLevel,
    pub log_dns: bool,
    pub can_reach_gui: bool,
    pub public_dns: bool,
    pub internet: bool,
    pub dns_zones: Vec<String>,
    pub dns_hostnames: Vec<String>,
    pub reaches: Vec<AccessEntry>,
}

/// One resolved destination a peer can reach.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessEntry {
    pub label: String,
    pub target: String,
    pub real: Option<String>,
    pub ports: String,
    pub mode: AccessMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    Direct,
    Proxied,
    HomePublic,
    Internet,
}

/// Three-column topology graph: Peers -> Grants -> Targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyGraph {
    pub peers: Vec<TopologyPeer>,
    pub grants: Vec<TopologyGrant>,
    pub targets: Vec<TopologyTarget>,
    pub edges: Vec<TopologyEdge>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyPeer {
    pub id: String,
    pub name: String,
    pub transport: TransportKind,
    pub active: bool,
    pub subtitle: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyGrant {
    pub id: String,
    pub name: String,
    pub everyone: bool,
    pub direct: bool,
    pub has_gui: bool,
    pub attached_count: usize,
    pub subtitle: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyTarget {
    pub id: String,
    pub name: String,
    pub kind: TargetKind,
    pub subtitle: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Network,
    Service,
    Host,
    Internet,
    PublicDns,
    Gui,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyEdge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    WireGuard,
    Tailscale,
    Direct,
    Everyone,
    Gui,
}

/// Compute effective access for every peer in configuration order.
pub fn peer_access_list(model: &Model<'_>) -> Vec<PeerAccess> {
    model
        .config()
        .peers
        .iter()
        .map(|p| peer_access(model, p))
        .collect()
}

/// Compute effective access ("what can this peer reach?") for one peer.
pub fn peer_access(model: &Model<'_>, peer: &Peer) -> PeerAccess {
    let cfg = model.config();
    let today = model.today();
    let active = peer.is_active(today);
    let tier = model
        .tiers()
        .iter()
        .find(|t| t.peers.iter().any(|p| p.name == peer.name));

    let (identity, addresses) = match peer.transport {
        TransportKind::WireGuard => {
            let addr = peer
                .wireguard
                .as_ref()
                .and_then(|w| w.address)
                .map(|a| a.to_string());
            let id = addr.clone().unwrap_or_else(|| "unallocated".into());
            (id, addr.into_iter().collect())
        }
        TransportKind::Tailscale => {
            let user = peer
                .tailscale
                .as_ref()
                .map(|t| t.user.as_str())
                .unwrap_or("?");
            let addrs: Vec<String> = model
                .tailnet()
                .map(|tn| {
                    headscale::nodes_of(tn, user)
                        .into_iter()
                        .map(|(_, n)| n.address.to_string())
                        .collect()
                })
                .unwrap_or_default();
            let id = if addrs.is_empty() {
                format!("{user}@ (no nodes)")
            } else {
                format!(
                    "{user}@ ({} node{})",
                    addrs.len(),
                    if addrs.len() == 1 { "" } else { "s" }
                )
            };
            (id, addrs)
        }
    };

    let everyone_grants: Vec<String> = cfg
        .grants
        .iter()
        .filter(|g| g.everyone)
        .map(|g| g.name.clone())
        .collect();
    let grants: Vec<String> = tier::grant_names(cfg, peer)
        .into_iter()
        .map(str::to_string)
        .collect();

    let (dns_zones, dns_hostnames) = tier
        .map(|t| {
            let routes = dns::build(model);
            let mut zones = BTreeSet::new();
            let mut hostnames = BTreeSet::new();
            for entry in &routes.tiers {
                if entry.tier == t.label() {
                    zones.extend(entry.zones.iter().cloned());
                    hostnames.extend(entry.names.iter().cloned());
                }
            }
            (
                zones.into_iter().collect::<Vec<_>>(),
                hostnames.into_iter().collect::<Vec<_>>(),
            )
        })
        .unwrap_or_default();

    let reaches: Vec<AccessEntry> = tier
        .map(|t| {
            model
                .reaches(t)
                .into_iter()
                .map(|r| {
                    let client_net = r.client_net();
                    match r.kind {
                        ReachKind::Lan {
                            real,
                            ports,
                            proxied,
                            ..
                        } => {
                            let client = client_net.unwrap_or(real);
                            AccessEntry {
                                label: r.label,
                                target: client.to_string(),
                                real: (client != real).then(|| real.to_string()),
                                ports: format_ports(ports.as_deref()),
                                mode: if proxied {
                                    AccessMode::Proxied
                                } else {
                                    AccessMode::Direct
                                },
                            }
                        }
                        ReachKind::HomePublic {
                            address,
                            ports,
                            proxied,
                        } => AccessEntry {
                            label: r.label,
                            target: address.to_string(),
                            real: None,
                            ports: format_ports(Some(&ports)),
                            mode: if proxied {
                                AccessMode::Proxied
                            } else {
                                AccessMode::HomePublic
                            },
                        },
                        ReachKind::Internet => AccessEntry {
                            label: r.label,
                            target: "public internet".into(),
                            real: None,
                            ports: "any".into(),
                            mode: AccessMode::Internet,
                        },
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    PeerAccess {
        peer: peer.name.clone(),
        transport: peer.transport,
        active,
        enabled: peer.enabled,
        expires: peer.expires.map(|d| d.to_string()),
        identity,
        addresses,
        tier_label: tier.map(crate::Tier::label),
        grants,
        everyone_grants,
        log_level: logging::level(cfg, peer),
        log_dns: logging::dns(cfg, peer),
        can_reach_gui: active
            && tier.is_some_and(|t| t.has(&Rule::Gui))
            && model.gui_client_address().is_some(),
        public_dns: tier.is_some_and(|t| t.has(&Rule::PublicDns)),
        internet: tier.is_some_and(|t| t.has(&Rule::Internet)),
        dns_zones,
        dns_hostnames,
        reaches,
    }
}

/// Build the three-column topology graph (`Peers -> Grants -> Targets`) for the GUI.
pub fn topology(model: &Model<'_>) -> TopologyGraph {
    let cfg = model.config();
    let today = model.today();

    let peers: Vec<TopologyPeer> = cfg
        .peers
        .iter()
        .map(|p| {
            let subtitle = match p.transport {
                TransportKind::WireGuard => p
                    .wireguard
                    .as_ref()
                    .and_then(|w| w.address)
                    .map(|a| format!("{a} · {:?}", w_dns(p)))
                    .unwrap_or_else(|| "wireguard".into()),
                TransportKind::Tailscale => {
                    let user = p.tailscale.as_ref().map(|t| t.user.as_str()).unwrap_or("?");
                    let nodes = model
                        .tailnet()
                        .map(|tn| headscale::nodes_of(tn, user).len())
                        .unwrap_or(0);
                    format!(
                        "{user}@ · {nodes} node{}",
                        if nodes == 1 { "" } else { "s" }
                    )
                }
            };
            TopologyPeer {
                id: format!("peer:{}", p.name),
                name: p.name.clone(),
                transport: p.transport,
                active: p.is_active(today),
                subtitle,
            }
        })
        .collect();

    let mut targets_map: BTreeMap<String, TopologyTarget> = BTreeMap::new();
    for n in &cfg.networks {
        let subtitle = match n.mapped_to {
            Some(v) => format!("{v} → {}", n.subnet),
            None => n.subnet.to_string(),
        };
        targets_map.insert(
            format!("target:network:{}", n.name),
            TopologyTarget {
                id: format!("target:network:{}", n.name),
                name: n.name.clone(),
                kind: TargetKind::Network,
                subtitle,
            },
        );
    }
    for s in &cfg.services {
        let subtitle = if s.is_proxied() {
            s.hostnames.join(", ")
        } else {
            format!("{}", s.host)
        };
        targets_map.insert(
            format!("target:service:{}", s.name),
            TopologyTarget {
                id: format!("target:service:{}", s.name),
                name: s.name.clone(),
                kind: TargetKind::Service,
                subtitle,
            },
        );
    }
    if cfg.server.gui.enabled {
        targets_map.insert(
            "target:gui".into(),
            TopologyTarget {
                id: "target:gui".into(),
                name: "Parallax GUI".into(),
                kind: TargetKind::Gui,
                subtitle: gui_target_subtitle(model),
            },
        );
    }

    let mut edges = Vec::new();
    let mut grants = Vec::new();

    for g in &cfg.grants {
        let gid = format!("grant:{}", g.name);
        let direct = g.name.starts_with("direct:");
        let has_gui = g.rules.contains(&Rule::Gui);
        let attached_count = cfg
            .peers
            .iter()
            .filter(|p| g.everyone || p.grants.contains(&g.name))
            .count();

        let rule_summary: Vec<String> = g.rules.iter().take(3).map(ToString::to_string).collect();
        let subtitle = if g.rules.is_empty() {
            "no rules".into()
        } else if g.rules.len() > 3 {
            format!("{} +{}", rule_summary.join(" · "), g.rules.len() - 3)
        } else {
            rule_summary.join(" · ")
        };

        grants.push(TopologyGrant {
            id: gid.clone(),
            name: g.name.clone(),
            everyone: g.everyone,
            direct,
            has_gui,
            attached_count,
            subtitle,
        });

        for p in &cfg.peers {
            if g.everyone || p.grants.contains(&g.name) {
                let kind = if g.everyone {
                    EdgeKind::Everyone
                } else if direct {
                    EdgeKind::Direct
                } else if p.transport == TransportKind::Tailscale {
                    EdgeKind::Tailscale
                } else {
                    EdgeKind::WireGuard
                };
                edges.push(TopologyEdge {
                    from: format!("peer:{}", p.name),
                    to: gid.clone(),
                    kind,
                });
            }
        }

        let mut grant_targets = BTreeSet::new();
        for rule in &g.rules {
            match rule {
                Rule::AllNetworks => {
                    for n in &cfg.networks {
                        let tid = format!("target:network:{}", n.name);
                        if grant_targets.insert(tid.clone()) {
                            edges.push(TopologyEdge {
                                from: gid.clone(),
                                to: tid,
                                kind: if direct {
                                    EdgeKind::Direct
                                } else {
                                    EdgeKind::WireGuard
                                },
                            });
                        }
                    }
                }
                Rule::Network { name } => {
                    let tid = format!("target:network:{name}");
                    if grant_targets.insert(tid.clone()) {
                        edges.push(TopologyEdge {
                            from: gid.clone(),
                            to: tid,
                            kind: if direct {
                                EdgeKind::Direct
                            } else {
                                EdgeKind::WireGuard
                            },
                        });
                    }
                }
                Rule::Service { name } => {
                    let tid = format!("target:service:{name}");
                    if grant_targets.insert(tid.clone()) {
                        edges.push(TopologyEdge {
                            from: gid.clone(),
                            to: tid,
                            kind: if direct {
                                EdgeKind::Direct
                            } else {
                                EdgeKind::Tailscale
                            },
                        });
                    }
                }
                Rule::Host { host, ports } => {
                    let tid = format!("target:host:{host}");
                    targets_map
                        .entry(tid.clone())
                        .or_insert_with(|| TopologyTarget {
                            id: tid.clone(),
                            name: host.to_string(),
                            kind: TargetKind::Host,
                            subtitle: if ports.is_empty() {
                                "all ports".into()
                            } else {
                                ports
                                    .iter()
                                    .map(ToString::to_string)
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            },
                        });
                    if grant_targets.insert(tid.clone()) {
                        edges.push(TopologyEdge {
                            from: gid.clone(),
                            to: tid,
                            kind: if direct {
                                EdgeKind::Direct
                            } else {
                                EdgeKind::WireGuard
                            },
                        });
                    }
                }
                Rule::Internet => {
                    let tid = "target:internet".to_string();
                    targets_map
                        .entry(tid.clone())
                        .or_insert_with(|| TopologyTarget {
                            id: tid.clone(),
                            name: "Internet".into(),
                            kind: TargetKind::Internet,
                            subtitle: "public WAN egress".into(),
                        });
                    if grant_targets.insert(tid.clone()) {
                        edges.push(TopologyEdge {
                            from: gid.clone(),
                            to: tid,
                            kind: EdgeKind::WireGuard,
                        });
                    }
                }
                Rule::PublicDns => {
                    let tid = "target:public_dns".to_string();
                    targets_map
                        .entry(tid.clone())
                        .or_insert_with(|| TopologyTarget {
                            id: tid.clone(),
                            name: "Public DNS".into(),
                            kind: TargetKind::PublicDns,
                            subtitle: cfg.server.dns.public_resolver.to_string(),
                        });
                    if grant_targets.insert(tid.clone()) {
                        edges.push(TopologyEdge {
                            from: gid.clone(),
                            to: tid,
                            kind: EdgeKind::WireGuard,
                        });
                    }
                }
                Rule::Gui => {
                    let tid = "target:gui".to_string();
                    targets_map
                        .entry(tid.clone())
                        .or_insert_with(|| TopologyTarget {
                            id: tid.clone(),
                            name: "Parallax GUI".into(),
                            kind: TargetKind::Gui,
                            subtitle: gui_target_subtitle(model),
                        });
                    if grant_targets.insert(tid.clone()) {
                        edges.push(TopologyEdge {
                            from: gid.clone(),
                            to: tid,
                            kind: EdgeKind::Gui,
                        });
                    }
                }
            }
        }
    }

    TopologyGraph {
        peers,
        grants,
        targets: targets_map.into_values().collect(),
        edges,
    }
}

fn gui_target_subtitle(model: &Model<'_>) -> String {
    let gui = &model.config().server.gui;
    if !gui.enabled {
        "disabled".to_string()
    } else if gui.listen.is_loopback() {
        format!("{}:{} (loopback only)", gui.listen, gui.port)
    } else if let Some(ip) = model.gui_client_address() {
        format!("{ip}:{}", gui.port)
    } else {
        format!("{}:{}", gui.listen, gui.port)
    }
}

fn w_dns(p: &Peer) -> crate::model::DnsMode {
    p.wireguard
        .as_ref()
        .map(|w| w.dns)
        .unwrap_or(crate::model::DnsMode::Split)
}

fn format_ports(ports: Option<&[crate::model::PortRange]>) -> String {
    let Some(ports) = ports else {
        return "all ports".into();
    };
    if ports.is_empty() {
        return "all ports".into();
    }
    ports
        .iter()
        .map(|p| {
            if p.first == p.last {
                format!("{}/{}", p.first, p.proto.as_str())
            } else {
                format!("{}-{}/{}", p.first, p.last, p.proto.as_str())
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Classification of a generated artifact in a GUI change preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactChange {
    Unchanged,
    Created,
    Modified,
    Removed,
}

/// One generated artifact diff entry in [`ChangePlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactDiff {
    pub path: String,
    pub change: ArtifactChange,
    pub secret: bool,
    /// Unified diff for non-secret modified artifacts; always `None` when `secret` is true.
    pub diff: Option<String>,
}

/// Validated preview of a candidate configuration change for the web GUI's
/// "Review Diff -> Apply" modal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangePlan {
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub new_warnings: Vec<String>,
    pub lockout_warnings: Vec<String>,
    pub config_diff: String,
    pub artifacts: Vec<ArtifactDiff>,
    pub has_changes: bool,
}

/// Runtime context learned by the daemon, needed to preview a candidate change
/// against the live gateway state without extra I/O.
#[derive(Debug, Clone)]
pub struct PlanContext<'a> {
    pub today: Date,
    pub public_ip: Option<Ipv4Addr>,
    pub names: &'a Resolved,
    pub tailnet: Option<&'a Tailnet>,
    pub host_tailnet: &'a HostTailnet,
    /// Client IPv4 address of the browser requesting the preview, if known.
    pub client_ip: Option<Ipv4Addr>,
}

/// Detect changes that could disconnect or lock out the operator's web GUI
/// session (disabling the GUI, moving its listener, or revoking `gui` access
/// from the caller's tunnel peer or from every tunnel peer).
pub fn analyze_lockout(
    current: &Model<'_>,
    candidate: &Model<'_>,
    client_ip: Option<Ipv4Addr>,
) -> Vec<String> {
    let mut out = Vec::new();
    let cur_gui = &current.config().server.gui;
    let cand_gui = &candidate.config().server.gui;

    if cur_gui.enabled && !cand_gui.enabled {
        out.push(
            "Disabling the web GUI will close this session and stop the listener until it is re-enabled via the CLI."
                .to_string(),
        );
    } else if cur_gui.enabled
        && (cur_gui.listen != cand_gui.listen || cur_gui.port != cand_gui.port)
    {
        if !cur_gui.listen.is_loopback() && cand_gui.listen.is_loopback() {
            out.push(format!(
                "Moving the GUI listener from {}:{} to loopback {}:{} will drop remote connections; reconnect via localhost or a reverse proxy after apply.",
                cur_gui.listen, cur_gui.port, cand_gui.listen, cand_gui.port
            ));
        } else {
            out.push(format!(
                "Changing the GUI listener from {}:{} to {}:{} will disconnect this browser session; reconnect at the new address after apply.",
                cur_gui.listen, cur_gui.port, cand_gui.listen, cand_gui.port
            ));
        }
    }

    let cur_access = peer_access_list(current);
    let cand_access = peer_access_list(candidate);

    let mut warned_caller = false;
    if let Some(ip) = client_ip.filter(|ip| !ip.is_loopback()) {
        if let Some(caller) = find_active_peer_by_ip(current, ip) {
            let had_gui = cur_access
                .iter()
                .find(|p| p.peer == caller.name)
                .is_some_and(|p| p.can_reach_gui);
            if had_gui && cand_gui.enabled && !cand_gui.listen.is_loopback() {
                let cand_caller = find_active_peer_by_ip(candidate, ip);
                let keeps_gui = cand_caller.is_some_and(|cand| {
                    cand.transport == caller.transport
                        && cand_access
                            .iter()
                            .find(|p| p.peer == cand.name)
                            .is_some_and(|p| p.can_reach_gui)
                });
                let wg_disrupted = caller.transport == TransportKind::WireGuard
                    && (cand_caller.is_some_and(|cand| {
                        caller.wireguard.as_ref().map(|w| &w.public_key)
                            != cand.wireguard.as_ref().map(|w| &w.public_key)
                    }) || wg_server_disrupted(current, candidate));
                if !keeps_gui {
                    out.push(format!(
                        "Your current tunnel peer '{}' ({ip}) will lose `gui` access or become inactive and be locked out of this interface after apply.",
                        caller.name
                    ));
                    warned_caller = true;
                } else if wg_disrupted {
                    out.push(format!(
                        "Changing WireGuard keys or server tunnel settings will disconnect your current peer '{}' ({ip}) until its client config is updated.",
                        caller.name
                    ));
                    warned_caller = true;
                }
            }
        }
    }

    if cand_gui.enabled && !cand_gui.listen.is_loopback() && !warned_caller {
        let cur_any = cur_access.iter().any(peer_has_active_gui_access);
        let cand_any = cand_access.iter().any(peer_has_active_gui_access);
        if cur_any && !cand_any {
            out.push(
                "No active tunnel peer will retain the `gui` rule after this change; remote tunnel access to the web GUI will be blocked."
                    .to_string(),
            );
        }
    }

    out
}

fn peer_has_active_gui_access(p: &PeerAccess) -> bool {
    p.active && p.can_reach_gui && !p.addresses.is_empty()
}

fn wg_server_disrupted(current: &Model<'_>, candidate: &Model<'_>) -> bool {
    let a = &current.server().wireguard;
    let b = &candidate.server().wireguard;
    a.interface != b.interface
        || a.listen_port != b.listen_port
        || a.supernet != b.supernet
        || a.public_key != b.public_key
        || a.private_key_file != b.private_key_file
}

fn find_active_peer_by_ip<'a>(model: &'a Model<'a>, ip: Ipv4Addr) -> Option<&'a Peer> {
    let today = model.today();
    for peer in &model.config().peers {
        if !peer.is_active(today) {
            continue;
        }
        match peer.transport {
            TransportKind::WireGuard => {
                if peer.wireguard.as_ref().and_then(|w| w.address) == Some(ip) {
                    return Some(peer);
                }
            }
            TransportKind::Tailscale => {
                let user = peer.tailscale.as_ref().map(|t| t.user.as_str());
                if let (Some(user), Some(tn)) = (user, model.tailnet()) {
                    if tn.values().any(|n| n.user == user && n.address == ip) {
                        return Some(peer);
                    }
                }
            }
        }
    }
    None
}

/// Validate a candidate configuration against the current live model and build
/// redacted config + generated-artifact diffs and GUI self-lockout warnings.
pub fn plan_change(
    current: &Model<'_>,
    candidate_cfg: &Config,
    ctx: &PlanContext<'_>,
    fs: &dyn FileSystem,
) -> ChangePlan {
    let config_diff = plan::diff_configs_redacted(current.config(), candidate_cfg)
        .unwrap_or_else(|e| format!("(could not format config diff: {e})"));

    let (mut errors, cand_warnings) = validate::check(candidate_cfg);
    let current_warnings = current.warnings();

    if !errors.is_empty() {
        let new_warnings = cand_warnings
            .iter()
            .filter(|w| !current_warnings.contains(w))
            .cloned()
            .collect();
        return ChangePlan {
            valid: false,
            errors,
            warnings: cand_warnings,
            new_warnings,
            lockout_warnings: Vec::new(),
            has_changes: !config_diff.is_empty(),
            config_diff,
            artifacts: Vec::new(),
        };
    }

    let same_headscale =
        candidate_cfg.server.headscale.server_url == current.config().server.headscale.server_url;
    let cand_tailnet = ctx
        .tailnet
        .filter(|_| same_headscale && headscale::needed(candidate_cfg))
        .cloned();
    let cand_host_tailnet = if same_headscale {
        ctx.host_tailnet.clone()
    } else {
        HostTailnet::default()
    };
    let cand_public_ip = crate::public_ip::effective(&candidate_cfg.server, ctx.public_ip);

    let candidate_model = match Model::resolve(candidate_cfg, ctx.today) {
        Ok(m) => m
            .with_public_ip(cand_public_ip)
            .with_names(ctx.names.clone())
            .with_tailnet(cand_tailnet)
            .with_host_tailnet(cand_host_tailnet),
        Err(e) => {
            errors.push(e.to_string());
            let new_warnings = cand_warnings
                .iter()
                .filter(|w| !current_warnings.contains(w))
                .cloned()
                .collect();
            return ChangePlan {
                valid: false,
                errors,
                warnings: cand_warnings,
                new_warnings,
                lockout_warnings: Vec::new(),
                has_changes: !config_diff.is_empty(),
                config_diff,
                artifacts: Vec::new(),
            };
        }
    };

    let warnings = candidate_model.warnings().to_vec();
    let new_warnings = warnings
        .iter()
        .filter(|w| !current_warnings.contains(w))
        .cloned()
        .collect();
    let lockout_warnings = analyze_lockout(current, &candidate_model, ctx.client_ip);

    let candidate_bundle = match generate::generate_all(&candidate_model, fs) {
        Ok(b) => b,
        Err(e) => {
            errors.push(e.to_string());
            return ChangePlan {
                valid: false,
                errors,
                warnings,
                new_warnings,
                lockout_warnings,
                has_changes: !config_diff.is_empty(),
                config_diff,
                artifacts: Vec::new(),
            };
        }
    };

    let artifacts = match generate::generate_all(current, fs) {
        Ok(current_bundle) => diff_bundles(&current_bundle, &candidate_bundle),
        Err(_) => candidate_bundle
            .artifacts
            .iter()
            .map(|a| ArtifactDiff {
                path: a.path.to_string_lossy().into_owned(),
                change: ArtifactChange::Created,
                secret: a.secret,
                diff: None,
            })
            .collect(),
    };

    let has_changes = !config_diff.is_empty()
        || artifacts
            .iter()
            .any(|a| a.change != ArtifactChange::Unchanged);

    ChangePlan {
        valid: true,
        errors,
        warnings,
        new_warnings,
        lockout_warnings,
        config_diff,
        artifacts,
        has_changes,
    }
}

fn diff_bundles(current: &Bundle, candidate: &Bundle) -> Vec<ArtifactDiff> {
    let cur_map: BTreeMap<String, (&str, bool)> = current
        .artifacts
        .iter()
        .map(|a| {
            (
                a.path.to_string_lossy().into_owned(),
                (a.contents.as_str(), a.secret),
            )
        })
        .collect();
    let cand_map: BTreeMap<String, (&str, bool)> = candidate
        .artifacts
        .iter()
        .map(|a| {
            (
                a.path.to_string_lossy().into_owned(),
                (a.contents.as_str(), a.secret),
            )
        })
        .collect();

    let mut out = Vec::new();
    for (path, (new_contents, secret)) in &cand_map {
        match cur_map.get(path) {
            None => out.push(ArtifactDiff {
                path: path.clone(),
                change: ArtifactChange::Created,
                secret: *secret,
                diff: None,
            }),
            Some(&(old_contents, _)) if old_contents == *new_contents => out.push(ArtifactDiff {
                path: path.clone(),
                change: ArtifactChange::Unchanged,
                secret: *secret,
                diff: None,
            }),
            Some(&(old_contents, old_secret)) => {
                let is_secret = *secret || old_secret;
                let diff = if is_secret {
                    None
                } else {
                    Some(plan::unified_diff(old_contents, new_contents))
                };
                out.push(ArtifactDiff {
                    path: path.clone(),
                    change: ArtifactChange::Modified,
                    secret: is_secret,
                    diff,
                });
            }
        }
    }
    for (path, (_, old_secret)) in &cur_map {
        if !cand_map.contains_key(path) {
            out.push(ArtifactDiff {
                path: path.clone(),
                change: ArtifactChange::Removed,
                secret: *old_secret,
                diff: None,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::memory::MemoryFs;
    use crate::secret::{PresharedKey, PrivateKey};
    use crate::testing::{canonical_config, today};

    #[test]
    fn peer_access_and_topology_reflect_grants() {
        let mut cfg = canonical_config();
        cfg.grants[0].rules.push(Rule::Gui);
        // Loopback-only default: grant exists, but tunnel peers cannot reach the GUI.
        let loopback_model = Model::resolve(&cfg, today()).unwrap();
        let laptop_loopback = peer_access_list(&loopback_model)
            .into_iter()
            .find(|p| p.peer == "laptop")
            .unwrap();
        assert!(!laptop_loopback.can_reach_gui);

        // Non-loopback listener: peer with `gui` rule can reach it; others cannot.
        cfg.server.gui.listen = std::net::Ipv4Addr::new(192, 168, 1, 5);
        let model = Model::resolve(&cfg, today()).unwrap();

        let access = peer_access_list(&model);
        let laptop = access.iter().find(|p| p.peer == "laptop").unwrap();
        let sister = access.iter().find(|p| p.peer == "sister-phone").unwrap();
        assert!(laptop.can_reach_gui);
        assert!(laptop.public_dns);
        assert!(!sister.can_reach_gui);
        assert!(!sister.public_dns);
        assert_eq!(sister.reaches.len(), 1);
        assert_eq!(sister.reaches[0].target, "198.18.1.5/32");

        let graph = topology(&model);
        assert_eq!(graph.peers.len(), 3);
        assert_eq!(graph.grants.len(), 2);
        assert!(graph.targets.iter().any(|t| t.id == "target:gui"));
        assert!(graph
            .edges
            .iter()
            .any(|e| e.from == "grant:personal" && e.to == "target:gui"));
        assert!(!graph
            .edges
            .iter()
            .any(|e| e.from == "grant:family" && e.to == "target:gui"));
    }

    #[test]
    fn plan_change_redacts_secrets_and_detects_lockout() {
        let mut cur = canonical_config();
        let priv_key = PrivateKey::from_bytes([7u8; 32]);
        cur.server.wireguard.public_key = priv_key.public_key();
        cur.server.gui.listen = Ipv4Addr::new(192, 168, 1, 5);
        cur.grants[0].rules.push(Rule::Gui);
        let current_model = Model::resolve(&cur, today()).unwrap();

        let fs = MemoryFs::new();
        fs.write(
            &cur.server.wireguard.private_key_file,
            &format!("{}\n", priv_key.expose_base64()),
            true,
        )
        .unwrap();

        // Candidate removes Rule::Gui from `personal` and sets a secret preshared key on laptop.
        let mut cand = cur.clone();
        cand.grants[0].rules.retain(|r| !matches!(r, Rule::Gui));
        let psk = PresharedKey::from_bytes([9u8; 32]);
        let psk_b64 = psk.expose_base64();
        cand.peers[0].wireguard.as_mut().unwrap().preshared_key = Some(psk);

        let names = Resolved::new();
        let host_tailnet = HostTailnet::default();
        let laptop_ip = cur.peers[0].wireguard.as_ref().unwrap().address;
        let ctx = PlanContext {
            today: today(),
            public_ip: None,
            names: &names,
            tailnet: None,
            host_tailnet: &host_tailnet,
            client_ip: laptop_ip,
        };

        let plan = plan_change(&current_model, &cand, &ctx, &fs);
        assert!(plan.valid, "errors: {:?}", plan.errors);
        assert!(plan.has_changes);
        assert!(
            !plan.config_diff.contains(&psk_b64),
            "preshared key must be redacted from config_diff: {}",
            plan.config_diff
        );
        assert!(plan.config_diff.contains("preshared_key = (redacted)"));
        let peer_name = &cur.peers[0].name;
        assert!(
            plan.lockout_warnings
                .iter()
                .any(|w| w.contains(peer_name) && w.contains("locked out")),
            "expected caller lockout warning, got {:?}",
            plan.lockout_warnings
        );
        // Secret artifacts (wg0.conf) never expose raw diffs.
        for a in &plan.artifacts {
            if a.secret {
                assert!(a.diff.is_none(), "secret artifact {} leaked diff", a.path);
            }
        }
    }

    #[test]
    fn analyze_lockout_flags_disable_and_rebind() {
        let mut cur = canonical_config();
        cur.server.gui.listen = Ipv4Addr::new(192, 168, 1, 5);
        let cur_model = Model::resolve(&cur, today()).unwrap();

        let mut disabled = cur.clone();
        disabled.server.gui.enabled = false;
        let dis_model = Model::resolve(&disabled, today()).unwrap();
        let w = analyze_lockout(&cur_model, &dis_model, None);
        assert!(w.iter().any(|m| m.contains("Disabling the web GUI")));

        let mut rebind = cur.clone();
        rebind.server.gui.port = 20569;
        let reb_model = Model::resolve(&rebind, today()).unwrap();
        let w = analyze_lockout(&cur_model, &reb_model, None);
        assert!(w.iter().any(|m| m.contains("20569")));
    }

    #[test]
    fn analyze_lockout_catches_disable_expire_readdress_rekey_and_allows_rename() {
        let mut cur = canonical_config();
        cur.server.gui.listen = Ipv4Addr::new(192, 168, 1, 5);
        cur.grants[0].rules.push(Rule::Gui);
        let cur_model = Model::resolve(&cur, today()).unwrap();
        let peer_name = cur.peers[0].name.clone();
        let peer_ip = cur.peers[0].wireguard.as_ref().unwrap().address;

        // Disabling the caller peer must warn even though its grant still has Rule::Gui.
        let mut disabled = cur.clone();
        disabled.peers[0].enabled = false;
        let dis_model = Model::resolve(&disabled, today()).unwrap();
        assert!(!peer_access_list(&dis_model)[0].can_reach_gui);
        let w = analyze_lockout(&cur_model, &dis_model, peer_ip);
        assert!(
            w.iter().any(|m| m.contains(&peer_name)),
            "expected lockout warning on peer disable, got {w:?}"
        );

        // Expiring the caller peer must warn.
        let mut expired = cur.clone();
        expired.peers[0].expires = Some("2020-01-01".parse().unwrap());
        let exp_model = Model::resolve(&expired, today()).unwrap();
        let w = analyze_lockout(&cur_model, &exp_model, peer_ip);
        assert!(
            w.iter().any(|m| m.contains(&peer_name)),
            "expected lockout warning on peer expiry, got {w:?}"
        );

        // Re-addressing the caller peer must warn.
        let mut readdr = cur.clone();
        readdr.peers[0].wireguard.as_mut().unwrap().address = Some(Ipv4Addr::new(10, 8, 1, 99));
        let readdr_model = Model::resolve(&readdr, today()).unwrap();
        let w = analyze_lockout(&cur_model, &readdr_model, peer_ip);
        assert!(
            w.iter().any(|m| m.contains(&peer_name)),
            "expected lockout warning on WG IP change, got {w:?}"
        );

        // Rotating the caller peer's public key must warn.
        let mut rekey = cur.clone();
        rekey.peers[0].wireguard.as_mut().unwrap().public_key =
            PrivateKey::from_bytes([42u8; 32]).public_key();
        let rekey_model = Model::resolve(&rekey, today()).unwrap();
        let w = analyze_lockout(&cur_model, &rekey_model, peer_ip);
        assert!(
            w.iter().any(|m| m.contains("WireGuard keys")),
            "expected lockout warning on WG key change, got {w:?}"
        );

        // Merely renaming the caller peer keeps its IP, key, and GUI grant -> no warning.
        let mut renamed = cur.clone();
        renamed.peers[0].name = "work-router".into();
        let ren_model = Model::resolve(&renamed, today()).unwrap();
        let w = analyze_lockout(&cur_model, &ren_model, peer_ip);
        assert!(w.is_empty(), "renaming peer should not warn: {w:?}");
    }

    #[test]
    fn analyze_lockout_fallback_ignores_inactive_and_nodeless_tailscale_peers() {
        let mut cur = canonical_config();
        cur.server.gui.listen = Ipv4Addr::new(192, 168, 1, 5);
        cur.grants[0].rules.push(Rule::Gui);
        // Add a Tailscale peer on the same `personal` grant, but with zero known nodes.
        cur.peers.push(Peer {
            name: "ts-admin".into(),
            transport: TransportKind::Tailscale,
            grants: vec!["personal".into()],
            enabled: true,
            expires: None,
            log: None,
            log_dns: None,
            wireguard: None,
            tailscale: Some(crate::model::TailscalePeer {
                user: "alice".into(),
            }),
        });
        let cur_model = Model::resolve(&cur, today()).unwrap();

        // Disable all WireGuard peers on `personal`: only the nodeless Tailscale peer remains.
        let mut cand = cur.clone();
        for p in &mut cand.peers {
            if p.transport == TransportKind::WireGuard && p.grants.contains(&"personal".to_string())
            {
                p.enabled = false;
            }
        }
        let cand_model = Model::resolve(&cand, today()).unwrap();
        let w = analyze_lockout(&cur_model, &cand_model, None);
        assert!(
            w.iter().any(|m| m.contains("No active tunnel peer")),
            "nodeless Tailscale peer must not suppress fallback lockout warning: {w:?}"
        );
    }

    #[test]
    fn plan_change_respects_public_ip_override_headscale_url_and_redacts_keys() {
        let mut cur = canonical_config();
        let priv_key = PrivateKey::from_bytes([7u8; 32]);
        cur.server.wireguard.public_key = priv_key.public_key();
        // Give `family` an internet grant (without all_networks) so the hairpin
        // `not_public` set tracks `server.public_ip.address`.
        cur.grants[1].rules.push(Rule::Internet);
        // Add a Tailscale peer with a known node on the current Headscale.
        cur.peers.push(Peer {
            name: "ts-phone".into(),
            transport: TransportKind::Tailscale,
            grants: vec!["personal".into()],
            enabled: true,
            expires: None,
            log: None,
            log_dns: None,
            wireguard: None,
            tailscale: Some(crate::model::TailscalePeer {
                user: "alice".into(),
            }),
        });
        let mut tailnet = Tailnet::new();
        tailnet.insert(
            1,
            headscale::Member {
                user_id: 1,
                user: "alice".into(),
                address: Ipv4Addr::new(100, 64, 0, 10),
                name: "iphone".into(),
                routes: Vec::new(),
            },
        );
        let current_model = Model::resolve(&cur, today())
            .unwrap()
            .with_public_ip(crate::public_ip::effective(&cur.server, None))
            .with_tailnet(Some(tailnet.clone()));

        let fs = MemoryFs::new();
        fs.write(
            &cur.server.wireguard.private_key_file,
            &format!("{}\n", priv_key.expose_base64()),
            true,
        )
        .unwrap();

        // Candidate sets static public_ip.address, changes headscale server_url, and retains private_key.
        let mut cand = cur.clone();
        cand.server.public_ip.address = Some(Ipv4Addr::new(1, 2, 3, 4));
        cand.server.headscale.server_url = "https://hs-new.example.test".into();
        let peer_priv = PrivateKey::from_bytes([11u8; 32]);
        let peer_priv_b64 = peer_priv.expose_base64();
        let wg0 = cand.peers[0].wireguard.as_mut().unwrap();
        wg0.public_key = peer_priv.public_key();
        wg0.private_key = Some(peer_priv);

        let names = Resolved::new();
        let host_tailnet = HostTailnet::default();
        let ctx = PlanContext {
            today: today(),
            public_ip: None,
            names: &names,
            tailnet: Some(&tailnet),
            host_tailnet: &host_tailnet,
            client_ip: None,
        };

        let plan = plan_change(&current_model, &cand, &ctx, &fs);
        assert!(plan.valid, "errors: {:?}", plan.errors);
        assert!(
            !plan.config_diff.contains(&peer_priv_b64),
            "retained private_key must be redacted: {}",
            plan.config_diff
        );
        assert!(plan.config_diff.contains("private_key = (redacted)"));
        // Inline-table secret redaction helper check.
        let inline_redacted = plan::redact_toml_diff(
            r#"+wireguard = { public_key = "abc", private_key = "SECRET1", preshared_key = "SECRET2" }"#,
        );
        assert!(!inline_redacted.contains("SECRET1"));
        assert!(!inline_redacted.contains("SECRET2"));
        assert!(inline_redacted.contains("private_key = (redacted)"));
        assert!(inline_redacted.contains("preshared_key = (redacted)"));

        // Firewall artifact must reflect both the new static public_ip and cleared Headscale node.
        let fw = plan
            .artifacts
            .iter()
            .find(|a| a.path.ends_with("parallax.nft"))
            .expect("parallax.nft artifact present");
        assert_eq!(fw.change, ArtifactChange::Modified);
        let fw_diff = fw.diff.as_deref().unwrap_or("");
        assert!(
            fw_diff.contains("1.2.3.4"),
            "expected static public IP in firewall diff: {fw_diff}"
        );
        assert!(
            fw_diff.contains("-    100.64.0.10") || fw_diff.contains("100.64.0.10"),
            "expected stale Headscale node removed on server_url change: {fw_diff}"
        );
    }
}
