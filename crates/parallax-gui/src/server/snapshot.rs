//! Gateway snapshot builder and `GET /api/snapshot` handler.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use parallax_core::gui::{self, AccessMode, EdgeKind, TargetKind};
use parallax_core::model::{FirewallBackend, TransportKind};
use parallax_core::Model;

use crate::types::{
    DashboardSnapshot, GatewayOverview, GrantRow, HeadscaleNodeRow, ListenerRow, NetworkRow,
    PeerRow, ReachRow, ServiceRow, TopoEdge, TopoGrant, TopoPeer, TopoTarget, TopologyDto,
};

use super::auth::require_auth;
use super::security::{json_error, with_security};
use super::{GuiState, SnapshotView};

pub(crate) async fn api_snapshot(State(state): State<GuiState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }
    let Some(view) = state.backend.snapshot() else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Gateway configuration is still loading.",
        );
    };
    match build_snapshot(&view) {
        Ok(snap) => with_security(Json(snap).into_response(), "no-store"),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// Convert the daemon's validated configuration and learned runtime state into
/// the read-only JSON snapshot for the GUI.
pub fn build_snapshot(view: &SnapshotView) -> Result<DashboardSnapshot, String> {
    let model = Model::resolve(&view.config, view.today)
        .map_err(|e| format!("configuration validation failed: {e}"))?
        .with_public_ip(parallax_core::public_ip::effective(
            &view.config.server,
            view.public_ip,
        ))
        .with_names(view.names.clone())
        .with_tailnet(view.tailnet.as_deref().cloned())
        .with_host_tailnet(view.host_tailnet.clone());

    let cfg = model.config();
    let srv = &cfg.server;

    let wg_peer_count = cfg
        .peers
        .iter()
        .filter(|p| p.transport == TransportKind::WireGuard)
        .count();
    let ts_peer_count = cfg
        .peers
        .iter()
        .filter(|p| p.transport == TransportKind::Tailscale)
        .count();

    let firewall_backend = match srv.firewall.backend {
        FirewallBackend::Nftables => "nftables",
        FirewallBackend::IptablesNft => "iptables-nft",
    }
    .to_string();

    let listeners = vec![
        ListenerRow {
            name: srv.wireguard.interface.clone(),
            address: format!(
                "{}:{}",
                srv.wireguard.gateway_address(),
                srv.wireguard.listen_port
            ),
            status: "active".into(),
            badge: "WireGuard".into(),
        },
        ListenerRow {
            name: srv.headscale.interface.clone(),
            address: srv.headscale.subnet_router_node.clone(),
            status: if view.tailnet.is_some() {
                "connected".into()
            } else {
                "waiting".into()
            },
            badge: "Tailscale".into(),
        },
        ListenerRow {
            name: "dns".into(),
            address: format!("{}:{}", model.shim_address(), srv.dns.port),
            status: "active".into(),
            badge: "built-in".into(),
        },
        ListenerRow {
            name: "proxy".into(),
            address: format!("{}:{}", model.proxy_address(), srv.proxy.port),
            status: "active".into(),
            badge: "HTTPS".into(),
        },
        ListenerRow {
            name: "gui".into(),
            address: format!("{}:{}", srv.gui.listen, srv.gui.port),
            status: if srv.gui.enabled {
                "active".into()
            } else {
                "off".into()
            },
            badge: if srv.gui.listen.is_loopback() {
                "localhost".into()
            } else {
                "explicit gui".into()
            },
        },
    ];

    let backup_summary = if srv.backup.automatic {
        format!(
            "every {} · keep {} · {}",
            srv.backup.interval,
            srv.backup.keep,
            if srv.backup.encrypt {
                "age encrypted"
            } else {
                "unencrypted"
            }
        )
    } else {
        "automatic off".into()
    };

    let overview = GatewayOverview {
        revision: view.revision,
        apply_error: view.apply_error.clone(),
        firewall_backend,
        public_ip: view.public_ip.map(|ip| ip.to_string()),
        headscale_url: srv.headscale.server_url.clone(),
        headscale_connected: view.tailnet.is_some(),
        peer_count: cfg.peers.len(),
        wg_peer_count,
        ts_peer_count,
        grant_count: cfg.grants.len(),
        tier_count: model.tiers().len(),
        network_count: cfg.networks.len(),
        service_count: cfg.services.len(),
        log_level: format!("{:?}", srv.logs.level).to_ascii_lowercase(),
        log_dns: srv.logs.dns,
        backup_summary,
        listeners,
    };

    let networks = cfg
        .networks
        .iter()
        .map(|n| NetworkRow {
            name: n.name.clone(),
            interface: n.interface.clone(),
            subnet: n.subnet.to_string(),
            mapped_to: n.mapped_to.map(|m| m.to_string()),
            gateway_address: n.gateway_address.map(|g| g.to_string()),
            domains: n.domains.clone(),
            upstream_dns: n.upstream_dns.iter().map(ToString::to_string).collect(),
            masquerade: n.masquerade,
        })
        .collect();

    let services = cfg
        .services
        .iter()
        .map(|s| ServiceRow {
            name: s.name.clone(),
            host: s.host.to_string(),
            resolved: model
                .addresses(&s.host)
                .into_iter()
                .map(|a| a.to_string())
                .collect(),
            ports: s.ports.iter().map(ToString::to_string).collect(),
            proxied: s.is_proxied(),
            hostnames: s.hostnames.clone(),
        })
        .collect();

    let grants = cfg
        .grants
        .iter()
        .map(|g| {
            let peers = cfg
                .peers
                .iter()
                .filter(|p| g.everyone || p.grants.contains(&g.name))
                .map(|p| p.name.clone())
                .collect();
            GrantRow {
                name: g.name.clone(),
                everyone: g.everyone,
                direct: g.name.starts_with("direct:"),
                has_gui: g.rules.contains(&parallax_core::Rule::Gui),
                log: g.log.map(|l| format!("{l:?}").to_ascii_lowercase()),
                log_dns: g.log_dns,
                rules: g.rules.iter().map(ToString::to_string).collect(),
                peers,
            }
        })
        .collect();

    let peers = gui::peer_access_list(&model)
        .into_iter()
        .map(|pa| PeerRow {
            name: pa.peer,
            transport: match pa.transport {
                TransportKind::WireGuard => "wireguard".into(),
                TransportKind::Tailscale => "tailscale".into(),
            },
            active: pa.active,
            enabled: pa.enabled,
            expires: pa.expires,
            identity: pa.identity,
            addresses: pa.addresses,
            tier_label: pa.tier_label,
            grants: pa.grants,
            everyone_grants: pa.everyone_grants,
            log_level: format!("{:?}", pa.log_level).to_ascii_lowercase(),
            log_dns: pa.log_dns,
            can_reach_gui: pa.can_reach_gui,
            public_dns: pa.public_dns,
            internet: pa.internet,
            dns_zones: pa.dns_zones,
            dns_hostnames: pa.dns_hostnames,
            reaches: pa
                .reaches
                .into_iter()
                .map(|r| ReachRow {
                    label: r.label,
                    target: r.target,
                    real: r.real,
                    ports: r.ports,
                    mode: match r.mode {
                        AccessMode::Direct => "direct".into(),
                        AccessMode::Proxied => "proxied".into(),
                        AccessMode::HomePublic => "public".into(),
                        AccessMode::Internet => "internet".into(),
                    },
                })
                .collect(),
        })
        .collect();

    let headscale_nodes = view
        .tailnet
        .as_ref()
        .map(|tn| {
            tn.iter()
                .map(|(&id, m)| {
                    let mapped_peer = cfg
                        .peers
                        .iter()
                        .find(|p| {
                            p.transport == TransportKind::Tailscale
                                && p.tailscale.as_ref().is_some_and(|t| t.user == m.user)
                        })
                        .map(|p| p.name.clone());
                    HeadscaleNodeRow {
                        id,
                        name: m.name.clone(),
                        user: m.user.clone(),
                        address: m.address.to_string(),
                        routes: m.routes.iter().map(ToString::to_string).collect(),
                        mapped_peer,
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    let graph = gui::topology(&model);
    let topology = TopologyDto {
        peers: graph
            .peers
            .into_iter()
            .map(|p| TopoPeer {
                id: p.id,
                name: p.name,
                transport: match p.transport {
                    TransportKind::WireGuard => "wireguard".into(),
                    TransportKind::Tailscale => "tailscale".into(),
                },
                active: p.active,
                subtitle: p.subtitle,
            })
            .collect(),
        grants: graph
            .grants
            .into_iter()
            .map(|g| TopoGrant {
                id: g.id,
                name: g.name,
                everyone: g.everyone,
                direct: g.direct,
                has_gui: g.has_gui,
                attached_count: g.attached_count,
                subtitle: g.subtitle,
            })
            .collect(),
        targets: graph
            .targets
            .into_iter()
            .map(|t| TopoTarget {
                id: t.id,
                name: t.name,
                kind: match t.kind {
                    TargetKind::Network => "network".into(),
                    TargetKind::Service => "service".into(),
                    TargetKind::Host => "host".into(),
                    TargetKind::Internet => "internet".into(),
                    TargetKind::PublicDns => "dns".into(),
                    TargetKind::Gui => "gui".into(),
                },
                subtitle: t.subtitle,
            })
            .collect(),
        edges: graph
            .edges
            .into_iter()
            .map(|e| TopoEdge {
                from: e.from,
                to: e.to,
                kind: match e.kind {
                    EdgeKind::WireGuard => "wireguard".into(),
                    EdgeKind::Tailscale => "tailscale".into(),
                    EdgeKind::Direct => "direct".into(),
                    EdgeKind::Everyone => "everyone".into(),
                    EdgeKind::Gui => "gui".into(),
                },
            })
            .collect(),
    };

    Ok(DashboardSnapshot {
        overview,
        networks,
        services,
        grants,
        peers,
        headscale_nodes,
        topology,
        warnings: model.warnings().to_vec(),
    })
}
