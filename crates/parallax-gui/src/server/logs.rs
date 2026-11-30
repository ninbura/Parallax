//! Activity log endpoint (`GET /api/logs`) and row formatting.

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::Json;
use parallax_core::logging::{self, Record};
use serde::Deserialize;

use crate::types::{ActivityRow, LogsResponse};

use super::auth::require_auth;
use super::security::with_security;
use super::{GuiState, MAX_LOG_LIMIT};

#[derive(Debug, Deserialize)]
pub(crate) struct LogsParams {
    peer: Option<String>,
    limit: Option<usize>,
}

pub(crate) async fn api_logs(
    State(state): State<GuiState>,
    headers: HeaderMap,
    Query(params): Query<LogsParams>,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }
    let limit = params.limit.unwrap_or(100).clamp(1, MAX_LOG_LIMIT);
    let peer = params.peer.filter(|p| !p.trim().is_empty());
    match state.backend.logs(peer, limit).await {
        Ok(rows) => {
            let records = rows
                .into_iter()
                .rev()
                .map(|(id, rec)| format_activity_row(id, rec))
                .collect();
            with_security(
                Json(LogsResponse {
                    records,
                    note: None,
                })
                .into_response(),
                "no-store",
            )
        }
        Err(msg) => with_security(
            Json(LogsResponse {
                records: Vec::new(),
                note: Some(msg),
            })
            .into_response(),
            "no-store",
        ),
    }
}

fn format_activity_row(id: i64, rec: Record) -> ActivityRow {
    let transport = if rec.device_id.is_some() {
        "tailscale"
    } else {
        "wireguard"
    }
    .to_string();
    let kind = rec.kind.as_str().to_string();
    let dst = match rec.port {
        Some(p) => format!("{}:{p}", rec.destination),
        None => rec.destination.to_string(),
    };
    let target = rec.hostname.clone().unwrap_or(dst);
    let mut detail = match (&rec.query_type, &rec.method) {
        (Some(qt), _) => qt.clone(),
        (None, Some(m)) => m.clone(),
        (None, None) => rec.protocol.clone(),
    };
    if let Some(real) = rec.real_destination {
        detail.push_str(&format!(" → {real}"));
    }
    if let (Some(bi), Some(bo)) = (rec.bytes_in, rec.bytes_out) {
        detail.push_str(&format!(" · in {bi}B / out {bo}B"));
    }
    let verdict = match rec.kind {
        logging::RecordKind::Opened => "opened".to_string(),
        logging::RecordKind::Closed => "closed".to_string(),
        logging::RecordKind::Blocked => "denied".to_string(),
        logging::RecordKind::BlockedGateway => "denied (gateway)".to_string(),
        logging::RecordKind::Request => rec
            .status
            .map(|c| format!("HTTP {c}"))
            .unwrap_or_else(|| "forwarded".to_string()),
        logging::RecordKind::Refused => rec
            .outcome
            .map(|r| format!("refused ({r})"))
            .unwrap_or_else(|| "refused".to_string()),
        logging::RecordKind::Query => rec.outcome.unwrap_or_else(|| "answered".to_string()),
    };
    ActivityRow {
        id,
        at: rec.time as i64,
        peer: rec.peer,
        transport,
        device: rec.device,
        kind,
        target,
        detail,
        verdict,
    }
}
