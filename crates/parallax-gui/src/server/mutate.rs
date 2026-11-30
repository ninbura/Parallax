//! Shared mutation helpers (`plan_mutation`, `save_mutation`) and `POST /api/apply`.
//!
//! Every upcoming menu PR builds its edit endpoints on top of these helpers so
//! authentication, revision conflict detection, secret-redacted diffing,
//! lockout warnings, and daemon apply behavior stay uniform across the GUI.

use axum::extract::State;
use axum::http::{Extensions, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use parallax_core::gui::{ArtifactChange, ChangePlan};
use parallax_core::Config;

use crate::types::{ArtifactDiffRow, PlanPreview, SaveApplyResponse};

use super::auth::require_auth;
use super::security::{json_conflict, json_error, peer_ipv4, with_security};
use super::{ApplyOutcome, GuiState, WriteError};

/// Convert a core [`ChangePlan`] into the wire [`PlanPreview`] DTO.
pub(crate) fn to_plan_preview(revision: u64, plan: ChangePlan) -> PlanPreview {
    PlanPreview {
        revision,
        valid: plan.valid,
        errors: plan.errors,
        warnings: plan.warnings,
        new_warnings: plan.new_warnings,
        lockout_warnings: plan.lockout_warnings,
        config_diff: plan.config_diff,
        artifacts: plan
            .artifacts
            .into_iter()
            .map(|a| ArtifactDiffRow {
                path: a.path,
                change: match a.change {
                    ArtifactChange::Unchanged => "unchanged",
                    ArtifactChange::Created => "created",
                    ArtifactChange::Modified => "modified",
                    ArtifactChange::Removed => "removed",
                }
                .to_string(),
                secret: a.secret,
                diff: a.diff,
            })
            .collect(),
        has_changes: plan.has_changes,
    }
}

fn to_save_response(outcome: ApplyOutcome) -> SaveApplyResponse {
    SaveApplyResponse {
        revision: outcome.revision,
        lines: outcome.lines,
        warnings: outcome.warnings,
        apply_error: outcome.apply_error,
    }
}

/// Authenticate, check optimistic concurrency against `revision`, apply
/// `mutate` to a cloned candidate `Config`, and return a validated
/// [`PlanPreview`] JSON response (redacted diffs + GUI self-lockout warnings)
/// without saving.
pub async fn plan_mutation<F>(
    state: &GuiState,
    headers: &HeaderMap,
    ext: &Extensions,
    revision: u64,
    mutate: F,
) -> Response
where
    F: FnOnce(&mut Config) -> Result<(), String>,
{
    if let Err(resp) = require_auth(state, headers).await {
        return resp;
    }
    let Some(view) = state.backend.snapshot() else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Gateway configuration is still loading.",
        );
    };
    if view.revision != revision {
        return json_conflict(view.revision);
    }
    let mut candidate = (*view.config).clone();
    if let Err(msg) = mutate(&mut candidate) {
        return json_error(StatusCode::BAD_REQUEST, msg);
    }
    let client_ip = peer_ipv4(ext);
    match state.backend.plan(candidate, revision, client_ip).await {
        Ok((rev, plan)) => {
            with_security(Json(to_plan_preview(rev, plan)).into_response(), "no-store")
        }
        Err(WriteError::Conflict { current_revision }) => json_conflict(current_revision),
        Err(WriteError::Failed(msg)) => json_error(StatusCode::BAD_REQUEST, msg),
    }
}

/// Authenticate, check optimistic concurrency against `revision`, apply
/// `mutate` to a cloned candidate `Config`, and persist + apply it through the
/// daemon engine.
pub async fn save_mutation<F>(
    state: &GuiState,
    headers: &HeaderMap,
    revision: u64,
    mutate: F,
) -> Response
where
    F: FnOnce(&mut Config) -> Result<(), String>,
{
    if let Err(resp) = require_auth(state, headers).await {
        return resp;
    }
    let Some(view) = state.backend.snapshot() else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Gateway configuration is still loading.",
        );
    };
    if view.revision != revision {
        return json_conflict(view.revision);
    }
    let mut candidate = (*view.config).clone();
    if let Err(msg) = mutate(&mut candidate) {
        return json_error(StatusCode::BAD_REQUEST, msg);
    }
    match state.backend.save(candidate, revision).await {
        Ok(outcome) => with_security(Json(to_save_response(outcome)).into_response(), "no-store"),
        Err(WriteError::Conflict { current_revision }) => json_conflict(current_revision),
        Err(WriteError::Failed(msg)) => json_error(StatusCode::BAD_REQUEST, msg),
    }
}

/// `POST /api/apply`: ask the daemon to re-apply the currently saved configuration.
pub(crate) async fn api_apply(State(state): State<GuiState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }
    match state.backend.apply().await {
        Ok(outcome) => with_security(Json(to_save_response(outcome)).into_response(), "no-store"),
        Err(msg) => json_error(StatusCode::INTERNAL_SERVER_ERROR, msg),
    }
}
