//! Reusable "Review Diff -> Apply" modal shared across all editing views.
//!
//! Displays validation errors, validation warnings, a mandatory self-lockout
//! acknowledgement guard when a change could drop the operator's GUI session,
//! revision-conflict recovery, redacted TOML configuration diffs, and
//! collapsible generated-artifact diffs.

use dioxus::prelude::*;

use crate::types::PlanPreview;

use super::components::{
    ActionButton, AlertKind, Badge, BadgeTone, ButtonVariant, InlineAlert, ModalShell,
};

#[component]
pub fn PlanApplyModal(
    title: String,
    subtitle: Option<String>,
    plan: PlanPreview,
    #[props(default)] busy: bool,
    #[props(default)] error: Option<String>,
    #[props(default)] conflict_revision: Option<u64>,
    on_confirm: EventHandler<()>,
    on_reload: EventHandler<()>,
    on_cancel: EventHandler<()>,
) -> Element {
    let mut lockout_ack_key = use_signal(|| Option::<(u64, Vec<String>)>::None);
    let mut show_artifacts = use_signal(|| false);

    let needs_lockout_ack = !plan.lockout_warnings.is_empty();
    let current_lockout_key = (plan.revision, plan.lockout_warnings.clone());
    let is_lockout_acked = lockout_ack_key.read().as_ref() == Some(&current_lockout_key);
    let changed_artifacts: Vec<_> = plan
        .artifacts
        .iter()
        .filter(|a| a.change != "unchanged")
        .collect();

    let can_apply = plan.valid
        && plan.has_changes
        && conflict_revision.is_none()
        && !busy
        && (!needs_lockout_ack || is_lockout_acked);

    let footer = rsx! {
        ActionButton {
            label: "Cancel".to_string(),
            variant: ButtonVariant::Secondary,
            disabled: busy,
            onclick: move |_| on_cancel.call(()),
        }
        if conflict_revision.is_some() {
            ActionButton {
                label: "Reload Latest State".to_string(),
                variant: ButtonVariant::Primary,
                disabled: busy,
                onclick: move |_| on_reload.call(()),
            }
        } else {
            ActionButton {
                label: if needs_lockout_ack {
                    "Save & Apply Anyway".to_string()
                } else {
                    "Save & Apply".to_string()
                },
                variant: if needs_lockout_ack {
                    ButtonVariant::Danger
                } else {
                    ButtonVariant::Primary
                },
                disabled: !can_apply,
                busy: busy,
                onclick: move |_| on_confirm.call(()),
            }
        }
    };

    rsx! {
        ModalShell {
            title: title,
            subtitle: subtitle.or_else(|| Some(format!("Planning against revision {}", plan.revision))),
            on_close: move |_| {
                if !busy {
                    on_cancel.call(());
                }
            },
            footer: Some(footer),

            if let Some(rev) = conflict_revision {
                InlineAlert {
                    kind: AlertKind::Warning,
                    title: Some(format!("Configuration changed (now at revision {rev})")),
                    message: "Another CLI command or browser session saved a newer revision while this preview was open. Reload to re-check your change against the latest state.".to_string(),
                }
            }

            if let Some(err) = error {
                InlineAlert {
                    kind: AlertKind::Error,
                    title: Some("Apply failed".to_string()),
                    message: err,
                }
            }

            if !plan.errors.is_empty() {
                div { class: "space-y-2",
                    for err in &plan.errors {
                        InlineAlert {
                            kind: AlertKind::Error,
                            title: Some("Validation error".to_string()),
                            message: err.clone(),
                        }
                    }
                }
            }

            if needs_lockout_ack {
                div { class: "p-3.5 rounded-lg bg-px-crimson-soft border border-px-crimson-ring space-y-2.5 text-xs",
                    div { class: "font-semibold text-px-crimson uppercase tracking-wider text-[10px]",
                        "GUI Self-Lockout Guard"
                    }
                    for w in &plan.lockout_warnings {
                        p { class: "text-px-ink", "• {w}" }
                    }
                    label { class: "flex items-center gap-2 pt-1 text-px-ink cursor-pointer select-none",
                        {
                            let key_for_cb = current_lockout_key.clone();
                            rsx! {
                                input {
                                    r#type: "checkbox",
                                    checked: is_lockout_acked,
                                    onchange: move |e| {
                                        if e.checked() {
                                            lockout_ack_key.set(Some(key_for_cb.clone()));
                                        } else {
                                            lockout_ack_key.set(None);
                                        }
                                    },
                                }
                            }
                        }
                        span { "I understand this change may disconnect or block my web GUI session." }
                    }
                }
            }

            if !plan.new_warnings.is_empty() {
                div { class: "p-3 rounded-lg bg-px-amber-soft border border-px-border text-xs space-y-1",
                    div { class: "font-semibold text-px-amber uppercase tracking-wider text-[10px]",
                        "New Validation Warnings ({plan.new_warnings.len()})"
                    }
                    for w in &plan.new_warnings {
                        div { class: "text-px-ink", "• {w}" }
                    }
                }
            }

            // Redacted TOML config diff
            div { class: "space-y-1.5",
                div { class: "flex items-center justify-between",
                    span { class: "text-[10px] font-semibold uppercase tracking-wider text-px-muted",
                        "Configuration Diff (secrets redacted)"
                    }
                    if !plan.has_changes {
                        Badge { label: "no changes".to_string(), tone: BadgeTone::Neutral }
                    }
                }
                if plan.config_diff.trim().is_empty() {
                    div { class: "p-3 rounded-lg bg-px-canvas border border-px-border text-xs text-px-muted",
                        "No configuration changes."
                    }
                } else {
                    DiffBlock { diff: plan.config_diff.clone() }
                }
            }

            // Generated artifacts diff
            if !changed_artifacts.is_empty() {
                div { class: "space-y-2",
                    button {
                        r#type: "button",
                        class: "text-xs font-medium text-px-ink-2 hover:text-px-ink cursor-pointer",
                        onclick: move |_| {
                            let cur = *show_artifacts.read();
                            show_artifacts.set(!cur);
                        },
                        if *show_artifacts.read() {
                            "Hide generated artifact diffs ({changed_artifacts.len()} changed)"
                        } else {
                            "Show generated artifact diffs ({changed_artifacts.len()} changed)"
                        }
                    }
                    if *show_artifacts.read() {
                        div { class: "space-y-2.5",
                            for art in changed_artifacts {
                                div {
                                    key: "{art.path}",
                                    class: "rounded-lg border border-px-border bg-px-canvas p-2.5 space-y-1.5",
                                    div { class: "flex items-center justify-between gap-2 text-xs",
                                        span { class: "tabular-mono text-px-ink font-medium truncate", "{art.path}" }
                                        Badge {
                                            label: art.change.clone(),
                                            tone: match art.change.as_str() {
                                                "created" => BadgeTone::Emerald,
                                                "removed" => BadgeTone::Crimson,
                                                _ => BadgeTone::Amber,
                                            },
                                        }
                                    }
                                    if art.secret {
                                        div { class: "text-[11px] text-px-muted italic",
                                            "Contents redacted (artifact holds private or preshared keys)."
                                        }
                                    } else if let Some(d) = &art.diff {
                                        DiffBlock { diff: d.clone() }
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

#[component]
fn DiffBlock(diff: String) -> Element {
    rsx! {
        pre { class: "p-3 rounded-lg bg-px-canvas border border-px-border text-[11px] tabular-mono overflow-x-auto max-h-64 overflow-y-auto leading-relaxed",
            for (idx, line) in diff.lines().enumerate() {
                {
                    let cls = if line.starts_with('+') && !line.starts_with("+++") {
                        "text-px-wg"
                    } else if line.starts_with('-') && !line.starts_with("---") {
                        "text-px-crimson"
                    } else if line.starts_with("@@") {
                        "text-px-ts"
                    } else {
                        "text-px-ink-2"
                    };
                    rsx! {
                        div { key: "dl-{idx}", class: "{cls}", "{line}" }
                    }
                }
            }
        }
    }
}
