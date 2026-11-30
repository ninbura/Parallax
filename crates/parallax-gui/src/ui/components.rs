//! Shared UI kit components reused across all Parallax web GUI views:
//! modals, form controls, buttons, inline alerts, toasts, copy buttons,
//! badges, metric cards, and empty states.

use dioxus::prelude::*;

use super::icons::{IconAlert, IconCheck, IconClose, IconCopy};

/// Visual tone for [`InlineAlert`] and [`ToastItem`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertKind {
    Error,
    Warning,
    Success,
    Info,
}

/// One transient toast notification rendered in [`ToastStack`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToastItem {
    pub id: u64,
    pub kind: AlertKind,
    pub message: String,
}

/// Visual emphasis for [`ActionButton`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonVariant {
    Primary,
    Secondary,
    Danger,
    Ghost,
}

/// Option entry for [`SelectInput`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectOption {
    pub value: String,
    pub label: String,
}

/// Visual tone for [`Badge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadgeTone {
    Neutral,
    Crimson,
    Emerald,
    Sky,
    Amber,
}

#[component]
pub fn Badge(label: String, tone: BadgeTone) -> Element {
    let cls = match tone {
        BadgeTone::Neutral => "bg-px-elevated border border-px-border text-px-ink-2",
        BadgeTone::Crimson => "bg-px-crimson-soft text-px-crimson border border-px-crimson-ring",
        BadgeTone::Emerald => "bg-px-wg-soft text-px-wg",
        BadgeTone::Sky => "bg-px-ts-soft text-px-ts",
        BadgeTone::Amber => "bg-px-amber-soft text-px-amber",
    };
    rsx! {
        span { class: "text-[10px] font-medium px-2 py-0.5 rounded-full {cls}", "{label}" }
    }
}

#[component]
pub fn MetricCard(label: &'static str, value: String, sub: String) -> Element {
    rsx! {
        div { class: "bg-px-surface border border-px-border rounded-xl p-3.5",
            div { class: "text-[10px] font-semibold uppercase tracking-wider text-px-muted", "{label}" }
            div { class: "text-xl font-semibold mt-1 tracking-tight text-px-ink", "{value}" }
            div { class: "text-[11px] text-px-ink-2 mt-0.5 truncate", "{sub}" }
        }
    }
}

#[component]
pub fn FilterChip(label: &'static str, active: bool, onclick: EventHandler<MouseEvent>) -> Element {
    let cls = if active {
        "bg-px-crimson-soft border-px-crimson-ring text-px-ink font-semibold"
    } else {
        "bg-px-surface border-px-border text-px-ink-2 hover:bg-px-hover"
    };
    rsx! {
        button {
            r#type: "button",
            class: "text-xs px-3 py-1 rounded-full border transition cursor-pointer {cls}",
            onclick: move |e| onclick.call(e),
            "{label}"
        }
    }
}

#[component]
pub fn RailButton(
    label: &'static str,
    active: bool,
    onclick: EventHandler<MouseEvent>,
    children: Element,
) -> Element {
    let cls = if active {
        "bg-px-crimson-soft text-px-crimson border-px-crimson-ring"
    } else {
        "text-px-muted border-transparent hover:bg-px-hover hover:text-px-ink"
    };
    rsx! {
        button {
            r#type: "button",
            title: "{label}",
            "aria-label": "{label}",
            class: "relative w-9 h-9 rounded-lg border flex items-center justify-center transition cursor-pointer {cls}",
            onclick: move |e| onclick.call(e),
            if active {
                span { class: "absolute -left-2 top-1.5 bottom-1.5 w-0.5 rounded-r bg-px-crimson" }
            }
            {children}
        }
    }
}

#[component]
pub fn ActionButton(
    label: String,
    variant: ButtonVariant,
    #[props(default)] disabled: bool,
    #[props(default)] busy: bool,
    #[props(default)] submit: bool,
    onclick: Option<EventHandler<MouseEvent>>,
) -> Element {
    let style = match variant {
        ButtonVariant::Primary => {
            "bg-px-crimson text-white border border-transparent hover:brightness-110"
        }
        ButtonVariant::Secondary => {
            "bg-px-elevated text-px-ink border border-px-border hover:bg-px-hover"
        }
        ButtonVariant::Danger => {
            "bg-px-crimson-soft text-px-crimson border border-px-crimson-ring hover:bg-px-crimson hover:text-white"
        }
        ButtonVariant::Ghost => {
            "bg-transparent text-px-ink-2 border border-transparent hover:bg-px-hover hover:text-px-ink"
        }
    };
    let btn_type = if submit { "submit" } else { "button" };
    rsx! {
        button {
            r#type: "{btn_type}",
            disabled: disabled || busy,
            class: "inline-flex items-center justify-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg transition cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed {style}",
            onclick: move |e| {
                if let Some(cb) = &onclick {
                    cb.call(e);
                }
            },
            if busy { "Working…" } else { "{label}" }
        }
    }
}

#[component]
pub fn InlineAlert(
    kind: AlertKind,
    title: Option<String>,
    message: String,
    on_dismiss: Option<EventHandler<()>>,
) -> Element {
    let (box_cls, title_cls) = match kind {
        AlertKind::Error => (
            "bg-px-crimson-soft border-px-crimson-ring text-px-ink",
            "text-px-crimson",
        ),
        AlertKind::Warning => (
            "bg-px-amber-soft border-px-border text-px-ink",
            "text-px-amber",
        ),
        AlertKind::Success => ("bg-px-wg-soft border-px-border text-px-ink", "text-px-wg"),
        AlertKind::Info => ("bg-px-ts-soft border-px-border text-px-ink", "text-px-ts"),
    };
    rsx! {
        div {
            role: "alert",
            class: "px-3.5 py-2.5 rounded-lg border text-xs flex items-start justify-between gap-3 {box_cls}",
            div { class: "flex items-start gap-2 min-w-0",
                span { class: "shrink-0 mt-0.5 {title_cls}",
                    IconAlert {}
                }
                div { class: "min-w-0 space-y-0.5",
                    if let Some(t) = title {
                        div { class: "font-semibold {title_cls}", "{t}" }
                    }
                    div { class: "text-px-ink break-words", "{message}" }
                }
            }
            if let Some(dismiss) = on_dismiss {
                button {
                    r#type: "button",
                    "aria-label": "Dismiss",
                    class: "shrink-0 text-px-ink-2 hover:text-px-ink cursor-pointer",
                    onclick: move |_| dismiss.call(()),
                    IconClose {}
                }
            }
        }
    }
}

#[component]
pub fn FieldGroup(
    label: String,
    for_id: Option<String>,
    hint: Option<String>,
    error: Option<String>,
    children: Element,
) -> Element {
    rsx! {
        div { class: "space-y-1",
            if let Some(id) = for_id {
                label { class: "block text-xs font-medium text-px-ink-2", r#for: "{id}", "{label}" }
            } else {
                div { class: "text-xs font-medium text-px-ink-2", "{label}" }
            }
            {children}
            if let Some(err) = error {
                p { class: "text-[11px] text-px-crimson", "{err}" }
            } else if let Some(h) = hint {
                p { class: "text-[11px] text-px-muted", "{h}" }
            }
        }
    }
}

#[component]
pub fn TextInput(
    value: String,
    oninput: EventHandler<String>,
    #[props(default)] id: Option<String>,
    #[props(default)] placeholder: Option<String>,
    #[props(default)] input_type: Option<&'static str>,
    #[props(default)] mono: bool,
    #[props(default)] invalid: bool,
    #[props(default)] disabled: bool,
) -> Element {
    let border = if invalid {
        "border-px-crimson focus:border-px-crimson"
    } else {
        "border-px-border focus:border-px-crimson"
    };
    let font = if mono { "tabular-mono" } else { "" };
    let rtype = input_type.unwrap_or("text");
    let ph = placeholder.unwrap_or_default();
    let id_attr = id.unwrap_or_default();
    rsx! {
        input {
            id: "{id_attr}",
            r#type: "{rtype}",
            placeholder: "{ph}",
            disabled: disabled,
            class: "w-full px-3 py-2 rounded-lg bg-px-canvas border text-sm text-px-ink focus:outline-none disabled:opacity-50 {border} {font}",
            value: "{value}",
            oninput: move |e| oninput.call(e.value()),
        }
    }
}

#[component]
pub fn ToggleSwitch(
    checked: bool,
    label: String,
    #[props(default)] hint: Option<String>,
    #[props(default)] disabled: bool,
    onchange: EventHandler<bool>,
) -> Element {
    let track = if checked {
        "bg-px-crimson border-px-crimson"
    } else {
        "bg-px-canvas border-px-border-strong"
    };
    let knob = if checked {
        "translate-x-4 bg-white"
    } else {
        "translate-x-0.5 bg-px-muted"
    };
    rsx! {
        div { class: "flex items-center justify-between gap-3 py-1",
            div { class: "min-w-0",
                div { class: "text-xs font-medium text-px-ink", "{label}" }
                if let Some(h) = hint {
                    div { class: "text-[11px] text-px-muted", "{h}" }
                }
            }
            button {
                r#type: "button",
                role: "switch",
                "aria-checked": if checked { "true" } else { "false" },
                disabled: disabled,
                class: "relative shrink-0 w-9 h-5 rounded-full border transition cursor-pointer disabled:opacity-50 {track}",
                onclick: move |_| onchange.call(!checked),
                span { class: "block w-3.5 h-3.5 rounded-full transition-transform {knob}" }
            }
        }
    }
}

#[component]
pub fn SelectInput(
    value: String,
    options: Vec<SelectOption>,
    onchange: EventHandler<String>,
    #[props(default)] id: Option<String>,
    #[props(default)] disabled: bool,
) -> Element {
    let id_attr = id.unwrap_or_default();
    rsx! {
        select {
            id: "{id_attr}",
            disabled: disabled,
            class: "w-full px-3 py-2 rounded-lg bg-px-canvas border border-px-border text-sm text-px-ink focus:outline-none focus:border-px-crimson disabled:opacity-50",
            value: "{value}",
            onchange: move |e| onchange.call(e.value()),
            for opt in &options {
                option {
                    key: "{opt.value}",
                    value: "{opt.value}",
                    selected: opt.value == value,
                    "{opt.label}"
                }
            }
        }
    }
}

#[component]
pub fn CopyButton(text: String, #[props(default)] label: Option<String>) -> Element {
    #[allow(unused_mut)]
    let mut copied = use_signal(|| false);
    let btn_label = label.unwrap_or_else(|| "Copy".to_string());
    let copy_now = move |_| {
        #[cfg(feature = "web")]
        {
            let value = text.clone();
            spawn(async move {
                if crate::client::copy_to_clipboard(&value).await.is_ok() {
                    copied.set(true);
                }
            });
        }
        #[cfg(not(feature = "web"))]
        {
            let _ = (&text, &copied);
        }
    };
    let is_copied = *copied.read();
    rsx! {
        button {
            r#type: "button",
            class: "inline-flex items-center gap-1 text-[11px] font-medium px-2 py-1 rounded-md bg-px-elevated border border-px-border text-px-ink-2 hover:text-px-ink hover:bg-px-hover transition cursor-pointer",
            onclick: copy_now,
            if is_copied {
                IconCheck {}
                span { "Copied" }
            } else {
                IconCopy {}
                span { "{btn_label}" }
            }
        }
    }
}

#[component]
pub fn EmptyState(title: String, detail: String) -> Element {
    rsx! {
        div { class: "bg-px-surface border border-px-border rounded-xl p-6 text-center space-y-1",
            div { class: "text-xs font-semibold text-px-ink", "{title}" }
            div { class: "text-xs text-px-muted", "{detail}" }
        }
    }
}

#[component]
pub fn ModalShell(
    title: String,
    subtitle: Option<String>,
    on_close: EventHandler<()>,
    children: Element,
    footer: Option<Element>,
) -> Element {
    rsx! {
        div {
            class: "fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-[2px]",
            role: "dialog",
            "aria-modal": "true",
            onclick: move |_| on_close.call(()),
            div {
                class: "w-full max-w-2xl max-h-[88vh] bg-px-surface border border-px-border rounded-xl shadow-2xl flex flex-col overflow-hidden",
                onclick: move |e| e.stop_propagation(),
                div { class: "px-5 py-3.5 border-b border-px-border flex items-start justify-between gap-3 shrink-0",
                    div { class: "min-w-0",
                        h2 { class: "text-sm font-semibold text-px-ink truncate", "{title}" }
                        if let Some(sub) = subtitle {
                            p { class: "text-xs text-px-muted mt-0.5", "{sub}" }
                        }
                    }
                    button {
                        r#type: "button",
                        "aria-label": "Close dialog",
                        class: "p-1 rounded-md text-px-muted hover:text-px-ink hover:bg-px-hover cursor-pointer",
                        onclick: move |_| on_close.call(()),
                        IconClose {}
                    }
                }
                div { class: "p-5 overflow-y-auto flex-1 space-y-4",
                    {children}
                }
                if let Some(foot) = footer {
                    div { class: "px-5 py-3 border-t border-px-border bg-px-elevated flex items-center justify-end gap-2 shrink-0",
                        {foot}
                    }
                }
            }
        }
    }
}

#[component]
pub fn ToastStack(toasts: Vec<ToastItem>, on_dismiss: EventHandler<u64>) -> Element {
    if toasts.is_empty() {
        return rsx! {};
    }
    rsx! {
        div { class: "fixed bottom-4 right-4 z-50 flex flex-col gap-2 w-80 max-w-[calc(100vw-2rem)] pointer-events-none",
            for toast in toasts {
                {
                    let id = toast.id;
                    let cls = match toast.kind {
                        AlertKind::Success => "border-px-wg bg-px-surface text-px-ink",
                        AlertKind::Error => "border-px-crimson-ring bg-px-surface text-px-ink",
                        AlertKind::Warning => "border-px-amber bg-px-surface text-px-ink",
                        AlertKind::Info => "border-px-ts bg-px-surface text-px-ink",
                    };
                    let dot = match toast.kind {
                        AlertKind::Success => "bg-px-wg",
                        AlertKind::Error => "bg-px-crimson",
                        AlertKind::Warning => "bg-px-amber",
                        AlertKind::Info => "bg-px-ts",
                    };
                    rsx! {
                        div {
                            key: "toast-{id}",
                            class: "pointer-events-auto px-3.5 py-2.5 rounded-lg border shadow-xl text-xs flex items-start justify-between gap-2.5 {cls}",
                            div { class: "flex items-start gap-2 min-w-0",
                                span { class: "w-2 h-2 rounded-full mt-1 shrink-0 {dot}" }
                                span { class: "break-words", "{toast.message}" }
                            }
                            button {
                                r#type: "button",
                                "aria-label": "Dismiss notification",
                                class: "shrink-0 text-px-muted hover:text-px-ink cursor-pointer",
                                onclick: move |_| on_dismiss.call(id),
                                IconClose {}
                            }
                        }
                    }
                }
            }
        }
    }
}
