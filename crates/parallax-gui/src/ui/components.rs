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

/// How something is doing, for [`StatusPill`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    Wait,
    Err,
    Off,
    Info,
}

/// A status: a dot and a word, in the status colour. The only badge with colour.
#[component]
pub fn StatusPill(label: String, tone: Status) -> Element {
    let cls = match tone {
        Status::Ok => "px-status-ok",
        Status::Wait => "px-status-wait",
        Status::Err => "px-status-err",
        Status::Off => "px-status-off",
        Status::Info => "px-status-info",
    };
    rsx! {
        span { class: "px-status {cls}", "{label}" }
    }
}

#[component]
pub fn FilterChip(label: &'static str, active: bool, onclick: EventHandler<MouseEvent>) -> Element {
    // like the sidebar's buttons: only the current one has a background
    let cls = if active {
        "px-rail-active text-px-ink"
    } else {
        "text-px-muted hover:bg-px-hover hover:text-px-ink"
    };
    rsx! {
        button {
            r#type: "button",
            class: "min-h-[44px] md:min-h-0 inline-flex items-center justify-center text-xs px-3.5 md:px-3 py-1.5 rounded-lg px-press cursor-pointer transition-colors {cls}",
            onclick: move |e| onclick.call(e),
            "{label}"
        }
    }
}

#[component]
pub fn RailButton(
    label: &'static str,
    active: bool,
    #[props(default)] expanded: bool,
    #[props(default)] tooltip: Option<&'static str>,
    #[props(default)] draggable: bool,
    onclick: EventHandler<MouseEvent>,
    #[props(default)] onmousedown: Option<EventHandler<MouseEvent>>,
    #[props(default)] ondragstart: Option<EventHandler<DragEvent>>,
    #[props(default)] ondragend: Option<EventHandler<DragEvent>>,
    children: Element,
) -> Element {
    let cls = if active {
        "px-rail-active text-px-ink border-transparent"
    } else {
        "text-px-muted border-transparent hover:bg-px-hover hover:text-px-ink"
    };
    // The label is always there. Collapsed, the button is just wide enough for its icon and clips the
    // label; expanding the rail widens the button and uncovers it, so nothing pops in.
    let layout_cls = if expanded { "w-full" } else { "w-9" };
    // the shortcut hints some callers pass are too long for a tooltip; they live in Settings
    let _ = tooltip;
    let tip_cls = if expanded { "" } else { "px-tip" };
    rsx! {
        button {
            r#type: "button",
            // its name shows in the app's own tooltip (.px-tip), not the browser's; none when the label is showing
            "data-tip": "{label}",
            "aria-label": "{label}",
            "aria-current": if active { "page" } else { "false" },
            draggable: draggable,
            class: "{tip_cls} px-rail-btn relative h-9 pl-2 pr-2.5 gap-2.5 rounded-lg border flex items-center justify-start overflow-hidden px-press cursor-pointer shrink-0 {layout_cls} {cls}",
            onclick: move |e| onclick.call(e),
            onmousedown: move |e| {
                if let Some(cb) = &onmousedown {
                    cb.call(e);
                }
            },
            ondragstart: move |e| {
                if let Some(cb) = &ondragstart {
                    cb.call(e);
                }
            },
            ondragend: move |e| {
                if let Some(cb) = &ondragend {
                    cb.call(e);
                }
            },
            span { class: "shrink-0 size-[18px] flex items-center justify-center", {children} }
            span { class: "px-rail-label text-xs font-medium whitespace-nowrap text-left",
                RailText { text: label.to_string() }
            }
        }
    }
}

/// Switches between a desktop table (`md:` and up) and stacked mobile cards
/// (`< md`) while keeping empty states consistent across both viewports.
#[component]
pub fn ResponsiveList(
    table: Element,
    cards: Element,
    #[props(default)] is_empty: bool,
    #[props(default)] empty: Option<Element>,
) -> Element {
    if is_empty {
        return match empty {
            Some(el) => el,
            None => rsx! {},
        };
    }
    rsx! {
        div { class: "hidden md:block overflow-x-auto",
            {table}
        }
        div { class: "md:hidden",
            {cards}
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
            "px-btn"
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
            class: "min-h-[44px] md:min-h-0 inline-flex items-center justify-center gap-1.5 text-xs font-medium px-3.5 md:px-3 py-2 md:py-1.5 rounded-lg px-press cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed {style}",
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
                    class: "px-icon-btn shrink-0",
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
                p { class: "text-xs text-px-crimson", "{err}" }
            } else if let Some(h) = hint {
                p { class: "text-xs text-px-muted", "{h}" }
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
            class: "w-full min-h-[44px] sm:min-h-0 px-3 py-2 rounded-lg bg-px-canvas border text-base sm:text-sm text-px-ink focus:outline-none disabled:opacity-50 {border} {font}",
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
    rsx! {
        div { class: "flex items-center justify-between gap-3 py-1.5 min-h-[44px] md:min-h-0",
            div { class: "min-w-0",
                div { class: "text-xs font-medium text-px-ink", "{label}" }
                if let Some(h) = hint {
                    div { class: "text-xs text-px-muted", "{h}" }
                }
            }
            button {
                r#type: "button",
                role: "switch",
                "aria-checked": if checked { "true" } else { "false" },
                disabled: disabled,
                "aria-label": "{label}",
                class: "px-switch",
                onclick: move |_| onchange.call(!checked),
                span { class: "px-switch-knob" }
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
            class: "w-full min-h-[44px] sm:min-h-0 px-3 py-2 rounded-lg bg-px-canvas border border-px-border text-base sm:text-sm text-px-ink focus:outline-none focus:border-px-crimson disabled:opacity-50",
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
            class: "min-h-[44px] md:min-h-0 inline-flex items-center justify-center gap-1 text-xs font-medium px-3 md:px-2 py-1 rounded-md bg-px-elevated border border-px-border text-px-ink-2 hover:text-px-ink hover:bg-px-hover px-press cursor-pointer",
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

/// A peer's device icon, small, beside its name. `key` is what the peer was given (`None`: the default).
#[component]
pub fn DeviceIcon(icon: Option<String>) -> Element {
    rsx! {
        span {
            class: "px-device",
            aria_hidden: "true",
            dangerous_inner_html: super::device_icons::device_icon(icon.as_deref()),
        }
    }
}

/// One of the line drawings in [`super::figures`], at a fixed width (`wide`: 260px, otherwise 150px).
#[component]
pub fn Figure(svg: &'static str, #[props(default)] wide: bool) -> Element {
    rsx! {
        div {
            class: if wide { "px-fig px-fig-wide" } else { "px-fig" },
            aria_hidden: "true",
            dangerous_inner_html: svg,
        }
    }
}

/// What a page shows when it has nothing to list yet: a drawing, what is missing, and how to change that.
#[component]
pub fn EmptyState(
    title: String,
    detail: String,
    /// One of the line drawings in `figures.rs`; none when left out.
    #[props(default)]
    svg: &'static str,
    #[props(default)] wide: bool,
    /// The way out, if there is one: a button, or the command to run on the gateway.
    children: Element,
) -> Element {
    rsx! {
        div { class: "px-empty",
            if !svg.is_empty() {
                Figure { svg, wide }
            }
            div { class: "text-sm font-semibold text-px-ink", "{title}" }
            div { class: "text-xs text-px-muted max-w-[44ch]", "{detail}" }
            div { class: "px-empty-action", {children} }
        }
    }
}

/// A line saying something is still on its way, the same size and place on every page.
#[component]
pub fn Loading(text: String) -> Element {
    rsx! {
        div { class: "text-xs text-px-muted py-6", role: "status", "{text}" }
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
            class: "fixed inset-0 z-50 flex items-end sm:items-center justify-center p-0 sm:p-4 px-scrim-bg px-scrim",
            role: "dialog",
            "aria-modal": "true",
            onclick: move |_| on_close.call(()),
            div {
                class: "w-full sm:max-w-2xl max-h-[92dvh] sm:max-h-[88vh] px-panel shadow-px-overlay flex flex-col overflow-hidden px-modal pb-safe sm:pb-0",
                onclick: move |e| e.stop_propagation(),
                div { class: "sm:hidden flex justify-center pt-2 pb-0.5 shrink-0",
                    span { class: "w-9 h-1 rounded-full bg-px-border-strong" }
                }
                div { class: "px-4 sm:px-5 py-3 sm:py-3.5 border-b border-px-border flex items-start justify-between gap-3 shrink-0",
                    div { class: "min-w-0",
                        h2 { class: "text-sm font-semibold text-px-ink truncate", "{title}" }
                        if let Some(sub) = subtitle {
                            p { class: "text-xs text-px-muted mt-0.5", "{sub}" }
                        }
                    }
                    button {
                        r#type: "button",
                        "aria-label": "Close dialog",
                        class: "px-close",
                        onclick: move |_| on_close.call(()),
                        IconClose {}
                    }
                }
                div { class: "p-4 sm:p-5 overflow-y-auto overscroll-contain flex-1 space-y-4",
                    {children}
                }
                if let Some(foot) = footer {
                    div { class: "px-4 sm:px-5 py-3 border-t border-px-border bg-px-elevated flex items-center justify-end gap-2 shrink-0",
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
        div { class: "fixed bottom-toast-mobile md:bottom-4 right-3 md:right-4 z-50 flex flex-col gap-2 w-80 max-w-[calc(100vw-1.5rem)] pointer-events-none",
            for toast in toasts {
                {
                    let id = toast.id;
                    let tone = match toast.kind {
                        AlertKind::Success => "px-toast-ok",
                        AlertKind::Error => "px-toast-err",
                        AlertKind::Warning => "px-toast-warn",
                        AlertKind::Info => "px-toast-info",
                    };
                    let ok = toast.kind == AlertKind::Success;
                    rsx! {
                        div {
                            key: "toast-{id}",
                            role: "status",
                            class: "pointer-events-auto px-toast px-toast-row shadow-px-raised {tone}",
                            span { class: "shrink-0 mt-px",
                                if ok { IconCheck {} } else { IconAlert {} }
                            }
                            span { class: "flex-1 min-w-0 break-words", "{toast.message}" }
                            button {
                                r#type: "button",
                                "aria-label": "Dismiss notification",
                                class: "px-alert-x",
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

/// Design system: floating-label field. A password field whose label sits inside it and floats up into the top edge once the
/// field has focus or text in it (CSS only, via `peer` and `:placeholder-shown`).
#[component]
pub fn FloatField(
    id: String,
    label: String,
    autocomplete: String,
    mono: bool,
    value: String,
    on_input: EventHandler<String>,
) -> Element {
    let text = if mono {
        "text-sm tabular-mono"
    } else {
        "text-sm"
    };
    rsx! {
        div { class: "relative",
            input {
                id: "{id}",
                r#type: "password",
                autocomplete: "{autocomplete}",
                // a blank placeholder, so `:placeholder-shown` says whether the field is empty
                placeholder: " ",
                class: "peer w-full h-14 px-3.5 pt-5 pb-1.5 rounded-xl bg-px-surface/70 border border-px-border {text} text-px-ink focus:outline-none focus:border-px-ink-2 transition-colors",
                value: "{value}",
                oninput: move |e| on_input.call(e.value()),
            }
            label {
                r#for: "{id}",
                class: "pointer-events-none absolute left-3.5 top-2 text-xs text-px-ink-2 transition-[top,transform,font-size] duration-150 ease-[cubic-bezier(0.23,1,0.32,1)] peer-placeholder-shown:top-1/2 peer-placeholder-shown:-translate-y-1/2 peer-placeholder-shown:text-sm peer-focus:top-2 peer-focus:translate-y-0 peer-focus:text-xs peer-focus:text-px-ink-2",
                "{label}"
            }
        }
    }
}

// ── Design system: layout and text primitives (classes live in assets/input.css) ──

/// Small uppercase heading over a group. `large` is the 12px variant.
#[component]
pub fn SectionLabel(#[props(default)] large: bool, children: Element) -> Element {
    let cls = if large { "px-label-lg" } else { "px-label" };
    rsx! { div { class: "{cls}", {children} } }
}

/// What something is (GUI, everyone, direct, WG, network): a grey pill.
#[component]
pub fn Tag(children: Element) -> Element {
    rsx! { span { class: "px-tag", {children} } }
}

/// A name, host or address in a mono chip.
#[component]
pub fn ValueChip(children: Element) -> Element {
    rsx! { span { class: "px-value", {children} } }
}

/// A button that reads as a link.
#[component]
pub fn TextButton(
    label: String,
    #[props(default)] quiet: bool,
    onclick: EventHandler<MouseEvent>,
) -> Element {
    let cls = if quiet { "px-link-quiet" } else { "px-link" };
    rsx! { button { r#type: "button", class: "{cls}", onclick: move |e| onclick.call(e), "{label}" } }
}

/// "1 node", "2 nodes": a count with the right word form.
pub fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// A shell command shown inline that copies itself when clicked, so nobody has to type it.
/// (The GUI only reads the gateway's configuration; changing it takes access to the gateway itself.)
#[component]
pub fn CopyCommand(cmd: &'static str) -> Element {
    #[allow(unused_mut)]
    let mut copied = use_signal(|| false);
    let copy = move |_| {
        #[cfg(feature = "web")]
        spawn(async move {
            if crate::client::copy_to_clipboard(cmd).await.is_ok() {
                copied.set(true);
            }
        });
    };
    rsx! {
        button {
            r#type: "button",
            class: "px-cmd",
            title: "Copy the command",
            "aria-label": if *copied.read() { "Copied {cmd}" } else { "Copy {cmd}" },
            onclick: copy,
            code { class: "tabular-mono", "{cmd}" }
            span { class: "px-cmd-icon", if *copied.read() { IconCheck {} } else { IconCopy {} } }
        }
    }
}

/// A sidebar label split into letters, so opening the sidebar can bring them in left to right and closing it can take
/// them away right to left (input.css staggers them by `--i` of `--n`).
#[component]
pub fn RailText(text: String) -> Element {
    let n = text.chars().count();
    rsx! {
        for (i, c) in text.chars().enumerate() {
            span { key: "{i}", class: "px-ch", style: "--i: {i}; --n: {n};", "{c}" }
        }
    }
}

/// A value (an address, a CIDR) cut in the middle when its space is fixed, so the end, which is usually the part that
/// tells two values apart, stays. The whole value shows on hover.
#[component]
pub fn MidClip(text: String, #[props(default)] class: String) -> Element {
    let chars: Vec<char> = text.chars().collect();
    let keep = 12.min(chars.len());
    let head: String = chars[..chars.len() - keep].iter().collect();
    let tail: String = chars[chars.len() - keep..].iter().collect();
    rsx! {
        div { class: "px-mid {class}", title: "{text}",
            span { "{head}" }
            span { "{tail}" }
        }
    }
}
