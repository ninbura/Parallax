//! Settings: a workspace page (it opens in a tab like any other view) with its sections across the top.
//! Account and app settings act where the gateway already supports them; gateway settings are shown
//! read-only from the snapshot, since they are changed in the gateway's config.

use dioxus::prelude::*;
use serde::{Deserialize, Serialize};

use crate::types::{DashboardSnapshot, SessionRow};
use crate::ui::components::{
    AlertKind, CopyCommand, FloatField, InlineAlert, Loading, ToggleSwitch,
};

/// Viewport width breakpoint at which the desktop sidebar automatically expands,
/// following desktop-oriented breakpoints (`md` 960px, `lg` 1280px, `xl` 1920px,
/// `xxl` 2560px, as in MudBlazor / Vuetify).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SidebarBreakpoint {
    /// Medium screens and up (`>= 960px`).
    Md,
    /// Large screens and up (`>= 1280px`).
    Lg,
    /// Extra-large screens and up (`>= 1920px`, default).
    #[default]
    Xl,
    /// Ultra-wide / 1440p+ screens and up (`>= 2560px`).
    Xxl,
}

impl SidebarBreakpoint {
    pub const ALL: [Self; 4] = [Self::Md, Self::Lg, Self::Xl, Self::Xxl];

    pub const fn min_width_px(self) -> u32 {
        match self {
            Self::Md => 960,
            Self::Lg => 1280,
            Self::Xl => 1920,
            Self::Xxl => 2560,
        }
    }

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Md => "MD",
            Self::Lg => "LG",
            Self::Xl => "XL",
            Self::Xxl => "XXL",
        }
    }

    pub const fn width_label(self) -> &'static str {
        match self {
            Self::Md => "960px+",
            Self::Lg => "1280px+",
            Self::Xl => "1920px+",
            Self::Xxl => "2560px+",
        }
    }
}

/// Persisted browser setting controlling automatic desktop sidebar expansion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidebarAutoExpandConfig {
    pub enabled: bool,
    pub breakpoint: SidebarBreakpoint,
}

impl Default for SidebarAutoExpandConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            breakpoint: SidebarBreakpoint::Xl,
        }
    }
}

/// The tabs-and-splits preference, provided by the shell: whether it is on, and how to change it.
#[derive(Clone, Copy, Debug)]
pub struct TabsPref {
    pub enabled: Signal<bool>,
    pub set: Callback<bool>,
    /// Close every tab and split but the page being looked at.
    pub reset: Callback<()>,
}

/// The settings section last looked at, shared by the modal and a Settings pane, so moving Settings into a pane
/// keeps the section that was open.
#[derive(Clone, Copy, Debug)]
pub struct SettingsSection(pub Signal<Section>);

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Section {
    Security,
    Sessions,
    Appearance,
    Workspace,
    Logging,
    Backups,
    Headscale,
    Listeners,
    About,
}

impl Section {
    /// The sections as the modal lists them: what is yours, how the app looks and works, what the gateway is
    /// set to (read-only here), and the rest.
    const GROUPS: [(&'static str, &'static [Section]); 4] = [
        ("Account", &[Section::Security, Section::Sessions]),
        ("App", &[Section::Appearance, Section::Workspace]),
        (
            "Gateway",
            &[
                Section::Logging,
                Section::Backups,
                Section::Headscale,
                Section::Listeners,
            ],
        ),
        ("", &[Section::About]),
    ];

    fn title(self) -> &'static str {
        match self {
            Section::Security => "Admin & security",
            Section::Sessions => "Sessions",
            Section::Appearance => "Appearance",
            Section::Workspace => "Tabs & splits",
            Section::Logging => "Logging",
            Section::Backups => "Backups",
            Section::Headscale => "Headscale",
            Section::Listeners => "Listeners",
            Section::About => "About Parallax",
        }
    }
}

#[component]
pub fn SettingsPanel(
    snap: DashboardSnapshot,
    listen_label: String,
    light_mode: bool,
    sidebar_expanded: bool,
    sidebar_auto_expand: SidebarAutoExpandConfig,
    on_set_light_mode: EventHandler<bool>,
    on_set_sidebar_expanded: EventHandler<bool>,
    on_set_sidebar_auto_expand: EventHandler<SidebarAutoExpandConfig>,
    /// Closes the modal this sits in; with it comes the close button.
    #[props(default)]
    on_close: Option<EventHandler<()>>,
    /// Moves the modal's contents into a pane; with it comes the button beside close.
    #[props(default)]
    on_dock: Option<EventHandler<()>>,
) -> Element {
    let own_section = use_signal(|| Section::Security);
    let mut section = try_use_context::<SettingsSection>()
        .map(|s| s.0)
        .unwrap_or(own_section);
    let current = *section.read();
    // On a phone the modal is two screens: the list of sections, then the one that was picked. This says which
    // (wider screens show both side by side and ignore it).
    let mut phone_detail = use_signal(|| false);
    let in_detail = *phone_detail.read();
    let tabs = use_context::<TabsPref>();
    let tabs_on = *tabs.enabled.read();
    // The saved choice (System / Dark / Light) is read back on each render; `light_mode` only says how the
    // page looks right now. `picked` forces a render when a pick doesn't change that.
    #[allow(unused_mut)]
    let mut picked = use_signal(|| 0u32);
    let _ = (*picked.read(), light_mode);
    #[cfg(feature = "web")]
    let theme_mode = crate::client::load_theme_mode();
    #[cfg(not(feature = "web"))]
    let theme_mode = "system";
    let on_theme = use_callback(move |mode: &'static str| {
        #[cfg(feature = "web")]
        {
            // the shell saves an explicit light/dark when told; saving the mode again afterwards keeps "system"
            let light = crate::client::apply_theme_mode(mode);
            on_set_light_mode.call(light);
            crate::client::apply_theme_mode(mode);
            let next = picked.peek().wrapping_add(1);
            picked.set(next);
        }
        #[cfg(not(feature = "web"))]
        {
            let _ = (mode, on_set_light_mode);
        }
    });

    rsx! {
        div { class: "px-settings", role: "dialog", "aria-modal": "true", "aria-label": "Settings",
            "data-detail": if in_detail { "true" } else { "false" },
            if let Some(on_dock) = on_dock {
                button {
                    r#type: "button",
                    "aria-label": "Open settings in a pane",
                    "data-tip": "Open in a pane",
                    class: "px-tip px-settings-x px-settings-dock",
                    onclick: move |_| on_dock.call(()),
                    super::icons::IconSplitHorizontal {}
                }
            }
            if let Some(on_close) = on_close {
                button {
                    r#type: "button",
                    "aria-label": "Close settings",
                    class: "px-settings-x",
                    onclick: move |_| on_close.call(()),
                    super::icons::IconClose {}
                }
            }
            nav { class: "px-settings-nav", "aria-label": "Settings sections",
                div { class: "px-settings-phone-title", "Settings" }
                for (group , items) in Section::GROUPS {
                    div { class: "px-settings-group",
                        if !group.is_empty() {
                            div { class: "px-settings-group-label", "{group}" }
                        }
                        for s in items.iter().copied() {
                            button {
                                r#type: "button",
                                "aria-current": if s == current { "page" } else { "false" },
                                // (tabs and splits are for wider screens, so a phone's list leaves that section out)
                                class: match (s == current, s == Section::Workspace) {
                                    (true, true) => "px-settings-link px-settings-link-on px-settings-wide",
                                    (true, false) => "px-settings-link px-settings-link-on",
                                    (false, true) => "px-settings-link px-settings-wide",
                                    (false, false) => "px-settings-link",
                                },
                                onclick: move |_| {
                                    section.set(s);
                                    phone_detail.set(true);
                                },
                                span { "{s.title()}" }
                                span { class: "px-settings-chev", "aria-hidden": "true", super::icons::IconChevronRight {} }
                            }
                        }
                    }
                }
            }
            div { class: "px-settings-body",
                button {
                    r#type: "button",
                    class: "px-settings-back",
                    onclick: move |_| phone_detail.set(false),
                    super::icons::IconArrowLeft {}
                    span { "Settings" }
                }
                div { class: "px-settings-page",
                    h2 { class: "px-settings-title", "{current.title()}" }
                match current {
                    Section::Security => rsx! {
                        // one panel, no label of its own: the section's name and each row already say what these are
                        Group { label: "",
                            ChangePassword {}
                        }
                    },
                    Section::Sessions => rsx! { SessionsList {} },
                    Section::Appearance => rsx! {
                        Group { label: "Theme",
                            Row { title: "Theme", sub: "System follows your device's light or dark setting",
                                div { class: "px-seg", role: "radiogroup", "aria-label": "Theme",
                                    for (mode , label) in [("system", "System"), ("dark", "Dark"), ("light", "Light")] {
                                        button { r#type: "button", role: "radio",
                                            "aria-checked": "{theme_mode == mode}",
                                            class: if theme_mode == mode { "px-seg-on" } else { "" },
                                            onclick: move |_| on_theme.call(mode), "{label}" }
                                    }
                                }
                            }
                        }
                        // the sidebar only expands on desktop
                        div { class: "hidden md:block",
                            Group { label: "Sidebar",
                                ToggleSwitch {
                                    checked: sidebar_auto_expand.enabled,
                                    label: "Auto-expand on wide screens".to_string(),
                                    hint: Some("Expands at the chosen width and collapses below it. When off, it remembers how you left it.".to_string()),
                                    onchange: move |enabled| {
                                        on_set_sidebar_auto_expand.call(SidebarAutoExpandConfig {
                                            enabled,
                                            breakpoint: sidebar_auto_expand.breakpoint,
                                        });
                                    },
                                }
                                Row { title: "Expands at", sub: "{sidebar_auto_expand.breakpoint.width_label()}",
                                    div { class: if sidebar_auto_expand.enabled { "px-seg" } else { "px-seg opacity-50" }, role: "radiogroup", "aria-label": "Auto-expand width",
                                        for bp in SidebarBreakpoint::ALL {
                                            button {
                                                key: "bp-{bp.short_label()}",
                                                r#type: "button",
                                                role: "radio",
                                                disabled: !sidebar_auto_expand.enabled,
                                                "aria-checked": "{sidebar_auto_expand.breakpoint == bp}",
                                                class: if sidebar_auto_expand.breakpoint == bp { "px-seg-on" } else { "" },
                                                title: "{bp.width_label()}",
                                                onclick: move |_| {
                                                    on_set_sidebar_auto_expand.call(SidebarAutoExpandConfig { enabled: true, breakpoint: bp });
                                                },
                                                "{bp.short_label()}"
                                            }
                                        }
                                    }
                                }
                                ToggleSwitch {
                                    checked: sidebar_expanded,
                                    label: "Expanded sidebar".to_string(),
                                    hint: Some(if sidebar_auto_expand.enabled {
                                        "For this session; resizing across the width above adjusts it again.".to_string()
                                    } else {
                                        "Remembered across sessions while auto-expand is off.".to_string()
                                    }),
                                    onchange: move |v| on_set_sidebar_expanded.call(v),
                                }
                            }
                        }
                        Group { label: "Motion",
                            Row { title: "Reduce motion", sub: "Set in your device's accessibility settings",
                                span { class: "text-xs text-px-muted", "Follows your device" }
                            }
                        }
                    },
                    Section::Workspace => rsx! {
                        Group { label: "",
                            ToggleSwitch {
                                checked: tabs_on,
                                label: "Tabs and splits".to_string(),
                                hint: Some("Open more than one view at a time. When off, the app shows one page at a time and any extra tabs are closed.".to_string()),
                                onchange: move |on| tabs.set.call(on),
                            }
                            if tabs_on {
                                Row { title: "Layout", sub: "The tabs and splits you leave open are remembered in this browser",
                                    button { r#type: "button", class: "px-settings-btn", onclick: move |_| tabs.reset.call(()), "Reset layout" }
                                }
                            }
                        }
                        Group { label: if tabs_on { "Shortcuts" } else { "Shortcuts (when tabs are on)" },
                            Row { title: "Open a view in a new tab", sub: "The same view can be open more than once",
                                span { class: "px-value", "Middle-click its menu item" } }
                            Row { title: "Open a view in a split to the right", sub: "",
                                span { class: "px-value", "Alt / Ctrl / Cmd + Click" } }
                            Row { title: "Open a view in a split below", sub: "",
                                span { class: "px-value", "Shift + Alt / Ctrl + Click" } }
                            Row { title: "Drop into any edge or pane", sub: "",
                                span { class: "px-value", "Drag a menu item or tab" } }
                        }
                        p { class: "text-xs text-px-muted md:hidden", "Tabs and splits are for wider screens." }
                    },
                    Section::Logging => rsx! {
                        Group { label: "",
                            Row { title: "Activity logging", sub: "",
                                span { class: "px-value", "{snap.overview.log_level}" } }
                            Row { title: "DNS query logging", sub: "",
                                span { class: "px-value", if snap.overview.log_dns { "enabled" } else { "off" } } }
                            Row { title: "Turn logging on", sub: "On the gateway; this records every connection, for everyone",
                                CopyCommand { cmd: "parallax log level connections" } }
                        }
                        ReadOnlyNote {}
                    },
                    Section::Backups => rsx! {
                        Group { label: "",
                            Row { title: "Schedule", sub: "", span { class: "text-xs text-px-ink", "{snap.overview.backup_summary}" } }
                            // the GUI only reads the configuration: this is where the schedule is edited
                            Row { title: "Change the schedule", sub: "On the gateway, under [server.backup]",
                                CopyCommand { cmd: "parallax config edit" } }
                        }
                    },
                    Section::Headscale => rsx! {
                        Group { label: "",
                            Row { title: "Server", sub: "", span { class: "px-value", "{snap.overview.headscale_url}" } }
                            Row { title: "Status", sub: "",
                                span { class: "text-xs text-px-ink", if snap.overview.headscale_connected { "Connected" } else { "Not connected" } } }
                            Row { title: "Nodes seen", sub: "",
                                span { class: "text-xs text-px-ink", {crate::ui::components::plural(snap.headscale_nodes.len(), "node", "nodes")} } }
                        }
                        ReadOnlyNote {}
                    },
                    Section::Listeners => rsx! {
                        Group { label: "Listening on",
                            for l in snap.overview.listeners.iter() {
                                Row { title: "{l.name}", sub: "{l.address}",
                                    span { class: "px-tag", "{l.badge}" } }
                            }
                        }
                        ReadOnlyNote {}
                    },
                    Section::About => rsx! {
                        Group { label: "",
                            Row { title: "Gateway GUI", sub: "", span { class: "px-value", "{listen_label}" } }
                            Row { title: "Config revision", sub: "", span { class: "px-value", "{snap.overview.revision}" } }
                            Row { title: "Firewall", sub: "", span { class: "px-value", "{snap.overview.firewall_backend}" } }
                            Row { title: "Version", sub: "", span { class: "px-value", "{env!(\"CARGO_PKG_VERSION\")}" } }
                        }
                    },
                }
            }
            }
        }
    }
}

#[component]
fn Group(label: String, children: Element) -> Element {
    rsx! {
        if !label.is_empty() {
            div { class: "px-label mb-2 ml-0.5", "{label}" }
        }
        div { class: "px-panel px-4 mb-6 divide-y divide-px-border", {children} }
    }
}

#[component]
fn Row(title: String, sub: String, children: Element) -> Element {
    rsx! {
        div { class: "flex items-center justify-between gap-4 py-3.5",
            div { class: "min-w-0",
                div { class: "text-[13px] font-medium text-px-ink truncate", "{title}" }
                if !sub.is_empty() {
                    div { class: "text-xs text-px-ink-2 mt-0.5", "{sub}" }
                }
            }
            div { class: "min-w-0 max-w-[60%] text-right", {children} }
        }
    }
}

#[component]
fn ReadOnlyNote() -> Element {
    rsx! {
        p { class: "text-xs text-px-muted -mt-3",
            "Set in the gateway's config; shown here read-only."
        }
    }
}

/// The password row; "Change password" opens the form in place. The server checks the current
/// password, so an open session alone can't take the account.
#[component]
fn ChangePassword() -> Element {
    let mut open = use_signal(|| false);
    let mut current = use_signal(String::new);
    let mut new_pw = use_signal(String::new);
    let mut confirm = use_signal(String::new);
    let mut sign_out_others = use_signal(|| true);
    #[allow(unused_mut)]
    let mut busy = use_signal(|| false);
    let mut err = use_signal(|| Option::<String>::None);
    let mut done = use_signal(|| false);

    let submit = move |ev: FormEvent| {
        ev.prevent_default();
        let (cur, pw, cf) = (
            current.read().clone(),
            new_pw.read().clone(),
            confirm.read().clone(),
        );
        if cur.is_empty() {
            err.set(Some("Enter your current password.".into()));
            return;
        }
        if pw.chars().count() < 8 {
            err.set(Some("The new password needs at least 8 characters.".into()));
            return;
        }
        if pw != cf {
            err.set(Some("The new passwords don't match.".into()));
            return;
        }
        #[cfg(feature = "web")]
        {
            let others = *sign_out_others.read();
            spawn(async move {
                busy.set(true);
                err.set(None);
                let body = crate::types::ChangePasswordRequest {
                    current_password: cur,
                    new_password: pw,
                    sign_out_others: others,
                };
                match crate::client::post_json::<_, crate::types::AuthStatus>(
                    "/api/auth/password",
                    &body,
                )
                .await
                {
                    Ok(_) => {
                        current.set(String::new());
                        new_pw.set(String::new());
                        confirm.set(String::new());
                        open.set(false);
                        done.set(true);
                    }
                    Err(e) => err.set(Some(e.message)),
                }
                busy.set(false);
            });
        }
        #[cfg(not(feature = "web"))]
        {
            let _ = (&busy, &done, &sign_out_others);
        }
    };

    rsx! {
        Row {
            title: "Password",
            sub: if *done.read() { "Changed just now".to_string() } else { "Used to sign in to this gateway".to_string() },
            if !*open.read() {
                button {
                    r#type: "button",
                    class: "px-settings-btn",
                    onclick: move |_| {
                        done.set(false);
                        err.set(None);
                        open.set(true);
                    },
                    "Change password"
                }
            }
        }
        if *open.read() {
            form { class: "py-4 space-y-3", onsubmit: submit,
                FloatField { id: "px-pw-current", label: "Current password", autocomplete: "current-password", mono: false,
                    value: current.read().clone(), on_input: move |v| current.set(v) }
                FloatField { id: "px-pw-new", label: "New password (at least 8 characters)", autocomplete: "new-password", mono: false,
                    value: new_pw.read().clone(), on_input: move |v| new_pw.set(v) }
                FloatField { id: "px-pw-confirm", label: "Confirm new password", autocomplete: "new-password", mono: false,
                    value: confirm.read().clone(), on_input: move |v| confirm.set(v) }
                ToggleSwitch {
                    checked: *sign_out_others.read(),
                    label: "Sign out other browsers",
                    hint: Some("Anywhere else signed in will need the new password".to_string()),
                    onchange: move |v| sign_out_others.set(v),
                }
                if let Some(e) = err.read().as_ref() {
                    InlineAlert { kind: AlertKind::Error, message: e.clone() }
                }
                div { class: "flex justify-end gap-2 pt-1",
                    button {
                        r#type: "button",
                        class: "px-settings-btn",
                        onclick: move |_| {
                            open.set(false);
                            err.set(None);
                        },
                        "Cancel"
                    }
                    button {
                        r#type: "submit",
                        disabled: *busy.read(),
                        class: "px-btn px-btn-sm font-semibold cursor-pointer disabled:opacity-50",
                        if *busy.read() { "Changing…" } else { "Change password" }
                    }
                }
            }
        }
    }
}

/// Every browser signed in as the admin. Others can be signed out one by one or all at once;
/// this browser signs out from the sidebar or the Admin & security page.
#[component]
fn SessionsList() -> Element {
    #[allow(unused_mut)]
    let mut rows = use_signal(|| Option::<Vec<SessionRow>>::None);
    #[allow(unused_mut)]
    let mut err = use_signal(|| Option::<String>::None);
    #[allow(unused_mut)]
    let mut reload = use_signal(|| 0u32);
    #[cfg(not(feature = "web"))]
    let _ = reload;

    #[cfg(feature = "web")]
    use_effect(move || {
        let _ = reload.read();
        spawn(async move {
            match crate::client::get_json::<crate::types::SessionsResponse>("/api/auth/sessions")
                .await
            {
                Ok(r) => {
                    rows.set(Some(r.sessions));
                    err.set(None);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    });

    let revoke = move |id: String| {
        #[cfg(feature = "web")]
        spawn(async move {
            let body = crate::types::RevokeSessionRequest { id };
            match crate::client::post_json::<_, crate::types::SessionsResponse>(
                "/api/auth/sessions/revoke",
                &body,
            )
            .await
            {
                Ok(r) => rows.set(Some(r.sessions)),
                Err(e) => {
                    err.set(Some(e.message));
                    reload += 1;
                }
            }
        });
        #[cfg(not(feature = "web"))]
        let _ = id;
    };
    let revoke_others = move |_| {
        #[cfg(feature = "web")]
        spawn(async move {
            match crate::client::post_no_body_json::<crate::types::SessionsResponse>(
                "/api/auth/sessions/revoke-others",
            )
            .await
            {
                Ok(r) => rows.set(Some(r.sessions)),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };

    let list = rows.read().clone();
    let others = list
        .as_ref()
        .map_or(0, |l| l.iter().filter(|s| !s.current).count());
    rsx! {
        if let Some(e) = err.read().as_ref() {
            div { class: "mb-3",
                InlineAlert { kind: AlertKind::Error, message: e.clone() }
            }
        }
        match list {
            None => rsx! { Loading { text: "Loading sessions…" } },
            Some(list) => rsx! {
                Group { label: "Signed in",
                    for s in list {
                        Row {
                            key: "{s.id}",
                            title: "{s.device}",
                            sub: "Signed in {s.signed_in}",
                            if s.current {
                                span { class: "px-tag", "This browser" }
                            } else {
                                button {
                                    r#type: "button",
                                    class: "px-settings-btn",
                                    onclick: {
                                        let id = s.id.clone();
                                        move |_| revoke(id.clone())
                                    },
                                    "Sign out"
                                }
                            }
                        }
                    }
                }
                if others > 0 {
                    div { class: "flex justify-end -mt-2",
                        button {
                            r#type: "button",
                            class: "px-settings-btn text-px-crimson",
                            onclick: revoke_others,
                            "Sign out all other browsers"
                        }
                    }
                } else {
                    p { class: "text-xs text-px-muted -mt-3", "No other browsers are signed in." }
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidebar_auto_expand_defaults_to_xl_and_round_trips() {
        let cfg = SidebarAutoExpandConfig::default();
        assert!(cfg.enabled);
        assert_eq!(cfg.breakpoint, SidebarBreakpoint::Xl);
        assert_eq!(cfg.breakpoint.min_width_px(), 1920);

        for bp in SidebarBreakpoint::ALL {
            let sample = SidebarAutoExpandConfig {
                enabled: bp != SidebarBreakpoint::Md,
                breakpoint: bp,
            };
            let json = serde_json::to_string(&sample).expect("serialize");
            let parsed: SidebarAutoExpandConfig = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(parsed, sample);
        }
    }
}
