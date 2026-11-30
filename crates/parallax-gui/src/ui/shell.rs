//! Main application shell: URL routing (`pushState`/`popstate`), persisted
//! theme, live SSE daemon sync (`/api/events`), toast stack, and view switching.

use dioxus::prelude::*;

use crate::types::{AuthStatus, DashboardSnapshot, LogsResponse};

use super::auth::AuthScreen;
use super::components::{AlertKind, RailButton, ToastItem, ToastStack};
use super::grants::GrantsPanel;
use super::icons::{
    ApertureLogo, IconActivity, IconDevices, IconGlobe, IconGrid, IconLogout, IconShield,
    IconTheme, IconTopology,
};
use super::inspector::InspectorDrawer;
use super::logs::LogsPanel;
use super::networks::NetworksServicesPanel;
use super::overview::OverviewPanel;
use super::peers::{PeerFilter, PeersPanel};
use super::topology::TopologyPanel;
use super::NavView;

#[cfg(feature = "web")]
type EventClosure = wasm_bindgen::closure::Closure<dyn FnMut(web_sys::Event)>;

#[cfg(feature = "web")]
struct PopStateGuard {
    window: web_sys::Window,
    closure: EventClosure,
}

#[cfg(feature = "web")]
impl Drop for PopStateGuard {
    fn drop(&mut self) {
        use wasm_bindgen::JsCast;
        let _ = self
            .window
            .remove_event_listener_with_callback("popstate", self.closure.as_ref().unchecked_ref());
    }
}

#[cfg(feature = "web")]
struct SseGuard {
    source: web_sys::EventSource,
    listeners: Vec<(&'static str, EventClosure)>,
}

#[cfg(feature = "web")]
impl Drop for SseGuard {
    fn drop(&mut self) {
        use wasm_bindgen::JsCast;
        for (kind, closure) in &self.listeners {
            let _ = self
                .source
                .remove_event_listener_with_callback(kind, closure.as_ref().unchecked_ref());
        }
        self.source.close();
    }
}

#[component]
pub fn AppShell(
    initial_auth: Option<AuthStatus>,
    initial_snapshot: Option<DashboardSnapshot>,
    initial_view: NavView,
) -> Element {
    #[allow(unused_mut)]
    let mut auth = use_signal(move || initial_auth);
    #[allow(unused_mut)]
    let mut snapshot = use_signal(move || initial_snapshot);
    #[allow(unused_mut)]
    let mut logs = use_signal(|| Option::<LogsResponse>::None);
    #[allow(unused_mut)]
    let mut active_view = use_signal(move || initial_view);
    let mut selected_node = use_signal(|| Option::<String>::None);
    let mut selected_peer = use_signal(|| Option::<String>::None);
    let mut peer_filter = use_signal(|| PeerFilter::All);
    let log_peer_filter = use_signal(String::new);
    #[allow(unused_mut)]
    let log_req_seq = use_signal(|| 0u64);
    #[allow(unused_mut)]
    let mut light_mode = use_signal(|| {
        #[cfg(feature = "web")]
        {
            crate::client::load_theme_light()
        }
        #[cfg(not(feature = "web"))]
        {
            false
        }
    });
    let mut error_banner = use_signal(|| Option::<String>::None);
    #[allow(unused_mut)]
    let mut loading = use_signal(|| false);
    #[allow(unused_mut)]
    let mut apply_busy = use_signal(|| false);
    #[allow(unused_mut)]
    let mut live_connected = use_signal(|| false);
    #[allow(unused_mut)]
    let mut toasts = use_signal(Vec::<ToastItem>::new);
    #[allow(unused_mut)]
    let mut toast_seq = use_signal(|| 0u64);

    #[cfg(feature = "web")]
    let mut popstate_guard = use_signal(|| Option::<PopStateGuard>::None);
    #[cfg(feature = "web")]
    let mut sse_guard = use_signal(|| Option::<SseGuard>::None);
    #[cfg(feature = "web")]
    let mut last_sse_seq = use_signal(|| 0u64);
    #[cfg(feature = "web")]
    let mut snap_req_seq = use_signal(|| 0u64);
    #[cfg(feature = "web")]
    let sse_reconnect_gen = use_signal(|| 0u64);
    #[cfg(feature = "web")]
    let mut sse_reconnect_pending = use_signal(|| false);

    #[allow(unused_variables)]
    let push_toast = move |kind: AlertKind, message: String| {
        let mut toast_seq = toast_seq;
        let mut toasts = toasts;
        let next = (*toast_seq.read()).wrapping_add(1);
        toast_seq.set(next);
        toasts.write().push(ToastItem {
            id: next,
            kind,
            message,
        });
        let len = toasts.read().len();
        if len > 4 {
            toasts.write().remove(0);
        }
    };

    let fetch_logs = move |peer_name: Option<String>| {
        let mut log_peer_filter = log_peer_filter;
        let mut logs = logs;
        let mut log_req_seq = log_req_seq;
        let target = peer_name.unwrap_or_default();
        let next_seq = (*log_req_seq.read()).wrapping_add(1);
        log_req_seq.set(next_seq);
        log_peer_filter.set(target.clone());
        logs.set(None);
        #[cfg(feature = "web")]
        {
            let mut error_banner = error_banner;
            spawn(async move {
                let url = if target.is_empty() {
                    "/api/logs?limit=100".to_string()
                } else {
                    format!(
                        "/api/logs?limit=100&peer={}",
                        super::logs::url_encode(&target)
                    )
                };
                match crate::client::get_json::<LogsResponse>(&url).await {
                    Ok(res) => {
                        if *log_req_seq.read() == next_seq {
                            logs.set(Some(res));
                        }
                    }
                    Err(e) => {
                        if *log_req_seq.read() == next_seq {
                            error_banner.set(Some(e.message));
                        }
                    }
                }
            });
        }
    };

    let navigate = move |target: NavView| {
        let mut active_view = active_view;
        active_view.set(target);
        #[cfg(feature = "web")]
        {
            crate::client::push_path(target.path());
            crate::client::set_document_title(&format!("{} · Parallax", target.title()));
        }
        if target == NavView::Logs {
            fetch_logs(None);
        }
    };

    // Browser mount: sync initial URL path, install popstate listener, and load auth + snapshot.
    #[cfg(feature = "web")]
    use_effect(move || {
        use wasm_bindgen::closure::Closure;
        use wasm_bindgen::JsCast;

        let path_view = NavView::from_path(&crate::client::current_pathname());
        active_view.set(path_view);
        crate::client::set_document_title(&format!("{} · Parallax", path_view.title()));

        if popstate_guard.peek().is_none() {
            if let Some(window) = web_sys::window() {
                let runtime = dioxus::core::Runtime::current();
                let scope = runtime.current_scope_id();
                let mut active_view_cb = active_view;
                let closure =
                    Closure::<dyn FnMut(web_sys::Event)>::new(move |_ev: web_sys::Event| {
                        runtime.in_scope(scope, || {
                            let view = NavView::from_path(&crate::client::current_pathname());
                            active_view_cb.set(view);
                            crate::client::set_document_title(&format!(
                                "{} · Parallax",
                                view.title()
                            ));
                            if view == NavView::Logs {
                                fetch_logs(None);
                            }
                        });
                    });
                let _ = window
                    .add_event_listener_with_callback("popstate", closure.as_ref().unchecked_ref());
                popstate_guard.set(Some(PopStateGuard { window, closure }));
            }
        }

        spawn(async move {
            loading.set(true);
            match crate::client::get_json::<AuthStatus>("/api/auth/status").await {
                Ok(status) => {
                    let authed = status.authenticated;
                    auth.set(Some(status));
                    if authed {
                        let req_id = (*snap_req_seq.peek()).wrapping_add(1);
                        snap_req_seq.set(req_id);
                        match crate::client::get_json::<DashboardSnapshot>("/api/snapshot").await {
                            Ok(snap) => {
                                if *snap_req_seq.peek() == req_id {
                                    if selected_peer.peek().is_none() {
                                        if let Some(first) = snap.peers.first() {
                                            selected_peer.set(Some(first.name.clone()));
                                            selected_node.set(Some(format!("peer:{}", first.name)));
                                        }
                                    }
                                    snapshot.set(Some(snap));
                                }
                            }
                            Err(e) => error_banner.set(Some(e.message)),
                        }
                        if path_view == NavView::Logs {
                            fetch_logs(None);
                        }
                    }
                }
                Err(e) => error_banner.set(Some(e.message)),
            }
            loading.set(false);
        });
    });

    // Manage live SSE subscription whenever authentication state or reconnect tick changes.
    #[cfg(feature = "web")]
    use_effect(move || {
        use wasm_bindgen::closure::Closure;
        use wasm_bindgen::JsCast;

        let authed = auth.read().as_ref().is_some_and(|st| st.authenticated);
        let _reconnect_tick = *sse_reconnect_gen.read();
        if !authed {
            sse_guard.set(None);
            live_connected.set(false);
            last_sse_seq.set(0);
            sse_reconnect_pending.set(false);
            return;
        }
        if sse_guard.peek().is_some() {
            return;
        }

        let Ok(source) = web_sys::EventSource::new("/api/events") else {
            return;
        };

        let runtime = dioxus::core::Runtime::current();
        let scope = runtime.current_scope_id();

        let mut live_open = live_connected;
        let rt_open = runtime.clone();
        let on_open = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
            rt_open.in_scope(scope, || {
                live_open.set(true);
            });
        });
        let _ = source.add_event_listener_with_callback("open", on_open.as_ref().unchecked_ref());

        let mut live_err = live_connected;
        let mut seq_err = last_sse_seq;
        let mut sse_err = sse_guard;
        let mut auth_err = auth;
        let mut snap_err = snapshot;
        let mut pending_err = sse_reconnect_pending;
        let mut gen_err = sse_reconnect_gen;
        let source_err = source.clone();
        let rt_err = runtime.clone();
        let on_err = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
            rt_err.in_scope(scope, || {
                live_err.set(false);
                // Reset last_sse_seq so a reconnect (including after daemon restart)
                // always fetches a fresh snapshot on the next state frame.
                seq_err.set(0);
                // Non-200 responses (e.g. 401 session expiry or 503 slot limit) leave
                // EventSource permanently CLOSED; re-check auth and schedule reconnect.
                if source_err.ready_state() == web_sys::EventSource::CLOSED {
                    sse_err.set(None);
                    if !*pending_err.peek() {
                        pending_err.set(true);
                        spawn(async move {
                            match crate::client::get_json::<AuthStatus>("/api/auth/status").await {
                                Ok(st) if !st.authenticated => {
                                    snap_err.set(None);
                                    auth_err.set(Some(st));
                                    pending_err.set(false);
                                    return;
                                }
                                _ => {}
                            }
                            crate::client::sleep_ms(5_000).await;
                            pending_err.set(false);
                            if auth_err.peek().as_ref().is_some_and(|st| st.authenticated)
                                && sse_err.peek().is_none()
                            {
                                let next = (*gen_err.peek()).wrapping_add(1);
                                gen_err.set(next);
                            }
                        });
                    }
                }
            });
        });
        let _ = source.add_event_listener_with_callback("error", on_err.as_ref().unchecked_ref());

        let mut snap_sig = snapshot;
        let mut snap_seq_sig = snap_req_seq;
        let mut auth_sig = auth;
        let mut sse_sig = sse_guard;
        let mut seq_sig = last_sse_seq;
        let mut live_state = live_connected;
        let view_sig = active_view;
        let peer_sig = log_peer_filter;
        let mut logs_sig = logs;
        let mut log_seq_sig = log_req_seq;
        let rt_state = runtime.clone();
        let on_state = Closure::<dyn FnMut(web_sys::Event)>::new(move |ev: web_sys::Event| {
            rt_state.in_scope(scope, || {
                live_state.set(true);
                let Ok(me) = ev.dyn_into::<web_sys::MessageEvent>() else {
                    return;
                };
                let Some(data) = me.data().as_string() else {
                    return;
                };
                let Ok(parsed) = serde_json::from_str::<crate::types::StateEventDto>(&data) else {
                    return;
                };
                let prev_seq = *seq_sig.peek();
                let needs_refresh = parsed.seq != prev_seq
                    || snap_sig.peek().as_ref().is_none_or(|s| {
                        s.overview.revision != parsed.revision
                            || s.overview.apply_error != parsed.apply_error
                    });
                if !needs_refresh {
                    return;
                }
                seq_sig.set(parsed.seq);
                let req_id = (*snap_seq_sig.peek()).wrapping_add(1);
                snap_seq_sig.set(req_id);
                spawn(async move {
                    match crate::client::get_json::<DashboardSnapshot>("/api/snapshot").await {
                        Ok(fresh) => {
                            if *snap_seq_sig.peek() != req_id {
                                return;
                            }
                            snap_sig.set(Some(fresh));
                            if *view_sig.peek() == NavView::Logs {
                                let next_seq = (*log_seq_sig.peek()).wrapping_add(1);
                                log_seq_sig.set(next_seq);
                                let peer = peer_sig.peek().clone();
                                let url = if peer.is_empty() {
                                    "/api/logs?limit=100".to_string()
                                } else {
                                    format!(
                                        "/api/logs?limit=100&peer={}",
                                        super::logs::url_encode(&peer)
                                    )
                                };
                                if let Ok(res) = crate::client::get_json::<LogsResponse>(&url).await
                                {
                                    if *log_seq_sig.peek() == next_seq {
                                        logs_sig.set(Some(res));
                                    }
                                }
                            }
                        }
                        Err(e) if e.status == 401 => {
                            sse_sig.set(None);
                            live_state.set(false);
                            snap_sig.set(None);
                            if let Ok(st) =
                                crate::client::get_json::<AuthStatus>("/api/auth/status").await
                            {
                                auth_sig.set(Some(st));
                            } else {
                                let fallback = auth_sig.peek().clone();
                                if let Some(mut cur) = fallback {
                                    cur.authenticated = false;
                                    cur.username = None;
                                    auth_sig.set(Some(cur));
                                }
                            }
                        }
                        Err(_) => {}
                    }
                });
            });
        });
        let _ = source.add_event_listener_with_callback("state", on_state.as_ref().unchecked_ref());

        let mut auth_exp = auth;
        let mut snap_exp = snapshot;
        let mut sse_exp = sse_guard;
        let mut live_exp = live_connected;
        let rt_exp = runtime;
        let on_expired = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
            rt_exp.in_scope(scope, || {
                sse_exp.set(None);
                live_exp.set(false);
                snap_exp.set(None);
                spawn(async move {
                    if let Ok(st) = crate::client::get_json::<AuthStatus>("/api/auth/status").await
                    {
                        auth_exp.set(Some(st));
                    } else {
                        let fallback = auth_exp.peek().clone();
                        if let Some(mut cur) = fallback {
                            cur.authenticated = false;
                            cur.username = None;
                            auth_exp.set(Some(cur));
                        }
                    }
                });
            });
        });
        let _ = source
            .add_event_listener_with_callback("auth_expired", on_expired.as_ref().unchecked_ref());

        sse_guard.set(Some(SseGuard {
            source,
            listeners: vec![
                ("open", on_open),
                ("error", on_err),
                ("state", on_state),
                ("auth_expired", on_expired),
            ],
        }));
    });

    let current_auth = auth.read().clone();
    match current_auth {
        None => rsx! {
            div { class: "min-h-screen bg-px-canvas text-px-ink flex items-center justify-center p-6",
                div { class: "flex items-center gap-3 text-sm text-px-ink-2",
                    ApertureLogo { size: 28 }
                    span { "Loading Parallax..." }
                }
            }
        },
        Some(status) if !status.authenticated => rsx! {
            AuthScreen {
                status: status.clone(),
                on_authenticated: move |_new_status: AuthStatus| {
                    #[cfg(feature = "web")]
                    {
                        auth.set(Some(_new_status));
                        let req_id = (*snap_req_seq.peek()).wrapping_add(1);
                        snap_req_seq.set(req_id);
                        spawn(async move {
                            match crate::client::get_json::<DashboardSnapshot>("/api/snapshot").await
                            {
                                Ok(snap) => {
                                    if *snap_req_seq.peek() == req_id {
                                        if let Some(first) = snap.peers.first() {
                                            selected_peer.set(Some(first.name.clone()));
                                            selected_node
                                                .set(Some(format!("peer:{}", first.name)));
                                        }
                                        snapshot.set(Some(snap));
                                    }
                                }
                                Err(e) => error_banner.set(Some(e.message)),
                            }
                        });
                    }
                }
            }
        },
        Some(status) => {
            let snap_opt = snapshot.read().clone();
            let view = *active_view.read();
            let is_light = *light_mode.read();
            let show_drawer = matches!(view, NavView::Topology | NavView::Peers);
            let rev_text = snap_opt
                .as_ref()
                .map(|s| {
                    format!(
                        "rev {} · {}",
                        s.overview.revision, s.overview.firewall_backend
                    )
                })
                .unwrap_or_else(|| "connecting…".into());
            let has_apply_err = snap_opt
                .as_ref()
                .and_then(|s| s.overview.apply_error.as_ref())
                .is_some();

            let open_peer_logs = move |peer_name: Option<String>| {
                let mut active_view = active_view;
                active_view.set(NavView::Logs);
                #[cfg(feature = "web")]
                {
                    crate::client::push_path(NavView::Logs.path());
                    crate::client::set_document_title("Activity Logs · Parallax");
                }
                fetch_logs(peer_name);
            };

            let refresh_all = move |_| {
                #[cfg(feature = "web")]
                spawn(async move {
                    loading.set(true);
                    error_banner.set(None);
                    let req_id = (*snap_req_seq.peek()).wrapping_add(1);
                    snap_req_seq.set(req_id);
                    match crate::client::get_json::<DashboardSnapshot>("/api/snapshot").await {
                        Ok(snap) => {
                            if *snap_req_seq.peek() == req_id {
                                snapshot.set(Some(snap));
                            }
                        }
                        Err(e) => error_banner.set(Some(e.message)),
                    }
                    if *active_view.peek() == NavView::Logs {
                        let peer = log_peer_filter.peek().clone();
                        let filter = (!peer.is_empty()).then_some(peer);
                        fetch_logs(filter);
                    }
                    loading.set(false);
                });
            };

            let retry_apply = move |_| {
                #[cfg(feature = "web")]
                spawn(async move {
                    apply_busy.set(true);
                    match crate::client::post_no_body_json::<crate::types::SaveApplyResponse>(
                        "/api/apply",
                    )
                    .await
                    {
                        Ok(res) => {
                            if let Some(err) = res.apply_error {
                                push_toast(AlertKind::Error, format!("Apply failed: {err}"));
                            } else {
                                push_toast(
                                    AlertKind::Success,
                                    format!("Gateway applied (revision {}).", res.revision),
                                );
                            }
                            let req_id = (*snap_req_seq.peek()).wrapping_add(1);
                            snap_req_seq.set(req_id);
                            if let Ok(snap) =
                                crate::client::get_json::<DashboardSnapshot>("/api/snapshot").await
                            {
                                if *snap_req_seq.peek() == req_id {
                                    snapshot.set(Some(snap));
                                }
                            }
                        }
                        Err(e) => push_toast(AlertKind::Error, e.message),
                    }
                    apply_busy.set(false);
                });
                #[cfg(not(feature = "web"))]
                {
                    let _ = (&apply_busy, &push_toast);
                }
            };

            let do_logout = move |_| {
                #[cfg(feature = "web")]
                spawn(async move {
                    sse_guard.set(None);
                    live_connected.set(false);
                    sse_reconnect_pending.set(false);
                    let _ = crate::client::post_empty("/api/auth/logout").await;
                    snapshot.set(None);
                    logs.set(None);
                    if let Ok(st) = crate::client::get_json::<AuthStatus>("/api/auth/status").await
                    {
                        auth.set(Some(st));
                    } else {
                        let fallback = auth.peek().clone();
                        if let Some(mut cur) = fallback {
                            cur.authenticated = false;
                            cur.username = None;
                            auth.set(Some(cur));
                        }
                    }
                });
            };

            let toggle_theme = move |_| {
                let next = !*light_mode.read();
                light_mode.set(next);
                #[cfg(feature = "web")]
                crate::client::apply_theme_class(next);
            };

            let theme_label = if is_light {
                "Switch to Dark Slate"
            } else {
                "Switch to Light Pearl"
            };
            let dot_cls = if has_apply_err {
                "w-1.5 h-1.5 rounded-full bg-px-crimson"
            } else if *live_connected.read() {
                "w-1.5 h-1.5 rounded-full bg-px-wg"
            } else {
                "w-1.5 h-1.5 rounded-full bg-px-amber"
            };
            let refresh_label = if *loading.read() {
                "Refreshing…"
            } else {
                "Refresh"
            };
            let page_title = view.title();
            let listen_label = status.listen_label.clone();

            rsx! {
                div { class: "min-h-screen bg-px-canvas text-px-ink flex",
                    // UniFi-inspired slim icon rail
                    nav { class: "w-13 shrink-0 bg-px-rail border-r border-px-border flex flex-col items-center justify-between py-3 select-none",
                        div { class: "flex flex-col items-center gap-1.5 w-full",
                            div { class: "mb-3", title: "Parallax Gateway",
                                ApertureLogo { size: 30 }
                            }
                            RailButton {
                                label: "Overview",
                                active: view == NavView::Overview,
                                onclick: move |_| navigate(NavView::Overview),
                                IconGrid {}
                            }
                            RailButton {
                                label: "Topology",
                                active: view == NavView::Topology,
                                onclick: move |_| navigate(NavView::Topology),
                                IconTopology {}
                            }
                            RailButton {
                                label: "Peers & Users",
                                active: view == NavView::Peers,
                                onclick: move |_| navigate(NavView::Peers),
                                IconDevices {}
                            }
                            RailButton {
                                label: "Grants",
                                active: view == NavView::Grants,
                                onclick: move |_| navigate(NavView::Grants),
                                IconShield {}
                            }
                            RailButton {
                                label: "Networks & Services",
                                active: view == NavView::Networks,
                                onclick: move |_| navigate(NavView::Networks),
                                IconGlobe {}
                            }
                            RailButton {
                                label: "Activity Logs",
                                active: view == NavView::Logs,
                                onclick: move |_| navigate(NavView::Logs),
                                IconActivity {}
                            }
                        }

                        div { class: "flex flex-col items-center gap-1.5 w-full",
                            RailButton {
                                label: theme_label,
                                active: false,
                                onclick: toggle_theme,
                                IconTheme {}
                            }
                            RailButton {
                                label: "Sign out",
                                active: false,
                                onclick: do_logout,
                                IconLogout {}
                            }
                        }
                    }

                    // Main workspace column
                    div { class: "flex-1 min-w-0 flex flex-col",
                        // Top bar
                        header { class: "h-12 px-5 bg-px-surface border-b border-px-border flex items-center justify-between gap-3 shrink-0",
                            div { class: "flex items-center gap-2 min-w-0",
                                span { class: "font-semibold text-sm tracking-tight text-px-ink", "Parallax" }
                                span { class: "text-px-muted", "/" }
                                span { class: "text-sm font-medium text-px-ink-2 truncate", "{page_title}" }
                            }
                            div { class: "flex items-center gap-2",
                                span {
                                    class: "inline-flex items-center gap-1.5 text-[11px] tabular-mono px-2.5 py-1 rounded-full bg-px-elevated border border-px-border text-px-ink-2",
                                    title: if *live_connected.read() { "Live updates connected" } else { "Connecting live updates" },
                                    span { class: "{dot_cls}" }
                                    "{rev_text}"
                                }
                                span { class: "hidden md:inline-flex text-[11px] tabular-mono px-2.5 py-1 rounded-full bg-px-elevated border border-px-border text-px-muted",
                                    "{listen_label}"
                                }
                                button {
                                    r#type: "button",
                                    class: "text-xs font-medium px-2.5 py-1 rounded-md bg-px-elevated border border-px-border text-px-ink hover:bg-px-hover transition cursor-pointer",
                                    onclick: refresh_all,
                                    "{refresh_label}"
                                }
                            }
                        }

                        if let Some(err) = error_banner.read().as_ref() {
                            div { class: "mx-5 mt-3 px-3.5 py-2 rounded-lg bg-px-crimson-soft border border-px-crimson-ring text-xs text-px-ink flex items-center justify-between",
                                span { "{err}" }
                                button {
                                    r#type: "button",
                                    class: "text-px-ink-2 hover:text-px-ink cursor-pointer ml-4",
                                    onclick: move |_| error_banner.set(None),
                                    "Dismiss"
                                }
                            }
                        }

                        // Body + optional UniFi right-hand slide-over inspector
                        div { class: "flex-1 min-h-0 flex",
                            main { class: "flex-1 min-w-0 p-5 overflow-y-auto",
                                {
                                    match snap_opt.as_ref() {
                                        None => rsx! {
                                            div { class: "text-sm text-px-ink-2 py-8",
                                                "Waiting for gateway snapshot…"
                                            }
                                        },
                                        Some(snap) => match view {
                                            NavView::Overview => rsx! {
                                                OverviewPanel {
                                                    snap: snap.clone(),
                                                    apply_busy: *apply_busy.read(),
                                                    on_retry_apply: retry_apply,
                                                    on_open_logs: move |_| open_peer_logs(None),
                                                }
                                            },
                                            NavView::Topology => rsx! {
                                                TopologyPanel {
                                                    topology: snap.topology.clone(),
                                                    selected_node: selected_node.read().clone(),
                                                    on_select: move |id: Option<String>| {
                                                        if let Some(ref node_id) = id {
                                                            if let Some(name) = node_id.strip_prefix("peer:") {
                                                                selected_peer.set(Some(name.to_string()));
                                                            }
                                                        }
                                                        selected_node.set(id);
                                                    },
                                                }
                                            },
                                            NavView::Peers => rsx! {
                                                PeersPanel {
                                                    snap: snap.clone(),
                                                    filter: *peer_filter.read(),
                                                    selected_peer: selected_peer.read().clone(),
                                                    on_filter: move |f| peer_filter.set(f),
                                                    on_select_peer: move |name: String| {
                                                        selected_peer.set(Some(name.clone()));
                                                        selected_node.set(Some(format!("peer:{name}")));
                                                    },
                                                }
                                            },
                                            NavView::Grants => rsx! {
                                                GrantsPanel { grants: snap.grants.clone() }
                                            },
                                            NavView::Networks => rsx! {
                                                NetworksServicesPanel { snap: snap.clone() }
                                            },
                                            NavView::Logs => rsx! {
                                                LogsPanel {
                                                    logs: logs.read().clone(),
                                                    peer_filter: log_peer_filter.read().clone(),
                                                    on_clear_filter: move |_| open_peer_logs(None),
                                                }
                                            },
                                        },
                                    }
                                }
                            }

                            if show_drawer {
                                if let Some(snap) = snap_opt.as_ref() {
                                    InspectorDrawer {
                                        snap: snap.clone(),
                                        selected_node: selected_node.read().clone(),
                                        selected_peer: selected_peer.read().clone(),
                                        on_jump_logs: move |peer: String| open_peer_logs(Some(peer)),
                                    }
                                }
                            }
                        }
                    }

                    ToastStack {
                        toasts: toasts.read().clone(),
                        on_dismiss: move |id: u64| {
                            toasts.write().retain(|t| t.id != id);
                        },
                    }
                }
            }
        }
    }
}
