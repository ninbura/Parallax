//! Main application shell: URL routing (`pushState`/`popstate`), expandable
//! desktop icon rail (with Settings replacing the theme button), recursive
//! Zed/VS Code-style tabbed split-pane workspace (middle-click new tab,
//! hotkey+click split, drag-and-drop split zones, draggable dividers),
//! mobile top bar with hamburger drawer (mirroring the desktop simple layout),
//! notification bell (info / warning / error), on-demand inspector, live SSE
//! sync, and toast stack.

use std::collections::HashMap;

use dioxus::html::input_data::keyboard_types::{Key, Modifiers};
use dioxus::html::input_data::MouseButton;
use dioxus::prelude::*;

use crate::types::{AuthStatus, DashboardSnapshot, LogsResponse};

use super::auth::AuthScreen;
use super::components::{
    ActionButton, AlertKind, ButtonVariant, RailButton, ToastItem, ToastStack,
};
use super::grants::GrantsPanel;
use super::icons::{
    BeadOutline, BeadSolo, IconBell, IconBookmark, IconClose, IconMaximize, IconMenu, IconMinimize,
    IconPlus, IconSidebarToggle, IconSplitHorizontal, IconSplitVertical, Kubai, ParallaxMark,
    ParallaxWordmark,
};
use super::inspector::InspectorDrawer;
use super::logs::LogsPanel;
use super::networks::NetworksServicesPanel;
use super::overview::OverviewPanel;
use super::peers::{PeerFilter, PeersPanel};
use super::settings::{SettingsPanel, SidebarAutoExpandConfig};
use super::topology::TopologyPanel;
use super::workspace::{
    DragPayload, DropZone, PaneGroup, PaneId, SavedLayout, SplitAxis, SplitId, SplitNode, TabId,
    TabInstance, WorkspaceState,
};
use super::{NavSection, NavView};

#[cfg(feature = "web")]
type EventClosure = wasm_bindgen::closure::Closure<dyn FnMut(web_sys::Event)>;

#[cfg(feature = "web")]
struct WindowEventGuard {
    window: web_sys::Window,
    event: &'static str,
    closure: EventClosure,
}

#[cfg(feature = "web")]
impl Drop for WindowEventGuard {
    fn drop(&mut self) {
        use wasm_bindgen::JsCast;
        let _ = self
            .window
            .remove_event_listener_with_callback(self.event, self.closure.as_ref().unchecked_ref());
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

/// Severity for top-bar notification bell items. Ordered from lowest to highest
/// so `.max()` selects the indicator dot color.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum NotificationSeverity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NotificationItem {
    id: String,
    severity: NotificationSeverity,
    title: String,
    detail: String,
    action_retry_apply: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct DividerDrag {
    split_id: SplitId,
    axis: SplitAxis,
    start_coord: f64,
    start_ratio: f32,
    container_extent: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct TabContextMenu {
    pane_id: PaneId,
    tab_idx: usize,
    x: f64,
    y: f64,
}

/// The Kubai line icon for a view (it acts out its object when its button is hovered).
/// The side of a split that a divider drag is about to close: the split, and whether it is the first side
/// (left or top). Set while the divider is held near that edge; letting go there closes the side.
#[derive(Clone, Copy, Debug)]
struct SplitClosing(Signal<Option<(SplitId, bool)>>);

/// How close to an edge (as a share of the split) a dragged divider must be to offer closing that side.
#[cfg(feature = "web")]
const SPLIT_CLOSE_EDGE: f32 = 0.06;

/// The sidebar's two widths (px), and where a drag of its edge settles: released wider than the middle it opens,
/// narrower it collapses. Past either end the edge follows the pointer at a quarter speed, up to SIDEBAR_GIVE.
#[cfg(feature = "web")]
const SIDEBAR_MIN: f64 = 56.0;
#[cfg(feature = "web")]
const SIDEBAR_MAX: f64 = 224.0;
#[cfg(feature = "web")]
const SIDEBAR_GIVE: f64 = 22.0;

/// The sidebar's width while its edge is dragged to pointer x: the pointer itself between the two widths, and a
/// rubber band past them.
#[cfg(feature = "web")]
fn sidebar_drag_width(x: f64) -> f64 {
    if x > SIDEBAR_MAX {
        SIDEBAR_MAX + ((x - SIDEBAR_MAX) * 0.25).min(SIDEBAR_GIVE)
    } else if x < SIDEBAR_MIN {
        SIDEBAR_MIN - ((SIDEBAR_MIN - x) * 0.25).min(SIDEBAR_GIVE * 0.5)
    } else {
        x
    }
}

/// The panes whose details panel is open (each pane draws its own), and how a pane opens or closes its own.
#[derive(Clone, Copy)]
struct InspectorHost {
    panes: Signal<Vec<PaneId>>,
    set: Callback<(PaneId, bool)>,
}

/// What a pane's own corner buttons do, provided by the shell.
#[derive(Clone, Copy, Debug)]
struct PaneCtl {
    /// Zoom this pane to fill the workspace, or go back to the split if it is the zoomed one.
    zoom: Callback<PaneId>,
    /// Close this pane (never the last one).
    close: Callback<PaneId>,
}

fn nav_icon(view: NavView) -> Element {
    nav_icon_for(view, false)
}

/// The same icon, solid when it marks the current page.
fn nav_icon_for(view: NavView, active: bool) -> Element {
    let name = match view {
        NavView::Overview => "layout-grid",
        NavView::Topology => "share-2",
        NavView::Peers => "monitor",
        NavView::Grants => "shield",
        NavView::Networks => "globe",
        NavView::Logs => "activity",
        NavView::Settings => "settings",
    };
    rsx! { Kubai { name, active } }
}

fn nav_tooltip(view: NavView) -> &'static str {
    match view {
        NavView::Overview => "Overview · Middle-click: new tab · Alt/Ctrl+click or drag: split",
        NavView::Topology => "Topology · Middle-click: new tab · Alt/Ctrl+click or drag: split",
        NavView::Peers => "Peers & Users · Middle-click: new tab · Alt/Ctrl+click or drag: split",
        NavView::Grants => "Grants · Middle-click: new tab · Alt/Ctrl+click or drag: split",
        NavView::Networks => {
            "Networks & Services · Middle-click: new tab · Alt/Ctrl+click or drag: split"
        }
        NavView::Logs => "Activity Logs · Middle-click: new tab · Alt/Ctrl+click or drag: split",
        NavView::Settings => "Settings · Middle-click: new tab · Alt/Ctrl+click or drag: split",
    }
}

fn split_hotkey_axis(mods: Modifiers) -> Option<SplitAxis> {
    if mods.alt() || mods.ctrl() || mods.meta() {
        if mods.shift() {
            Some(SplitAxis::Vertical)
        } else {
            Some(SplitAxis::Horizontal)
        }
    } else {
        None
    }
}

fn build_notifications(
    snap: Option<&DashboardSnapshot>,
    error_banner: Option<&str>,
) -> Vec<NotificationItem> {
    let mut items = Vec::new();
    if let Some(err) = error_banner {
        items.push(NotificationItem {
            id: "api-error".to_string(),
            severity: NotificationSeverity::Error,
            title: "Request error".to_string(),
            detail: err.to_string(),
            action_retry_apply: false,
        });
    }
    if let Some(s) = snap {
        if let Some(err) = &s.overview.apply_error {
            items.push(NotificationItem {
                id: "apply-error".to_string(),
                severity: NotificationSeverity::Error,
                title: "Last apply failed".to_string(),
                detail: err.clone(),
                action_retry_apply: true,
            });
        }
        for (i, w) in s.warnings.iter().enumerate() {
            items.push(NotificationItem {
                id: format!("warn-{i}"),
                severity: NotificationSeverity::Warning,
                title: "Validation warning".to_string(),
                detail: w.clone(),
                action_retry_apply: false,
            });
        }
    }
    items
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
    let mut logs_cache = use_signal(HashMap::<String, LogsResponse>::new);
    #[allow(unused_mut)]
    let log_req_seq = use_signal(|| 0u64);
    let mut workspace = use_signal(move || WorkspaceState::new(initial_view));
    // set once the browser has put back the arrangement saved last time; nothing is saved before that
    // (only the browser build reads and sets it)
    #[allow(unused_mut, unused_variables)]
    let mut ws_restored = use_signal(|| false);
    // Dragging the sidebar's right edge: held, and whether letting go now would close the sidebar.
    #[allow(unused_mut)]
    let mut sidebar_drag = use_signal(|| false);
    // the sidebar's width (px) while its edge is being dragged; None otherwise (its class sets the width)
    let sidebar_drag_w = use_signal(|| None::<f64>);
    let mut nav_history = use_signal(move || vec![initial_view]);
    let mut nav_history_idx = use_signal(|| 0usize);
    let mut saved_tabbed_workspace = use_signal(|| Option::<WorkspaceState>::None);
    let mut saved_layouts = use_signal(Vec::<SavedLayout>::new);
    let mut active_layout_name = use_signal(|| Option::<String>::None);
    // tabs and splits are on unless turned off in Settings; a single tab just can't be closed
    let mut tabbed_mode = use_signal(|| true);
    let mut inspector_open = use_signal(|| false);
    // The pane whose selection the inspector shows. Hovering another pane makes that pane active, so the
    // inspector can't follow the active pane: crossing a pane on the way to it would hide it.
    let mut inspector_pane = use_signal(|| None::<PaneId>);
    // The panes with their details panel open. `inspector_open` stays true while any is, so the places that close
    // "the inspector" (Esc, navigating, signing out) close them all.
    let insp_panes = use_signal(Vec::<PaneId>::new);
    let set_pane_inspector = move |pid: PaneId, open: bool| {
        let mut insp_panes = insp_panes;
        let mut inspector_open = inspector_open;
        let mut panes = insp_panes.peek().clone();
        panes.retain(|p| *p != pid);
        if open {
            panes.push(pid);
        }
        let any = !panes.is_empty();
        insp_panes.set(panes);
        inspector_open.set(any);
    };
    use_effect(move || {
        let mut insp_panes = insp_panes;
        if !*inspector_open.read() && !insp_panes.peek().is_empty() {
            insp_panes.set(Vec::new());
        }
    });
    use_context_provider(|| InspectorHost {
        panes: insp_panes,
        set: Callback::new(move |(pid, open): (PaneId, bool)| set_pane_inspector(pid, open)),
    });
    // Settings is a modal over whatever page is showing, not a page of its own
    let mut settings_open = use_signal(|| false);
    #[allow(unused_mut)]
    let mut sidebar_expanded = use_signal(|| false);
    #[allow(unused_mut)]
    let mut sidebar_auto_expand = use_signal(SidebarAutoExpandConfig::default);
    #[cfg(feature = "web")]
    let mut last_viewport_wide = use_signal(|| Option::<bool>::None);
    let mut more_sheet_open = use_signal(|| false);
    let mut notifications_open = use_signal(|| false);
    let mut layouts_open = use_signal(|| false);
    let mut tab_menu_pane = use_signal(|| Option::<PaneId>::None);
    let mut tab_context_menu = use_signal(|| Option::<TabContextMenu>::None);
    let mut dragging = use_signal(|| Option::<DragPayload>::None);
    let mut drag_hover = use_signal(|| Option::<(PaneId, DropZone)>::None);
    let mut tab_drop_target = use_signal(|| Option::<(PaneId, usize)>::None);
    #[allow(unused_mut)]
    let mut divider_drag = use_signal(|| Option::<DividerDrag>::None);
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
    // The device icon chosen for each peer, shared with the panels that draw peers (context).
    // (only the browser build reads it back here; the server render just provides it)
    #[allow(unused_mut, unused_variables)]
    let mut peer_icons = use_context_provider(|| Signal::new(crate::types::PeerIcons::new()));
    #[allow(unused_mut)]
    let mut logs_loading = use_signal(|| false);
    #[allow(unused_mut)]
    let mut apply_busy = use_signal(|| false);
    #[allow(unused_mut)]
    let mut live_connected = use_signal(|| false);
    // whether the live connection has been up at all yet: before the first connect the page is loading, not reconnecting
    let mut live_ever = use_signal(|| false);
    use_effect(move || {
        if *live_connected.read() && !*live_ever.peek() {
            live_ever.set(true);
        }
    });
    use_context_provider(|| super::overview::LiveConn(live_connected, live_ever));
    use_context_provider(|| {
        super::settings::SettingsSection(Signal::new(super::settings::Section::Security))
    });
    #[allow(unused_mut)]
    let mut toasts = use_signal(Vec::<ToastItem>::new);
    #[allow(unused_mut)]
    let mut toast_seq = use_signal(|| 0u64);

    #[cfg(feature = "web")]
    let mut popstate_guard = use_signal(|| Option::<WindowEventGuard>::None);
    #[cfg(feature = "web")]
    let mut keydown_guard = use_signal(|| Option::<WindowEventGuard>::None);
    #[cfg(feature = "web")]
    let mut mousemove_guard = use_signal(|| Option::<WindowEventGuard>::None);
    #[cfg(feature = "web")]
    let mut mouseup_guard = use_signal(|| Option::<WindowEventGuard>::None);
    #[cfg(feature = "web")]
    let mut resize_guard = use_signal(|| Option::<WindowEventGuard>::None);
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
        let mut logs_cache = logs_cache;
        let mut log_req_seq = log_req_seq;
        let target = peer_name.unwrap_or_default();
        let next_seq = (*log_req_seq.read()).wrapping_add(1);
        log_req_seq.set(next_seq);
        #[cfg(feature = "web")]
        {
            let mut error_banner = error_banner;
            let mut logs_loading = logs_loading;
            spawn(async move {
                logs_loading.set(true);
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
                        logs_cache.write().insert(target, res);
                    }
                    Err(e) => {
                        error_banner.set(Some(e.message));
                    }
                }
                if *log_req_seq.peek() == next_seq {
                    logs_loading.set(false);
                }
            });
        }
        #[cfg(not(feature = "web"))]
        {
            let _ = (&mut logs_cache, target);
        }
    };

    let sync_url_only = move |target: NavView| {
        #[cfg(feature = "web")]
        {
            crate::client::push_path(target.path());
            crate::client::set_document_title(&format!("{} · Parallax", target.title()));
        }
        #[cfg(not(feature = "web"))]
        {
            let _ = target;
        }
    };

    let sync_url = move |target: NavView| {
        let mut nav_history = nav_history;
        let mut nav_history_idx = nav_history_idx;
        {
            let mut hist = nav_history.write();
            let idx = (*nav_history_idx.peek()).min(hist.len().saturating_sub(1));
            if hist.get(idx).copied() != Some(target) {
                hist.truncate(idx + 1);
                hist.push(target);
                if hist.len() > 64 {
                    let drop_n = hist.len() - 64;
                    hist.drain(0..drop_n);
                }
                nav_history_idx.set(hist.len().saturating_sub(1));
            }
        }
        sync_url_only(target);
    };

    let restore_or_enter_tabs = move || {
        let mut workspace = workspace;
        let mut saved_tabbed_workspace = saved_tabbed_workspace;
        let mut tabbed_mode = tabbed_mode;
        if !*tabbed_mode.read() {
            if let Some(prev) = saved_tabbed_workspace.write().take() {
                workspace.set(prev);
            }
            tabbed_mode.set(true);
        }
    };

    // Settings opens as a modal, unless it was moved into a pane: then that pane comes forward.
    let focus_settings_pane = move || -> bool {
        let mut workspace = workspace;
        *tabbed_mode.peek()
            && workspace.peek().has_view(NavView::Settings)
            && workspace.write().focus_view(NavView::Settings)
    };

    let navigate_focus = move |target: NavView| {
        if target == NavView::Settings {
            let (mut so, mut more) = (settings_open, more_sheet_open);
            more.set(false);
            if focus_settings_pane() {
                sync_url(NavView::Settings);
            } else {
                so.set(true);
            }
            return;
        }
        let mut workspace = workspace;
        let mut more_sheet_open = more_sheet_open;
        let mut notifications_open = notifications_open;
        let mut layouts_open = layouts_open;
        let mut tab_menu_pane = tab_menu_pane;
        let mut tab_context_menu = tab_context_menu;
        let mut inspector_open = inspector_open;
        more_sheet_open.set(false);
        notifications_open.set(false);
        layouts_open.set(false);
        tab_menu_pane.set(None);
        tab_context_menu.set(None);
        workspace.write().replace_active_view(target);
        if !matches!(target, NavView::Topology | NavView::Peers) {
            inspector_open.set(false);
        }
        sync_url(target);
        if target == NavView::Logs {
            let filter = workspace
                .read()
                .active_tab()
                .map(|t| t.log_peer_filter.clone())
                .unwrap_or_default();
            fetch_logs((!filter.is_empty()).then_some(filter));
        }
    };
    // pages that link to other pages (the overview's cards) reach navigation through context
    use_context_provider(|| Callback::new(move |target: NavView| navigate_focus(target)));
    // Tabs and splits can be turned off in Settings: `tabbed_mode` is that preference. Turning it off keeps the
    // tab being looked at and closes the rest.
    let set_tabs_enabled = move |on: bool| {
        let mut workspace = workspace;
        let mut saved_tabbed_workspace = saved_tabbed_workspace;
        let mut tabbed_mode = tabbed_mode;
        let mut tab_menu_pane = tab_menu_pane;
        let mut tab_context_menu = tab_context_menu;
        let mut layouts_open = layouts_open;
        tab_menu_pane.set(None);
        tab_context_menu.set(None);
        layouts_open.set(false);
        if !on {
            workspace.write().collapse_to_active();
            saved_tabbed_workspace.set(None);
        }
        tabbed_mode.set(on);
        #[cfg(feature = "web")]
        crate::client::save_tabs_enabled(on);
    };
    // Zoom: one pane fills the workspace while the split stays as it was underneath.
    let zoomed_pane = use_signal(|| Option::<PaneId>::None);
    let zoom_motion = use_signal(|| false);
    let split_closing = use_signal(|| Option::<(SplitId, bool)>::None);
    use_context_provider(|| SplitClosing(split_closing));
    let zoom_pane = move |pid: PaneId| {
        let mut zoomed_pane = zoomed_pane;
        let mut workspace = workspace;
        if workspace.read().pane_count() <= 1 {
            return;
        }
        let mut zoom_motion = zoom_motion;
        zoom_motion.set(true);
        let now = *zoomed_pane.read();
        zoomed_pane.set(if now == Some(pid) { None } else { Some(pid) });
        workspace.write().focus_pane(pid);
        let v = workspace.read().active_view();
        sync_url(v);
    };
    let close_pane = move |pid: PaneId| {
        let mut zoomed_pane = zoomed_pane;
        let mut workspace = workspace;
        if workspace.read().pane_count() <= 1 {
            return;
        }
        let _ = workspace.write().close_pane(pid);
        zoomed_pane.set(None);
        let v = workspace.read().active_view();
        sync_url(v);
    };
    // Zoom shows one pane and squeezes the rest away. If any other pane becomes the active one (a split made a
    // new pane, a tab was dropped into another, a layout was loaded), staying zoomed would hide where the user
    // now is, so the zoom ends.
    use_effect(move || {
        let mut zoomed_pane = zoomed_pane;
        let active = workspace.read().active_pane;
        let zoomed = *zoomed_pane.read();
        if zoomed.is_some_and(|z| z != active) {
            zoomed_pane.set(None);
        }
    });
    // On Peers the marked row means "the panel is showing this peer". When the panel closes (its button, Esc,
    // a click outside), the mark goes too. (Topology keeps its trace: it is useful without the panel.)
    use_effect(move || {
        let mut workspace = workspace;
        let active = workspace.peek().active_pane;
        if *inspector_open.read() && insp_panes.read().contains(&active) {
            return;
        }
        let stale = {
            let ws = workspace.peek();
            ws.active_view() == NavView::Peers
                && ws.active_tab().is_some_and(|t| t.selected_peer.is_some())
        };
        if stale {
            let pane = workspace.peek().active_pane;
            workspace.write().set_selection(pane, None);
        }
    });
    use_context_provider(|| PaneCtl {
        zoom: Callback::new(zoom_pane),
        close: Callback::new(close_pane),
    });
    let reset_layout = move |_: ()| {
        let mut workspace = workspace;
        let mut zoomed_pane = zoomed_pane;
        let mut saved_tabbed_workspace = saved_tabbed_workspace;
        let mut active_layout_name = active_layout_name;
        let view = workspace.read().active_view();
        workspace.write().reset(view);
        zoomed_pane.set(None);
        saved_tabbed_workspace.set(None);
        active_layout_name.set(None);
    };
    use_context_provider(|| super::settings::TabsPref {
        enabled: tabbed_mode,
        set: Callback::new(set_tabs_enabled),
        reset: Callback::new(reset_layout),
    });

    let open_new_tab_active = move |target: NavView| {
        if target == NavView::Settings {
            let mut so = settings_open;
            so.set(true);
            return;
        }
        let mut workspace = workspace;
        let mut more_sheet_open = more_sheet_open;
        let mut layouts_open = layouts_open;
        let mut tab_menu_pane = tab_menu_pane;
        let mut tab_context_menu = tab_context_menu;
        more_sheet_open.set(false);
        layouts_open.set(false);
        tab_menu_pane.set(None);
        tab_context_menu.set(None);
        restore_or_enter_tabs();
        workspace.write().open_new_tab_in_active(target);
        sync_url(target);
        if target == NavView::Logs {
            fetch_logs(None);
        }
    };

    let split_active_with = move |target: NavView, axis: SplitAxis| {
        if target == NavView::Settings {
            let mut so = settings_open;
            so.set(true);
            return;
        }
        let mut workspace = workspace;
        let mut layouts_open = layouts_open;
        let mut tab_menu_pane = tab_menu_pane;
        let mut tab_context_menu = tab_context_menu;
        layouts_open.set(false);
        tab_menu_pane.set(None);
        tab_context_menu.set(None);
        restore_or_enter_tabs();
        let pane_id = workspace.read().active_pane;
        workspace
            .write()
            .split_pane_with(pane_id, axis, Some(target), false);
        sync_url(target);
        if target == NavView::Logs {
            fetch_logs(None);
        }
    };

    // Settings leaves its modal for a pane: beside the last active pane, or the pane that already shows it.
    let dock_settings = move || {
        let mut so = settings_open;
        let mut workspace = workspace;
        so.set(false);
        restore_or_enter_tabs();
        if !workspace.write().focus_view(NavView::Settings) {
            let pane_id = workspace.read().active_pane;
            workspace.write().split_pane_with(
                pane_id,
                SplitAxis::Horizontal,
                Some(NavView::Settings),
                false,
            );
        }
    };

    let open_peer_logs = move |peer_name: Option<String>| {
        let mut workspace = workspace;
        let mut inspector_open = inspector_open;
        let mut more_sheet_open = more_sheet_open;
        inspector_open.set(false);
        more_sheet_open.set(false);
        if *tabbed_mode.read() {
            workspace
                .write()
                .open_peer_logs_in_active(peer_name.clone());
        } else {
            workspace.write().replace_active_view(NavView::Logs);
            let pid = workspace.read().active_pane;
            workspace
                .write()
                .set_log_filter(pid, peer_name.clone().unwrap_or_default());
        }
        sync_url(NavView::Logs);
        fetch_logs(peer_name);
    };

    let set_light_mode = move |next: bool| {
        let mut light_mode = light_mode;
        light_mode.set(next);
        #[cfg(feature = "web")]
        crate::client::apply_theme_class(next);
    };

    let set_sidebar_expanded = move |next: bool| {
        let mut sidebar_expanded = sidebar_expanded;
        sidebar_expanded.set(next);
        #[cfg(feature = "web")]
        crate::client::save_sidebar_expanded(next);
    };

    let set_sidebar_auto_expand = move |next: SidebarAutoExpandConfig| {
        let mut sidebar_auto_expand = sidebar_auto_expand;
        let mut sidebar_expanded = sidebar_expanded;
        sidebar_auto_expand.set(next);
        #[cfg(feature = "web")]
        {
            let mut last_viewport_wide = last_viewport_wide;
            crate::client::save_sidebar_auto_expand(next);
            let vw = crate::client::viewport_width();
            if next.enabled {
                if let Some(w) = vw {
                    let wide = w >= next.breakpoint.min_width_px();
                    sidebar_expanded.set(wide);
                    last_viewport_wide.set(Some(wide));
                }
            } else {
                let current = *sidebar_expanded.peek();
                crate::client::save_sidebar_expanded(current);
                last_viewport_wide.set(vw.map(|w| w >= next.breakpoint.min_width_px()));
            }
        }
        #[cfg(not(feature = "web"))]
        let _ = &mut sidebar_expanded;
    };

    // Remember the arrangement of tabs and splits after every change.
    #[cfg(feature = "web")]
    use_effect(move || {
        let ws = workspace.read().clone();
        if *ws_restored.read() {
            crate::client::save_workspace(&ws);
        }
    });

    // Browser mount: sync initial URL path, sidebar preference, popstate/Escape/
    // divider-drag/resize listeners, and load auth + snapshot.
    #[cfg(feature = "web")]
    use_effect(move || {
        use wasm_bindgen::closure::Closure;
        use wasm_bindgen::JsCast;

        let pathname = crate::client::current_pathname();
        let mut path_view = NavView::from_path(&pathname);
        tabbed_mode.set(crate::client::load_tabs_enabled());
        let mut restored = false;
        if *tabbed_mode.peek() {
            if let Some(saved) = crate::client::load_workspace() {
                workspace.set(saved);
                restored = true;
            }
        }
        // /settings is the modal, over whatever page was showing, unless Settings was moved into a pane: then
        // that pane comes forward
        let wants_settings = path_view == NavView::Settings;
        if wants_settings && !focus_settings_pane() {
            settings_open.set(true);
        }
        // A link names a page: bring it forward without overwriting a tab. The bare root (the bookmark and
        // app start URL) names nothing, so a restored workspace keeps the tab it had.
        if wants_settings || (restored && (pathname.is_empty() || pathname == "/")) {
            path_view = workspace.peek().active_view();
            crate::client::replace_path(path_view.path());
        } else if workspace.peek().active_view() != path_view {
            let tabbed = *tabbed_mode.peek();
            workspace.write().show_view(path_view, tabbed);
        }
        ws_restored.set(true);
        nav_history.set(vec![path_view]);
        nav_history_idx.set(0);
        crate::client::set_document_title(&format!("{} · Parallax", path_view.title()));

        let auto_cfg = crate::client::load_sidebar_auto_expand();
        sidebar_auto_expand.set(auto_cfg);
        let initial_vw = crate::client::viewport_width();
        let initial_wide = initial_vw.map(|w| w >= auto_cfg.breakpoint.min_width_px());
        last_viewport_wide.set(initial_wide);
        if auto_cfg.enabled {
            if let Some(wide) = initial_wide {
                sidebar_expanded.set(wide);
            } else {
                sidebar_expanded.set(crate::client::load_sidebar_expanded());
            }
        } else {
            sidebar_expanded.set(crate::client::load_sidebar_expanded());
        }
        saved_layouts.set(crate::client::load_saved_layouts());

        if let Some(window) = web_sys::window() {
            let runtime = dioxus::core::Runtime::current();
            let scope = runtime.current_scope_id();

            if popstate_guard.peek().is_none() {
                let mut ws_cb = workspace;
                let mut more_cb = more_sheet_open;
                let mut notif_cb = notifications_open;
                let mut insp_cb = inspector_open;
                let mut settings_cb = settings_open;
                let rt_pop = runtime.clone();
                let closure =
                    Closure::<dyn FnMut(web_sys::Event)>::new(move |_ev: web_sys::Event| {
                        rt_pop.in_scope(scope, || {
                            let view = NavView::from_path(&crate::client::current_pathname());
                            more_cb.set(false);
                            notif_cb.set(false);
                            if !matches!(view, NavView::Topology | NavView::Peers) {
                                insp_cb.set(false);
                            }
                            if view == NavView::Settings {
                                if !focus_settings_pane() {
                                    settings_cb.set(true);
                                }
                                return;
                            }
                            let tabbed = *tabbed_mode.peek();
                            ws_cb.write().show_view(view, tabbed);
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
                popstate_guard.set(Some(WindowEventGuard {
                    window: window.clone(),
                    event: "popstate",
                    closure,
                }));
            }

            if keydown_guard.peek().is_none() {
                let mut more_esc = more_sheet_open;
                let mut notif_esc = notifications_open;
                let mut lay_esc = layouts_open;
                let mut menu_esc = tab_menu_pane;
                let mut ctx_esc = tab_context_menu;
                let mut insp_esc = inspector_open;
                let panes_esc = insp_panes;
                let mut settings_esc = settings_open;
                let mut zoom_esc = zoomed_pane;
                let mut zoom_motion_esc = zoom_motion;
                let mut ws_key = workspace;
                let rt_key = runtime.clone();
                let closure =
                    Closure::<dyn FnMut(web_sys::Event)>::new(move |ev: web_sys::Event| {
                        let Ok(ke) = ev.dyn_into::<web_sys::KeyboardEvent>() else {
                            return;
                        };
                        // F6 goes to the next pane, Shift+F6 to the one before
                        if ke.key() == "F6" {
                            ke.prevent_default();
                            let back = ke.shift_key();
                            rt_key.in_scope(scope, || ws_key.write().focus_next_pane(back));
                            return;
                        }
                        if ke.key() != "Escape" {
                            return;
                        }
                        rt_key.in_scope(scope, || {
                            if *settings_esc.peek() {
                                settings_esc.set(false);
                            } else if ctx_esc.peek().is_some() {
                                ctx_esc.set(None);
                            } else if menu_esc.peek().is_some() {
                                menu_esc.set(None);
                            } else if *lay_esc.peek() {
                                lay_esc.set(false);
                            } else if *notif_esc.peek() {
                                notif_esc.set(false);
                            } else if *more_esc.peek() {
                                more_esc.set(false);
                            } else if *insp_esc.peek() {
                                let active = ws_key.peek().active_pane;
                                if panes_esc.peek().contains(&active) {
                                    set_pane_inspector(active, false);
                                } else {
                                    insp_esc.set(false);
                                }
                            } else if zoom_esc.peek().is_some() {
                                zoom_motion_esc.set(true);
                                zoom_esc.set(None);
                            }
                        });
                    });
                let _ = window
                    .add_event_listener_with_callback("keydown", closure.as_ref().unchecked_ref());
                keydown_guard.set(Some(WindowEventGuard {
                    window: window.clone(),
                    event: "keydown",
                    closure,
                }));
            }

            if mousemove_guard.peek().is_none() {
                let drag_sig = divider_drag;
                let mut ws_sig = workspace;
                let mut close_mm = split_closing;
                let sb_drag_mm = sidebar_drag;
                let mut sb_w_mm = sidebar_drag_w;
                let rt_mm = runtime.clone();
                let closure =
                    Closure::<dyn FnMut(web_sys::Event)>::new(move |ev: web_sys::Event| {
                        let Ok(me) = ev.dyn_into::<web_sys::MouseEvent>() else {
                            return;
                        };
                        rt_mm.in_scope(scope, || {
                            // no button is down: a drag whose release was never seen (outside the window, or
                            // taken by a menu) ends here, changing nothing more
                            if me.buttons() == 0 {
                                let (mut sb, mut sbw, mut dv, mut cl) =
                                    (sb_drag_mm, sb_w_mm, drag_sig, close_mm);
                                if *sb.peek() {
                                    sb.set(false);
                                    sbw.set(None);
                                }
                                if dv.peek().is_some() {
                                    dv.set(None);
                                    cl.set(None);
                                }
                                return;
                            }
                            // the sidebar's edge follows the pointer, with some give past either end
                            if *sb_drag_mm.peek() {
                                sb_w_mm.set(Some(sidebar_drag_width(f64::from(me.client_x()))));
                                return;
                            }
                            let Some(drag) = *drag_sig.peek() else {
                                return;
                            };
                            let coord = match drag.axis {
                                SplitAxis::Horizontal => f64::from(me.client_x()),
                                SplitAxis::Vertical => f64::from(me.client_y()),
                            };
                            let delta = (coord - drag.start_coord) / drag.container_extent;
                            let next = (f64::from(drag.start_ratio) + delta) as f32;
                            ws_sig.write().set_split_ratio(drag.split_id, next);
                            // past the smallest size a side can take: offer to close that side
                            let closing = if next < SPLIT_CLOSE_EDGE {
                                Some((drag.split_id, true))
                            } else if next > 1.0 - SPLIT_CLOSE_EDGE {
                                Some((drag.split_id, false))
                            } else {
                                None
                            };
                            if *close_mm.peek() != closing {
                                close_mm.set(closing);
                            }
                        });
                    });
                let _ = window.add_event_listener_with_callback(
                    "mousemove",
                    closure.as_ref().unchecked_ref(),
                );
                mousemove_guard.set(Some(WindowEventGuard {
                    window: window.clone(),
                    event: "mousemove",
                    closure,
                }));
            }

            if mouseup_guard.peek().is_none() {
                let mut drag_sig = divider_drag;
                let mut close_mu = split_closing;
                let mut sb_drag_mu = sidebar_drag;
                let mut sb_w_mu = sidebar_drag_w;
                let mut sb_exp_mu = sidebar_expanded;
                let mut zoom_mu = zoomed_pane;
                let mut ws_mu = workspace;
                let rt_mu = runtime.clone();
                let closure =
                    Closure::<dyn FnMut(web_sys::Event)>::new(move |_ev: web_sys::Event| {
                        rt_mu.in_scope(scope, || {
                            if *sb_drag_mu.peek() {
                                sb_drag_mu.set(false);
                                // settle on whichever width the edge was let go nearer to (a press with no
                                // movement changes nothing)
                                let dragged_to = *sb_w_mu.peek();
                                if let Some(w) = dragged_to {
                                    sb_w_mu.set(None);
                                    let open = w > (SIDEBAR_MIN + SIDEBAR_MAX) / 2.0;
                                    if *sb_exp_mu.peek() != open {
                                        sb_exp_mu.set(open);
                                        crate::client::save_sidebar_expanded(open);
                                    }
                                }
                            }
                            if drag_sig.peek().is_some() {
                                drag_sig.set(None);
                                let offered = *close_mu.peek();
                                if let Some((split_id, close_first)) = offered {
                                    close_mu.set(None);
                                    zoom_mu.set(None);
                                    ws_mu.write().close_split_side(split_id, close_first);
                                    let v = ws_mu.peek().active_view();
                                    sync_url(v);
                                }
                            }
                        });
                    });
                let _ = window
                    .add_event_listener_with_callback("mouseup", closure.as_ref().unchecked_ref());
                mouseup_guard.set(Some(WindowEventGuard {
                    window: window.clone(),
                    event: "mouseup",
                    closure,
                }));
            }

            if resize_guard.peek().is_none() {
                let auto_sig = sidebar_auto_expand;
                let mut exp_sig = sidebar_expanded;
                let mut wide_sig = last_viewport_wide;
                let rt_rs = runtime;
                let closure =
                    Closure::<dyn FnMut(web_sys::Event)>::new(move |_ev: web_sys::Event| {
                        rt_rs.in_scope(scope, || {
                            let cfg = *auto_sig.peek();
                            let Some(w) = crate::client::viewport_width() else {
                                return;
                            };
                            let now_wide = w >= cfg.breakpoint.min_width_px();
                            let prev_wide = *wide_sig.peek();
                            wide_sig.set(Some(now_wide));
                            if cfg.enabled && prev_wide != Some(now_wide) {
                                exp_sig.set(now_wide);
                            }
                        });
                    });
                let _ = window
                    .add_event_listener_with_callback("resize", closure.as_ref().unchecked_ref());
                resize_guard.set(Some(WindowEventGuard {
                    window,
                    event: "resize",
                    closure,
                }));
            }
        }

        spawn(async move {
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
                                    snapshot.set(Some(snap));
                                }
                            }
                            Err(e) => error_banner.set(Some(e.message)),
                        }
                        // decoration only: without it every peer shows the default icon
                        if let Ok(icons) =
                            crate::client::get_json::<crate::types::PeerIcons>("/api/peer-icons")
                                .await
                        {
                            peer_icons.set(icons);
                        }
                        if path_view == NavView::Logs {
                            fetch_logs(None);
                        }
                    }
                }
                Err(e) => error_banner.set(Some(e.message)),
            }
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
                seq_err.set(0);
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
        let ws_sig = workspace;
        let mut logs_sig = logs_cache;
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
                            let active_log_filter = ws_sig
                                .peek()
                                .active_tab()
                                .filter(|t| t.view == NavView::Logs)
                                .map(|t| t.log_peer_filter.clone());
                            if let Some(peer) = active_log_filter {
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
                                    logs_sig.write().insert(peer, res);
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

    // Keep the browser tab favicon synced with live gateway state (Bead state
    // variants from `assets/gateway/favicon-<state>.{svg,png}`).
    #[cfg(feature = "web")]
    use_effect(move || {
        let authed = auth.read().as_ref().is_some_and(|st| st.authenticated);
        let connected = *live_connected.read();
        let has_apply_err = snapshot
            .read()
            .as_ref()
            .and_then(|s| s.overview.apply_error.as_ref())
            .is_some();
        let has_err = error_banner.read().is_some();
        let state = if !authed || (connected && !has_apply_err && !has_err) {
            None
        } else if has_apply_err || has_err {
            Some("attention")
        } else {
            Some("connecting")
        };
        crate::client::set_gateway_favicon(state);
    });

    let current_auth = auth.read().clone();
    match current_auth {
        None => rsx! {
            div { class: "min-h-[100dvh] bg-px-canvas text-px-ink flex items-center justify-center p-6",
                div { class: "flex items-center gap-3 text-sm text-px-ink-2",
                    ParallaxMark { size: 28 }
                    span { "Loading Parallax…" }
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
            let ws_snap = workspace.read().clone();
            let active_tab_opt = ws_snap.active_tab().cloned();
            let view = ws_snap.active_view();
            let is_light = *light_mode.read();
            let drag_w = *sidebar_drag_w.read();
            let is_expanded = *sidebar_expanded.read() || drag_w.is_some();
            // the dragged width goes in a custom property; the px-rail-drag class (only there mid-drag) applies it,
            // so a width left behind in the style after the drag does nothing
            let rail_drag_style = drag_w
                .map(|w| format!("--px-rail-w: {w:.1}px;"))
                .unwrap_or_default();
            let rail_drag_cls = if drag_w.is_some() { "px-rail-drag" } else { "" };
            let auto_expand_cfg = *sidebar_auto_expand.read();
            let is_tabbed = *tabbed_mode.read();
            let is_more_open = *more_sheet_open.read();
            let is_notif_open = *notifications_open.read();
            let is_inspector_open = *inspector_open.read();
            let is_settings_open = *settings_open.read();
            let insp_tab = (*inspector_pane.read())
                .and_then(|p| ws_snap.root.find_pane(p))
                .and_then(|p| p.active())
                .cloned()
                .or_else(|| active_tab_opt.clone());
            let active_sel_node = insp_tab.as_ref().and_then(|t| t.selected_node.clone());
            let active_sel_peer = insp_tab.as_ref().and_then(|t| t.selected_peer.clone());
            let show_drawer = is_inspector_open
                && insp_tab
                    .as_ref()
                    .is_some_and(|t| matches!(t.view, NavView::Topology | NavView::Peers))
                && (active_sel_node.is_some() || active_sel_peer.is_some());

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

            let notifications =
                build_notifications(snap_opt.as_ref(), error_banner.read().as_deref());
            let top_severity = notifications.iter().map(|n| n.severity).max();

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
                more_sheet_open.set(false);
                notifications_open.set(false);
                layouts_open.set(false);
                inspector_open.set(false);
                tab_menu_pane.set(None);
                tab_context_menu.set(None);
                saved_tabbed_workspace.set(None);
                active_layout_name.set(None);
                workspace.write().reset(NavView::Overview);
                nav_history.set(vec![NavView::Overview]);
                nav_history_idx.set(0);
                #[cfg(feature = "web")]
                spawn(async move {
                    sse_guard.set(None);
                    live_connected.set(false);
                    {
                        let mut ever = live_ever;
                        ever.set(false);
                    }
                    sse_reconnect_pending.set(false);
                    let _ = crate::client::post_empty("/api/auth/logout").await;
                    snapshot.set(None);
                    logs_cache.write().clear();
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

            let status_cls = if is_expanded {
                "px-tip px-rail-btn relative h-11 w-full pl-[3px] pr-2.5 gap-2 rounded-lg border border-transparent hover:bg-px-hover flex items-center overflow-hidden text-left cursor-pointer shrink-0"
            } else {
                "px-tip px-rail-btn relative h-11 w-9 pl-[3px] pr-2.5 gap-2 rounded-lg border border-transparent hover:bg-px-hover flex items-center overflow-hidden text-left cursor-pointer shrink-0"
            };
            let status_word = if *live_connected.read() {
                "Live"
            } else {
                "Connecting"
            };
            let status_tip = format!(
                "{} · {} · {}",
                if *live_connected.read() {
                    "Live"
                } else {
                    "Connecting"
                },
                rev_text,
                status.listen_label
            );
            // the wordmark sits close to the toggle, so collapsed its first letter would show at the edge: it fades out
            let wordmark_fade = if is_expanded {
                "opacity-100 transition-opacity duration-200"
            } else {
                "opacity-0 transition-opacity duration-100"
            };
            let work_cls =
                "px-work-edge flex-1 min-w-0 min-h-0 flex border-l bg-px-canvas overflow-hidden";
            let corner_label = if is_expanded {
                "Collapse sidebar"
            } else {
                "Expand sidebar"
            };
            let dot_cls = if has_apply_err {
                "w-1.5 h-1.5 rounded-full bg-px-crimson shrink-0"
            } else if *live_connected.read() {
                "w-1.5 h-1.5 rounded-full bg-px-wg shrink-0"
            } else {
                "w-1.5 h-1.5 rounded-full bg-px-amber shrink-0"
            };
            // Bead stands for this node; the dot at his top-right carries the status colour
            let status_dot_bg = if has_apply_err {
                "bg-px-crimson"
            } else if *live_connected.read() {
                "bg-px-wg"
            } else {
                "bg-px-amber"
            };
            let is_logs_loading = *logs_loading.read();
            let page_title = view.title();
            let listen_label = status.listen_label.clone();
            let rail_cls = if is_expanded {
                "px-rail relative hidden md:flex h-full w-56 shrink-0 bg-px-rail flex-col justify-between pb-2.5 select-none overflow-hidden"
            } else {
                "px-rail relative hidden md:flex h-full w-14 shrink-0 bg-px-rail flex-col justify-between pb-2.5 select-none overflow-hidden"
            };

            let bell_dot_cls = match top_severity {
                Some(NotificationSeverity::Error) => Some("bg-px-crimson ring-2 ring-px-surface"),
                Some(NotificationSeverity::Warning) => Some("bg-px-amber ring-2 ring-px-surface"),
                Some(NotificationSeverity::Info) => Some("bg-px-ts ring-2 ring-px-surface"),
                None => None,
            };
            let bell_label = match (top_severity, notifications.len()) {
                (Some(NotificationSeverity::Error), n) => format!("Notifications ({n}, error)"),
                (Some(NotificationSeverity::Warning), n) => format!("Notifications ({n}, warning)"),
                (Some(NotificationSeverity::Info), n) => format!("Notifications ({n})"),
                (None, _) => "Notifications".to_string(),
            };

            let handle_nav_click = move |target: NavView, ev: MouseEvent| {
                if let Some(axis) = split_hotkey_axis(ev.modifiers()).filter(|_| is_tabbed) {
                    split_active_with(target, axis);
                } else {
                    navigate_focus(target);
                }
            };

            let handle_nav_mousedown = move |target: NavView, ev: MouseEvent| {
                if is_tabbed && ev.trigger_button() == Some(MouseButton::Auxiliary) {
                    ev.prevent_default();
                    open_new_tab_active(target);
                }
            };

            let handle_nav_dragstart = move |target: NavView, ev: DragEvent| {
                let mut dragging = dragging;
                let mut drag_hover = drag_hover;
                let mut tab_drop_target = tab_drop_target;
                let mut tab_menu_pane = tab_menu_pane;
                let mut tab_context_menu = tab_context_menu;
                let _ = ev.data_transfer().set_data("text/plain", target.path());
                dragging.set(Some(DragPayload::NavItem(target)));
                drag_hover.set(None);
                tab_drop_target.set(None);
                tab_menu_pane.set(None);
                tab_context_menu.set(None);
            };

            let handle_dragend = move |_ev: DragEvent| {
                let mut dragging = dragging;
                let mut drag_hover = drag_hover;
                let mut tab_drop_target = tab_drop_target;
                dragging.set(None);
                drag_hover.set(None);
                tab_drop_target.set(None);
            };

            let is_layouts_open = *layouts_open.read();
            let layouts_list = saved_layouts.read().clone();
            let current_ctx_menu = *tab_context_menu.read();

            let logs_map = logs_cache.read().clone();

            // Callbacks shared across every pane group's tab strip.
            let tab_on_activate_tab = move |(pid, idx): (PaneId, usize)| {
                tab_menu_pane.set(None);
                tab_context_menu.set(None);
                workspace.write().activate_tab(pid, idx);
                let v = workspace.read().active_view();
                sync_url(v);
                if v == NavView::Logs {
                    let f = workspace
                        .read()
                        .active_tab()
                        .map(|t| t.log_peer_filter.clone())
                        .unwrap_or_default();
                    fetch_logs((!f.is_empty()).then_some(f));
                }
            };
            let tab_on_close_tab = move |(pid, idx): (PaneId, usize)| {
                tab_menu_pane.set(None);
                tab_context_menu.set(None);
                if workspace.read().tab_count() <= 1 {
                    return;
                }
                let _ = workspace.write().close_tab(pid, idx);
                let v = workspace.read().active_view();
                sync_url(v);
            };
            let tab_on_open_tab_context = move |(pid, idx, x, y): (PaneId, usize, f64, f64)| {
                tab_menu_pane.set(None);
                layouts_open.set(false);
                notifications_open.set(false);
                tab_context_menu.set(Some(TabContextMenu {
                    pane_id: pid,
                    tab_idx: idx,
                    x,
                    y,
                }));
            };
            let tab_on_toggle_tab_menu = move |pid: PaneId| {
                tab_context_menu.set(None);
                let next = if *tab_menu_pane.read() == Some(pid) {
                    None
                } else {
                    Some(pid)
                };
                tab_menu_pane.set(next);
            };
            let tab_on_open_tab_in_pane = move |(pid, target): (PaneId, NavView)| {
                tab_menu_pane.set(None);
                workspace.write().open_new_tab(pid, target);
                sync_url(target);
                if target == NavView::Logs {
                    fetch_logs(None);
                }
            };
            let tab_on_split_pane = move |(pid, axis): (PaneId, SplitAxis)| {
                tab_menu_pane.set(None);
                let mut zoomed_pane = zoomed_pane;
                zoomed_pane.set(None);
                workspace.write().split_pane_with(pid, axis, None, false);
            };
            let tab_on_start_tab_drag = move |(pid, tid): (PaneId, TabId)| {
                dragging.set(Some(DragPayload::ExistingTab {
                    from_pane: pid,
                    tab_id: tid,
                }));
                drag_hover.set(None);
                tab_drop_target.set(None);
                tab_menu_pane.set(None);
                tab_context_menu.set(None);
            };
            let tab_on_end_drag = move |_: ()| {
                dragging.set(None);
                drag_hover.set(None);
                tab_drop_target.set(None);
            };
            let tab_on_hover_tab_drop = move |target: Option<(PaneId, usize)>| {
                if *tab_drop_target.read() != target {
                    tab_drop_target.set(target);
                }
                if drag_hover.read().is_some() {
                    drag_hover.set(None);
                }
            };
            let tab_on_drop_tab_at = move |(pid, idx): (PaneId, usize)| {
                if let Some(payload) = dragging.read().as_ref().copied() {
                    workspace.write().insert_or_move_tab_at(payload, pid, idx);
                    let v = workspace.read().active_view();
                    sync_url(v);
                    if v == NavView::Logs {
                        let f = workspace
                            .read()
                            .active_tab()
                            .map(|t| t.log_peer_filter.clone())
                            .unwrap_or_default();
                        fetch_logs((!f.is_empty()).then_some(f));
                    }
                }
                dragging.set(None);
                drag_hover.set(None);
                tab_drop_target.set(None);
            };
            let pane_count = ws_snap.pane_count();
            let zoomed_now = (*zoomed_pane.read())
                .filter(|p| pane_count > 1 && ws_snap.root.find_pane(*p).is_some());
            // the split is always drawn whole; a zoomed pane's side grows to fill it (see SplitNodeView)
            let zoom_target = zoomed_now;
            let zoom_anim = *zoom_motion.read();
            let pane_zoomed = zoomed_now.is_some();
            let tabs_closable = ws_snap.tab_count() > 1;

            rsx! {
                div { class: if is_more_open { "px-drawer-root px-drawer-open min-h-[100dvh] md:h-[100dvh] md:overflow-hidden bg-px-canvas md:bg-px-rail text-px-ink flex flex-col" } else { "px-drawer-root min-h-[100dvh] md:h-[100dvh] md:overflow-hidden bg-px-canvas md:bg-px-rail text-px-ink flex flex-col" },
                    // Compact top bar on phone only (hamburger menu + title + status/bell);
                    // on desktop the sidebar holds the toggle/wordmark and each pane holds its own tab strip.
                    header { class: "px-drawer-page md:hidden sticky top-0 z-20 min-h-11 pt-safe px-3 bg-px-surface border-b border-px-border flex items-center justify-between gap-2 shrink-0 select-none",
                        div { class: "flex items-center gap-1.5 min-w-0 flex-1 self-stretch",
                            button {
                                r#type: "button",
                                title: if is_more_open { "Close navigation menu" } else { "Open navigation menu" },
                                "aria-label": if is_more_open { "Close navigation menu" } else { "Open navigation menu" },
                                "aria-expanded": if is_more_open { "true" } else { "false" },
                                "aria-haspopup": "dialog",
                                class: "min-w-[44px] min-h-[44px] -ml-1.5 rounded-lg text-px-ink-2 hover:text-px-ink hover:bg-px-hover inline-flex items-center justify-center transition cursor-pointer shrink-0",
                                onclick: move |_| {
                                    inspector_open.set(false);
                                    notifications_open.set(false);
                                    more_sheet_open.set(!is_more_open);
                                },
                                IconMenu {}
                            }
                            span { class: "pr-0.5 text-sm font-semibold tracking-tight text-px-ink truncate", "{page_title}" }
                        }
                        // Status and the bell: here on a phone; in the sidebar on desktop
                        div { class: "md:hidden flex items-center gap-1 sm:gap-2 shrink-0",
                            span {
                                class: "inline-flex items-center gap-1.5 text-xs tabular-mono px-1.5 py-1 text-px-ink-2",
                                title: if *live_connected.read() { "Live updates connected" } else { "Connecting live updates" },
                                span { class: "{dot_cls}" }
                                // (a phone has no room for the revision number: the word says what the dot means)
                                span { class: "sm:hidden", "{status_word}" }
                                span { class: "hidden sm:inline", "{rev_text}" }
                            }
                            span { class: "hidden lg:inline-flex text-xs tabular-mono px-1.5 py-1 text-px-muted",
                                "{listen_label}"
                            }

                            // Top-bar Notification Bell
                            div { class: "relative flex items-center",
                                button {
                                    r#type: "button",
                                    title: "{bell_label}",
                                    "aria-label": "{bell_label}",
                                    "aria-expanded": if is_notif_open { "true" } else { "false" },
                                    "aria-haspopup": "dialog",
                                    class: if is_notif_open {
                                        "relative min-w-[44px] min-h-[44px] sm:min-w-[34px] sm:min-h-[30px] inline-flex items-center justify-center rounded-lg bg-px-hover text-px-ink transition cursor-pointer"
                                    } else {
                                        "relative min-w-[44px] min-h-[44px] sm:min-w-[34px] sm:min-h-[30px] inline-flex items-center justify-center rounded-lg bg-transparent text-px-ink-2 hover:text-px-ink hover:bg-px-hover transition cursor-pointer"
                                    },
                                    onclick: move |_| {
                                        more_sheet_open.set(false);
                                        tab_menu_pane.set(None);
                                        tab_context_menu.set(None);
                                        layouts_open.set(false);
                                        notifications_open.set(!is_notif_open);
                                    },
                                    IconBell {}
                                    if let Some(dot) = bell_dot_cls {
                                        span { class: "absolute top-2 right-2 sm:top-1 sm:right-1 w-2 h-2 rounded-full {dot}" }
                                    }
                                }

                                if is_notif_open {
                                    NotificationPopover {
                                        items: notifications.clone(),
                                        apply_busy: *apply_busy.read(),
                                        on_retry_apply: retry_apply,
                                        on_dismiss_error: move |_| error_banner.set(None),
                                        on_close: move |_| notifications_open.set(false),
                                    }
                                }
                            }
                        }
                    }

                    // Below top bar: desktop sidebar + workspace + on-demand inspector
                    div { class: "px-drawer-page flex-1 min-h-0 flex",
                        // Desktop expandable icon rail
                        nav {
                            class: "{rail_cls} {rail_drag_cls}",
                            style: "{rail_drag_style}",
                            "aria-label": "Primary navigation",
                            div { class: "h-10 w-full shrink-0 flex items-center pl-2.5",
                                button {
                                    r#type: "button",
                                    title: "{corner_label}",
                                    "aria-label": "{corner_label}",
                                    "aria-expanded": if is_expanded { "true" } else { "false" },
                                    class: "inline-flex w-9 h-8 rounded-lg text-px-ink-2 hover:text-px-ink hover:bg-px-hover items-center justify-center cursor-pointer shrink-0",
                                    onclick: move |_| set_sidebar_expanded(!is_expanded),
                                    IconSidebarToggle { expanded: is_expanded }
                                }
                                span { class: "flex items-center ml-1 shrink-0 {wordmark_fade}",
                                    ParallaxWordmark { height: 15 }
                                }
                            }
                            div { class: "flex-1 min-h-0 flex flex-col gap-1 w-full px-2.5 overflow-y-auto overflow-x-hidden",
                                for section in NavSection::ALL.iter() {
                                    {
                                        let section_views = NavView::in_section(*section);
                                        rsx! {
                                            for item in section_views {
                                                {
                                                    let target = *item;
                                                    rsx! {
                                                        RailButton {
                                                            key: "{target.path()}",
                                                            label: target.title(),
                                                            tooltip: Some(nav_tooltip(target)),
                                                            active: view == target,
                                                            expanded: is_expanded,
                                                            draggable: is_tabbed,
                                                            onclick: move |ev| handle_nav_click(target, ev),
                                                            onmousedown: Some(EventHandler::new(move |ev| handle_nav_mousedown(target, ev))),
                                                            ondragstart: Some(EventHandler::new(move |ev| handle_nav_dragstart(target, ev))),
                                                            ondragend: Some(EventHandler::new(handle_dragend)),
                                                            {nav_icon_for(target, view == target)}
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            div { class: "flex flex-col gap-1 w-full px-2.5 pt-2",
                            // Saved layouts (arrangements of tabs and splits)
                            SidebarLayoutsAutocomplete {
                                enabled: is_tabbed,
                                expanded: is_expanded,
                                open: is_layouts_open,
                                layouts: layouts_list.clone(),
                                active_name: active_layout_name.read().clone(),
                                on_open_change: move |next_open: bool| {
                                    if next_open {
                                        notifications_open.set(false);
                                        tab_menu_pane.set(None);
                                        tab_context_menu.set(None);
                                    }
                                    layouts_open.set(next_open);
                                },
                                on_save: move |raw_name: String| {
                                    let name = raw_name.trim().to_string();
                                    if name.is_empty() {
                                        return;
                                    }
                                    let current = if *tabbed_mode.read() {
                                        workspace.read().clone()
                                    } else if let Some(prev) = saved_tabbed_workspace.read().clone() {
                                        prev
                                    } else {
                                        workspace.read().clone()
                                    };
                                    let mut next = saved_layouts.read().clone();
                                    if let Some(existing) = next.iter_mut().find(|l| l.name.eq_ignore_ascii_case(&name)) {
                                        existing.name = name.clone();
                                        existing.workspace = current;
                                    } else {
                                        next.push(SavedLayout { name: name.clone(), workspace: current });
                                    }
                                    #[cfg(feature = "web")]
                                    crate::client::save_saved_layouts(&next);
                                    saved_layouts.set(next);
                                    active_layout_name.set(Some(name.clone()));
                                    layouts_open.set(false);
                                    push_toast(AlertKind::Success, format!("Saved layout \"{name}\"."));
                                },
                                on_load: move |layout: SavedLayout| {
                                    let loaded_name = layout.name.clone();
                                    let mut ws = layout.workspace;
                                    ws.normalize();
                                    let v = ws.active_view();
                                    let active_log_filter = ws
                                        .active_tab()
                                        .filter(|t| t.view == NavView::Logs)
                                        .map(|t| t.log_peer_filter.clone());
                                    saved_tabbed_workspace.set(None);
                                    {
                                        let mut zp = zoomed_pane;
                                        zp.set(None);
                                    }
                                    workspace.set(ws);
                                    tabbed_mode.set(true);
                                    active_layout_name.set(Some(loaded_name));
                                    layouts_open.set(false);
                                    sync_url(v);
                                    if let Some(f) = active_log_filter {
                                        fetch_logs((!f.is_empty()).then_some(f));
                                    }
                                },
                                on_delete: move |name: String| {
                                    let mut next = saved_layouts.read().clone();
                                    next.retain(|l| l.name != name);
                                    #[cfg(feature = "web")]
                                    crate::client::save_saved_layouts(&next);
                                    saved_layouts.set(next);
                                    if active_layout_name.read().as_deref() == Some(name.as_str()) {
                                        active_layout_name.set(None);
                                    }
                                },
                            }
                                // The gateway's status: Bead (the node) in the status colour, with the dot on him.
                                // Collapsed, it is just him and the tooltip says the rest. He goes to the overview.
                                button {
                                    r#type: "button",
                                    class: "{status_cls}",
                                    "data-tip": "{status_tip}",
                                    "aria-label": "{status_tip}",
                                    onclick: move |_| navigate_focus(NavView::Overview),
                                    span { class: "relative shrink-0 size-7",
                                        // (an outline, like the icons round him; the dot carries the status colour;
                                        // pages.rs moves his eyes and blinks them)
                                        span { class: "px-bead-icon relative size-7 flex items-center justify-center", "data-bead": "",
                                            BeadOutline { size: 16 }
                                        }
                                        span { class: "px-bead-dot {status_dot_bg}" }
                                    }
                                    span { class: "px-rail-label min-w-0",
                                        span { class: "block text-xs text-px-ink-2 whitespace-nowrap leading-4",
                                            super::components::RailText { text: status_word.to_string() }
                                        }
                                        span { class: "block text-xs tabular-mono text-px-muted whitespace-nowrap leading-4",
                                            super::components::RailText { text: listen_label.to_string() }
                                        }
                                    }
                                }
                                // Notifications (apply errors, validation warnings)
                                RailButton {
                                    label: "Notifications",
                                    active: is_notif_open,
                                    expanded: is_expanded,
                                    onclick: move |_| {
                                        tab_menu_pane.set(None);
                                        tab_context_menu.set(None);
                                        layouts_open.set(false);
                                        notifications_open.set(!is_notif_open);
                                    },
                                    span { class: "relative flex items-center justify-center",
                                        IconBell {}
                                        if let Some(dot) = bell_dot_cls {
                                            span { class: "absolute -top-1 -right-1 w-2 h-2 rounded-full {dot}" }
                                        }
                                    }
                                }
                                if is_notif_open {
                                    NotificationPopover {
                                        items: notifications.clone(),
                                        apply_busy: *apply_busy.read(),
                                        on_retry_apply: retry_apply,
                                        on_dismiss_error: move |_| error_banner.set(None),
                                        on_close: move |_| notifications_open.set(false),
                                        rail: Some(is_expanded),
                                    }
                                }
                                RailButton {
                                    label: "Settings",
                                    tooltip: Some(nav_tooltip(NavView::Settings)),
                                    active: is_settings_open || (is_tabbed && view == NavView::Settings),
                                    expanded: is_expanded,
                                    draggable: is_tabbed,
                                    onclick: move |ev| handle_nav_click(NavView::Settings, ev),
                                    onmousedown: Some(EventHandler::new(move |ev| handle_nav_mousedown(NavView::Settings, ev))),
                                    ondragstart: Some(EventHandler::new(move |ev| handle_nav_dragstart(NavView::Settings, ev))),
                                    ondragend: Some(EventHandler::new(handle_dragend)),
                                    {nav_icon_for(NavView::Settings, is_settings_open || (is_tabbed && view == NavView::Settings))}
                                }
                                RailButton {
                                    label: "Sign out",
                                    active: false,
                                    expanded: is_expanded,
                                    onclick: do_logout,
                                    Kubai { name: "log-out" }
                                }
                            }
                        }

                        // The sidebar's edge: drag it to resize the sidebar; it settles open or collapsed on release
                        div {
                            class: "px-rail-grip hidden md:block",
                            "aria-hidden": "true",
                            onmousedown: move |ev: MouseEvent| {
                                if ev.trigger_button() != Some(MouseButton::Primary) {
                                    return;
                                }
                                ev.prevent_default();
                                sidebar_drag.set(true);
                            },
                        }

                        // Workspace + on-demand inspector (right panel on lg+, bottom sheet on <lg)
                        div { class: "flex-1 min-w-0 min-h-0 flex",
                            // Mobile single-pane view (< md)
                            main { class: "md:hidden flex-1 min-w-0 p-3.5 pb-mobile-content overflow-y-auto",
                                if let Some(tab) = active_tab_opt.clone() {
                                    PaneViewBody {
                                        pane_id: ws_snap.active_pane,
                                        tab,
                                        snap: snap_opt.clone(),
                                        logs_cache: logs_map.clone(),
                                        logs_loading: is_logs_loading,
                                        listen_label: listen_label.clone(),
                                        light_mode: is_light,
                                        sidebar_expanded: is_expanded,
                                        sidebar_auto_expand: auto_expand_cfg,
                                        inspector_open: show_drawer,
                                        on_open_logs: open_peer_logs,
                                        on_set_peer_filter: move |(pid, f)| {
                                            workspace.write().set_peer_filter(pid, f);
                                            inspector_open.set(false);
                                        },
                                        on_select_node: move |(pid, node_id): (PaneId, Option<String>)| {
                                            let opened = node_id.is_some();
                                            workspace.write().set_selection(pid, node_id);
                                            if opened {
                                                inspector_pane.set(Some(pid));
                                            }
                                            set_pane_inspector(pid, opened);
                                        },
                                        on_open_inspector: move |pid| {
                                            workspace.write().focus_pane(pid);
                                            inspector_pane.set(Some(pid));
                                            set_pane_inspector(pid, true);
                                        },
                                        on_clear_log_filter: move |pid| {
                                            workspace.write().set_log_filter(pid, String::new());
                                            fetch_logs(None);
                                        },
                                        on_refresh_logs: fetch_logs,
                                        on_set_light_mode: set_light_mode,
                                        on_set_sidebar_expanded: set_sidebar_expanded,
                                        on_set_sidebar_auto_expand: set_sidebar_auto_expand,
                                    }
                                }
                            }

                            // Desktop recursive tabbed split-pane workspace (>= md)
                            div {
                                class: "hidden md:flex flex-1 min-w-0 min-h-0 overflow-hidden bg-px-rail",
                                div {
                                    class: "{work_cls}",
                                    SplitNodeView {
                                    node: ws_snap.root.clone(),
                                    active_pane: ws_snap.active_pane,
                                    tabbed_mode: is_tabbed,
                                    tabs_closable,
                                    pane_count,
                                    pane_zoomed,
                                    zoom_target,
                                    zoom_anim,
                                    snap: snap_opt.clone(),
                                    logs_cache: logs_map.clone(),
                                    logs_loading: is_logs_loading,
                                    listen_label: listen_label.clone(),
                                    light_mode: is_light,
                                    sidebar_expanded: is_expanded,
                                    sidebar_auto_expand: auto_expand_cfg,
                                    inspector_open: show_drawer,
                                    tab_menu_pane: *tab_menu_pane.read(),
                                    dragging: *dragging.read(),
                                    drag_hover: *drag_hover.read(),
                                    tab_drop_target: *tab_drop_target.read(),
                                    on_focus_pane: move |pid| {
                                        if workspace.peek().active_pane == pid {
                                            return;
                                        }
                                        workspace.write().focus_pane(pid);
                                        // not navigation: the address follows, but Back gains no step
                                        #[cfg(feature = "web")]
                                        {
                                            let v = workspace.read().active_view();
                                            crate::client::replace_path(v.path());
                                            crate::client::set_document_title(&format!("{} · Parallax", v.title()));
                                        }
                                    },
                                    on_activate_tab: tab_on_activate_tab,
                                    on_close_tab: tab_on_close_tab,
                                    on_open_tab_context: tab_on_open_tab_context,
                                    on_toggle_tab_menu: tab_on_toggle_tab_menu,
                                    on_open_tab_in_pane: tab_on_open_tab_in_pane,
                                    on_split_pane: tab_on_split_pane,
                                    on_start_tab_drag: tab_on_start_tab_drag,
                                    on_end_drag: tab_on_end_drag,
                                    on_hover_zone: move |target| {
                                        if *drag_hover.read() != target {
                                            drag_hover.set(target);
                                        }
                                        if target.is_some() && tab_drop_target.read().is_some() {
                                            tab_drop_target.set(None);
                                        }
                                    },
                                    on_drop_zone: move |(pid, zone)| {
                                        if let Some(payload) = dragging.read().as_ref().copied() {
                                            if !*tabbed_mode.read() {
                                                let restored = saved_tabbed_workspace.write().take();
                                                if let Some(prev) = restored {
                                                    let target_pid = prev.active_pane;
                                                    workspace.set(prev);
                                                    tabbed_mode.set(true);
                                                    workspace.write().apply_drop(payload, target_pid, zone);
                                                } else {
                                                    tabbed_mode.set(true);
                                                    workspace.write().apply_drop(payload, pid, zone);
                                                }
                                            } else {
                                                workspace.write().apply_drop(payload, pid, zone);
                                            }
                                            let v = workspace.read().active_view();
                                            sync_url(v);
                                            if v == NavView::Logs {
                                                let f = workspace
                                                    .read()
                                                    .active_tab()
                                                    .map(|t| t.log_peer_filter.clone())
                                                    .unwrap_or_default();
                                                fetch_logs((!f.is_empty()).then_some(f));
                                            }
                                        }
                                        dragging.set(None);
                                        drag_hover.set(None);
                                        tab_drop_target.set(None);
                                    },
                                    on_hover_tab_drop: tab_on_hover_tab_drop,
                                    on_drop_tab_at: tab_on_drop_tab_at,
                                    on_start_divider_drag: move |(split_id, axis, ratio, coord): (SplitId, SplitAxis, f32, f64)| {
                                        #[cfg(feature = "web")]
                                        {
                                            let vertical = axis == SplitAxis::Vertical;
                                            if let Some(extent) =
                                                crate::client::measure_split_extent(split_id, vertical)
                                            {
                                                let mut zoom_motion = zoom_motion;
                                                zoom_motion.set(false);
                                                divider_drag.set(Some(DividerDrag {
                                                    split_id,
                                                    axis,
                                                    start_coord: coord,
                                                    start_ratio: ratio,
                                                    container_extent: extent,
                                                }));
                                            }
                                        }
                                        #[cfg(not(feature = "web"))]
                                        {
                                            let _ = (split_id, axis, ratio, coord, &mut divider_drag);
                                        }
                                    },
                                    on_reset_divider: move |split_id| {
                                        workspace.write().set_split_ratio(split_id, 0.5);
                                    },
                                    on_nudge_divider: move |(split_id, ratio): (SplitId, f32)| {
                                        workspace.write().set_split_ratio(split_id, ratio);
                                    },
                                    on_open_logs: open_peer_logs,
                                    on_set_peer_filter: move |(pid, f)| {
                                        workspace.write().set_peer_filter(pid, f);
                                    },
                                    on_select_node: move |(pid, node_id): (PaneId, Option<String>)| {
                                        let opened = node_id.is_some();
                                        workspace.write().set_selection(pid, node_id);
                                        if opened {
                                            inspector_pane.set(Some(pid));
                                        }
                                        set_pane_inspector(pid, opened);
                                    },
                                    on_open_inspector: move |pid| {
                                        workspace.write().focus_pane(pid);
                                        inspector_pane.set(Some(pid));
                                        set_pane_inspector(pid, true);
                                    },
                                    on_clear_log_filter: move |pid| {
                                        workspace.write().set_log_filter(pid, String::new());
                                        fetch_logs(None);
                                    },
                                        on_refresh_logs: fetch_logs,
                                        on_set_light_mode: set_light_mode,
                                        on_set_sidebar_expanded: set_sidebar_expanded,
                                        on_set_sidebar_auto_expand: set_sidebar_auto_expand,
                                    }
                                }
                            }

                            if show_drawer {
                                if let Some(snap) = snap_opt.as_ref() {
                                    div { class: "md:hidden",
                                    InspectorDrawer {
                                        snap: snap.clone(),
                                        selected_node: active_sel_node,
                                        selected_peer: active_sel_peer,
                                        on_close: move |_| {
                                            inspector_open.set(false);
                                        },
                                        on_jump_logs: move |peer: String| open_peer_logs(Some(peer)),
                                    }
                                    }
                                }
                            }
                        }
                    }

                    // Phone navigation drawer: always there under the page; the page slides off it
                        MobileNavDrawer {
                            open: is_more_open,
                            active_view: view,
                            settings_open: is_settings_open,
                            status_word: status_word.to_string(),
                            status_dot_bg: status_dot_bg.to_string(),
                            listen_label: listen_label.clone(),
                            rev_text: rev_text.clone(),
                            on_navigate: navigate_focus,
                            on_logout: do_logout,
                            on_close: move |_| more_sheet_open.set(false),
                    }

                    // Right-click tab context menu
                    if let Some(ctx) = current_ctx_menu {
                        if let Some(pane) = ws_snap.root.find_pane(ctx.pane_id) {
                            if let Some(tab) = pane.tabs.get(ctx.tab_idx) {
                                TabContextMenuPopover {
                                    x: ctx.x,
                                    y: ctx.y,
                                    tab_title: tab.view.short_title(),
                                    has_other_tabs: pane.tabs.len() > 1,
                                    has_tabs_right: ctx.tab_idx + 1 < pane.tabs.len(),
                                    on_duplicate: move |_| {
                                        tab_context_menu.set(None);
                                        workspace.write().duplicate_tab_at(ctx.pane_id, ctx.tab_idx);
                                    },
                                    on_split_right: move |_| {
                                        tab_context_menu.set(None);
                                        workspace.write().split_pane_from_tab(
                                            ctx.pane_id,
                                            ctx.tab_idx,
                                            SplitAxis::Horizontal,
                                        );
                                    },
                                    on_split_down: move |_| {
                                        tab_context_menu.set(None);
                                        workspace.write().split_pane_from_tab(
                                            ctx.pane_id,
                                            ctx.tab_idx,
                                            SplitAxis::Vertical,
                                        );
                                        let v = workspace.read().active_view();
                                        sync_url(v);
                                    },
                                    on_close_tab: move |_| {
                                        tab_context_menu.set(None);
                                        if workspace.read().tab_count() <= 1 {
                                            return;
                                        }
                                        let _ = workspace.write().close_tab(ctx.pane_id, ctx.tab_idx);
                                        let v = workspace.read().active_view();
                                        sync_url(v);
                                    },
                                    on_close_others: move |_| {
                                        tab_context_menu.set(None);
                                        workspace.write().close_other_tabs(ctx.pane_id, ctx.tab_idx);
                                    },
                                    on_close_right: move |_| {
                                        tab_context_menu.set(None);
                                        workspace.write().close_tabs_to_right(ctx.pane_id, ctx.tab_idx);
                                    },
                                    on_close_group: move |_| {
                                        tab_context_menu.set(None);
                                        if workspace.read().pane_count() <= 1 {
                                            return;
                                        }
                                        let _ = workspace.write().close_pane(ctx.pane_id);
                                        let v = workspace.read().active_view();
                                        sync_url(v);
                                    },
                                    on_dismiss: move |_| tab_context_menu.set(None),
                                }
                            }
                        }
                    }

                    // Settings: a modal over the page. A click outside it, its close button or Esc closes it.
                    if is_settings_open {
                        if let Some(snap) = snap_opt.clone() {
                            div { class: "px-settings-overlay",
                                onclick: move |_| settings_open.set(false),
                                div { class: "px-settings-wrap",
                                    onclick: move |e| e.stop_propagation(),
                                    SettingsPanel {
                                        snap,
                                        listen_label: listen_label.clone(),
                                        light_mode: is_light,
                                        sidebar_expanded: is_expanded,
                                        sidebar_auto_expand: auto_expand_cfg,
                                        on_set_light_mode: set_light_mode,
                                        on_set_sidebar_expanded: set_sidebar_expanded,
                                        on_set_sidebar_auto_expand: set_sidebar_auto_expand,
                                        on_close: move |_| settings_open.set(false),
                                        on_dock: move |_| dock_settings(),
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

#[component]
fn SplitNodeView(
    node: SplitNode,
    active_pane: PaneId,
    tabbed_mode: bool,
    tabs_closable: bool,
    pane_count: usize,
    pane_zoomed: bool,
    zoom_target: Option<PaneId>,
    zoom_anim: bool,
    snap: Option<DashboardSnapshot>,
    logs_cache: HashMap<String, LogsResponse>,
    logs_loading: bool,
    listen_label: String,
    light_mode: bool,
    sidebar_expanded: bool,
    sidebar_auto_expand: SidebarAutoExpandConfig,
    inspector_open: bool,
    tab_menu_pane: Option<PaneId>,
    dragging: Option<DragPayload>,
    drag_hover: Option<(PaneId, DropZone)>,
    tab_drop_target: Option<(PaneId, usize)>,
    on_focus_pane: EventHandler<PaneId>,
    on_activate_tab: EventHandler<(PaneId, usize)>,
    on_close_tab: EventHandler<(PaneId, usize)>,
    on_open_tab_context: EventHandler<(PaneId, usize, f64, f64)>,
    on_toggle_tab_menu: EventHandler<PaneId>,
    on_open_tab_in_pane: EventHandler<(PaneId, NavView)>,
    on_split_pane: EventHandler<(PaneId, SplitAxis)>,
    on_start_tab_drag: EventHandler<(PaneId, TabId)>,
    on_end_drag: EventHandler<()>,
    on_hover_zone: EventHandler<Option<(PaneId, DropZone)>>,
    on_drop_zone: EventHandler<(PaneId, DropZone)>,
    on_hover_tab_drop: EventHandler<Option<(PaneId, usize)>>,
    on_drop_tab_at: EventHandler<(PaneId, usize)>,
    on_start_divider_drag: EventHandler<(SplitId, SplitAxis, f32, f64)>,
    on_reset_divider: EventHandler<SplitId>,
    on_nudge_divider: EventHandler<(SplitId, f32)>,
    on_open_logs: EventHandler<Option<String>>,
    on_set_peer_filter: EventHandler<(PaneId, PeerFilter)>,
    on_select_node: EventHandler<(PaneId, Option<String>)>,
    on_open_inspector: EventHandler<PaneId>,
    on_clear_log_filter: EventHandler<PaneId>,
    on_refresh_logs: EventHandler<Option<String>>,
    on_set_light_mode: EventHandler<bool>,
    on_set_sidebar_expanded: EventHandler<bool>,
    on_set_sidebar_auto_expand: EventHandler<SidebarAutoExpandConfig>,
) -> Element {
    let closing = use_context::<SplitClosing>();
    match node {
        SplitNode::Leaf(pane) => {
            let pid = pane.id;
            rsx! {
                PaneLeafView {
                    pane,
                    is_active_pane: active_pane == pid,
                    tabbed_mode,
                    tabs_closable,
                    pane_count,
                    pane_zoomed,
                    zoom_target,
                    zoom_anim,
                    snap,
                    logs_cache,
                    logs_loading,
                    listen_label,
                    light_mode,
                    sidebar_expanded,
                    sidebar_auto_expand,
                    inspector_open: inspector_open && active_pane == pid,
                    tab_menu_open: tab_menu_pane == Some(pid),
                    dragging,
                    drag_hover,
                    tab_drop_target,
                    on_focus_pane,
                    on_activate_tab,
                    on_close_tab,
                    on_open_tab_context,
                    on_toggle_tab_menu,
                    on_open_tab_in_pane,
                    on_split_pane,
                    on_start_tab_drag,
                    on_end_drag,
                    on_hover_zone,
                    on_drop_zone,
                    on_hover_tab_drop,
                    on_drop_tab_at,
                    on_open_logs,
                    on_set_peer_filter,
                    on_select_node,
                    on_open_inspector,
                    on_clear_log_filter,
                    on_refresh_logs,
                    on_set_light_mode,
                    on_set_sidebar_expanded,
                    on_set_sidebar_auto_expand,
                }
            }
        }
        SplitNode::Split {
            id,
            axis,
            ratio,
            first,
            second,
        } => {
            let container_cls = match axis {
                SplitAxis::Horizontal => "flex-1 min-w-0 min-h-0 flex flex-row",
                SplitAxis::Vertical => "flex-1 min-w-0 min-h-0 flex flex-col",
            };
            let divider_cls = match axis {
                SplitAxis::Horizontal => {
                    "group relative w-px shrink-0 bg-px-border cursor-col-resize select-none"
                }
                SplitAxis::Vertical => {
                    "group relative h-px shrink-0 bg-px-border cursor-row-resize select-none"
                }
            };
            let hit_cls = match axis {
                SplitAxis::Horizontal => {
                    "absolute inset-y-0 -left-1 -right-1 z-10 flex items-center justify-center"
                }
                SplitAxis::Vertical => {
                    "absolute inset-x-0 -top-1 -bottom-1 z-10 flex items-center justify-center"
                }
            };
            let handle_cls = match axis {
                SplitAxis::Horizontal => {
                    "w-[2px] h-full bg-transparent group-hover:bg-px-crimson transition-colors"
                }
                SplitAxis::Vertical => {
                    "h-[2px] w-full bg-transparent group-hover:bg-px-crimson transition-colors"
                }
            };
            // Zoomed: the side holding the zoomed pane takes everything, the other side nothing.
            let zoom_side = zoom_target.map(|z| first.find_pane(z).is_some());
            let closing_side = (*closing.0.read())
                .filter(|(sid, _)| *sid == id)
                .map(|(_, first_side)| first_side);
            let (grow_first, grow_second) = match zoom_side {
                Some(true) => (1.0, 0.0),
                Some(false) => (0.0, 1.0),
                None => (ratio, 1.0 - ratio),
            };
            let first_style = format!("flex: {:.4} 1 0%;", grow_first);
            let second_style = format!("flex: {:.4} 1 0%;", grow_second);
            // px-half keeps a side from being squeezed below a usable pane (see the stylesheet); not while a side is
            // zoomed away or closing, when it has to reach nothing.
            let half_cls = if zoom_anim {
                "px-split-anim relative min-w-0 min-h-0 flex overflow-hidden"
            } else if zoom_side.is_none() && closing_side.is_none() {
                "px-half relative flex overflow-hidden"
            } else {
                "relative min-w-0 min-h-0 flex overflow-hidden"
            };
            let divider_cls = if zoom_side.is_some() {
                format!("{divider_cls} opacity-0 pointer-events-none")
            } else {
                divider_cls.to_string()
            };

            rsx! {
                div {
                    class: "{container_cls}",
                    "data-split-id": "{id}",
                    div { class: "{half_cls}", style: "{first_style}",
                        if closing_side == Some(true) {
                            SplitCloseOverlay {}
                        }
                        SplitNodeView {
                            node: *first,
                            active_pane,
                            tabbed_mode,
                            tabs_closable,
                            pane_count,
                            pane_zoomed,
                            zoom_target,
                            zoom_anim,
                            snap: snap.clone(),
                            logs_cache: logs_cache.clone(),
                            logs_loading,
                            listen_label: listen_label.clone(),
                            light_mode,
                            sidebar_expanded,
                            sidebar_auto_expand,
                            inspector_open,
                            tab_menu_pane,
                            dragging,
                            drag_hover,
                            tab_drop_target,
                            on_focus_pane,
                            on_activate_tab,
                            on_close_tab,
                            on_open_tab_context,
                            on_toggle_tab_menu,
                            on_open_tab_in_pane,
                            on_split_pane,
                            on_start_tab_drag,
                            on_end_drag,
                            on_hover_zone,
                            on_drop_zone,
                            on_hover_tab_drop,
                            on_drop_tab_at,
                            on_start_divider_drag,
                            on_reset_divider,
                            on_nudge_divider,
                            on_open_logs,
                            on_set_peer_filter,
                            on_select_node,
                            on_open_inspector,
                            on_clear_log_filter,
                            on_refresh_logs,
                            on_set_light_mode,
                            on_set_sidebar_expanded,
                            on_set_sidebar_auto_expand,
                        }
                    }

                    div {
                        role: "separator",
                        "aria-orientation": if axis == SplitAxis::Horizontal { "vertical" } else { "horizontal" },
                        title: "Drag to resize · Double-click to reset · Arrow keys when focused",
                        tabindex: "0",
                        class: "{divider_cls}",
                        onkeydown: move |ev: KeyboardEvent| {
                            let step = match (axis, ev.key()) {
                                (SplitAxis::Horizontal, Key::ArrowLeft) | (SplitAxis::Vertical, Key::ArrowUp) => -0.03,
                                (SplitAxis::Horizontal, Key::ArrowRight) | (SplitAxis::Vertical, Key::ArrowDown) => 0.03,
                                _ => return,
                            };
                            ev.prevent_default();
                            on_nudge_divider.call((id, ratio + step));
                        },
                        onmousedown: move |ev: MouseEvent| {
                            if ev.trigger_button() != Some(MouseButton::Primary) {
                                return;
                            }
                            ev.prevent_default();
                            let coords = ev.client_coordinates();
                            let coord = match axis {
                                SplitAxis::Horizontal => coords.x,
                                SplitAxis::Vertical => coords.y,
                            };
                            on_start_divider_drag.call((id, axis, ratio, coord));
                        },
                        ondoubleclick: move |_| on_reset_divider.call(id),
                        span { class: "{hit_cls}",
                            span { class: "{handle_cls}" }
                        }
                    }

                    div { class: "{half_cls}", style: "{second_style}",
                        if closing_side == Some(false) {
                            SplitCloseOverlay {}
                        }
                        SplitNodeView {
                            node: *second,
                            active_pane,
                            tabbed_mode,
                            tabs_closable,
                            pane_count,
                            pane_zoomed,
                            zoom_target,
                            zoom_anim,
                            snap,
                            logs_cache,
                            logs_loading,
                            listen_label,
                            light_mode,
                            sidebar_expanded,
                            sidebar_auto_expand,
                            inspector_open,
                            tab_menu_pane,
                            dragging,
                            drag_hover,
                            tab_drop_target,
                            on_focus_pane,
                            on_activate_tab,
                            on_close_tab,
                            on_open_tab_context,
                            on_toggle_tab_menu,
                            on_open_tab_in_pane,
                            on_split_pane,
                            on_start_tab_drag,
                            on_end_drag,
                            on_hover_zone,
                            on_drop_zone,
                            on_hover_tab_drop,
                            on_drop_tab_at,
                            on_start_divider_drag,
                            on_reset_divider,
                            on_nudge_divider,
                            on_open_logs,
                            on_set_peer_filter,
                            on_select_node,
                            on_open_inspector,
                            on_clear_log_filter,
                            on_refresh_logs,
                            on_set_light_mode,
                            on_set_sidebar_expanded,
                            on_set_sidebar_auto_expand,
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn PaneLeafView(
    pane: PaneGroup,
    is_active_pane: bool,
    tabbed_mode: bool,
    tabs_closable: bool,
    pane_count: usize,
    pane_zoomed: bool,
    zoom_target: Option<PaneId>,
    zoom_anim: bool,
    snap: Option<DashboardSnapshot>,
    logs_cache: HashMap<String, LogsResponse>,
    logs_loading: bool,
    listen_label: String,
    light_mode: bool,
    sidebar_expanded: bool,
    sidebar_auto_expand: SidebarAutoExpandConfig,
    inspector_open: bool,
    tab_menu_open: bool,
    dragging: Option<DragPayload>,
    drag_hover: Option<(PaneId, DropZone)>,
    tab_drop_target: Option<(PaneId, usize)>,
    on_focus_pane: EventHandler<PaneId>,
    on_activate_tab: EventHandler<(PaneId, usize)>,
    on_close_tab: EventHandler<(PaneId, usize)>,
    on_open_tab_context: EventHandler<(PaneId, usize, f64, f64)>,
    on_toggle_tab_menu: EventHandler<PaneId>,
    on_open_tab_in_pane: EventHandler<(PaneId, NavView)>,
    on_split_pane: EventHandler<(PaneId, SplitAxis)>,
    on_start_tab_drag: EventHandler<(PaneId, TabId)>,
    on_end_drag: EventHandler<()>,
    on_hover_zone: EventHandler<Option<(PaneId, DropZone)>>,
    on_drop_zone: EventHandler<(PaneId, DropZone)>,
    on_hover_tab_drop: EventHandler<Option<(PaneId, usize)>>,
    on_drop_tab_at: EventHandler<(PaneId, usize)>,
    on_open_logs: EventHandler<Option<String>>,
    on_set_peer_filter: EventHandler<(PaneId, PeerFilter)>,
    on_select_node: EventHandler<(PaneId, Option<String>)>,
    on_open_inspector: EventHandler<PaneId>,
    on_clear_log_filter: EventHandler<PaneId>,
    on_refresh_logs: EventHandler<Option<String>>,
    on_set_light_mode: EventHandler<bool>,
    on_set_sidebar_expanded: EventHandler<bool>,
    on_set_sidebar_auto_expand: EventHandler<SidebarAutoExpandConfig>,
) -> Element {
    let pane_id = pane.id;
    let active_tab = pane.active().cloned();
    let hover_zone = drag_hover.and_then(|(pid, z)| (pid == pane_id).then_some(z));
    use_context_provider(|| super::inspector::InspectorInPane);
    let host = use_context::<InspectorHost>();
    let _ = inspector_open; // the window's flag; this pane decides below whether the inspector is its own
    let owns_inspector = host.panes.read().contains(&pane_id);
    let selection = active_tab
        .as_ref()
        .filter(|t| matches!(t.view, NavView::Topology | NavView::Peers))
        .map(|t| (t.selected_node.clone(), t.selected_peer.clone()))
        .filter(|(n, p)| n.is_some() || p.is_some());
    let inspector_here = owns_inspector && selection.is_some();
    let inspector_snap = if inspector_here { snap.clone() } else { None };

    // while a tab is held over one of this pane's edges, the pane's own content moves over to make room there
    let pane_cls = match hover_zone {
        Some(DropZone::Left) => "px-pane px-pane-room-l relative flex-1 min-w-0 min-h-0 flex flex-col bg-px-canvas overflow-hidden",
        Some(DropZone::Right) => "px-pane px-pane-room-r relative flex-1 min-w-0 min-h-0 flex flex-col bg-px-canvas overflow-hidden",
        Some(DropZone::Top) => "px-pane px-pane-room-t relative flex-1 min-w-0 min-h-0 flex flex-col bg-px-canvas overflow-hidden",
        Some(DropZone::Bottom) => "px-pane px-pane-room-b relative flex-1 min-w-0 min-h-0 flex flex-col bg-px-canvas overflow-hidden",
        _ => "px-pane relative flex-1 min-w-0 min-h-0 flex flex-col bg-px-canvas overflow-hidden",
    };
    let page_heading = active_tab.as_ref().map(|t| (t.view, t.view.title()));
    let _ = zoom_anim; // used by the split around this pane, not by the pane itself
    let pane_zoomed = pane_zoomed && zoom_target == Some(pane_id);
    let show_pane_ctl = pane_count > 1 && (zoom_target.is_none() || pane_zoomed);
    rsx! {
        div {
            class: "{pane_cls}",
            "data-pane-active": if is_active_pane { "1" } else { "0" },
            onmouseenter: move |_| {
                if tabbed_mode && !is_active_pane && dragging.is_none() {
                    on_focus_pane.call(pane_id);
                }
            },
            onmousedown: move |_| {
                if !is_active_pane {
                    on_focus_pane.call(pane_id);
                }
            },
            // Every pane group renders its own tab strip in tabbed mode
            if tabbed_mode {
                PaneTabStrip {
                    pane: pane.clone(),
                    is_active_pane,
                    closable: tabs_closable,
                    pane_count,
                    pane_zoomed,
                    show_pane_ctl,
                    tab_menu_open,
                    dragging,
                    tab_drop_target,
                    on_activate_tab,
                    on_close_tab,
                    on_open_tab_context,
                    on_toggle_tab_menu,
                    on_open_tab_in_pane,
                    on_split_pane,
                    on_start_tab_drag,
                    on_end_drag,
                    on_hover_tab_drop,
                    on_drop_tab_at,
                }
            }

            // Pane content
            div { class: "px-pane-body relative flex-1 min-h-0 flex flex-col overflow-hidden",
                // the page and, beside it, the inspector when it belongs to this pane
                div { class: "px-pane-row",
                main { class: "px-pane-scroll flex-1 min-w-0 p-5 overflow-auto",
                    if !tabbed_mode {
                        if let Some((view, heading)) = page_heading {
                            h1 { class: if view == NavView::Topology { "px-page-title" } else { "px-page-title px-page" },
                                span { class: "px-page-title-icon", "aria-hidden": "true", {nav_icon(view)} }
                                "{heading}"
                            }
                        }
                    }
                    if let Some(tab) = active_tab {
                        PaneViewBody {
                            pane_id,
                            tab,
                            snap,
                            logs_cache,
                            logs_loading,
                            listen_label,
                            light_mode,
                            sidebar_expanded,
                            sidebar_auto_expand,
                            inspector_open: inspector_here,
                            on_open_logs,
                            on_set_peer_filter,
                            on_select_node,
                            on_open_inspector,
                            on_clear_log_filter,
                            on_refresh_logs,
                            on_set_light_mode,
                            on_set_sidebar_expanded,
                            on_set_sidebar_auto_expand,
                        }
                    }
                }
                if let (Some(snap), Some((selected_node, selected_peer))) = (inspector_snap, selection) {
                    InspectorDrawer {
                        snap,
                        selected_node,
                        selected_peer,
                        on_close: move |_| host.set.call((pane_id, false)),
                        on_jump_logs: move |peer: String| on_open_logs.call(Some(peer)),
                    }
                }
                }

                // Drag-and-drop split placement overlay (Zed / VS Code style)
                if dragging.is_some() {
                    PaneDropOverlay {
                        pane_id,
                        hover_zone,
                        on_hover_zone,
                        on_drop_zone,
                    }
                }
            }
        }
    }
}

#[component]
fn PaneDropOverlay(
    pane_id: PaneId,
    hover_zone: Option<DropZone>,
    on_hover_zone: EventHandler<Option<(PaneId, DropZone)>>,
    on_drop_zone: EventHandler<(PaneId, DropZone)>,
) -> Element {
    let preview_cls = match hover_zone {
        Some(DropZone::Left) => Some(("px-drop-slot top-0 bottom-0 left-0 w-1/2", "New pane here")),
        Some(DropZone::Right) => {
            Some(("px-drop-slot top-0 bottom-0 right-0 w-1/2", "New pane here"))
        }
        Some(DropZone::Top) => Some(("px-drop-slot left-0 right-0 top-0 h-1/2", "New pane here")),
        Some(DropZone::Bottom) => Some((
            "px-drop-slot left-0 right-0 bottom-0 h-1/2",
            "New pane here",
        )),
        Some(DropZone::Center) => Some((
            "px-drop-slot px-drop-slot-over inset-0",
            "Add as a tab here",
        )),
        None => None,
    };

    rsx! {
        div { class: "absolute inset-0 z-20",
            if let Some((pos_cls, label)) = preview_cls {
                div { class: "pointer-events-none absolute {pos_cls} flex items-center justify-center",
                    span { class: "px-3 py-1 rounded-full bg-px-surface border border-px-border-strong text-xs font-medium text-px-ink-2",
                        "{label}"
                    }
                }
            }

            // 5 hit regions: Top, Bottom, Left, Right, Center
            div {
                class: "absolute inset-x-0 top-0 h-[22%]",
                ondragover: move |ev: DragEvent| {
                    ev.prevent_default();
                    on_hover_zone.call(Some((pane_id, DropZone::Top)));
                },
                ondrop: move |ev: DragEvent| {
                    ev.prevent_default();
                    on_drop_zone.call((pane_id, DropZone::Top));
                },
            }
            div {
                class: "absolute inset-x-0 bottom-0 h-[22%]",
                ondragover: move |ev: DragEvent| {
                    ev.prevent_default();
                    on_hover_zone.call(Some((pane_id, DropZone::Bottom)));
                },
                ondrop: move |ev: DragEvent| {
                    ev.prevent_default();
                    on_drop_zone.call((pane_id, DropZone::Bottom));
                },
            }
            div {
                class: "absolute inset-y-[22%] left-0 w-[26%]",
                ondragover: move |ev: DragEvent| {
                    ev.prevent_default();
                    on_hover_zone.call(Some((pane_id, DropZone::Left)));
                },
                ondrop: move |ev: DragEvent| {
                    ev.prevent_default();
                    on_drop_zone.call((pane_id, DropZone::Left));
                },
            }
            div {
                class: "absolute inset-y-[22%] right-0 w-[26%]",
                ondragover: move |ev: DragEvent| {
                    ev.prevent_default();
                    on_hover_zone.call(Some((pane_id, DropZone::Right)));
                },
                ondrop: move |ev: DragEvent| {
                    ev.prevent_default();
                    on_drop_zone.call((pane_id, DropZone::Right));
                },
            }
            div {
                class: "absolute inset-y-[22%] inset-x-[26%]",
                ondragover: move |ev: DragEvent| {
                    ev.prevent_default();
                    on_hover_zone.call(Some((pane_id, DropZone::Center)));
                },
                ondrop: move |ev: DragEvent| {
                    ev.prevent_default();
                    on_drop_zone.call((pane_id, DropZone::Center));
                },
            }
        }
    }
}

#[component]
fn PaneViewBody(
    pane_id: PaneId,
    tab: TabInstance,
    snap: Option<DashboardSnapshot>,
    logs_cache: HashMap<String, LogsResponse>,
    logs_loading: bool,
    listen_label: String,
    light_mode: bool,
    sidebar_expanded: bool,
    sidebar_auto_expand: SidebarAutoExpandConfig,
    inspector_open: bool,
    on_open_logs: EventHandler<Option<String>>,
    on_set_peer_filter: EventHandler<(PaneId, PeerFilter)>,
    on_select_node: EventHandler<(PaneId, Option<String>)>,
    on_open_inspector: EventHandler<PaneId>,
    on_clear_log_filter: EventHandler<PaneId>,
    on_refresh_logs: EventHandler<Option<String>>,
    on_set_light_mode: EventHandler<bool>,
    on_set_sidebar_expanded: EventHandler<bool>,
    on_set_sidebar_auto_expand: EventHandler<SidebarAutoExpandConfig>,
) -> Element {
    let Some(snap) = snap else {
        return rsx! {
            super::components::Loading { text: "Waiting for the gateway…" }
        };
    };

    match tab.view {
        NavView::Overview => rsx! {
            OverviewPanel {
                snap,
                on_open_logs: move |_| on_open_logs.call(None),
            }
        },
        NavView::Topology if snap.topology.peers.is_empty() && snap.topology.targets.is_empty() => {
            rsx! {
                div { class: "px-page",
                    div { class: "px-panel",
                        super::components::EmptyState {
                            title: "Nothing to map yet",
                            detail: "The map shows each peer, its grants and what they reach. Add a peer on the gateway to start it:",
                            svg: super::figures::FIG_DEVICE,
                            super::components::CopyCommand { cmd: "parallax peer add <name>" }
                        }
                    }
                }
            }
        }
        NavView::Topology => rsx! {
            TopologyPanel {
                topology: snap.topology.clone(),
                selected_node: tab.selected_node.clone(),
                inspector_open,
                on_select: move |id| on_select_node.call((pane_id, id)),
                on_open_inspector: move |_| on_open_inspector.call(pane_id),
            }
        },
        NavView::Peers => rsx! {
            PeersPanel {
                snap,
                filter: tab.peer_filter,
                selected_peer: tab.selected_peer.clone(),
                on_filter: move |f| on_set_peer_filter.call((pane_id, f)),
                on_select_peer: move |name: String| {
                    on_select_node.call((pane_id, Some(format!("peer:{name}"))));
                },
            }
        },
        NavView::Grants => rsx! {
            GrantsPanel { grants: snap.grants.clone() }
        },
        NavView::Networks => rsx! {
            NetworksServicesPanel { snap }
        },
        NavView::Logs => {
            let logs = logs_cache.get(&tab.log_peer_filter).cloned();
            let refresh_peer =
                (!tab.log_peer_filter.is_empty()).then(|| tab.log_peer_filter.clone());
            rsx! {
                LogsPanel {
                    logs,
                    peer_filter: tab.log_peer_filter.clone(),
                    refreshing: logs_loading,
                    on_clear_filter: move |_| on_clear_log_filter.call(pane_id),
                    on_refresh: move |_| on_refresh_logs.call(refresh_peer.clone()),
                }
            }
        }
        NavView::Settings => rsx! {
            SettingsPanel {
                snap,
                listen_label,
                light_mode,
                sidebar_expanded,
                sidebar_auto_expand,
                on_set_light_mode,
                on_set_sidebar_expanded,
                on_set_sidebar_auto_expand,
            }
        },
    }
}

#[component]
fn NotificationPopover(
    items: Vec<NotificationItem>,
    apply_busy: bool,
    on_retry_apply: EventHandler<()>,
    on_dismiss_error: EventHandler<()>,
    on_close: EventHandler<()>,
    /// `Some(expanded)` when opened from the sidebar: it then sits beside the sidebar, not under the bell.
    #[props(default)]
    rail: Option<bool>,
) -> Element {
    let pos = match rail {
        None => "sm:absolute sm:inset-auto sm:right-0 sm:top-full sm:mt-1.5",
        Some(false) => "sm:fixed sm:inset-auto sm:left-14 sm:ml-2 sm:bottom-[90px]",
        Some(true) => "sm:fixed sm:inset-auto sm:left-56 sm:ml-2 sm:bottom-[90px]",
    };
    let err_count = items
        .iter()
        .filter(|i| i.severity == NotificationSeverity::Error)
        .count();
    let warn_count = items
        .iter()
        .filter(|i| i.severity == NotificationSeverity::Warning)
        .count();
    let info_count = items
        .iter()
        .filter(|i| i.severity == NotificationSeverity::Info)
        .count();

    rsx! {
        // Backdrop (translucent sheet backdrop on mobile, invisible click-away on desktop)
        div {
            class: "px-pop-scrim px-scrim-bg sm:bg-transparent fixed inset-0 z-40",
            onclick: move |_| on_close.call(()),
        }
        div {
            role: "dialog",
            "aria-label": "Notifications",
            class: "px-pop fixed inset-x-0 bottom-0 z-50 {pos} sm:w-96 max-h-[80dvh] sm:max-h-[480px] rounded-t-2xl sm:rounded-xl bg-px-surface border-t sm:border-t-0 border-px-border flex flex-col overflow-hidden pb-safe sm:pb-0",
            onclick: move |e| e.stop_propagation(),
            div { class: "sm:hidden flex justify-center pt-2.5 pb-0.5 shrink-0",
                span { class: "w-9 h-1 rounded-full bg-px-border-strong" }
            }
            div { class: "px-4 py-3 border-b border-px-border flex items-center justify-between gap-2 shrink-0",
                div { class: "flex items-center gap-2 min-w-0",
                    span { class: "text-sm font-semibold text-px-ink", "Notifications" }
                    if err_count > 0 {
                        span { class: "px-status px-status-err", "{err_count} error" }
                    }
                    if warn_count > 0 {
                        span { class: "px-status px-status-wait", "{warn_count} warning" }
                    }
                    if info_count > 0 {
                        span { class: "px-status px-status-info", "{info_count} info" }
                    }
                }
                button {
                    r#type: "button",
                    "aria-label": "Close notifications",
                    class: "px-close -mr-1.5",
                    onclick: move |_| on_close.call(()),
                    IconClose {}
                }
            }

            div { class: "p-3 overflow-y-auto overscroll-contain space-y-2",
                if items.is_empty() {
                    div { class: "py-6 text-center space-y-1",
                        div { class: "text-xs font-medium text-px-ink", "All clear" }
                        div { class: "text-xs text-px-muted", "No active errors, warnings, or notices." }
                    }
                } else {
                    for item in items {
                        {
                            let (dot_cls, box_cls, title_cls) = match item.severity {
                                NotificationSeverity::Error => (
                                    "bg-px-crimson",
                                    "bg-px-crimson-soft border-px-crimson-ring",
                                    "text-px-crimson",
                                ),
                                NotificationSeverity::Warning => (
                                    "bg-px-amber",
                                    "bg-px-amber-soft border-px-border",
                                    "text-px-amber",
                                ),
                                NotificationSeverity::Info => (
                                    "bg-px-ts",
                                    "bg-px-ts-soft border-px-border",
                                    "text-px-ts",
                                ),
                            };
                            let is_api_err = item.id == "api-error";
                            rsx! {
                                div {
                                    key: "{item.id}",
                                    class: "p-3 rounded-lg border text-xs space-y-2 {box_cls}",
                                    div { class: "flex items-start justify-between gap-2",
                                        div { class: "flex items-start gap-2 min-w-0",
                                            span { class: "w-2 h-2 rounded-full mt-1 shrink-0 {dot_cls}" }
                                            div { class: "min-w-0 space-y-0.5",
                                                div { class: "font-semibold {title_cls}", "{item.title}" }
                                                div { class: "text-px-ink break-words", "{item.detail}" }
                                            }
                                        }
                                        if is_api_err {
                                            button {
                                                r#type: "button",
                                                "aria-label": "Dismiss error",
                                                class: "px-close px-close-sm -mr-1 -mt-0.5",
                                                onclick: move |_| on_dismiss_error.call(()),
                                                IconClose {}
                                            }
                                        }
                                    }
                                    if item.action_retry_apply {
                                        div { class: "pt-0.5",
                                            ActionButton {
                                                label: "Retry Apply".to_string(),
                                                variant: ButtonVariant::Primary,
                                                busy: apply_busy,
                                                onclick: move |_| on_retry_apply.call(()),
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
    }
}

/// Sign out in the phone's navigation drawer: neutral sidebar row on first tap ("Tap again to sign out") so
/// thumb taps don't accidentally end the session.
#[component]
fn SheetSignOut(on_logout: EventHandler<MouseEvent>) -> Element {
    let mut armed = use_signal(|| false);
    let is_armed = *armed.read();
    let label = if is_armed {
        "Tap again to sign out"
    } else {
        "Sign out"
    };
    let cls = if is_armed {
        "w-full min-h-[44px] px-3 rounded-lg bg-px-crimson text-white flex items-center gap-3 text-sm font-medium transition cursor-pointer"
    } else {
        "w-full min-h-[44px] px-3 rounded-lg text-px-ink-2 hover:text-px-ink hover:bg-px-hover flex items-center gap-3 text-sm font-medium transition cursor-pointer"
    };
    rsx! {
        button {
            r#type: "button",
            class: "{cls}",
            onclick: move |e| {
                if is_armed {
                    on_logout.call(e);
                } else {
                    armed.set(true);
                }
            },
            span { class: "flex items-center justify-center shrink-0",
                Kubai { name: "log-out" }
            }
            span { class: "truncate", "{label}" }
        }
    }
}

#[component]
fn MobileNavDrawer(
    open: bool,
    active_view: NavView,
    settings_open: bool,
    status_word: String,
    status_dot_bg: String,
    listen_label: String,
    rev_text: String,
    on_navigate: EventHandler<NavView>,
    on_logout: EventHandler<MouseEvent>,
    on_close: EventHandler<()>,
) -> Element {
    rsx! {
        // The drawer lies under the page and never moves; the page slides off it (see .px-drawer-page). While
        // open, the strip of page still showing closes it when tapped.
        div {
            class: if open { "px-drawer md:hidden px-drawer-on" } else { "px-drawer md:hidden" },
            role: "dialog",
            "aria-label": "Navigation menu",
            "aria-hidden": if open { "false" } else { "true" },
            if open {
                div { class: "px-drawer-catch", onclick: move |_| on_close.call(()) }
            }
            nav {
                class: "px-drawer-nav bg-px-rail flex flex-col justify-between pt-safe pb-safe select-none",
                "aria-label": "Primary navigation",
                div { class: "flex flex-col min-h-0 flex-1",
                    // Brand header (mirrors desktop expanded sidebar top row)
                    div { class: "h-11 px-3 border-b border-px-border/60 flex items-center justify-between gap-2 shrink-0",
                        button {
                            r#type: "button",
                            "aria-label": "Go to Overview",
                            class: "flex items-center gap-2 py-1 rounded-lg cursor-pointer",
                            onclick: move |_| on_navigate.call(NavView::Overview),
                            BeadSolo { size: 20 }
                            ParallaxWordmark { height: 15 }
                        }
                        button {
                            r#type: "button",
                            "aria-label": "Close navigation menu",
                            class: "px-close -mr-1.5",
                            onclick: move |_| on_close.call(()),
                            IconClose {}
                        }
                    }

                    // Primary views (exact same order as desktop sidebar)
                    div { class: "flex-1 min-h-0 overflow-y-auto overscroll-contain p-2.5 space-y-1",
                        for section in NavSection::ALL.iter() {
                            for item in NavView::in_section(*section) {
                                {
                                    let target = *item;
                                    let active = !settings_open && active_view == target;
                                    let row_cls = if active {
                                        "px-rail-active text-px-ink"
                                    } else {
                                        "text-px-ink-2 hover:text-px-ink hover:bg-px-hover"
                                    };
                                    rsx! {
                                        button {
                                            key: "drawer-{target.path()}",
                                            r#type: "button",
                                            "aria-current": if active { "page" } else { "false" },
                                            class: "w-full min-h-[44px] px-3 rounded-lg flex items-center gap-3 text-sm font-medium transition cursor-pointer {row_cls}",
                                            onclick: move |_| on_navigate.call(target),
                                            span { class: "flex items-center justify-center shrink-0",
                                                {nav_icon_for(target, active)}
                                            }
                                            span { class: "truncate", "{target.title()}" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // Bottom utility group (mirrors desktop simple-layout sidebar footer)
                div { class: "p-2.5 pt-2 border-t border-px-border/60 space-y-1 shrink-0",
                    button {
                        r#type: "button",
                        class: "w-full min-h-[44px] px-2.5 rounded-lg hover:bg-px-hover flex items-center gap-2.5 text-left transition cursor-pointer",
                        onclick: move |_| on_navigate.call(NavView::Overview),
                        span { class: "relative shrink-0 size-7",
                            span { class: "px-bead-icon relative size-7 flex items-center justify-center", "data-bead": "",
                                BeadOutline { size: 18 }
                            }
                            span { class: "px-bead-dot {status_dot_bg}" }
                        }
                        span { class: "min-w-0",
                            span { class: "block text-xs font-medium text-px-ink-2 truncate leading-4", "{status_word} · {rev_text}" }
                            span { class: "block text-xs tabular-mono text-px-muted truncate leading-4", "{listen_label}" }
                        }
                    }
                    button {
                        r#type: "button",
                        "aria-current": if settings_open { "page" } else { "false" },
                        class: if settings_open {
                            "px-rail-active w-full min-h-[44px] px-3 rounded-lg flex items-center gap-3 text-sm font-medium text-px-ink transition cursor-pointer"
                        } else {
                            "w-full min-h-[44px] px-3 rounded-lg flex items-center gap-3 text-sm font-medium text-px-ink-2 hover:text-px-ink hover:bg-px-hover transition cursor-pointer"
                        },
                        onclick: move |_| on_navigate.call(NavView::Settings),
                        span { class: "flex items-center justify-center shrink-0",
                            {nav_icon_for(NavView::Settings, settings_open)}
                        }
                        span { class: "truncate", "Settings" }
                    }
                    SheetSignOut { on_logout }
                }
            }
        }
    }
}

#[component]
fn SidebarLayoutsAutocomplete(
    enabled: bool,
    expanded: bool,
    open: bool,
    layouts: Vec<SavedLayout>,
    active_name: Option<String>,
    on_open_change: EventHandler<bool>,
    on_save: EventHandler<String>,
    on_load: EventHandler<SavedLayout>,
    on_delete: EventHandler<String>,
) -> Element {
    let mut query = use_signal(String::new);
    let mut highlight = use_signal(|| 0usize);
    // nothing to save or load while tabs and splits are off
    if !enabled {
        return rsx! {};
    }

    let q_val = query.read().clone();
    let trimmed = q_val.trim().to_string();
    let q_lower = trimmed.to_lowercase();

    let filtered: Vec<SavedLayout> = layouts
        .iter()
        .filter(|l| q_lower.is_empty() || l.name.to_lowercase().contains(&q_lower))
        .cloned()
        .collect();
    let exact_match = !trimmed.is_empty()
        && layouts
            .iter()
            .any(|l| l.name.eq_ignore_ascii_case(&trimmed));
    let show_save_row = !trimmed.is_empty();
    let total_options = filtered.len() + usize::from(show_save_row);
    let cur_highlight = if total_options == 0 {
        0
    } else {
        (*highlight.read()).min(total_options - 1)
    };

    let placeholder = match active_name.as_deref() {
        Some(name) => format!("Layout: {name}"),
        None => "Name this layout…".to_string(),
    };

    let filtered_for_key = filtered.clone();
    let trimmed_for_key = trimmed.clone();
    let handle_keydown = move |ev: KeyboardEvent| match ev.key() {
        Key::ArrowDown => {
            ev.prevent_default();
            if !open {
                on_open_change.call(true);
            }
            if total_options > 0 {
                let next = (cur_highlight + 1) % total_options;
                highlight.set(next);
            }
        }
        Key::ArrowUp => {
            ev.prevent_default();
            if !open {
                on_open_change.call(true);
            }
            if total_options > 0 {
                let next = if cur_highlight == 0 {
                    total_options - 1
                } else {
                    cur_highlight - 1
                };
                highlight.set(next);
            }
        }
        Key::Enter => {
            ev.prevent_default();
            let names_existing = !trimmed_for_key.is_empty()
                && filtered_for_key
                    .iter()
                    .any(|l| l.name.eq_ignore_ascii_case(&trimmed_for_key));
            if names_existing && show_save_row {
                // the whole name of a saved layout was typed: that is "save over it", not "open it"
                on_save.call(trimmed_for_key.clone());
                query.set(String::new());
                highlight.set(0);
            } else if let Some(layout) = filtered_for_key.get(cur_highlight) {
                on_load.call(layout.clone());
                query.set(String::new());
                highlight.set(0);
            } else if show_save_row {
                on_save.call(trimmed_for_key.clone());
                query.set(String::new());
                highlight.set(0);
            }
        }
        Key::Escape => {
            ev.prevent_default();
            query.set(String::new());
            highlight.set(0);
            on_open_change.call(false);
        }
        _ => {}
    };

    let listbox = rsx! {
        div {
            role: "listbox",
            "aria-label": "Saved split layouts",
            class: "max-h-60 overflow-y-auto p-1 space-y-0.5",
            if filtered.is_empty() && !show_save_row {
                div { class: "px-2.5 py-3 text-center text-xs text-px-muted",
                    "Type a name and press Enter to save the current layout."
                }
            } else {
                for (i, layout) in filtered.iter().enumerate() {
                    {
                        let layout_for_load = layout.clone();
                        let name_for_delete = layout.name.clone();
                        let pane_count = layout.workspace.pane_count();
                        let tab_count = layout.workspace.tab_count();
                        let is_hl = i == cur_highlight;
                        let is_current = active_name.as_deref() == Some(layout.name.as_str());
                        let row_cls = if is_hl {
                            "bg-px-hover text-px-ink"
                        } else {
                            "text-px-ink-2 hover:bg-px-hover hover:text-px-ink"
                        };
                        rsx! {
                            div {
                                key: "layout-opt-{layout.name}",
                                role: "option",
                                "aria-selected": if is_hl { "true" } else { "false" },
                                class: "group flex items-center justify-between gap-1.5 px-2 py-1.5 rounded-lg transition {row_cls}",
                                onmouseenter: move |_| highlight.set(i),
                                button {
                                    r#type: "button",
                                    class: "flex-1 min-w-0 text-left cursor-pointer",
                                    onclick: move |_| {
                                        on_load.call(layout_for_load.clone());
                                        query.set(String::new());
                                        highlight.set(0);
                                    },
                                    div { class: "flex items-center gap-1.5 min-w-0",
                                        span { class: "text-xs font-medium text-px-ink truncate", "{layout.name}" }
                                        if is_current {
                                            span { class: "w-1.5 h-1.5 rounded-full bg-px-crimson shrink-0" }
                                        }
                                    }
                                    div { class: "text-xs tabular-mono text-px-muted",
                                        "{pane_count}p · {tab_count}t"
                                    }
                                }
                                button {
                                    r#type: "button",
                                    title: "Delete layout",
                                    "aria-label": "Delete layout {layout.name}",
                                    class: "w-5 h-5 rounded text-px-muted hover:text-px-crimson hover:bg-px-crimson-soft flex items-center justify-center cursor-pointer shrink-0 opacity-60 group-hover:opacity-100 transition",
                                    onclick: move |ev: MouseEvent| {
                                        ev.stop_propagation();
                                        on_delete.call(name_for_delete.clone());
                                    },
                                    IconClose {}
                                }
                            }
                        }
                    }
                }
                if show_save_row {
                    {
                        let save_idx = filtered.len();
                        let save_name = trimmed.clone();
                        let is_hl = cur_highlight == save_idx;
                        let action_label = if exact_match {
                            format!("Update \"{trimmed}\"")
                        } else {
                            format!("Save current as \"{trimmed}\"")
                        };
                        let row_cls = if is_hl {
                            "bg-px-crimson-soft border-px-crimson-ring text-px-ink"
                        } else {
                            "border-transparent text-px-ink-2 hover:bg-px-hover hover:text-px-ink"
                        };
                        rsx! {
                            if !filtered.is_empty() {
                                div { class: "border-t border-px-border my-1" }
                            }
                            button {
                                r#type: "button",
                                role: "option",
                                "aria-selected": if is_hl { "true" } else { "false" },
                                class: "w-full px-2 py-1.5 rounded-lg border text-left text-xs font-medium flex items-center gap-1.5 transition cursor-pointer {row_cls}",
                                onmouseenter: move |_| highlight.set(save_idx),
                                onclick: move |_| {
                                    on_save.call(save_name.clone());
                                    query.set(String::new());
                                    highlight.set(0);
                                },
                                span { class: "text-px-crimson shrink-0 flex", IconPlus {} }
                                span { class: "truncate", "{action_label}" }
                            }
                        }
                    }
                }
            }
        }
    };

    // fixed to the viewport beside the button: the sidebar clips anything drawn inside it
    let pop_cls = if expanded {
        "fixed left-56 bottom-[178px] ml-2 z-40 w-64 px-panel px-pop overflow-hidden"
    } else {
        "fixed left-14 bottom-[178px] ml-2 z-40 w-64 px-panel px-pop overflow-hidden"
    };
    rsx! {
        RailButton {
            label: "Layouts",
            active: open,
            expanded,
            onclick: move |_| on_open_change.call(!open),
            IconBookmark {}
        }
                if open {
                    div {
                        class: "fixed inset-0 z-30",
                        onclick: move |_| on_open_change.call(false),
                    }
                    div {
                        class: "{pop_cls}",
                        onclick: move |ev: MouseEvent| ev.stop_propagation(),
                        div { class: "p-2 border-b border-px-border",
                            div { class: "h-8 px-2 rounded-lg bg-px-canvas border border-px-border focus-within:border-px-border-strong flex items-center gap-1.5",
                                span { class: "text-px-muted shrink-0 flex", IconBookmark {} }
                                input {
                                    r#type: "text",
                                    role: "combobox",
                                    autofocus: true,
                                    "aria-label": "Layouts autocomplete",
                                    "aria-expanded": "true",
                                    "aria-autocomplete": "list",
                                    placeholder: "{placeholder}",
                                    value: "{q_val}",
                                    oninput: move |ev| {
                                        query.set(ev.value());
                                        highlight.set(0);
                                    },
                                    onkeydown: handle_keydown,
                                    class: "flex-1 min-w-0 bg-transparent text-xs text-px-ink placeholder:text-px-muted focus:outline-none",
                                }
                            }
                        }
                        {listbox}
                    }
                }
    }
}

#[component]
fn TabContextMenuPopover(
    x: f64,
    y: f64,
    tab_title: &'static str,
    has_other_tabs: bool,
    has_tabs_right: bool,
    on_duplicate: EventHandler<()>,
    on_split_right: EventHandler<()>,
    on_split_down: EventHandler<()>,
    on_close_tab: EventHandler<()>,
    on_close_others: EventHandler<()>,
    on_close_right: EventHandler<()>,
    on_close_group: EventHandler<()>,
    on_dismiss: EventHandler<()>,
) -> Element {
    let pos_style = format!(
        "left: min({:.0}px, calc(100vw - 220px)); top: min({:.0}px, calc(100dvh - 280px));",
        x.max(8.0),
        y.max(8.0)
    );

    rsx! {
        div {
            class: "fixed inset-0 z-40",
            onclick: move |_| on_dismiss.call(()),
            oncontextmenu: move |ev: MouseEvent| {
                ev.prevent_default();
                on_dismiss.call(());
            },
        }
        div {
            role: "menu",
            "aria-label": "{tab_title} tab actions",
            style: "{pos_style}",
            class: "fixed z-50 w-52 px-panel px-pop p-1.5 space-y-0.5 select-none",
            onclick: move |ev: MouseEvent| ev.stop_propagation(),
            button {
                r#type: "button",
                role: "menuitem",
                class: "px-menu-item",
                onclick: move |_| on_duplicate.call(()),
                span { "Duplicate tab" }
            }
            button {
                r#type: "button",
                role: "menuitem",
                class: "px-menu-item",
                onclick: move |_| on_split_right.call(()),
                span { "Open beside" }
                span { class: "text-px-muted scale-90 flex", IconSplitHorizontal {} }
            }
            button {
                r#type: "button",
                role: "menuitem",
                class: "px-menu-item",
                onclick: move |_| on_split_down.call(()),
                span { "Open below" }
                span { class: "text-px-muted scale-90 flex", IconSplitVertical {} }
            }
            div { class: "border-t border-px-border my-1" }
            button {
                r#type: "button",
                role: "menuitem",
                class: "px-menu-item",
                onclick: move |_| on_close_tab.call(()),
                span { "Close tab" }
            }
            button {
                r#type: "button",
                role: "menuitem",
                disabled: !has_other_tabs,
                class: "px-menu-item",
                onclick: move |_| on_close_others.call(()),
                span { "Close other tabs" }
            }
            button {
                r#type: "button",
                role: "menuitem",
                disabled: !has_tabs_right,
                class: "px-menu-item",
                onclick: move |_| on_close_right.call(()),
                span { "Close tabs to the right" }
            }
            div { class: "border-t border-px-border my-1" }
            button {
                r#type: "button",
                role: "menuitem",
                class: "px-menu-item px-menu-item-danger",
                onclick: move |_| on_close_group.call(()),
                span { "Close group" }
            }
        }
    }
}

/// One pane group's tab strip, with its "+" menu, split buttons, and (when split) zoom/close controls.
/// `closable` is false while the whole workspace holds a single tab.
#[component]
fn PaneTabStrip(
    pane: PaneGroup,
    is_active_pane: bool,
    closable: bool,
    pane_count: usize,
    pane_zoomed: bool,
    show_pane_ctl: bool,
    tab_menu_open: bool,
    dragging: Option<DragPayload>,
    tab_drop_target: Option<(PaneId, usize)>,
    on_activate_tab: EventHandler<(PaneId, usize)>,
    on_close_tab: EventHandler<(PaneId, usize)>,
    on_open_tab_context: EventHandler<(PaneId, usize, f64, f64)>,
    on_toggle_tab_menu: EventHandler<PaneId>,
    on_open_tab_in_pane: EventHandler<(PaneId, NavView)>,
    on_split_pane: EventHandler<(PaneId, SplitAxis)>,
    on_start_tab_drag: EventHandler<(PaneId, TabId)>,
    on_end_drag: EventHandler<()>,
    on_hover_tab_drop: EventHandler<Option<(PaneId, usize)>>,
    on_drop_tab_at: EventHandler<(PaneId, usize)>,
) -> Element {
    let pane_id = pane.id;
    let active_view = pane.active().map(|t| t.view).unwrap_or(NavView::Overview);
    let ctl = use_context::<PaneCtl>();
    let strip_cls = if is_active_pane {
        "h-10 pr-2 bg-px-surface/90 border-b border-px-border flex items-center justify-between gap-1 shrink-0 select-none transition-colors"
    } else {
        "h-10 pr-2 bg-px-surface/50 border-b border-px-border flex items-center justify-between gap-1 shrink-0 select-none transition-colors"
    };
    let same_pane_drag_idx = match dragging {
        Some(DragPayload::ExistingTab { from_pane, tab_id }) if from_pane == pane_id => {
            pane.tabs.iter().position(|t| t.id == tab_id)
        }
        _ => None,
    };
    let slot_noop =
        |slot: usize| -> bool { same_pane_drag_idx.is_some_and(|fi| slot == fi || slot == fi + 1) };
    let end_idx = pane.tabs.len();
    let start_noop = slot_noop(0);
    let end_noop = slot_noop(end_idx);
    let is_drop_start = tab_drop_target == Some((pane_id, 0)) && !start_noop;
    let is_drop_end = tab_drop_target == Some((pane_id, end_idx)) && !end_noop;

    let trailing_cls = if is_drop_end {
        "flex-1 min-w-2 h-full flex items-center pl-0.5 rounded-r bg-px-crimson/5 transition-colors"
    } else {
        "flex-1 min-w-2 h-full flex items-center pl-0.5"
    };

    rsx! {
        div {
            class: "{strip_cls}",
            role: "tablist",
            "aria-label": "Pane tabs",
            // Catch-all for the entire tab bar (including right-side actions and padding):
            // drops into this pane's tab strip at the end.
            ondragover: move |ev: DragEvent| {
                if dragging.is_none() {
                    return;
                }
                ev.prevent_default();
                ev.stop_propagation();
                let target = (!end_noop).then_some((pane_id, end_idx));
                on_hover_tab_drop.call(target);
            },
            ondrop: move |ev: DragEvent| {
                if dragging.is_none() {
                    return;
                }
                ev.prevent_default();
                ev.stop_propagation();
                if !end_noop {
                    on_drop_tab_at.call((pane_id, end_idx));
                } else {
                    on_end_drag.call(());
                }
            },
            div { class: "px-tabs-scroll flex-1 h-full flex items-center min-w-0 overflow-x-auto",
                // Leading drop slot for position 0 (always visible, never clipped)
                div {
                    class: "w-1.5 h-full shrink-0 flex items-center justify-center",
                    ondragover: move |ev: DragEvent| {
                        ev.prevent_default();
                        ev.stop_propagation();
                        let target = (!start_noop).then_some((pane_id, 0));
                        on_hover_tab_drop.call(target);
                    },
                    ondrop: move |ev: DragEvent| {
                        ev.prevent_default();
                        ev.stop_propagation();
                        on_drop_tab_at.call((pane_id, 0));
                    },
                    if is_drop_start {
                        span { class: "pointer-events-none w-[2px] h-4 rounded-full bg-px-crimson" }
                    }
                }

                for (idx, tab) in pane.tabs.iter().enumerate() {
                    {
                        let is_tab_active = idx == pane.active_tab;
                        let tid = tab.id;
                        let view = tab.view;
                        let filter_badge = tab.filter_badge();
                        let hover_slot = match same_pane_drag_idx {
                            Some(fi) if fi == idx => None,
                            Some(fi) if fi < idx => Some(idx + 1),
                            _ => Some(idx),
                        };
                        let gap_noop = slot_noop(idx);
                        let show_gap_indicator = idx > 0
                            && tab_drop_target == Some((pane_id, idx))
                            && !gap_noop;
                        let tab_cls = if is_tab_active && is_active_pane {
                    "px-tab px-tab-on"
                } else if is_tab_active {
                    "px-tab px-tab-on px-tab-idle"
                } else {
                    "px-tab"
                };
                        rsx! {
                            div {
                                key: "tab-{tid}",
                                class: "h-full flex items-center shrink-0",
                                if idx > 0 {
                                    div {
                                        class: "w-1 h-full shrink-0 flex items-center justify-center",
                                        ondragover: move |ev: DragEvent| {
                                            ev.prevent_default();
                                            ev.stop_propagation();
                                            let target = (!gap_noop).then_some((pane_id, idx));
                                            on_hover_tab_drop.call(target);
                                        },
                                        ondrop: move |ev: DragEvent| {
                                            ev.prevent_default();
                                            ev.stop_propagation();
                                            on_drop_tab_at.call((pane_id, idx));
                                        },
                                        if show_gap_indicator {
                                            span { class: "pointer-events-none w-[2px] h-4 rounded-full bg-px-crimson" }
                                        }
                                    }
                                }
                                {
                                    let tab_tooltip = match filter_badge.as_deref() {
                                        Some(b) => format!("{} ({b})", view.title()),
                                        None => view.title().to_string(),
                                    };
                                    rsx! {
                                        div {
                                            class: "h-full flex items-center",
                                            ondragover: move |ev: DragEvent| {
                                                if dragging.is_none() {
                                                    return;
                                                }
                                                ev.prevent_default();
                                                ev.stop_propagation();
                                                on_hover_tab_drop.call(hover_slot.map(|s| (pane_id, s)));
                                            },
                                            ondrop: move |ev: DragEvent| {
                                                if dragging.is_none() {
                                                    return;
                                                }
                                                ev.prevent_default();
                                                ev.stop_propagation();
                                                if let Some(slot) = hover_slot {
                                                    on_drop_tab_at.call((pane_id, slot));
                                                } else {
                                                    on_end_drag.call(());
                                                }
                                            },
                                            div {
                                                role: "tab",
                                                title: "{tab_tooltip}",
                                                "aria-selected": if is_tab_active { "true" } else { "false" },
                                                draggable: true,
                                                tabindex: "0",
                                                class: "relative group px-tab-base {tab_cls}",
                                                onclick: move |_| on_activate_tab.call((pane_id, idx)),
                                                onkeydown: move |ev: KeyboardEvent| {
                                                    if ev.key() == Key::Enter || ev.key() == Key::Character(" ".to_string()) {
                                                        ev.prevent_default();
                                                        on_activate_tab.call((pane_id, idx));
                                                    }
                                                },
                                                ondoubleclick: move |_| ctl.zoom.call(pane_id),
                                                oncontextmenu: move |ev: MouseEvent| {
                                                    ev.prevent_default();
                                                    ev.stop_propagation();
                                                    let c = ev.client_coordinates();
                                                    on_open_tab_context.call((pane_id, idx, c.x, c.y));
                                                },
                                                onmousedown: move |ev: MouseEvent| {
                                                    if closable && ev.trigger_button() == Some(MouseButton::Auxiliary) {
                                                        ev.prevent_default();
                                                        on_close_tab.call((pane_id, idx));
                                                    }
                                                },
                                                ondragstart: move |ev: DragEvent| {
                                                    let _ = ev.data_transfer().set_data("text/plain", view.path());
                                                    on_start_tab_drag.call((pane_id, tid));
                                                },
                                                ondragend: move |_| on_end_drag.call(()),
                                                span { class: "scale-75 -mx-0.5 flex shrink-0",
                                                    {nav_icon(view)}
                                                }
                                                div { class: "flex-1 min-w-0 flex items-center gap-1.5 overflow-hidden",
                                                    span { class: "truncate", "{view.title()}" }
                                                    if let Some(badge) = filter_badge {
                                                        span { class: "px-value px-sm text-px-ink-2 truncate max-w-[68px] shrink",
                                                            "{badge}"
                                                        }
                                                    }
                                                }
                                                if closable {
                                                    button {
                                                        r#type: "button",
                                                        title: "Close tab",
                                                        "aria-label": "Close {view.title()} tab",
                                                        // shown when the tab is hovered (or the button itself has keyboard focus)
                                                        class: "w-6 h-6 -my-1 -mr-1 rounded-md text-px-muted hover:text-px-ink hover:bg-px-border-strong inline-flex items-center justify-center shrink-0 cursor-pointer opacity-0 group-hover:opacity-100 focus-visible:opacity-100 transition-opacity",
                                                        onclick: move |ev: MouseEvent| {
                                                            ev.stop_propagation();
                                                            on_close_tab.call((pane_id, idx));
                                                        },
                                                        IconClose {}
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

                // Trailing drop slot fills the rest of the tab bar so dragging into
                // empty tab-bar space or past the last tab always drops at the end.
                div {
                    class: "{trailing_cls}",
                    ondragover: move |ev: DragEvent| {
                        if dragging.is_none() {
                            return;
                        }
                        ev.prevent_default();
                        ev.stop_propagation();
                        let target = (!end_noop).then_some((pane_id, end_idx));
                        on_hover_tab_drop.call(target);
                    },
                    ondrop: move |ev: DragEvent| {
                        if dragging.is_none() {
                            return;
                        }
                        ev.prevent_default();
                        ev.stop_propagation();
                        if !end_noop {
                            on_drop_tab_at.call((pane_id, end_idx));
                        } else {
                            on_end_drag.call(());
                        }
                    },
                    if is_drop_end {
                        span { class: "pointer-events-none w-[2px] h-4 rounded-full bg-px-crimson" }
                    }
                }
            }

            // Pane actions: "+" menu, split right/down, and (when split) zoom + close pane
            div { class: "relative shrink-0 flex items-center gap-0.5",
                button {
                    r#type: "button",
                    title: "Open or duplicate tab in this pane",
                    "aria-label": "Open new tab",
                    "aria-expanded": if tab_menu_open { "true" } else { "false" },
                    class: "w-7 h-7 rounded-md text-px-muted hover:text-px-ink hover:bg-px-hover flex items-center justify-center transition cursor-pointer",
                    onclick: move |ev: MouseEvent| {
                        ev.stop_propagation();
                        on_toggle_tab_menu.call(pane_id);
                    },
                    IconPlus {}
                }
                button {
                    r#type: "button",
                    title: "Split right",
                    "aria-label": "Split pane right",
                    class: "px-split-h w-7 h-7 rounded-md text-px-muted hover:text-px-ink hover:bg-px-hover flex items-center justify-center transition cursor-pointer",
                    onclick: move |ev: MouseEvent| {
                        ev.stop_propagation();
                        on_split_pane.call((pane_id, SplitAxis::Horizontal));
                    },
                    IconSplitHorizontal {}
                }
                button {
                    r#type: "button",
                    title: "Split down",
                    "aria-label": "Split pane down",
                    class: "px-split-v w-7 h-7 rounded-md text-px-muted hover:text-px-ink hover:bg-px-hover flex items-center justify-center transition cursor-pointer",
                    onclick: move |ev: MouseEvent| {
                        ev.stop_propagation();
                        on_split_pane.call((pane_id, SplitAxis::Vertical));
                    },
                    IconSplitVertical {}
                }
                if show_pane_ctl {
                    span { class: "w-px h-3.5 bg-px-border mx-0.5" }
                    if pane_zoomed {
                        span { class: "px-tag px-sm tabular-mono mr-0.5 shrink-0",
                            "zoomed · {pane_count}"
                        }
                    }
                    button {
                        r#type: "button",
                        title: if pane_zoomed { "Back to the split" } else { "Zoom this pane" },
                        "aria-label": if pane_zoomed { "Back to the split" } else { "Zoom this pane" },
                        "aria-pressed": if pane_zoomed { "true" } else { "false" },
                        class: if pane_zoomed {
                            "w-6 h-6 rounded text-px-ink bg-px-hover flex items-center justify-center transition cursor-pointer"
                        } else {
                            "w-6 h-6 rounded text-px-muted hover:text-px-ink hover:bg-px-hover flex items-center justify-center transition cursor-pointer"
                        },
                        onclick: move |ev: MouseEvent| {
                            ev.stop_propagation();
                            ctl.zoom.call(pane_id);
                        },
                        if pane_zoomed { IconMinimize {} } else { IconMaximize {} }
                    }
                    button {
                        r#type: "button",
                        title: "Close this pane",
                        "aria-label": "Close this pane",
                        class: "w-7 h-7 rounded-md text-px-muted hover:text-px-ink hover:bg-px-hover flex items-center justify-center transition cursor-pointer",
                        onclick: move |ev: MouseEvent| {
                            ev.stop_propagation();
                            ctl.close.call(pane_id);
                        },
                        IconClose {}
                    }
                }

                if tab_menu_open {
                    div {
                        class: "fixed inset-0 z-20",
                        onclick: move |ev: MouseEvent| {
                            ev.stop_propagation();
                            on_toggle_tab_menu.call(pane_id);
                        },
                    }
                    div {
                        class: "absolute right-0 top-full mt-1 z-30 w-52 px-panel px-pop p-1.5 space-y-0.5",
                        onclick: move |ev: MouseEvent| ev.stop_propagation(),
                        button {
                            r#type: "button",
                            class: "px-menu-item justify-start font-medium",
                            onclick: move |_| on_open_tab_in_pane.call((pane_id, active_view)),
                            IconPlus {}
                            span { class: "truncate", "Duplicate this tab" }
                        }
                        div { class: "border-t border-px-border my-1" }
                        for item in NavView::ALL.into_iter().filter(|v| *v != NavView::Settings) {
                            button {
                                key: "newtab-{item.path()}",
                                r#type: "button",
                                class: "px-menu-item justify-start text-px-ink-2 hover:text-px-ink",
                                onclick: move |_| on_open_tab_in_pane.call((pane_id, item)),
                                span { class: "text-px-muted scale-90 flex", {nav_icon(item)} }
                                span { class: "truncate", "{item.title()}" }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Covers the side of a split that will close if the divider is let go where it is.
#[component]
fn SplitCloseOverlay() -> Element {
    rsx! {
        div { class: "px-split-close", role: "status",
            span { class: "px-split-close-mark", IconClose {} }
            span { class: "px-split-close-text", "Release to close" }
        }
    }
}
