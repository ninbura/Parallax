//! Recursive tabbed split-pane workspace model (Zed / VS Code style).
//!
//! Supports unlimited nested horizontal and vertical splits, multiple tabs per
//! pane, duplicate instances of the same [`NavView`] with independent per-tab
//! filters and selections, tab reordering within and across panes, tab context
//! menu actions, drag-and-drop split placement, draggable split ratios, and
//! serializable saved layouts.

use serde::{Deserialize, Serialize};

use super::peers::PeerFilter;
use super::NavView;

pub type PaneId = u64;
pub type TabId = u64;
pub type SplitId = u64;

/// Orientation of a split container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SplitAxis {
    /// Side-by-side (`left | right`).
    Horizontal,
    /// Stacked (`top / bottom`).
    Vertical,
}

/// Target region when dragging a menu item or tab onto a pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropZone {
    Left,
    Right,
    Top,
    Bottom,
    Center,
}

/// What is currently being dragged across the workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DragPayload {
    /// A menu item dragged from the sidebar rail.
    NavItem(NavView),
    /// An existing tab dragged from another (or the same) pane.
    ExistingTab { from_pane: PaneId, tab_id: TabId },
}

/// Named split-and-tab layout saved in browser storage for quick recall.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedLayout {
    pub name: String,
    pub workspace: WorkspaceState,
}

/// Independent state owned by a single open tab so two instances of the same
/// view (for example, two Topology or Peers tabs) maintain separate filters and
/// selections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabInstance {
    pub id: TabId,
    pub view: NavView,
    pub peer_filter: PeerFilter,
    pub selected_node: Option<String>,
    pub selected_peer: Option<String>,
    pub log_peer_filter: String,
}

impl TabInstance {
    pub fn new(id: TabId, view: NavView) -> Self {
        Self {
            id,
            view,
            peer_filter: PeerFilter::All,
            selected_node: None,
            selected_peer: None,
            log_peer_filter: String::new(),
        }
    }

    /// Short optional suffix shown on a tab when filtered (helps distinguish
    /// duplicate tabs at a glance).
    pub fn filter_badge(&self) -> Option<String> {
        match self.view {
            NavView::Peers => match self.peer_filter {
                PeerFilter::All => None,
                PeerFilter::WireGuard => Some("WG".to_string()),
                PeerFilter::Tailscale => Some("TS".to_string()),
            },
            NavView::Logs if !self.log_peer_filter.is_empty() => Some(self.log_peer_filter.clone()),
            NavView::Topology => self.selected_node.as_deref().map(|id| {
                id.split_once(':')
                    .map(|(_, name)| name)
                    .unwrap_or(id)
                    .to_string()
            }),
            _ => None,
        }
    }
}

/// Leaf node holding one or more tabs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaneGroup {
    pub id: PaneId,
    pub tabs: Vec<TabInstance>,
    pub active_tab: usize,
}

impl PaneGroup {
    pub fn active(&self) -> Option<&TabInstance> {
        self.tabs.get(self.active_tab).or_else(|| self.tabs.first())
    }

    pub fn active_mut(&mut self) -> Option<&mut TabInstance> {
        let idx = self.active_tab.min(self.tabs.len().saturating_sub(1));
        self.active_tab = idx;
        self.tabs.get_mut(idx)
    }
}

/// Recursive binary tree of panes and splits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SplitNode {
    Leaf(PaneGroup),
    Split {
        id: SplitId,
        axis: SplitAxis,
        /// Fraction `[0.15, 0.85]` allocated to `first`.
        ratio: f32,
        first: Box<SplitNode>,
        second: Box<SplitNode>,
    },
}

impl SplitNode {
    pub fn pane_count(&self) -> usize {
        match self {
            SplitNode::Leaf(_) => 1,
            SplitNode::Split { first, second, .. } => first.pane_count() + second.pane_count(),
        }
    }

    pub fn tab_count(&self) -> usize {
        match self {
            SplitNode::Leaf(p) => p.tabs.len(),
            SplitNode::Split { first, second, .. } => first.tab_count() + second.tab_count(),
        }
    }

    pub fn first_pane_id(&self) -> PaneId {
        match self {
            SplitNode::Leaf(p) => p.id,
            SplitNode::Split { first, .. } => first.first_pane_id(),
        }
    }

    /// The first tab showing `view`, as (pane, index in that pane), reading panes left to right.
    pub fn find_view(&self, view: NavView) -> Option<(PaneId, usize)> {
        match self {
            SplitNode::Leaf(p) => p
                .tabs
                .iter()
                .position(|t| t.view == view)
                .map(|i| (p.id, i)),
            SplitNode::Split { first, second, .. } => {
                first.find_view(view).or_else(|| second.find_view(view))
            }
        }
    }

    pub fn find_pane(&self, id: PaneId) -> Option<&PaneGroup> {
        match self {
            SplitNode::Leaf(p) if p.id == id => Some(p),
            SplitNode::Leaf(_) => None,
            SplitNode::Split { first, second, .. } => {
                first.find_pane(id).or_else(|| second.find_pane(id))
            }
        }
    }

    pub fn find_pane_mut(&mut self, id: PaneId) -> Option<&mut PaneGroup> {
        match self {
            SplitNode::Leaf(p) if p.id == id => Some(p),
            SplitNode::Leaf(_) => None,
            SplitNode::Split { first, second, .. } => {
                first.find_pane_mut(id).or_else(|| second.find_pane_mut(id))
            }
        }
    }

    /// Replace the split `split_id` with one of its two sides, dropping the other (and every pane in it).
    fn collapse_side(&mut self, split_id: SplitId, close_first: bool) -> bool {
        let keep = match self {
            SplitNode::Split {
                id, first, second, ..
            } if *id == split_id => Some(if close_first {
                (**second).clone()
            } else {
                (**first).clone()
            }),
            _ => None,
        };
        if let Some(kept) = keep {
            *self = kept;
            return true;
        }
        match self {
            SplitNode::Leaf(_) => false,
            SplitNode::Split { first, second, .. } => {
                first.collapse_side(split_id, close_first)
                    || second.collapse_side(split_id, close_first)
            }
        }
    }

    fn set_ratio(&mut self, split_id: SplitId, ratio: f32) -> bool {
        match self {
            SplitNode::Leaf(_) => false,
            SplitNode::Split {
                id,
                axis,
                ratio: r,
                first,
                second,
            } => {
                if *id == split_id {
                    let (before, after) = (*r, ratio.clamp(0.15, 0.85));
                    *r = after;
                    // Each side changed size; splits inside it along the same axis take that change in the
                    // pane beside this divider and leave the panes further away as they were.
                    if before > 0.0 && before < 1.0 {
                        first.absorb(*axis, after / before, false);
                        second.absorb(*axis, (1.0 - after) / (1.0 - before), true);
                    }
                    return true;
                }
                first.set_ratio(split_id, ratio) || second.set_ratio(split_id, ratio)
            }
        }
    }

    /// This node's extent along `axis` was multiplied by `k` because the divider on one of its edges moved
    /// (`near_start`: the edge at its start). A split along the same axis gives the whole change to the child
    /// beside that divider, so the child further away keeps the size it had; once the near child is as small
    /// as it may be, the far one is pushed. A split along the other axis passes the change to both children.
    fn absorb(&mut self, axis: SplitAxis, k: f32, near_start: bool) {
        let SplitNode::Split {
            axis: own,
            ratio,
            first,
            second,
            ..
        } = self
        else {
            return;
        };
        if !k.is_finite() || k <= 0.0 || (k - 1.0).abs() < 1e-5 {
            return;
        }
        if *own != axis {
            first.absorb(axis, k, near_start);
            second.absorb(axis, k, near_start);
            return;
        }
        let before = *ratio;
        let wanted = if near_start {
            (k - (1.0 - before)) / k
        } else {
            before / k
        };
        let after = if wanted.is_finite() {
            wanted.clamp(0.15, 0.85)
        } else {
            before
        };
        *ratio = after;
        first.absorb(axis, k * after / before, near_start);
        second.absorb(axis, k * (1.0 - after) / (1.0 - before), near_start);
    }

    /// Every pane's id, in reading order (first side before second).
    fn pane_ids(&self, out: &mut Vec<PaneId>) {
        match self {
            SplitNode::Leaf(p) => out.push(p.id),
            SplitNode::Split { first, second, .. } => {
                first.pane_ids(out);
                second.pane_ids(out);
            }
        }
    }

    fn max_id(&self) -> u64 {
        match self {
            SplitNode::Leaf(p) => p.tabs.iter().fold(p.id, |acc, t| acc.max(t.id)),
            SplitNode::Split {
                id, first, second, ..
            } => (*id).max(first.max_id()).max(second.max_id()),
        }
    }

    fn normalize_nodes(&mut self, next_id: &mut u64) {
        match self {
            SplitNode::Leaf(p) => {
                if p.tabs.is_empty() {
                    let tid = *next_id;
                    *next_id = next_id.wrapping_add(1).max(1);
                    p.tabs.push(TabInstance::new(tid, NavView::Overview));
                }
                p.active_tab = p.active_tab.min(p.tabs.len().saturating_sub(1));
            }
            SplitNode::Split {
                ratio,
                first,
                second,
                ..
            } => {
                if !ratio.is_finite() {
                    *ratio = 0.5;
                } else {
                    *ratio = ratio.clamp(0.15, 0.85);
                }
                first.normalize_nodes(next_id);
                second.normalize_nodes(next_id);
            }
        }
    }
}

/// Complete workspace layout state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceState {
    pub root: SplitNode,
    pub active_pane: PaneId,
    next_id: u64,
}

impl WorkspaceState {
    pub fn new(initial_view: NavView) -> Self {
        let pane_id = 1;
        let tab_id = 2;
        Self {
            root: SplitNode::Leaf(PaneGroup {
                id: pane_id,
                tabs: vec![TabInstance::new(tab_id, initial_view)],
                active_tab: 0,
            }),
            active_pane: pane_id,
            next_id: 3,
        }
    }

    /// Repair invariants after loading a serialized layout from browser
    /// storage so future ID allocations, ratios, and focus never drift.
    pub fn normalize(&mut self) {
        let floor = self.root.max_id().saturating_add(1).max(1);
        if self.next_id < floor {
            self.next_id = floor;
        }
        self.root.normalize_nodes(&mut self.next_id);
        if self.root.find_pane(self.active_pane).is_none() {
            self.active_pane = self.root.first_pane_id();
        }
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    pub fn pane_count(&self) -> usize {
        self.root.pane_count()
    }

    pub fn tab_count(&self) -> usize {
        self.root.tab_count()
    }

    pub fn active_pane_ref(&self) -> Option<&PaneGroup> {
        self.root.find_pane(self.active_pane)
    }

    pub fn active_tab(&self) -> Option<&TabInstance> {
        self.active_pane_ref().and_then(PaneGroup::active)
    }

    pub fn active_view(&self) -> NavView {
        self.active_tab()
            .map(|t| t.view)
            .unwrap_or(NavView::Overview)
    }

    /// Replace the active tab's view in place (used in simple single-view mode
    /// so left-clicking sidebar items doesn't accumulate hidden tabs).
    pub fn replace_active_view(&mut self, view: NavView) {
        let pane_id = self.active_pane;
        if let Some(pane) = self.root.find_pane_mut(pane_id) {
            if let Some(tab) = pane.active_mut() {
                if tab.view != view {
                    tab.view = view;
                    tab.selected_node = None;
                    tab.selected_peer = None;
                }
            }
        }
    }

    /// Bring `view` to the front without losing a tab: the active tab if it already shows it, else a tab that
    /// does (in the active pane first, then any pane), else a new tab in the active pane when `may_open`.
    /// Only when no tab may be opened (simple mode, one page at a time) is the active tab's view replaced.
    /// Used for the browser's Back / Forward and for opening a link, where the URL names a view.
    pub fn show_view(&mut self, view: NavView, may_open: bool) {
        if self.active_view() == view {
            return;
        }
        let here = self
            .root
            .find_pane(self.active_pane)
            .and_then(|p| p.tabs.iter().position(|t| t.view == view))
            .map(|i| (self.active_pane, i));
        if let Some((pane_id, idx)) = here.or_else(|| self.root.find_view(view)) {
            self.activate_tab(pane_id, idx);
            self.active_pane = pane_id;
        } else if may_open {
            self.open_new_tab_in_active(view);
        } else {
            self.replace_active_view(view);
        }
    }

    /// Collapse all splits and tabs down to a single pane containing only the
    /// currently active tab (used when switching to simple view).
    pub fn collapse_to_active(&mut self) {
        let active = self
            .active_tab()
            .cloned()
            .unwrap_or_else(|| TabInstance::new(self.alloc_id(), NavView::Overview));
        let pane_id = self.alloc_id();
        self.root = SplitNode::Leaf(PaneGroup {
            id: pane_id,
            tabs: vec![active],
            active_tab: 0,
        });
        self.active_pane = pane_id;
    }

    /// Focus an existing tab for `view` in the active pane, or open one there
    /// if none exists yet.
    pub fn focus_or_open_in_active(&mut self, view: NavView) {
        let pane_id = self.active_pane;
        let tab_id = self.alloc_id();
        if let Some(pane) = self.root.find_pane_mut(pane_id) {
            if let Some(idx) = pane.tabs.iter().position(|t| t.view == view) {
                pane.active_tab = idx;
            } else {
                pane.tabs.push(TabInstance::new(tab_id, view));
                pane.active_tab = pane.tabs.len() - 1;
            }
        }
    }

    /// Always open a brand-new tab for `view` in `pane_id` (allowing duplicate
    /// instances of the same view) and focus it.
    pub fn open_new_tab(&mut self, pane_id: PaneId, view: NavView) -> TabId {
        let tab_id = self.alloc_id();
        if let Some(pane) = self.root.find_pane_mut(pane_id) {
            pane.tabs.push(TabInstance::new(tab_id, view));
            pane.active_tab = pane.tabs.len() - 1;
            self.active_pane = pane_id;
        }
        tab_id
    }

    /// Open a new tab for `view` in the currently active pane (used by
    /// middle-clicking a sidebar menu item).
    pub fn open_new_tab_in_active(&mut self, view: NavView) -> TabId {
        self.open_new_tab(self.active_pane, view)
    }

    /// Insert a fresh duplicate of `pane.tabs[tab_idx]` immediately to its
    /// right and focus it.
    pub fn duplicate_tab_at(&mut self, pane_id: PaneId, tab_idx: usize) {
        let Some(view) = self
            .root
            .find_pane(pane_id)
            .and_then(|p| p.tabs.get(tab_idx))
            .map(|t| t.view)
        else {
            return;
        };
        let new_id = self.alloc_id();
        if let Some(pane) = self.root.find_pane_mut(pane_id) {
            let insert_at = (tab_idx + 1).min(pane.tabs.len());
            pane.tabs.insert(insert_at, TabInstance::new(new_id, view));
            pane.active_tab = insert_at;
            self.active_pane = pane_id;
        }
    }

    /// Split `pane_id` along `axis` with a fresh copy of `pane.tabs[tab_idx]`.
    /// Put the tab at `tab_idx` in a new pane beside (or below) its own. The tab itself moves, with its filters
    /// and selection, when its pane has other tabs; a pane's only tab stays and the new pane opens the same view.
    /// Put the tab at `tab_idx` in a new pane beside (or below) its own. The tab itself moves, with its filters
    /// and selection, when its pane has other tabs; a pane's only tab stays and the new pane opens the same view.
    pub fn split_pane_from_tab(&mut self, pane_id: PaneId, tab_idx: usize, axis: SplitAxis) {
        let Some((tab, movable)) = self
            .root
            .find_pane(pane_id)
            .and_then(|p| p.tabs.get(tab_idx).cloned().map(|t| (t, p.tabs.len() > 1)))
        else {
            return;
        };
        if !movable {
            self.split_pane_with(pane_id, axis, Some(tab.view), false);
            return;
        }
        if let Some(pane) = self.root.find_pane_mut(pane_id) {
            pane.tabs.remove(tab_idx);
            if pane.active_tab >= pane.tabs.len() {
                pane.active_tab = pane.tabs.len() - 1;
            } else if tab_idx < pane.active_tab {
                pane.active_tab -= 1;
            }
        }
        let new_pane_id = self.alloc_id();
        let split_id = self.alloc_id();
        self.split_pane_with_tab(pane_id, axis, new_pane_id, split_id, tab, false);
    }

    /// Close every tab in `pane_id` except `keep_idx`.
    pub fn close_other_tabs(&mut self, pane_id: PaneId, keep_idx: usize) {
        if let Some(pane) = self.root.find_pane_mut(pane_id) {
            if let Some(kept) = pane.tabs.get(keep_idx).cloned() {
                pane.tabs = vec![kept];
                pane.active_tab = 0;
                self.active_pane = pane_id;
            }
        }
    }

    /// Close all tabs strictly to the right of `from_idx` in `pane_id`.
    pub fn close_tabs_to_right(&mut self, pane_id: PaneId, from_idx: usize) {
        if let Some(pane) = self.root.find_pane_mut(pane_id) {
            if from_idx + 1 < pane.tabs.len() {
                pane.tabs.truncate(from_idx + 1);
                if pane.active_tab >= pane.tabs.len() {
                    pane.active_tab = pane.tabs.len() - 1;
                }
                self.active_pane = pane_id;
            }
        }
    }

    /// Close an entire tab group (`pane_id`). Returns `true` if it was the
    /// only remaining pane, signaling the shell to return to simple mode.
    pub fn close_pane(&mut self, pane_id: PaneId) -> bool {
        if self.pane_count() <= 1 {
            return true;
        }
        let placeholder = SplitNode::Leaf(PaneGroup {
            id: 0,
            tabs: Vec::new(),
            active_tab: 0,
        });
        let root = std::mem::replace(&mut self.root, placeholder);
        if let Some(next_root) = remove_leaf(root, pane_id) {
            self.root = next_root;
            if self.root.find_pane(self.active_pane).is_none() {
                self.active_pane = self.root.first_pane_id();
            }
        }
        false
    }

    /// Open `Logs` filtered to `peer_name` in the active pane (or focus an
    /// existing Logs tab and update its peer filter).
    pub fn open_peer_logs_in_active(&mut self, peer_name: Option<String>) {
        let filter = peer_name.unwrap_or_default();
        self.focus_or_open_in_active(NavView::Logs);
        if let Some(pane) = self.root.find_pane_mut(self.active_pane) {
            if let Some(tab) = pane.active_mut() {
                tab.log_peer_filter = filter;
            }
        }
    }

    /// Make the next pane (or the one before) the active one, wrapping round.
    /// Whether any pane has a tab showing `view`.
    pub fn has_view(&self, view: NavView) -> bool {
        let mut ids = Vec::new();
        self.root.pane_ids(&mut ids);
        ids.into_iter().any(|id| {
            self.root
                .find_pane(id)
                .is_some_and(|p| p.tabs.iter().any(|t| t.view == view))
        })
    }

    /// Bring forward the first tab showing `view`, in whichever pane holds it. False when none does.
    pub fn focus_view(&mut self, view: NavView) -> bool {
        let mut ids = Vec::new();
        self.root.pane_ids(&mut ids);
        for id in ids {
            if let Some(pane) = self.root.find_pane_mut(id) {
                if let Some(idx) = pane.tabs.iter().position(|t| t.view == view) {
                    pane.active_tab = idx;
                    self.active_pane = id;
                    return true;
                }
            }
        }
        false
    }

    pub fn focus_next_pane(&mut self, back: bool) {
        let mut ids = Vec::new();
        self.root.pane_ids(&mut ids);
        if ids.len() < 2 {
            return;
        }
        let at = ids.iter().position(|p| *p == self.active_pane).unwrap_or(0);
        let next = if back {
            (at + ids.len() - 1) % ids.len()
        } else {
            (at + 1) % ids.len()
        };
        self.active_pane = ids[next];
    }

    pub fn focus_pane(&mut self, pane_id: PaneId) {
        if self.root.find_pane(pane_id).is_some() {
            self.active_pane = pane_id;
        }
    }

    pub fn activate_tab(&mut self, pane_id: PaneId, tab_idx: usize) {
        if let Some(pane) = self.root.find_pane_mut(pane_id) {
            if tab_idx < pane.tabs.len() {
                pane.active_tab = tab_idx;
                self.active_pane = pane_id;
            }
        }
    }

    /// Split `pane_id` along `axis` and open `view` (or a fresh copy of the
    /// pane's active view when `view` is `None`) in the newly created sibling
    /// pane. When `new_first` is true, the new pane is placed on the left/top;
    /// otherwise on the right/bottom.
    pub fn split_pane_with(
        &mut self,
        pane_id: PaneId,
        axis: SplitAxis,
        view: Option<NavView>,
        new_first: bool,
    ) -> Option<PaneId> {
        let target_view = view.or_else(|| {
            self.root
                .find_pane(pane_id)
                .and_then(PaneGroup::active)
                .map(|t| t.view)
        })?;
        let new_pane_id = self.alloc_id();
        let new_tab_id = self.alloc_id();
        let split_id = self.alloc_id();
        let new_tab = TabInstance::new(new_tab_id, target_view);
        self.split_pane_with_tab(pane_id, axis, new_pane_id, split_id, new_tab, new_first)
    }

    fn split_pane_with_tab(
        &mut self,
        pane_id: PaneId,
        axis: SplitAxis,
        new_pane_id: PaneId,
        split_id: SplitId,
        tab: TabInstance,
        new_first: bool,
    ) -> Option<PaneId> {
        let new_leaf = SplitNode::Leaf(PaneGroup {
            id: new_pane_id,
            tabs: vec![tab],
            active_tab: 0,
        });
        let placeholder = SplitNode::Leaf(PaneGroup {
            id: 0,
            tabs: Vec::new(),
            active_tab: 0,
        });
        let root = std::mem::replace(&mut self.root, placeholder);
        let (next_root, inserted) =
            insert_split(root, pane_id, axis, split_id, new_leaf, new_first);
        self.root = next_root;
        if inserted {
            self.active_pane = new_pane_id;
            Some(new_pane_id)
        } else {
            None
        }
    }

    /// Close `tab_idx` in `pane_id`. If it was the last tab of a split pane,
    /// collapses the split cleanly and transfers focus to a remaining pane.
    ///
    /// Returns `true` when the very last tab of the last remaining pane was
    /// closed, signaling the shell to return to simple single-view mode.
    pub fn close_tab(&mut self, pane_id: PaneId, tab_idx: usize) -> bool {
        let mut collapse_leaf = false;
        if let Some(pane) = self.root.find_pane_mut(pane_id) {
            if tab_idx >= pane.tabs.len() {
                return false;
            }
            if pane.tabs.len() > 1 {
                pane.tabs.remove(tab_idx);
                if pane.active_tab >= pane.tabs.len() {
                    pane.active_tab = pane.tabs.len() - 1;
                } else if tab_idx < pane.active_tab {
                    pane.active_tab -= 1;
                }
                return false;
            }
            collapse_leaf = true;
        }
        if !collapse_leaf {
            return false;
        }
        self.close_pane(pane_id)
    }

    /// Reorder a tab inside its own pane, move a tab from another pane into
    /// `target_pane` at `target_idx`, or insert a dragged sidebar item at
    /// `target_idx`.
    pub fn insert_or_move_tab_at(
        &mut self,
        payload: DragPayload,
        target_pane: PaneId,
        target_idx: usize,
    ) {
        match payload {
            DragPayload::NavItem(view) => {
                let new_id = self.alloc_id();
                if let Some(pane) = self.root.find_pane_mut(target_pane) {
                    let pos = target_idx.min(pane.tabs.len());
                    pane.tabs.insert(pos, TabInstance::new(new_id, view));
                    pane.active_tab = pos;
                    self.active_pane = target_pane;
                }
            }
            DragPayload::ExistingTab { from_pane, tab_id } => {
                if from_pane == target_pane {
                    if let Some(pane) = self.root.find_pane_mut(from_pane) {
                        let Some(from_idx) = pane.tabs.iter().position(|t| t.id == tab_id) else {
                            return;
                        };
                        let tab = pane.tabs.remove(from_idx);
                        let mut insert_at = target_idx.min(pane.tabs.len());
                        if from_idx < target_idx && target_idx <= pane.tabs.len() {
                            insert_at = target_idx - 1;
                        }
                        pane.tabs.insert(insert_at, tab);
                        pane.active_tab = insert_at;
                        self.active_pane = from_pane;
                    }
                    return;
                }

                let Some((moved_tab, remove_source_pane)) =
                    self.take_tab_from_pane(from_pane, tab_id)
                else {
                    return;
                };
                if let Some(pane) = self.root.find_pane_mut(target_pane) {
                    let pos = target_idx.min(pane.tabs.len());
                    pane.tabs.insert(pos, moved_tab);
                    pane.active_tab = pos;
                    self.active_pane = target_pane;
                }
                if remove_source_pane && self.pane_count() > 1 {
                    let _ = self.close_pane(from_pane);
                }
            }
        }
    }

    /// Handle dropping a sidebar item or existing tab onto `target_pane` in
    /// `zone` (left/right/top/bottom split, or center to open/move as tab).
    pub fn apply_drop(&mut self, payload: DragPayload, target_pane: PaneId, zone: DropZone) {
        match payload {
            DragPayload::NavItem(view) => match zone {
                DropZone::Center => {
                    self.open_new_tab(target_pane, view);
                }
                DropZone::Left => {
                    self.split_pane_with(target_pane, SplitAxis::Horizontal, Some(view), true);
                }
                DropZone::Right => {
                    self.split_pane_with(target_pane, SplitAxis::Horizontal, Some(view), false);
                }
                DropZone::Top => {
                    self.split_pane_with(target_pane, SplitAxis::Vertical, Some(view), true);
                }
                DropZone::Bottom => {
                    self.split_pane_with(target_pane, SplitAxis::Vertical, Some(view), false);
                }
            },
            DragPayload::ExistingTab { from_pane, tab_id } => {
                // Dropping a lone tab onto its own pane is a no-op.
                if from_pane == target_pane {
                    let is_only_tab = self
                        .root
                        .find_pane(from_pane)
                        .is_some_and(|p| p.tabs.len() <= 1);
                    if is_only_tab {
                        return;
                    }
                    if zone == DropZone::Center {
                        if let Some(pane) = self.root.find_pane_mut(from_pane) {
                            if let Some(idx) = pane.tabs.iter().position(|t| t.id == tab_id) {
                                pane.active_tab = idx;
                            }
                        }
                        return;
                    }
                }

                // Extract the tab from `from_pane`.
                let Some((moved_tab, remove_source_pane)) =
                    self.take_tab_from_pane(from_pane, tab_id)
                else {
                    return;
                };

                // Insert into target pane or split around it.
                match zone {
                    DropZone::Center => {
                        if let Some(pane) = self.root.find_pane_mut(target_pane) {
                            pane.tabs.push(moved_tab);
                            pane.active_tab = pane.tabs.len() - 1;
                            self.active_pane = target_pane;
                        }
                    }
                    DropZone::Left | DropZone::Right | DropZone::Top | DropZone::Bottom => {
                        let (axis, new_first) = match zone {
                            DropZone::Left => (SplitAxis::Horizontal, true),
                            DropZone::Right => (SplitAxis::Horizontal, false),
                            DropZone::Top => (SplitAxis::Vertical, true),
                            DropZone::Bottom => (SplitAxis::Vertical, false),
                            DropZone::Center => unreachable!(),
                        };
                        let new_pane_id = self.alloc_id();
                        let split_id = self.alloc_id();
                        self.split_pane_with_tab(
                            target_pane,
                            axis,
                            new_pane_id,
                            split_id,
                            moved_tab,
                            new_first,
                        );
                    }
                }

                if remove_source_pane && self.pane_count() > 1 {
                    let _ = self.close_pane(from_pane);
                }
            }
        }
    }

    fn take_tab_from_pane(
        &mut self,
        pane_id: PaneId,
        tab_id: TabId,
    ) -> Option<(TabInstance, bool)> {
        let pane = self.root.find_pane_mut(pane_id)?;
        let idx = pane.tabs.iter().position(|t| t.id == tab_id)?;
        let tab = pane.tabs.remove(idx);
        if pane.tabs.is_empty() {
            Some((tab, true))
        } else {
            if pane.active_tab >= pane.tabs.len() {
                pane.active_tab = pane.tabs.len() - 1;
            } else if idx < pane.active_tab {
                pane.active_tab -= 1;
            }
            Some((tab, false))
        }
    }

    /// Close one whole side of a split (the first: left or top; otherwise the right or bottom). The other side
    /// takes the split's place. Focus moves to a surviving pane if the focused one was closed.
    pub fn close_split_side(&mut self, split_id: SplitId, close_first: bool) -> bool {
        let done = self.root.collapse_side(split_id, close_first);
        if done && self.root.find_pane(self.active_pane).is_none() {
            self.active_pane = self.root.first_pane_id();
        }
        done
    }

    pub fn set_split_ratio(&mut self, split_id: SplitId, ratio: f32) {
        self.root.set_ratio(split_id, ratio);
    }

    pub fn set_peer_filter(&mut self, pane_id: PaneId, filter: PeerFilter) {
        if let Some(pane) = self.root.find_pane_mut(pane_id) {
            if let Some(tab) = pane.active_mut() {
                tab.peer_filter = filter;
            }
            self.active_pane = pane_id;
        }
    }

    pub fn set_selection(&mut self, pane_id: PaneId, node_id: Option<String>) {
        if let Some(pane) = self.root.find_pane_mut(pane_id) {
            if let Some(tab) = pane.active_mut() {
                match node_id {
                    Some(id) => {
                        if let Some(name) = id.strip_prefix("peer:") {
                            tab.selected_peer = Some(name.to_string());
                        } else {
                            tab.selected_peer = None;
                        }
                        tab.selected_node = Some(id);
                    }
                    None => {
                        tab.selected_node = None;
                        tab.selected_peer = None;
                    }
                }
            }
            self.active_pane = pane_id;
        }
    }

    pub fn set_log_filter(&mut self, pane_id: PaneId, peer_filter: String) {
        if let Some(pane) = self.root.find_pane_mut(pane_id) {
            if let Some(tab) = pane.active_mut() {
                tab.log_peer_filter = peer_filter;
            }
            self.active_pane = pane_id;
        }
    }

    /// Reset all per-tab selections (e.g. on logout).
    pub fn reset(&mut self, initial_view: NavView) {
        *self = Self::new(initial_view);
    }
}

fn insert_split(
    node: SplitNode,
    target_pane: PaneId,
    axis: SplitAxis,
    split_id: SplitId,
    new_leaf: SplitNode,
    new_first: bool,
) -> (SplitNode, bool) {
    match node {
        SplitNode::Leaf(pane) => {
            if pane.id == target_pane {
                let existing = SplitNode::Leaf(pane);
                let (first, second) = if new_first {
                    (Box::new(new_leaf), Box::new(existing))
                } else {
                    (Box::new(existing), Box::new(new_leaf))
                };
                (
                    SplitNode::Split {
                        id: split_id,
                        axis,
                        ratio: 0.5,
                        first,
                        second,
                    },
                    true,
                )
            } else {
                (SplitNode::Leaf(pane), false)
            }
        }
        SplitNode::Split {
            id,
            axis: cur_axis,
            ratio,
            first,
            second,
        } => {
            if first.find_pane(target_pane).is_some() {
                let (first_next, inserted) =
                    insert_split(*first, target_pane, axis, split_id, new_leaf, new_first);
                (
                    SplitNode::Split {
                        id,
                        axis: cur_axis,
                        ratio,
                        first: Box::new(first_next),
                        second,
                    },
                    inserted,
                )
            } else {
                let (second_next, inserted) =
                    insert_split(*second, target_pane, axis, split_id, new_leaf, new_first);
                (
                    SplitNode::Split {
                        id,
                        axis: cur_axis,
                        ratio,
                        first,
                        second: Box::new(second_next),
                    },
                    inserted,
                )
            }
        }
    }
}

fn remove_leaf(node: SplitNode, target_pane: PaneId) -> Option<SplitNode> {
    match node {
        SplitNode::Leaf(pane) => {
            if pane.id == target_pane {
                None
            } else {
                Some(SplitNode::Leaf(pane))
            }
        }
        SplitNode::Split {
            id,
            axis,
            ratio,
            first,
            second,
        } => match (
            remove_leaf(*first, target_pane),
            remove_leaf(*second, target_pane),
        ) {
            (Some(f), Some(s)) => Some(SplitNode::Split {
                id,
                axis,
                ratio,
                first: Box::new(f),
                second: Box::new(s),
            }),
            (Some(only), None) | (None, Some(only)) => Some(only),
            (None, None) => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_tabs_keep_independent_state() {
        let mut ws = WorkspaceState::new(NavView::Peers);
        let p0 = ws.active_pane;
        ws.set_peer_filter(p0, PeerFilter::WireGuard);

        ws.open_new_tab_in_active(NavView::Peers);
        assert_eq!(ws.active_pane_ref().unwrap().tabs.len(), 2);
        assert_eq!(ws.active_tab().unwrap().peer_filter, PeerFilter::All);

        ws.set_peer_filter(p0, PeerFilter::Tailscale);
        ws.activate_tab(p0, 0);
        assert_eq!(ws.active_tab().unwrap().peer_filter, PeerFilter::WireGuard);
        ws.activate_tab(p0, 1);
        assert_eq!(ws.active_tab().unwrap().peer_filter, PeerFilter::Tailscale);
    }

    #[test]
    fn nested_splits_and_collapse_preserve_tree() {
        let mut ws = WorkspaceState::new(NavView::Overview);
        let p1 = ws.active_pane;
        let p2 = ws
            .split_pane_with(p1, SplitAxis::Horizontal, Some(NavView::Topology), false)
            .unwrap();
        let p3 = ws
            .split_pane_with(p2, SplitAxis::Vertical, Some(NavView::Topology), false)
            .unwrap();
        let p4 = ws
            .split_pane_with(p3, SplitAxis::Horizontal, Some(NavView::Peers), true)
            .unwrap();
        assert_eq!(ws.pane_count(), 4);
        assert_eq!(ws.active_pane, p4);
        assert_eq!(ws.active_view(), NavView::Peers);

        assert!(!ws.close_tab(p4, 0));
        assert_eq!(ws.pane_count(), 3);
        assert!(ws.root.find_pane(p4).is_none());
        assert!(ws.root.find_pane(ws.active_pane).is_some());

        assert!(!ws.close_tab(p3, 0));
        assert!(!ws.close_tab(p2, 0));
        assert_eq!(ws.pane_count(), 1);
        assert!(ws.close_tab(p1, 0));
        assert_eq!(ws.pane_count(), 1);
    }

    #[test]
    fn simple_mode_replace_and_collapse_preserve_active_tab() {
        let mut ws = WorkspaceState::new(NavView::Overview);
        ws.replace_active_view(NavView::Peers);
        assert_eq!(ws.active_pane_ref().unwrap().tabs.len(), 1);
        assert_eq!(ws.active_view(), NavView::Peers);

        let p1 = ws.active_pane;
        ws.split_pane_with(p1, SplitAxis::Horizontal, Some(NavView::Grants), false);
        assert_eq!(ws.pane_count(), 2);
        assert_eq!(ws.active_view(), NavView::Grants);

        ws.collapse_to_active();
        assert_eq!(ws.pane_count(), 1);
        assert_eq!(ws.active_pane_ref().unwrap().tabs.len(), 1);
        assert_eq!(ws.active_view(), NavView::Grants);
    }

    #[test]
    fn a_divider_resizes_its_neighbours_and_pushes_only_at_the_limit() {
        // [ A | [ B | C ] ], all side by side, each divider in the middle
        let mut ws = WorkspaceState::new(NavView::Overview);
        let a = ws.active_pane;
        ws.apply_drop(DragPayload::NavItem(NavView::Topology), a, DropZone::Right);
        let b = ws.active_pane;
        ws.apply_drop(DragPayload::NavItem(NavView::Logs), b, DropZone::Right);
        let (outer, inner) = match &ws.root {
            SplitNode::Split { id, second, .. } => match second.as_ref() {
                SplitNode::Split { id: inner, .. } => (*id, *inner),
                _ => panic!("the right side should be a split"),
            },
            _ => panic!("the root should be a split"),
        };
        let ratios = |ws: &WorkspaceState| match &ws.root {
            SplitNode::Split { ratio, second, .. } => match second.as_ref() {
                SplitNode::Split { ratio: inner, .. } => (*ratio, *inner),
                _ => unreachable!(),
            },
            _ => unreachable!(),
        };
        let _ = inner;
        // A grows from 50% to 60%: B gives up the space and C keeps its quarter of the window
        ws.set_split_ratio(outer, 0.6);
        let (o, i) = ratios(&ws);
        assert!((o - 0.6).abs() < 1e-4);
        assert!(
            ((1.0 - o) * (1.0 - i) - 0.25).abs() < 1e-3,
            "C moved: {o} {i}"
        );
        // A keeps growing: B stops at its smallest and C is pushed
        ws.set_split_ratio(outer, 0.8);
        let (o, i) = ratios(&ws);
        assert!((i - 0.15).abs() < 1e-4, "B should be at its smallest: {i}");
        assert!((1.0 - o) * (1.0 - i) < 0.25);
        // Tab order through the panes wraps round
        ws.focus_pane(a);
        ws.focus_next_pane(true);
        assert_ne!(ws.active_pane, a);
        ws.focus_next_pane(false);
        assert_eq!(ws.active_pane, a);
    }

    #[test]
    fn drag_and_drop_nav_item_and_existing_tab() {
        let mut ws = WorkspaceState::new(NavView::Overview);
        let p1 = ws.active_pane;

        ws.apply_drop(DragPayload::NavItem(NavView::Topology), p1, DropZone::Right);
        assert_eq!(ws.pane_count(), 2);
        let p2 = ws.active_pane;
        assert_eq!(ws.active_view(), NavView::Topology);

        ws.apply_drop(DragPayload::NavItem(NavView::Logs), p2, DropZone::Center);
        assert_eq!(ws.root.find_pane(p2).unwrap().tabs.len(), 2);
        let logs_tab_id = ws.active_tab().unwrap().id;

        ws.apply_drop(
            DragPayload::ExistingTab {
                from_pane: p2,
                tab_id: logs_tab_id,
            },
            p1,
            DropZone::Bottom,
        );
        assert_eq!(ws.pane_count(), 3);
        assert_eq!(ws.root.find_pane(p2).unwrap().tabs.len(), 1);
        assert_eq!(ws.active_view(), NavView::Logs);
    }

    #[test]
    fn reorder_tabs_and_context_menu_actions() {
        let mut ws = WorkspaceState::new(NavView::Overview);
        let p1 = ws.active_pane;
        let t_peers = ws.open_new_tab(p1, NavView::Peers);
        let _t_grants = ws.open_new_tab(p1, NavView::Grants);
        // Order: [Overview, Peers, Grants]
        ws.insert_or_move_tab_at(
            DragPayload::ExistingTab {
                from_pane: p1,
                tab_id: t_peers,
            },
            p1,
            0,
        );
        let views: Vec<NavView> = ws
            .root
            .find_pane(p1)
            .unwrap()
            .tabs
            .iter()
            .map(|t| t.view)
            .collect();
        assert_eq!(
            views,
            vec![NavView::Peers, NavView::Overview, NavView::Grants]
        );

        // Duplicate middle tab -> [Peers, Overview, Overview, Grants]
        ws.duplicate_tab_at(p1, 1);
        assert_eq!(ws.root.find_pane(p1).unwrap().tabs.len(), 4);

        // Close tabs to the right of index 1 -> [Peers, Overview]
        ws.close_tabs_to_right(p1, 1);
        assert_eq!(ws.root.find_pane(p1).unwrap().tabs.len(), 2);

        // Close other tabs keeping index 0 -> [Peers]
        ws.close_other_tabs(p1, 0);
        assert_eq!(ws.root.find_pane(p1).unwrap().tabs.len(), 1);
        assert_eq!(ws.active_view(), NavView::Peers);
    }

    #[test]
    fn saved_layout_round_trips_and_normalizes() {
        let mut ws = WorkspaceState::new(NavView::Overview);
        let p1 = ws.active_pane;
        ws.open_new_tab(p1, NavView::Peers);
        ws.split_pane_with(p1, SplitAxis::Horizontal, Some(NavView::Topology), false);
        assert_eq!(ws.pane_count(), 2);
        assert_eq!(ws.tab_count(), 3);

        let saved = SavedLayout {
            name: "Ops Split".to_string(),
            workspace: ws.clone(),
        };
        let json = serde_json::to_string(&saved).unwrap();
        let mut restored: SavedLayout = serde_json::from_str(&json).unwrap();
        restored.workspace.normalize();
        assert_eq!(restored.name, "Ops Split");
        assert_eq!(restored.workspace.pane_count(), 2);
        assert_eq!(restored.workspace.tab_count(), 3);
        // New IDs allocated after restore must not collide with existing IDs.
        let new_tab = restored.workspace.open_new_tab_in_active(NavView::Logs);
        assert!(new_tab > 3);
    }
}
