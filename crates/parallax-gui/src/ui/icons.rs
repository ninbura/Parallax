//! Brand artwork and SVG icon components for the Parallax Gateway UI.

use dioxus::prelude::*;

/// Official Parallax Bead mark (dark rounded plate with grey beams).
#[component]
pub fn ParallaxMark(size: u32) -> Element {
    rsx! {
        img {
            src: "/brand/mark.svg",
            alt: "Parallax",
            width: "{size}",
            height: "{size}",
            class: "block shrink-0 select-none",
            style: "width:{size}px;height:{size}px;",
            draggable: "false",
        }
    }
}

/// 3D rendered Parallax Bead icon (chrome sphere with glowing Laser red beams).
#[component]
pub fn ParallaxMarkColor(size: u32) -> Element {
    rsx! {
        img {
            src: "/icon-192.png",
            alt: "Parallax",
            width: "{size}",
            height: "{size}",
            class: "block shrink-0 select-none rounded-[22%] ring-1 ring-white/10 shadow-md",
            style: "width:{size}px;height:{size}px;",
            draggable: "false",
        }
    }
}

/// Official outlined Allo `Parallax` wordmark alone, theme-switched purely via CSS.
#[component]
pub fn ParallaxWordmark(height: u32) -> Element {
    rsx! {
        span { class: "inline-flex items-center min-w-0 select-none",
            img {
                src: "/brand/wordmark-dark.svg",
                alt: "Parallax",
                class: "px-brand-dark w-auto max-w-full object-contain",
                style: "height:{height}px;",
                draggable: "false",
            }
            img {
                src: "/brand/wordmark-light.svg",
                alt: "Parallax",
                class: "px-brand-light w-auto max-w-full object-contain",
                style: "height:{height}px;",
                draggable: "false",
            }
        }
    }
}

/// Official horizontal Parallax lockup (Bead mark + outlined Allo wordmark),
/// switched between dark and light variants purely via CSS for zero-FOWT paint.
#[component]
pub fn ParallaxLockup(height: u32) -> Element {
    rsx! {
        span { class: "inline-flex items-center justify-center max-w-full shrink-0 select-none",
            img {
                src: "/brand/lockup-dark.svg",
                alt: "Parallax",
                class: "px-brand-dark w-auto max-w-full object-contain shrink-0",
                style: "height:{height}px;",
                draggable: "false",
            }
            img {
                src: "/brand/lockup-light.svg",
                alt: "Parallax",
                class: "px-brand-light w-auto max-w-full object-contain shrink-0",
                style: "height:{height}px;",
                draggable: "false",
            }
        }
    }
}

/// Official stacked Parallax lockup for centered surfaces like sign-in/setup.
#[component]
pub fn ParallaxLockupStacked(height: u32) -> Element {
    rsx! {
        span { class: "inline-flex items-center justify-center shrink-0 select-none",
            img {
                src: "/brand/lockup-stacked-dark.svg",
                alt: "Parallax",
                class: "px-brand-dark w-auto shrink-0",
                style: "height:{height}px;",
                draggable: "false",
            }
            img {
                src: "/brand/lockup-stacked-light.svg",
                alt: "Parallax",
                class: "px-brand-light w-auto shrink-0",
                style: "height:{height}px;",
                draggable: "false",
            }
        }
    }
}

#[component]
pub fn IconGrid() -> Element {
    rsx! {
        svg { width: "16", height: "16", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            rect { x: "3", y: "3", width: "7", height: "7", rx: "1.5" }
            rect { x: "14", y: "3", width: "7", height: "7", rx: "1.5" }
            rect { x: "3", y: "14", width: "7", height: "7", rx: "1.5" }
            rect { x: "14", y: "14", width: "7", height: "7", rx: "1.5" }
        }
    }
}

#[component]
pub fn IconTopology() -> Element {
    rsx! {
        svg { width: "16", height: "16", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            circle { cx: "5", cy: "6", r: "2.5" }
            circle { cx: "5", cy: "18", r: "2.5" }
            circle { cx: "19", cy: "12", r: "2.5" }
            path { d: "M7.5 6 C12 6 12 12 16.5 12" }
            path { d: "M7.5 18 C12 18 12 12 16.5 12" }
        }
    }
}

#[component]
pub fn IconDevices() -> Element {
    rsx! {
        svg { width: "16", height: "16", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            rect { x: "3", y: "4", width: "18", height: "12", rx: "2" }
            path { d: "M8 20h8M12 16v4" }
        }
    }
}

#[component]
pub fn IconShield() -> Element {
    rsx! {
        svg { width: "16", height: "16", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            path { d: "M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6l7-3z" }
        }
    }
}

#[component]
pub fn IconGlobe() -> Element {
    rsx! {
        svg { width: "16", height: "16", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            circle { cx: "12", cy: "12", r: "9" }
            path { d: "M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" }
        }
    }
}

#[component]
pub fn IconActivity() -> Element {
    rsx! {
        svg { width: "16", height: "16", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            path { d: "M3 12h4l3-7 4 14 3-7h4" }
        }
    }
}

#[component]
pub fn IconTheme() -> Element {
    rsx! {
        svg { width: "15", height: "15", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            circle { cx: "12", cy: "12", r: "4" }
            path { d: "M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" }
        }
    }
}

#[component]
pub fn IconLogout() -> Element {
    rsx! {
        svg { width: "15", height: "15", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            path { d: "M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" }
            path { d: "M16 17l5-5-5-5M21 12H9" }
        }
    }
}

#[component]
pub fn IconClose() -> Element {
    rsx! {
        svg { width: "15", height: "15", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "2",
            path { d: "M18 6L6 18M6 6l12 12" }
        }
    }
}

#[component]
pub fn IconCopy() -> Element {
    rsx! {
        svg { width: "13", height: "13", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            rect { x: "9", y: "9", width: "13", height: "13", rx: "2" }
            path { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" }
        }
    }
}

#[component]
pub fn IconCheck() -> Element {
    rsx! {
        svg { width: "13", height: "13", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "2.2",
            path { d: "M20 6L9 17l-5-5" }
        }
    }
}

#[component]
pub fn IconAlert() -> Element {
    rsx! {
        svg { width: "15", height: "15", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.9",
            path { d: "M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z" }
            path { d: "M12 9v4M12 17h.01" }
        }
    }
}

#[component]
pub fn IconMenu() -> Element {
    rsx! {
        svg { width: "18", height: "18", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.9", stroke_linecap: "round",
            line { x1: "4", y1: "7", x2: "20", y2: "7" }
            line { x1: "4", y1: "12", x2: "20", y2: "12" }
            line { x1: "4", y1: "17", x2: "20", y2: "17" }
        }
    }
}

#[component]
pub fn IconMore() -> Element {
    rsx! {
        svg { width: "16", height: "16", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "2",
            circle { cx: "5", cy: "12", r: "1.5", fill: "currentColor" }
            circle { cx: "12", cy: "12", r: "1.5", fill: "currentColor" }
            circle { cx: "19", cy: "12", r: "1.5", fill: "currentColor" }
        }
    }
}

#[component]
pub fn IconRefresh() -> Element {
    rsx! {
        svg { width: "15", height: "15", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.9",
            path { d: "M21 12a9 9 0 1 1-2.64-6.36" }
            path { d: "M21 3v6h-6" }
        }
    }
}

#[component]
pub fn IconChevronRight() -> Element {
    rsx! {
        svg { width: "14", height: "14", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "2",
            path { d: "M9 6l6 6-6 6" }
        }
    }
}

#[component]
pub fn IconSidebarToggle(expanded: bool) -> Element {
    rsx! {
        svg { width: "15", height: "15", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            rect { x: "3", y: "4", width: "18", height: "16", rx: "2" }
            path { d: "M9 4v16" }
            if expanded {
                path { d: "M15 9l-3 3 3 3" }
            } else {
                path { d: "M13 9l3 3-3 3" }
            }
        }
    }
}

#[component]
pub fn IconSettings() -> Element {
    rsx! {
        svg { width: "16", height: "16", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            circle { cx: "12", cy: "12", r: "3" }
            path { d: "M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" }
        }
    }
}

#[component]
pub fn IconBell() -> Element {
    rsx! {
        svg { width: "16", height: "16", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            path { d: "M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9" }
            path { d: "M13.73 21a2 2 0 0 1-3.46 0" }
        }
    }
}

#[component]
pub fn IconPlus() -> Element {
    rsx! {
        svg { width: "14", height: "14", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "2",
            path { d: "M12 5v14M5 12h14" }
        }
    }
}

#[component]
pub fn IconSinglePane() -> Element {
    rsx! {
        svg { width: "14", height: "14", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            rect { x: "3", y: "4", width: "18", height: "16", rx: "2" }
        }
    }
}

#[component]
pub fn IconSplitHorizontal() -> Element {
    rsx! {
        svg { width: "14", height: "14", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            rect { x: "3", y: "4", width: "18", height: "16", rx: "2" }
            path { d: "M12 4v16" }
        }
    }
}

#[component]
pub fn IconSplitVertical() -> Element {
    rsx! {
        svg { width: "14", height: "14", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            rect { x: "3", y: "4", width: "18", height: "16", rx: "2" }
            path { d: "M3 12h18" }
        }
    }
}

#[component]
pub fn IconBookmark() -> Element {
    rsx! {
        svg { width: "14", height: "14", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "1.8",
            path { d: "M19 21l-7-5-7 5V5a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2z" }
        }
    }
}

#[component]
pub fn IconArrowLeft() -> Element {
    rsx! {
        svg { width: "14", height: "14", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "2", stroke_linecap: "round", stroke_linejoin: "round",
            path { d: "M19 12H5" }
            path { d: "M12 19l-7-7 7-7" }
        }
    }
}

#[component]
pub fn IconArrowRight() -> Element {
    rsx! {
        svg { width: "14", height: "14", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "2", stroke_linecap: "round", stroke_linejoin: "round",
            path { d: "M5 12h14" }
            path { d: "M12 5l7 7-7 7" }
        }
    }
}

// --- From the redesign branch: Bead drawn inline (theme-coloured), the Kubai sidebar icons, the arrow.

#[component]
pub fn BeadMark(size: u32) -> Element {
    // The Parallax mark (assets/brand/mark.svg): Bead high on the right, his two beams
    // swept toward you with an air gap between them, on the dark tile.
    rsx! {
        svg {
            width: "{size}",
            height: "{size}",
            view_box: "0 0 1024 1024",
            defs {
                clipPath { id: "px-mark-clip", rect { width: "1024", height: "1024", rx: "224" } }
            }
            g { clip_path: "url(#px-mark-clip)",
                rect { width: "1024", height: "1024", rx: "224", fill: "#1a1b1e" }
                rect { x: "465", y: "83", width: "492", height: "492", rx: "246", fill: "#D9D9D9" }
                rect { x: "496", y: "226", width: "44", height: "112", rx: "22", fill: "#D9D9D9" }
                rect { x: "667", y: "233", width: "70", height: "118", rx: "35", fill: "#D9D9D9" }
                path { d: "M667 268A35 35 0 0 1 737 268V316L512 1324L-22 1324Z", fill: "#D9D9D9", stroke: "#19191B", stroke_width: "14" }
                path { d: "M737 316L669 624L704 618L739 316Z", fill: "#19191B", stroke: "#19191B", stroke_width: "8" }
                path { d: "M518 338L300 450L312 520Z", fill: "#19191B", stroke: "#19191B", stroke_width: "8" }
                rect { x: "496", y: "226", width: "44", height: "112", rx: "22", fill: "#D9D9D9" }
                path { d: "M-300 491L518 226A22 22 0 0 1 540 248V316A22 22 0 0 1 518 338L-300 758Z", fill: "#D9D9D9", stroke: "#19191B", stroke_width: "14" }
            }
        }
    }
}

/// Bead on his own: the sphere and his two eyes, no tile and no beams. Takes the ink colour,
/// so it follows the theme.
#[component]
pub fn BeadSolo(size: u32) -> Element {
    rsx! {
        svg {
            width: "{size}",
            height: "{size}",
            view_box: "455 73 512 512",
            "aria-hidden": "true",
            class: "text-px-ink",
            circle { cx: "711", cy: "329", r: "246", fill: "currentColor" }
            rect { x: "496", y: "226", width: "44", height: "112", rx: "22", fill: "var(--px-rail)" }
            rect { x: "667", y: "233", width: "70", height: "118", rx: "35", fill: "var(--px-rail)" }
        }
    }
}

/// A Kubai line icon (icons.kubai.design, MIT) that acts out its object when its button is
/// hovered (`trigger="parent"`). Until the element script loads, the span holds its size.
#[component]
pub fn Kubai(name: &'static str, #[props(default)] active: bool) -> Element {
    // the current page's icon is solid; the rest are lines
    let variant = if active { "fill" } else { "outline" };
    let html = format!(
        r#"<kubai-icon name="{name}" icon-style="line" variant="{variant}" stroke-width="1.75" size="18" trigger="parent"></kubai-icon>"#
    );
    rsx! {
        span {
            class: "inline-flex size-[18px] items-center justify-center",
            "aria-hidden": "true",
            dangerous_inner_html: "{html}",
        }
    }
}

/// Zoom a pane to fill the workspace.
#[component]
pub fn IconMaximize() -> Element {
    rsx! {
        svg { width: "13", height: "13", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "2", stroke_linecap: "round", stroke_linejoin: "round", "aria-hidden": "true",
            path { d: "M9 4H4v5M15 4h5v5M9 20H4v-5M15 20h5v-5" }
        }
    }
}

/// Back from a zoomed pane to the split.
#[component]
pub fn IconMinimize() -> Element {
    rsx! {
        svg { width: "13", height: "13", view_box: "0 0 24 24", fill: "none", stroke: "currentColor", stroke_width: "2", stroke_linecap: "round", stroke_linejoin: "round", "aria-hidden": "true",
            path { d: "M4 9h5V4M20 9h-5V4M4 15h5v5M20 15h-5v5" }
        }
    }
}

/// Bead as a flat mark: the sphere in the current text colour, his eyes cut out in `eye` (the colour of
/// whatever he sits on). Inside an element marked `data-bead`, the script in pages.rs moves his eyes after
/// the pointer and blinks them.
#[component]
pub fn BeadFlat(size: u32, eye: &'static str) -> Element {
    rsx! {
        svg { width: "{size}", height: "{size}", view_box: "455 73 512 512", "aria-hidden": "true",
            circle { cx: "711", cy: "329", r: "246", fill: "currentColor" }
            rect { x: "496", y: "226", width: "44", height: "112", rx: "22", fill: "{eye}" }
            rect { x: "667", y: "233", width: "70", height: "118", rx: "35", fill: "{eye}" }
        }
    }
}

/// Bead as an outline, drawn like the line icons he sits among in the sidebar: a ring the weight of their
/// strokes and his two eyes. Inside an element marked `data-bead` the script in pages.rs moves his eyes and
/// blinks them, as it does for the flat mark.
#[component]
pub fn BeadOutline(size: u32) -> Element {
    rsx! {
        svg { width: "{size}", height: "{size}", view_box: "455 73 512 512", "aria-hidden": "true",
            circle { cx: "711", cy: "329", r: "224", fill: "none", stroke: "currentColor", stroke_width: "44" }
            rect { x: "528", y: "236", width: "50", height: "112", rx: "25", fill: "currentColor" }
            rect { x: "676", y: "240", width: "62", height: "116", rx: "31", fill: "currentColor" }
        }
    }
}
