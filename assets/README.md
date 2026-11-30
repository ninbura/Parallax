# Parallax brand assets

Parallax's mascot is **Bead**, a chrome sphere whose two eyes are laser beams: one machine, seen along two routes. The mark is Bead high on the right with each beam swept toward you; the wordmark draws the double l as two pills, one dropped and one standing, with "ax" stepped up.

## Files

### `brand/`

| File | What it's for |
| --- | --- |
| `mark.svg` | The mark in colour on its dark plate. One file for dark and light backgrounds. |
| `mark-mono.svg` | The mark in one colour, cut out of the plate. Uses `currentColor`. |
| `lockup-dark.svg`, `lockup-light.svg` | Mark and `Parallax` wordmark side by side, for dark and light backgrounds. |
| `lockup-stacked-dark.svg`, `lockup-stacked-light.svg` | The mark centred above the wordmark, for square spaces. |
| `wordmark-dark.svg`, `wordmark-light.svg` | The wordmark alone. |
| `social-preview.png` | 1280×640 link preview card (upload in the repo's Settings → Social preview). Also the image at the top of `README.md`. |
| `avatar.png` | 1024×1024 avatar for the GitHub org and GHCR. Key shapes sit clear of the corners for circle crops. |

### `gateway/` (web GUI)

| File | What it's for |
| --- | --- |
| `favicon.ico`, `favicon-32.png`, `favicon-180.png` | The favicon: Bead in 3D facing forward, on a transparent background, with each size drawn on its own (16, 32 and 48 px in the ICO). Link these first. |
| `favicon.svg` | Vector fallback: the Glow drawing (chrome Bead, red laser beams), the same art as the Mac icon's vector version. |
| `apple-touch-icon.png` | iPhone home screen: 180×180, opaque, square corners. The 3D Bead, framed like the avatar. |
| `icon-192.png`, `icon-512.png` | Installed web app (PWA) icons, the same 3D Bead. |
| `icon-maskable-512.png` | Maskable PWA icon, full bleed, Bead near the middle so circle and squircle crops keep him whole. |
| `icon.svg`, `icon-maskable.svg` | Flat vector versions, if a vector app icon is ever needed. |
| `favicon-<state>.svg`, `favicon-<state>-32.png` | Favicon for each gateway state, to swap in the tab: `connected`, `connecting` (second beam in bars), `disconnected` (Bead, eyes open) and `attention` (ring with a red dot). Same shapes as the tray icons. |

The gateway uses Bead with grey beams; the desktop client uses red. That is how the two products are told apart.

### `client/` (desktop app)

| File | What it's for |
| --- | --- |
| `app.svg` | App icon master: Bead in chrome with red laser beams. |
| `app-macos-1024.png`, `app-macos.icns` | Mac app icon: the 3D Bead on Apple's 824 grid (16–1024 px in the `.icns`). |
| `app-macos.svg`, `app-macos-glow-1024.png` | The same icon drawn from `app.svg`, if a vector-only Mac icon is preferred. |
| `app-windows.ico` | 16, 20, 24, 32, 40, 48, 64 and 256 px. |
| `app-linux-<size>.png` | `hicolor` sizes 16–512. `app-linux-symbolic.svg` is the one-colour symbolic icon. |
| `alt-icons/app-<name>-1024.png` | Optional alternate app icons for an icon picker: `glow`, `flat`, `close-up`, `asleep`, `winter`. Full-bleed 1024 squares; the OS adds the corner mask. The default stays `app-macos-1024.png`. |
| `icon-composer/` | Optional: flat layers for Apple's Icon Composer (Liquid Glass). See its README. |

### `client/tray/`

States: `connected` (both beams), `connecting` (one beam, the other drawn in bars), `disconnected` (Bead, eyes open, no beams) and `attention` (Bead as a ring). They differ by shape, so the macOS template images work in one colour.

| Pattern | What it's for |
| --- | --- |
| `tray-<state>.svg` | Masters, black on transparent. |
| `tray-<state>-macos.png`, `@2x.png` | Menu bar template images, 18 and 36 px, black and alpha only. |
| `tray-<state>-windows-dark.ico`, `-light.ico` | Notification area, 16–48 px. |
| `tray-<state>-linux-dark.svg`, `-light.svg`, and `-<size>.png` | System tray, 16–48 px. |

### `source/`

`bead.js` draws Bead live with WebGL (no dependencies), the same renderer as the brand page; `index.html` is a demo of his four states. See `source/README.md`.

## Colours

| Name | Hex |
| --- | --- |
| Bead grey | `#D9D9D9` |
| Laser red | `#FF3B26` |
| Laser hot (beam core) | `#FFD9C8` |
| Plate | `#161517` (gradient from `#1C1D1F`) |
| Near-black | `#0B0C0E` |
| Ink on dark | `#ECEEF2` |
| Ink on light | `#111214` |

## Type

The wordmark is set in **Allo** by Josh Puckett, at weight 850 and roundness 45, under the [SIL Open Font License 1.1](https://openfontlicense.org). The letters are converted to outlines in every SVG, so no font is needed.

## Building

`build.sh` regenerates every PNG and ICO that has an SVG master (the `.icns` is a 3D render, below). It needs `rsvg-convert` and ImageMagick (6 or 7); `oxipng` is optional and only shrinks the files. The install lines are at the top of the script. The committed PNGs were rasterised in Chrome, so a rebuild with librsvg gives the glow app icon slightly sharper beams; the tray icons come out the same.

Eleven files are renders of Bead in 3D rather than drawings, so they have no SVG master: `brand/avatar.png`, `brand/social-preview.png`, `client/app-macos-1024.png`, `client/app-macos.icns`, the favicons `gateway/favicon.ico`, `favicon-32.png` and `favicon-180.png`, and the gateway app icons `apple-touch-icon.png`, `icon-192.png`, `icon-512.png` and `icon-maskable-512.png`. The alternate app icons `client/alt-icons/app-*-1024.png` have no SVG master either: they come from the brand page, and Winter is a Blender render. The 3D ones are stored as dithered 256-colour PNGs, because their film grain doesn't compress losslessly.

`client/app-linux-symbolic.svg` is a single flattened path (GTK recolours symbolic icons and can't take a `<mask>`). `flatten_symbolic.py` rebuilds it; it needs shapely (`apt install python3-shapely`).

## License

The Parallax name and the brand assets in this directory are not covered by the code license; see [`LICENSE`](LICENSE). `build.sh` and `flatten_symbolic.py` stay `MIT OR Apache-2.0`, like the rest of the repository.

## Credit

Brand and Bead by Briton Baker.
