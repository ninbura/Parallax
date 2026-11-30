# Icon Composer layers (optional extra)

Layers for building a Liquid Glass Mac app icon in Apple's Icon Composer (ships with Xcode 26+).
Each is a flat 1024×1024 SVG with no blur, shadow or gradient, as Apple asks; Icon Composer adds
the glass, depth and the dark, tinted and clear appearances.

- `0-background.svg` — the plate, #161517 (Icon Composer applies the rounded shape)
- `1-bead.svg` — Bead's sphere, #D9D9D9
- `2-beams.svg` — his two beams, #D9D9D9 (gateway look); `2-beams-red.svg` in laser red #FF3B26 (client look)

Order: background at the bottom, Bead in the middle, beams on top (they sweep toward the camera). The thin cuts between the beams
and the sphere are part of each layer, so they stay clear whatever Icon Composer does to depth.
