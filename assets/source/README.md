# Bead, live

`bead.js` draws Bead with WebGL: the chrome sphere, his eyes and the beams. No dependencies. It is the same renderer as the brand page, so it can re-render any size or state, or put a live Bead in the web GUI.

```html
<div id="bead" style="width:400px;height:400px"></div>
<script src="bead.js"></script>
<script>
  const bead = Bead.mount(document.getElementById('bead'), { state: 'watching' });
  bead.setState('connecting'); // 'watching' | 'connecting' | 'off' | 'asleep'
  bead.destroy();
</script>
```

It uses WebGL 2 (GLSL ES 3.00) where the device has it, with real bloom on the beams: their light is drawn unclamped into a half-float buffer and only what's past white spreads into a glow. If frames run slower than about 45 a second for two seconds, the beams drop the bloom and draw in one pass, as WebGL 1 does. Devices without WebGL 2 get the WebGL 1 renderer. `Bead.version()` says which each part is on, a mounted Bead's `.lite` says whether it dropped the bloom, and `Bead.useWebGL1()` (before the first mount) forces the old renderer. `window.beadBloom` (0 to 1.5, default 0.45) sets the glow.

`index.html` is a demo with all four states (it has its own copy of `bead.js` inside). Bead sits centred at half the element's shorter side; pass `size` (px) or `look: [x, y]` (-1 to 1) to fix his size or gaze. Pass `pose: 'icon'` to hold him in the app icon's pose (the brand page's Character tab), `lookAround: true` to have him look about as the brand page's hero does (gliding between poses every 7 to 11 seconds and, with a pose, coming home to it), `drift` (px) for how far he glides, `follow: true` to have his eyes follow the pointer and show it in his chrome, `blur: false` to turn off motion blur, and `place: false` to keep him centred rather than where the pose puts him. `pose: 'icon'` holds him in the app icon's pose (the brand page's Character tab), `glance: 0.35` lets him look about from it, and `place: false` keeps him centred instead of where the pose puts him.

Bead is part of the brand, so these files are under [`../LICENSE`](../LICENSE), not the code license.
