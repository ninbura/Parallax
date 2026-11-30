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

`index.html` is a demo with all four states (it has its own copy of `bead.js` inside). Bead sits centred at half the element's shorter side; pass `size` (px) or `look: [x, y]` (-1 to 1) to fix his size or gaze.

Bead is part of the brand, so these files are under [`../LICENSE`](../LICENSE), not the code license.
