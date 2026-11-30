# SPDX-License-Identifier: MIT OR Apache-2.0
"""Flatten the one-colour mark (brand/mark-mono.svg) into a single compound path for the Linux symbolic icon.
GTK recolours symbolic icons with CSS and can't handle <mask>, so the mask is replayed here as polygon
boolean operations. Needs shapely (Ubuntu: apt install python3-shapely). Run from assets/: python3 flatten_symbolic.py > client/app-linux-symbolic.svg"""
import math
from shapely.geometry import Polygon, box
from shapely import affinity


def arc(cx, cy, r, a0, a1, n=24):
    return [(cx + r * math.cos(math.radians(a0 + (a1 - a0) * i / n)), cy + r * math.sin(math.radians(a0 + (a1 - a0) * i / n))) for i in range(n + 1)]


def rrect(x, y, w, h, r):
    p = arc(x + w - r, y + r, r, -90, 0) + arc(x + w - r, y + h - r, r, 0, 90) + arc(x + r, y + h - r, r, 90, 180) + arc(x + r, y + r, r, 180, 270)
    return Polygon(p)


beamR = Polygon(arc(702, 268, 35, 180, 360) + [(737, 316), (512, 1324), (-22, 1324)])
beamL = Polygon([(-300, 491), (518, 226)] + arc(518, 248, 22, -90, 0) + [(540, 316)] + arc(518, 316, 22, 0, 90) + [(-300, 758)])
plate = rrect(0, 0, 1024, 1024, 224)
eyeL, eyeR = rrect(496, 226, 44, 112, 22), rrect(667, 233, 70, 118, 35)
sphere = rrect(465, 83, 492, 492, 246)
gapR = Polygon([(737, 316), (669, 624), (704, 618), (739, 316)])
gapL = Polygon([(518, 338), (300, 450), (312, 520)])
band = lambda g, w: g.exterior.buffer(w / 2, join_style="mitre")      # an SVG stroke, centred on the outline

# the mask, painted in order: white shows, black hides
v = plate
v = v.difference(sphere).difference(eyeL).difference(eyeR)
v = v.difference(beamR).union(band(beamR, 14))
v = v.union(gapR.buffer(4, join_style="mitre")).union(gapL.buffer(4, join_style="mitre"))
v = v.difference(eyeL)
v = v.difference(beamL).union(band(beamL, 14))
v = v.intersection(box(0, 0, 1024, 1024))
v = affinity.scale(v, 1 / 64, 1 / 64, origin=(0, 0)).simplify(0.004)


def ring(c):
    pts = list(c.coords)[:-1]
    return "M" + "L".join(f"{x:.3f} {y:.3f}".replace(".000", "") for x, y in pts) + "Z"


polys = getattr(v, "geoms", [v])
d = "".join(ring(p.exterior) + "".join(ring(i) for i in p.interiors) for p in polys)
print(f'<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 16 16"><path fill="#000" fill-rule="evenodd" d="{d}"/></svg>')
