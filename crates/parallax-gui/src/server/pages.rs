//! SSR HTML entrypoints, embedded static assets, anti-FOWT theme boot script,
//! health check, and PWA manifest/favicon hooks.

use axum::extract::{Path as AxumPath, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{Html, IntoResponse, Response};
use dioxus::prelude::*;

use crate::ui::{NavView, SsrApp};

use super::auth::resolve_auth;
use super::security::{json_error, security_headers, with_security};
use super::snapshot::build_snapshot;
use super::{GuiState, EMBEDDED_ASSETS, HAS_BUNDLED_ASSETS};

const ASSET_BOOT_JS: &str =
    "import init from '/assets/parallax_gui_web.js';\ninit({ module_or_path: '/assets/parallax_gui_web_bg.wasm' });\n";

/// Tiny synchronous `<head>` script (same-origin `'self'`, no inline CSP
/// exception needed) that restores the persisted Light Pearl / Dark Slate class
/// and `<meta name="theme-color">` before first paint to prevent a flash of the wrong theme. With no choice saved (or
/// "system") it follows the OS, and keeps following it while the page is open.
const ASSET_THEME_JS: &str = "try{var q=matchMedia('(prefers-color-scheme: light)'),\
s=function(l){document.documentElement.classList.toggle('light',l);\
var t=document.querySelector('meta[name=\"theme-color\"]');if(t)t.setAttribute('content',l?'#f4f5f7':'#0c0c0c');},\
f=function(){var m=localStorage.getItem('parallax-theme');\
if(m==='light'||m==='dark')return;s(q.matches);};\
var m0=localStorage.getItem('parallax-theme');\
s(m0==='light'||(m0!=='dark'&&q.matches));\
q.addEventListener('change',f);}catch(_){}\n";

/// Bead, Parallax's mascot, drawn live with WebGL (the brand kit's renderer, plus one opt-in light: the status orb).
const ASSET_BEAD_JS: &str = include_str!("../../../../assets/source/bead.js");

/// Allo (SIL OFL 1.1, full text in assets/fonts/OFL.txt), subset to Latin: the sign-in heading face.
const ASSET_ALLO_WOFF2: &[u8] = include_bytes!("../../../../assets/fonts/Allo-latin.woff2");

/// The sign-in's porthole. Bead sits in a lit room behind the page, in the app icon's pose;
/// the page is a wall of tinted, frosted glass with one clear rounded-square port
/// (`#px-signin-bead`). The port has the brand page's picture finish (vignette, film grain)
/// and his beams carry on behind the glass, softened by it. The room is screen-sized, so the
/// beam canvas is too. Same-origin script, so the CSP needs no exception; without WebGL the
/// port shows the plain page.
const ASSET_SIGNIN_JS: &str = r#"(()=>{
let live=null,raf=0,failed=null;
const isLight=()=>document.documentElement.classList.contains('light');
const still=matchMedia('(prefers-reduced-motion: reduce)');
// The look's tunable values. Open the page with ?tune for sliders (kept in this browser only).
const T0={grain:.015,grainPort:.02,grainLight:.02,grainPortLight:.03,grainFps:15,grainSize:1,vignette:0,vignetteLight:0,blur:30,tint:.5,through:.35,lip:.7,shift:1,frost:.5,sheen:1,flow:1.35};
const T=Object.assign({},T0);
try{if(/[?&]tune\b/.test(location.search))Object.assign(T,JSON.parse(localStorage.getItem('px-tune7')||'{}'))}catch(_){}
let tuneKey=0;
// Where the pointer is (-1 to 1 each way from the middle of the window) and the room's eased shift: he is behind the
// glass, so as the eye moves he moves a little the same way behind the port (parallax).
const PAD=32,ptr={x:0,y:0,sx:0,sy:0};
addEventListener('pointermove',e=>{ptr.x=e.clientX/innerWidth*2-1;ptr.y=e.clientY/innerHeight*2-1},{passive:true});
document.documentElement.addEventListener('pointerleave',()=>{ptr.x=ptr.y=0});
// a rounded rectangle as SVG path data (the porthole's outline)
const rrect=(x,y,w,h,r)=>`M${x+r} ${y}H${x+w-r}A${r} ${r} 0 0 1 ${x+w} ${y+r}V${y+h-r}A${r} ${r} 0 0 1 ${x+w-r} ${y+h}H${x+r}A${r} ${r} 0 0 1 ${x} ${y+h-r}V${y+r}A${r} ${r} 0 0 1 ${x+r} ${y}Z`;
// Film grain, drawn by a small shader so it never tiles: every pixel gets its own random
// value (three hashes averaged, so the spread is roughly bell-shaped like real grain) and the
// pattern changes 15 times a second. Over the port it is stronger, as on the brand page.
const grainLayer=()=>{
  const c=document.createElement('canvas');c.setAttribute('aria-hidden','true');
  c.style.cssText='position:fixed;inset:0;width:100%;height:100%;z-index:1;pointer-events:none';
  const gl=c.getContext('webgl',{premultipliedAlpha:true,antialias:false,depth:false});
  if(!gl)return null;
  const vs='attribute vec2 p;void main(){gl_Position=vec4(p,0.,1.);}';
  const fs='precision highp float;uniform float t;uniform float amp;uniform float ampPort;uniform vec4 port;uniform float rad;uniform float px;'+
    'float h(vec2 p){p=fract(p*vec2(.1031,.1030));p+=dot(p,p.yx+33.33);return fract((p.x+p.y)*p.x);}'+
    'float inPort(vec2 q){vec2 c=port.xy+port.zw*.5,d=abs(q-c)-(port.zw*.5-rad);return step(length(max(d,0.))-rad,0.);}'+
    'uniform float gs;void main(){vec2 q=gl_FragCoord.xy/px;vec2 g=floor(gl_FragCoord.xy/gs)+fract(t*vec2(.754877,.569840))*997.;'+
    'float n=(h(g)+h(g+17.31)+h(g+41.79))/3.-.5;float a=mix(amp,ampPort,inPort(q))*min(1.,abs(n)*3.4);'+
    'gl_FragColor=vec4(vec3(n>0.?a:0.),a);}';
  const sh=(type,src)=>{const o=gl.createShader(type);gl.shaderSource(o,src);gl.compileShader(o);return o};
  const pr=gl.createProgram();gl.attachShader(pr,sh(gl.VERTEX_SHADER,vs));gl.attachShader(pr,sh(gl.FRAGMENT_SHADER,fs));gl.linkProgram(pr);
  if(!gl.getProgramParameter(pr,gl.LINK_STATUS))return null;
  gl.useProgram(pr);
  const b=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,b);gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,3,-1,-1,3]),gl.STATIC_DRAW);
  const loc=gl.getAttribLocation(pr,'p');gl.enableVertexAttribArray(loc);gl.vertexAttribPointer(loc,2,gl.FLOAT,false,0,0);
  const U=n=>gl.getUniformLocation(pr,n),uT=U('t'),uA=U('amp'),uAP=U('ampPort'),uP=U('port'),uR=U('rad'),uPx=U('px'),uGs=U('gs');
  let frameNo=0,last=-1e9;
  return {canvas:c,
    // r: the port's rect in CSS px; light: the theme
    draw(now,r,rad,light,force){
      if(!force&&now-last<1000/Math.max(1,T.grainFps))return;last=now;
      const d=Math.min(2,devicePixelRatio||1),W=Math.round(innerWidth*d),H=Math.round(innerHeight*d);
      if(c.width!==W||c.height!==H){c.width=W;c.height=H;gl.viewport(0,0,W,H)}
      gl.uniform1f(uT,++frameNo);gl.uniform1f(uPx,d);
      gl.uniform1f(uA,light?T.grainLight:T.grain);gl.uniform1f(uAP,light?T.grainPortLight:T.grainPort);gl.uniform1f(uGs,Math.max(1,T.grainSize*d));
      gl.uniform4f(uP,r.x,innerHeight-r.y-r.height,r.width,r.height);gl.uniform1f(uR,rad);
      gl.drawArrays(gl.TRIANGLES,0,3)},
    destroy(){const x=gl.getExtension('WEBGL_lose_context');if(x)x.loseContext();c.remove()}};
};
const start=host=>{
  if(!window.Bead){failed=host;return}
  // behind the wall: a lit room the size of the screen with Bead in it, his beams free to run across it
  const room=document.createElement('div'),rig=document.createElement('div'),glass=document.createElement('div');
  // fades in once his first frames are drawn, so a slow shader compile never shows as a pop
  room.style.cssText='position:fixed;inset:0;z-index:0;pointer-events:none;overflow:hidden;opacity:0;transition:opacity 450ms cubic-bezier(0.23,1,0.32,1)';
  // a little larger than the screen, so its shift never shows an edge
  rig.style.cssText=`position:absolute;inset:-${PAD}px`;
  // the port's own picture finish: a vignette over Bead, under the glass's edge (grain comes from grainLayer)
  const vig=document.createElement('div');vig.style.cssText='position:absolute;pointer-events:none';
  // the wall: tinted, frosted glass everywhere except the porthole
  glass.style.cssText='position:fixed;inset:0;z-index:1;pointer-events:none;-webkit-backdrop-filter:blur(14px) saturate(1.2);backdrop-filter:blur(14px) saturate(1.2);mask-size:100% 100%;-webkit-mask-size:100% 100%';
  // the glass's own surface, so the wall reads as a sheet of glass and not a dark page. frost: a fine, still grain,
  // blended so it shows where light comes through and vanishes in the dark. sheen: the room's light lying on the
  // surface (brighter toward the top, one soft reflection across it) and a highlight that slides against the pointer.
  const frost=document.createElement('div'),sheen=document.createElement('div');
  const noise=`url("data:image/svg+xml,${encodeURIComponent("<svg xmlns='http://www.w3.org/2000/svg' width='300' height='300'><filter id='n' x='0' y='0' width='100%' height='100%'><feTurbulence type='fractalNoise' baseFrequency='1.1' numOctaves='2' stitchTiles='stitch'/><feColorMatrix values='.33 .33 .33 0 0 .33 .33 .33 0 0 .33 .33 .33 0 0 0 0 0 0 1'/></filter><rect width='100%' height='100%' filter='url(#n)'/></svg>")}")`;
  frost.style.cssText=`position:fixed;inset:0;z-index:1;pointer-events:none;mix-blend-mode:overlay;background:${noise};mask-size:100% 100%;-webkit-mask-size:100% 100%`;
  sheen.style.cssText='position:fixed;inset:0;z-index:1;pointer-events:none;mask-size:100% 100%;-webkit-mask-size:100% 100%';
  for(const e of [room,glass,frost,sheen])e.setAttribute('aria-hidden','true');
  room.append(rig,vig);document.body.append(room,glass,frost,sheen);
  const grain=grainLayer();if(grain)document.body.append(grain.canvas);
  const bead=Bead.mount(rig,{state:'watching',size:Math.round(host.clientWidth*.835),pose:'icon',place:false,lookAround:true,follow:true,drift:Math.round(host.clientWidth*.35),
    // he sits high and right in the port, as in the icon: he may glide left toward its middle, never out past its edge
    driftBounds:[-Math.round(host.clientWidth*.2),Math.round(host.clientWidth*.02)]});
  if(!bead){failed=host;room.remove();glass.remove();frost.remove();sheen.remove();if(grain)grain.destroy();return}
  let key='',sheenKey='',port={x:0,y:0,width:0,height:0},prad=0;
  const frame=now=>{
    const r=host.getBoundingClientRect(),L=isLight(),W=innerWidth,H=innerHeight;
    // the port changes size with the layout (stacked or side by side): mount him again at the new size
    if(live&&Math.abs(r.width-live.w)>1){stop();start(host);return}
    const k=[r.x,r.y,r.width,r.height,W,H].map(Math.round).join()+L+tuneKey;
    // the port's lip (.px-port::before): the wall's own frosted glass, rounding over into the opening. The wall's glass
    // carries on under it; being thinner there, it lets a little more of his light through (T.lip)
    const lip=r.width*.035;
    if(k!==key){key=k;
      const a=Bead.poses.icon.aim,ix=r.x+r.width*(.5+a[6]*.38),iy=r.y+r.height*(.45-a[7]*.38),rad=r.width*23/104;
      // where the icon puts him in its square, in the port
      bead.moveTo(ix+PAD,iy+PAD);bead.setFlow(T.flow);
      room.style.background=L
        ?`radial-gradient(circle at ${ix}px ${iy}px,#ffffff 0,#f1f1f3 80px,#d4d4d9 70%)`
        :`radial-gradient(circle at ${ix}px ${iy}px,#2a2d34 0,#131418 80px,#060708 70%)`;
      Object.assign(vig.style,{left:r.x+'px',top:r.y+'px',width:r.width+'px',height:r.height+'px',borderRadius:rad+'px'});
      port=r;prad=rad;if(grain)grain.draw(now,r,rad,L,true);
      vig.style.background=`radial-gradient(120% 120% at 50% 50%,transparent 55%,rgba(0,0,0,${L?T.vignetteLight:T.vignette}) 100%)`;
      glass.style.backdropFilter=glass.style.webkitBackdropFilter=`blur(${T.blur}px) saturate(1.2)`;
      // a little milk in the dark glass: frosted glass is never pure black
      glass.style.background=L?`rgba(244,244,245,${T.tint})`:`rgba(22,24,29,${T.tint})`;
      frost.style.opacity=T.frost;const w=a=>`rgba(255,255,255,${(a*T.sheen*(L?2.5:1)).toFixed(3)})`;
      sheen.style.background=`radial-gradient(60vmax 45vmax at calc(50% - var(--sx,0px)) calc(16% - var(--sy,0px)),${w(.06)},transparent 70%),linear-gradient(180deg,${w(.06)},${w(.012)} 30%,transparent 60%),linear-gradient(115deg,transparent 22%,${w(.05)} 36%,${w(.012)} 44%,transparent 56%)`;
      const svg=`<svg xmlns='http://www.w3.org/2000/svg' width='${W}' height='${H}' viewBox='0 0 ${W} ${H}'><path fill-rule='evenodd' d='M0 0H${W}V${H}H0Z${rrect(r.x,r.y,r.width,r.height,rad)}'/></svg>`;
      const url=`url("data:image/svg+xml,${encodeURIComponent(svg)}")`;
      for(const e of [glass,frost,sheen]){e.style.maskImage=url;e.style.webkitMaskImage=url}
    }
    const m=still.matches?0:Math.max(4,Math.min(10,r.width*.03))*T.shift;
    ptr.sx+=(ptr.x*m-ptr.sx)*.08;ptr.sy+=(ptr.y*m-ptr.sy)*.08;
    rig.style.transform=`translate(${ptr.sx.toFixed(2)}px,${ptr.sy.toFixed(2)}px)`;
    const sk=ptr.sx.toFixed(1)+ptr.sy.toFixed(1);if(sk!==sheenKey){sheenKey=sk;sheen.style.setProperty('--sx',(ptr.sx*5).toFixed(1)+'px');sheen.style.setProperty('--sy',(ptr.sy*5).toFixed(1)+'px')}
    // the glass lets only part of his beams' light by (dimmed in his shader, so it reddens) and clouds it (the blur above);
    // its lip gathers the light of a beam that crosses it
    bead.setGlass({x:r.x+PAD-ptr.sx,y:r.y+PAD-ptr.sy,width:r.width,height:r.height,radius:prad,through:T.through,lip,lipGain:T.lip});
    if(grain&&!still.matches)grain.draw(now,port,prad,L,false);
    raf=requestAnimationFrame(frame);
  };
  raf=requestAnimationFrame(frame);
  requestAnimationFrame(()=>requestAnimationFrame(()=>{if(still.matches)room.style.transition='none';room.style.opacity='1'}));
  live={host,w:host.getBoundingClientRect().width,bead,room,glass,frost,sheen,grain,panel:/[?&]tune\b/.test(location.search)?tunePanel():null};
};
// Sliders for the values above (?tune only). "Copy" puts the current values on the clipboard.
const tunePanel=()=>{
  const rows=[['grain','Grain',0,.25,.005],['grainPort','Grain in port',0,.4,.005],['grainLight','Grain (light)',0,.25,.005],['grainPortLight','Port grain (light)',0,.4,.005],
    ['grainSize','Grain size',1,4,.25],['grainFps','Grain fps',1,60,1],['vignette','Vignette',0,1,.01],['vignetteLight','Vignette (light)',0,1,.01],['blur','Glass cloud (blur)',0,80,1],['tint','Glass tint',0,1,.01],['through','Light through glass',0,1,.01],['lip','Light through lip',0,2,.05],['shift','Parallax',0,3,.1],['frost','Frost texture',0,1,.01],['sheen','Surface light',0,3,.05],['flow','Beam energy speed',.5,3,.05]];
  const p=document.createElement('div');
  p.style.cssText='position:fixed;right:16px;top:16px;z-index:60;width:260px;padding:12px 14px;border-radius:14px;font:12px/1.4 ui-sans-serif,system-ui;color:var(--px-ink);background:color-mix(in srgb,var(--px-surface) 88%,transparent);-webkit-backdrop-filter:blur(12px);backdrop-filter:blur(12px);box-shadow:0 0 0 1px var(--px-edge,rgba(255,255,255,.06)),0 12px 32px rgba(0,0,0,.35)';
  const save=()=>{try{localStorage.setItem('px-tune7',JSON.stringify(T))}catch(_){}tuneKey++};
  p.innerHTML='<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px"><b style="font-weight:600">Look</b><span><button data-a="copy">Copy</button> <button data-a="reset">Reset</button></span></div>';
  for(const [k,label,min,max,step] of rows){const row=document.createElement('label');row.style.cssText='display:grid;grid-template-columns:1fr 42px;gap:2px 8px;margin:6px 0';
    row.innerHTML=`<span style="color:var(--px-ink-2)">${label}</span><output style="text-align:right;font-variant-numeric:tabular-nums">${T[k]}</output><input type="range" min="${min}" max="${max}" step="${step}" value="${T[k]}" style="grid-column:1/3;width:100%">`;
    const inp=row.querySelector('input'),out=row.querySelector('output');inp.oninput=()=>{T[k]=+inp.value;out.textContent=inp.value;save()};p.append(row)}
  for(const b of p.querySelectorAll('button'))b.style.cssText='font:inherit;color:inherit;padding:2px 8px;border-radius:7px;background:color-mix(in srgb,var(--px-ink) 8%,transparent);cursor:pointer';
  p.querySelector('[data-a=copy]').onclick=e=>{navigator.clipboard&&navigator.clipboard.writeText(JSON.stringify(T,null,1));e.target.textContent='Copied'};
  p.querySelector('[data-a=reset]').onclick=()=>{Object.assign(T,T0);try{localStorage.removeItem('px-tune7')}catch(_){}p.remove();live.panel=tunePanel();tuneKey++};
  document.body.append(p);return p};
const stop=()=>{if(!live)return;cancelAnimationFrame(raf);
  try{live.bead.destroy()}catch(_){}live.room.remove();live.glass.remove();live.frost.remove();live.sheen.remove();if(live.grain)live.grain.destroy();if(live.panel)live.panel.remove();live=null};
const check=()=>{const host=document.getElementById('px-signin-bead');
  if(host&&host===failed)return;
  if(host&&(!live||live.host!==host)){stop();start(host)}else if(!host&&live)stop()};
new MutationObserver(check).observe(document.documentElement,{childList:true,subtree:true});
document.readyState==='loading'?addEventListener('DOMContentLoaded',check):check();
})();

// Bead as a flat mark ([data-bead], in the sidebar and the gateway card): his eyes drift after the pointer and
// he blinks now and then, and when clicked. Each eye is a rect; it is moved and squashed with a transform.
// Nothing moves under Reduce motion.
(()=>{const still=matchMedia('(prefers-reduced-motion: reduce)');let px=null,py=null,blinkAt=0,raf=0;
const tick=now=>{raf=0;let busy=false,shut=0;
  if(blinkAt){const t=(now-blinkAt)/200;if(t>=1)blinkAt=0;else{shut=Math.sin(Math.PI*t);busy=true}}
  for(const svg of document.querySelectorAll('[data-bead] svg')){
    let tx=0,ty=0;
    if(px!==null&&!still.matches){const b=svg.getBoundingClientRect(),dx=px-(b.left+b.width/2),dy=py-(b.top+b.height/2),d=Math.hypot(dx,dy)||1,m=Math.min(1,d/180);tx=dx/d*m;ty=dy/d*m}
    const l=svg._look||(svg._look=[0,0]);l[0]+=(tx-l[0])*.16;l[1]+=(ty-l[1])*.16;
    if(Math.abs(tx-l[0])>.004||Math.abs(ty-l[1])>.004)busy=true;
    for(const e of svg.querySelectorAll('rect')){const x=+e.getAttribute('x'),y=+e.getAttribute('y'),cx=x+e.getAttribute('width')/2,cy=y+e.getAttribute('height')/2;
      e.setAttribute('transform','translate('+(l[0]*40).toFixed(1)+' '+(l[1]*32).toFixed(1)+') translate('+cx+' '+cy+') scale(1 '+(1-.92*shut).toFixed(3)+') translate('+(-cx)+' '+(-cy)+')')}}
  if(busy)run()};
const run=()=>{if(!raf)raf=requestAnimationFrame(tick)};
const blink=()=>{if(still.matches)return;blinkAt=performance.now();run()};
addEventListener('pointermove',e=>{px=e.clientX;py=e.clientY;run()},{passive:true});
document.documentElement.addEventListener('pointerleave',()=>{px=null;run()});
addEventListener('click',e=>{if(e.target instanceof Element&&e.target.closest('[data-bead]'))blink()});
const next=()=>setTimeout(()=>{if(!document.hidden)blink();next()},2400+Math.random()*4200);next()})();

// The gateway card's Bead ([data-bead-chrome]): every Overview card keeps a 2D <canvas data-bead-snap> holding a
// synchronous pixel snapshot of the chrome shader (never PNG-encoded/decoded asynchronously, so zero blank frames).
// While the browser tab/window is focused (and reduced motion is off), one live WebGL Bead animates ambiently
// (blinks, glances, drifting orb light; no mouse tracking) on the active Overview pane, reparenting across split
// panes without recompiling shaders, keeping the 2D snapshot visible underneath until the WebGL layer commits, and
// freezing synchronously onto its latest open-eyed frame + orb position on blur/hide for 0% idle cost.
(()=>{const tones={ok:[.1,.95,.38],warn:[1.,.58,.08],err:[1.,.1,.14]},R=85,cache=new Map(),poses=new WeakMap();
const still=matchMedia('(prefers-reduced-motion: reduce)');
let unsupported=false,busy=false,winFocused=!document.hidden&&document.hasFocus();
let live=null,ox=0,oy=0,vx=0,vy=0,last=0,raf=0,hideRaf=0;
const toneKey=h=>{const t=h&&h.dataset.tone;return tones[t]?t:'ok'};
const copyToCanvas=(src,dst)=>{
  const w=src.width||274,h=src.height||274;
  if(dst.width!==w||dst.height!==h){dst.width=w;dst.height=h}
  const g=dst.getContext('2d');if(!g)return false;
  g.clearRect(0,0,w,h);g.drawImage(src,0,0,w,h);return true;
};
const ensureSnap=host=>{
  let c=host.querySelector('canvas[data-bead-snap]');
  if(!c){
    c=document.createElement('canvas');
    c.setAttribute('aria-hidden','true');c.dataset.beadSnap='1';
    c.style.cssText='position:absolute;left:50%;top:50%;transform:translate(-50%,-54.17%);width:274px;height:274px;pointer-events:none;display:block;z-index:1';
    host.append(c);
  }
  return c;
};
const renderBase=(pale,t)=>{
  const key=(pale?'L:':'D:')+t;
  if(cache.has(key))return cache.get(key);
  if(unsupported||!window.Bead)return null;
  const box=document.createElement('div');
  box.style.cssText='position:fixed;left:-9999px;top:0;width:274px;height:274px;visibility:hidden;pointer-events:none';
  document.body.append(box);
  let out=null;
  try{
    const bead=Bead.mount(box,{state:'off',size:274,look:[0,0],follow:false,blur:false});
    if(!bead){unsupported=true;return null}
    try{
      if(bead.mark.setPointerShown)bead.mark.setPointerShown(false);
      if(bead.mark.setBright)bead.mark.setBright(pale?1:0);
      if(bead.mark.setOrb)bead.mark.setOrb({at:[.86,.60,.78],color:tones[t],power:1});
      bead.mark.draw();
      const c=document.createElement('canvas');
      if(copyToCanvas(bead.mark.canvas,c))out=c;
    }finally{bead.destroy()}
  }catch(_){unsupported=true;return null}
  finally{box.remove()}
  if(out)cache.set(key,out);
  return out;
};
const cancelHide=()=>{if(hideRaf){cancelAnimationFrame(hideRaf);hideRaf=0}};
const scheduleHideSnap=host=>{
  cancelHide();
  // Keep the 2D snapshot visible underneath the WebGL canvas for 2 frames so a newly mounted or
  // reparented WebGL layer is guaranteed composited before the snapshot hides (zero 1-frame flicker).
  hideRaf=requestAnimationFrame(()=>{
    hideRaf=requestAnimationFrame(()=>{
      hideRaf=0;
      if(!live||live.host!==host)return;
      const snap=host.querySelector('canvas[data-bead-snap]');
      if(snap)snap.style.visibility='hidden';
    });
  });
};
const light=()=>{if(live&&live.bead.mark.setOrb)live.bead.mark.setOrb({at:[.86+ox/R,.60-oy/R,.78],color:tones[toneKey(live.host)],power:1})};
const freezeHost=h=>{
  cancelHide();
  if(!live||!h)return;
  const snap=h.querySelector('canvas[data-bead-snap]');
  if(h.isConnected&&snap){
    try{
      const L=live.bead.mark.eyes.state.look;
      // If he was mid-blink when losing focus, open his eyes while keeping his exact gaze.
      if(live.bead.mark.eyes.snap)live.bead.mark.eyes.snap(L[0],L[1]);
      live.bead.mark.draw();
      copyToCanvas(live.bead.mark.canvas,snap);
      poses.set(h,{look:[L[0],L[1]],ox,oy});
    }catch(_){}
  }
  if(snap)snap.style.visibility='';
};
const stopLive=()=>{
  if(raf){cancelAnimationFrame(raf);raf=0}
  cancelHide();
  if(!live)return;
  freezeHost(live.host);
  try{live.bead.destroy()}catch(_){}
  live.rig.remove();live=null;ox=oy=vx=vy=last=0;
};
const step=now=>{
  raf=0;if(!live)return;
  if(!winFocused||document.hidden||still.matches||!live.host.isConnected){stopLive();return}
  const dt=Math.min(.05,last?(now-last)/1000:.016);last=now;
  const L=live.bead.mark.eyes.state.look,tx=L[0]*10+Math.sin(now/1700)*1.6,ty=-L[1]*8+Math.cos(now/2300)*2.2;
  vx+=((tx-ox)*38-vx*7)*dt;vy+=((ty-oy)*38-vy*7)*dt;ox+=vx*dt;oy+=vy*dt;
  if(live.orb)live.orb.style.transform='translate('+ox.toFixed(2)+'px,'+oy.toFixed(2)+'px)';
  light();
  raf=requestAnimationFrame(step);
};
const isActiveHost=h=>{const p=h.closest('.px-pane');return !p||p.dataset.paneActive==='1'};
const sync=()=>{
  if(busy||unsupported||!window.Bead)return;
  busy=true;
  try{
    const pale=document.documentElement.classList.contains('light');
    const hosts=[...document.querySelectorAll('[data-bead-chrome]')];
    for(const host of hosts){
      const t=toneKey(host),key=(pale?'L:':'D:')+t;
      const existing=host.querySelector('canvas[data-bead-snap]');
      if(!existing||host.dataset.beadKey!==key||host.dataset.live!=='1'){
        const base=renderBase(pale,t);
        if(!base)break;
        const snap=ensureSnap(host);
        copyToCanvas(base,snap);
        host.dataset.beadKey=key;host.dataset.live='1';
        const orb=host.querySelector('.px-ov-orb');if(orb&&(!live||live.host!==host))orb.style.transform='';
      }
    }
    const wantLive=winFocused&&!document.hidden&&!still.matches;
    const activeHost=wantLive?hosts.find(h=>h.offsetWidth&&isActiveHost(h))||null:null;
    if(!activeHost){stopLive();return}
    const restorePose=h=>{
      const saved=poses.get(h);
      ox=saved?saved.ox:0;oy=saved?saved.oy:0;vx=0;vy=0;last=0;
      if(live){
        const L=saved?saved.look:[0,0];
        if(live.bead.mark.eyes.snap)live.bead.mark.eyes.snap(L[0],L[1]);
        live.tone=toneKey(h);live.pale=pale;
        if(live.bead.mark.setBright)live.bead.mark.setBright(pale?1:0);
        light();
        live.bead.mark.draw();
      }
    };
    if(!live){
      const rig=document.createElement('div');
      rig.dataset.beadRig='1';
      rig.style.cssText='position:absolute;inset:0;pointer-events:none;z-index:1';
      activeHost.append(rig);
      const bead=Bead.mount(rig,{state:'off',size:274,follow:false,blur:false});
      if(!bead){rig.remove();return}
      if(bead.mark.setPointerShown)bead.mark.setPointerShown(false);
      live={host:activeHost,rig,bead,tone:'',pale:null,orb:activeHost.querySelector('.px-ov-orb')};
      restorePose(activeHost);
      scheduleHideSnap(activeHost);
    }else if(live.host!==activeHost){
      freezeHost(live.host);
      activeHost.append(live.rig);
      live.host=activeHost;live.orb=activeHost.querySelector('.px-ov-orb');live.tone='';
      restorePose(activeHost);
      scheduleHideSnap(activeHost);
    }
    const t=toneKey(activeHost);
    if(live.tone!==t){live.tone=t;light()}
    if(live.pale!==pale){live.pale=pale;if(live.bead.mark.setBright)live.bead.mark.setBright(pale?1:0)}
    if(!raf){last=0;raf=requestAnimationFrame(step)}
  }finally{busy=false}
};
new MutationObserver(sync).observe(document.documentElement,{childList:true,subtree:true,attributes:true,attributeFilter:['data-tone','data-pane-active']});
new MutationObserver(sync).observe(document.documentElement,{attributes:true,attributeFilter:['class']});
document.addEventListener('visibilitychange',()=>{if(document.hidden){winFocused=false;stopLive()}else{winFocused=document.hasFocus();sync()}});
addEventListener('focus',()=>{winFocused=true;sync()});
addEventListener('blur',()=>{winFocused=false;stopLive()});
addEventListener('resize',sync);
still.addEventListener('change',sync);
document.readyState==='loading'?addEventListener('DOMContentLoaded',sync):sync();
addEventListener('load',sync);
})();

// The active tab is kept in view: when a tab becomes the selected one (clicked, opened, restored) its strip
// scrolls just far enough to show it.
(()=>{const show=t=>{if(t.getAttribute('aria-selected')==='true'&&t.offsetWidth)t.scrollIntoView({block:'nearest',inline:'nearest'})};
new MutationObserver(ms=>{for(const m of ms){
  if(m.type==='attributes'){if(m.target.getAttribute('role')==='tab')show(m.target)}
  else for(const n of m.addedNodes)if(n.nodeType===1){if(n.getAttribute('role')==='tab')show(n);else if(n.querySelector)for(const t of n.querySelectorAll('[role=tab][aria-selected=true]'))show(t)}}
}).observe(document.documentElement,{subtree:true,childList:true,attributes:true,attributeFilter:['aria-selected']});
})();

// The sidebar toggle: when the sidebar's width class flips (not while its edge is being dragged, and not on
// load), the page gets a class that makes it travel as one piece (see .px-slide-open in the stylesheet).
(()=>{let rail=null,was=null;
const wide=el=>el.classList.contains('w-56');
const watch=new MutationObserver(ms=>{for(const m of ms){const el=m.target;if(el!==rail)continue;
  const now=wide(el),dragged=(m.oldValue||'').includes('px-rail-drag')||el.classList.contains('px-rail-drag');
  if(was!==null&&now!==was&&!dragged){const page=document.querySelector('.px-work-edge');
    if(page){page.classList.remove('px-slide-open','px-slide-shut');void page.offsetWidth;page.classList.add(now?'px-slide-open':'px-slide-shut');
      page.addEventListener('animationend',()=>page.classList.remove('px-slide-open','px-slide-shut'),{once:true})}}
  was=now}});
const find=()=>{const el=[...document.querySelectorAll('nav.px-rail')].find(n=>n.offsetWidth)||null;
  if(el===rail)return;watch.disconnect();rail=el;was=el?wide(el):null;
  if(el)watch.observe(el,{attributes:true,attributeFilter:['class'],attributeOldValue:true})};
new MutationObserver(find).observe(document.documentElement,{childList:true,subtree:true});
addEventListener('resize',find);document.readyState==='loading'?addEventListener('DOMContentLoaded',find):find();
})();

// Leaving animations: when the settings modal, the peer panel, a pop-up panel (.px-pop) or its backdrop, or a toast is taken out of the page, a copy
// of it is put back in the same place with .px-exit (see the stylesheet) and removed when its animation ends.
// Not after Escape (keyboard closes are instant) and not with reduced motion.
(()=>{let esc=-1e9;addEventListener('keydown',e=>{if(e.key==='Escape')esc=performance.now()},true);
const still=matchMedia('(prefers-reduced-motion: reduce)');
new MutationObserver(ms=>{if(still.matches||performance.now()-esc<250)return;
  for(const m of ms)for(const n of m.removedNodes){
    if(!(n instanceof HTMLElement)||n.isConnected||n.classList.contains('px-exit'))continue;
    if(!n.matches('.px-settings-overlay,.px-insp,.px-pop,.px-pop-scrim,.px-toast-row')||!m.target.isConnected)continue;
    const c=n.cloneNode(true);c.classList.add('px-exit');c.setAttribute('aria-hidden','true');c.setAttribute('inert','');
    c.querySelectorAll('[id]').forEach(x=>x.removeAttribute('id'));
    const next=m.nextSibling&&m.nextSibling.parentNode===m.target?m.nextSibling:null;m.target.insertBefore(c,next);
    const done=()=>c.remove();c.addEventListener('animationend',e=>{if(e.target===c)done()});setTimeout(done,450)}
}).observe(document.documentElement,{childList:true,subtree:true})})();

// Arrow keys on a focused tab go to the tab beside it (Home and End to the ends), in the same pane.
addEventListener('keydown',e=>{const t=e.target instanceof Element&&e.target.matches('.px-tab-base[role=tab]')?e.target:null;
  if(!t||e.altKey||e.ctrlKey||e.metaKey)return;
  const all=[...(t.closest('.px-pane')||document).querySelectorAll('.px-tab-base[role=tab]')],i=all.indexOf(t);
  const to=e.key==='ArrowRight'?i+1:e.key==='ArrowLeft'?i-1:e.key==='Home'?0:e.key==='End'?all.length-1:-2;
  if(to<0||to>=all.length||to===i)return;e.preventDefault();all[to].focus();all[to].click()});

// Tooltips for anything with data-tip (the sidebar's buttons): one box, fixed to the viewport beside the
// element, so a scrolling sidebar can't clip it. Pointer only; it goes away on press, scroll or leave.
(()=>{let box=null,over=null,wait=0,hidAt=-1e9;
const hide=()=>{clearTimeout(wait);over=null;if(box&&box.classList.contains('on')){box.classList.remove('on');hidAt=performance.now()}};
const show=el=>{const tip=el.getAttribute('data-tip');if(!tip){hide();return}
  if(!box){box=document.createElement('div');box.className='px-tipbox';box.setAttribute('role','tooltip');document.body.append(box)}
  over=el;box.textContent=tip;const r=el.getBoundingClientRect();
  const w=box.offsetWidth,x=r.right+10+w>innerWidth-8?r.left-10-w:r.right+10;
  box.style.left=Math.round(x)+'px';box.style.top=Math.round(r.top+r.height/2)+'px';box.classList.add('on')};
addEventListener('mouseover',e=>{const el=e.target instanceof Element?e.target.closest('.px-tip[data-tip]'):null;
  if(el===over)return;if(!el){hide();return}
  const warm=(box&&box.classList.contains('on'))||performance.now()-hidAt<400;clearTimeout(wait);
  if(warm)show(el);else{if(box)box.classList.remove('on');over=el;wait=setTimeout(()=>{if(over===el)show(el)},350)}});
addEventListener('mousedown',hide);addEventListener('scroll',hide,true);addEventListener('blur',hide);
addEventListener('focusin',e=>{const el=e.target instanceof Element&&e.target.matches(':focus-visible')?e.target.closest('.px-tip[data-tip]'):null;if(el)show(el)});
addEventListener('focusout',hide)})();
// Anything cut short with an ellipsis (.truncate) shows its whole text on hover, as the browser's own tooltip.
addEventListener('mouseover',e=>{const el=e.target instanceof Element?e.target.closest('.truncate'):null;
  if(!el||el.hasAttribute('title')||el.closest('[title]'))return;
  if(el.scrollWidth>el.clientWidth+1)el.setAttribute('title',el.textContent.trim())});

// Zip ties on the Topology wires: drag a line across two or more wires to tie them. Each tied wire is rerouted
// through the tie as smooth curves, side by side in the order the line crossed them, so they run as one neat ribbon;
// it springs into place like a rubber band. Drag a tie to move the bundle, double-click it to let the wires go.
// Each wire keeps its untied shape in data-d, so the ties hold when the page redraws the wires.
(()=>{const NS='http://www.w3.org/2000/svg',N=80,GAP=4,still=matchMedia('(prefers-reduced-motion: reduce)');
const lanes=new WeakMap(),cache=new Map(),KEY='px-zip-ties';let probe=null;
// The ties are kept in this browser, so they are still there after a reload; every Topology pane shows the same ones.
const stored=()=>{try{const v=JSON.parse(localStorage.getItem(KEY)||'[]');return Array.isArray(v)?v:[]}catch(_){return[]}};
const fresh=()=>stored().filter(t=>t&&t.at&&Array.isArray(t.wires)).map(t=>({at:{x:+t.at.x,y:+t.at.y},ang:+t.ang||0,amp:1,g:null,wires:t.wires.map(w=>({d:String(w.d),f:+w.f}))}));
const state=lane=>{let s=lanes.get(lane);
  if(!s){s={ties:fresh(),layer:null};lanes.set(lane,s)}
  if(!s.layer||!s.layer.isConnected){s.layer=document.createElementNS(NS,'svg');s.layer.setAttribute('class','px-tie-layer');lane.append(s.layer);s.ties.forEach(t=>t.g=null)}
  return s};
// keep this lane's ties, and show them in the other Topology panes too
const save=lane=>{try{localStorage.setItem(KEY,JSON.stringify(state(lane).ties.map(t=>({at:t.at,ang:t.ang,wires:t.wires}))))}catch(_){}
  document.querySelectorAll('.px-wires').forEach(l=>{const o=lanes.get(l);if(l===lane||!o)return;o.ties.forEach(t=>t.g&&t.g.remove());o.ties=fresh();apply(l)})};
// a path as N+1 points evenly along it
const sample=(d,layer)=>{let pts=cache.get(d);if(pts)return pts;
  if(!probe||!probe.isConnected){probe=document.createElementNS(NS,'path');probe.setAttribute('visibility','hidden');layer.append(probe)}
  probe.setAttribute('d',d);const L=probe.getTotalLength();pts=[];
  for(let i=0;i<=N;i++){const p=probe.getPointAtLength(L*i/N);pts.push({x:p.x,y:p.y})}
  if(cache.size>600)cache.clear();cache.set(d,pts);return pts};
// where the line a-b crosses the polyline: the point, and how far along the wire (0..1)
const cross=(a,b,pts)=>{for(let i=0;i<pts.length-1;i++){const p=pts[i],q=pts[i+1];
  const r={x:b.x-a.x,y:b.y-a.y},s={x:q.x-p.x,y:q.y-p.y},den=r.x*s.y-r.y*s.x;if(Math.abs(den)<1e-9)continue;
  const t=((p.x-a.x)*s.y-(p.y-a.y)*s.x)/den,u=((p.x-a.x)*r.y-(p.y-a.y)*r.x)/den;
  if(t>=0&&t<=1&&u>=0&&u<=1)return{x:p.x+u*s.x,y:p.y+u*s.y,f:(i+u)/N}}return null};
const unit=(x,y)=>{const l=Math.hypot(x,y)||1;return{x:x/l,y:y/l}};
// the way the wires run through a tie: square to it, left to right
const flow=t=>{const r=t.ang*Math.PI/180;let x=-Math.sin(r),y=Math.cos(r);if(x<0||(x===0&&y<0)){x=-x;y=-y}return{x,y}};
const slot=(t,i)=>{const r=t.ang*Math.PI/180,o=(i-(t.wires.length-1)/2)*GAP;return{x:t.at.x+Math.cos(r)*o,y:t.at.y+Math.sin(r)*o}};
// a wire's route through its ties: from its own start, through each tie in order, to its own end, in smooth curves
// that leave and enter each point along the direction the wire runs there
const route=(pts,stops)=>{const n=pts.length-1;
  const pass=[{p:pts[0],v:unit(pts[1].x-pts[0].x,pts[1].y-pts[0].y)},...stops,{p:pts[n],v:unit(pts[n].x-pts[n-1].x,pts[n].y-pts[n-1].y)}];
  let d='M '+pass[0].p.x.toFixed(2)+' '+pass[0].p.y.toFixed(2);
  for(let i=0;i<pass.length-1;i++){const A=pass[i],B=pass[i+1],k=Math.max(6,Math.hypot(B.p.x-A.p.x,B.p.y-A.p.y)*.42);
    d+=' C '+(A.p.x+A.v.x*k).toFixed(2)+' '+(A.p.y+A.v.y*k).toFixed(2)+', '+(B.p.x-B.v.x*k).toFixed(2)+' '+(B.p.y-B.v.y*k).toFixed(2)+', '+B.p.x.toFixed(2)+' '+B.p.y.toFixed(2)}
  return d};
const apply=lane=>{const s=state(lane),paths=[...lane.querySelectorAll('path[data-d]')],have=new Set(paths.map(p=>p.getAttribute('data-d')));
  if(!paths.length)return;
  // a tie whose wires the page no longer draws goes away
  s.ties=s.ties.filter(t=>{t.wires=t.wires.filter(w=>have.has(w.d));if(t.wires.length<2){t.g&&t.g.remove();return false}return true});
  for(const p of paths){const base=p.getAttribute('data-d'),stops=[];
    for(const t of s.ties){const i=t.wires.findIndex(w=>w.d===base);if(i>=0)stops.push({f:t.wires[i].f,amp:t.amp,p:slot(t,i),v:flow(t)})}
    if(!stops.length){if(p.getAttribute('d')!==base)p.setAttribute('d',base);continue}
    stops.sort((a,b)=>a.f-b.f);const pts=sample(base,s.layer),to=sample(route(pts,stops),s.layer);
    // springing: part way from the wire's own shape to its tied route (amp 0..1, a little past 1 on the bounce)
    const amp=stops.reduce((m,x)=>Math.min(m,x.amp),9);
    const d='M '+pts.map((q,k)=>(q.x+(to[k].x-q.x)*amp).toFixed(2)+' '+(q.y+(to[k].y-q.y)*amp).toFixed(2)).join(' L ');
    if(p.getAttribute('d')!==d)p.setAttribute('d',d)}
  // the tie: a strap across the ribbon with a small head at one end, like a cable tie
  for(const t of s.ties){if(!t.g){t.g=document.createElementNS(NS,'g');t.g.setAttribute('class','px-tie');
      const hit=document.createElementNS(NS,'rect');hit.setAttribute('class','px-tie-hit');
      t.g.append(hit,document.createElementNS(NS,'rect'),document.createElementNS(NS,'rect'));s.layer.append(t.g);t.g.__tie=t}
    const w=(t.wires.length-1)*GAP+6,[hit,strap,head]=t.g.querySelectorAll('rect');
    const set=(el,x,y,ww,h,rx)=>{el.setAttribute('x',x);el.setAttribute('y',y);el.setAttribute('width',ww);el.setAttribute('height',h);el.setAttribute('rx',rx)};
    set(hit,(-w/2-6).toFixed(1),-8,(w+12).toFixed(1),16,4);set(strap,(-w/2).toFixed(1),-1.25,w.toFixed(1),2.5,1.25);set(head,(w/2-1).toFixed(1),-2.25,3.5,4.5,1);
    const k=Math.max(0,Math.min(1,t.amp));
    t.g.setAttribute('transform','translate('+t.at.x.toFixed(2)+' '+t.at.y.toFixed(2)+') rotate('+t.ang.toFixed(1)+') scale('+k.toFixed(3)+')')}};
// a spring from where the tie is to where it should be (1 tied, 0 let go), redrawing the wires each frame
const spring=(lane,t,to,done)=>{if(still.matches){t.amp=to;apply(lane);done&&done();return}
  let v=0,last=performance.now();t.run=(t.run||0)+1;const run=t.run;
  const step=now=>{if(t.run!==run)return;const dt=Math.min(.032,(now-last)/1000);last=now;
    v+=(420*(to-t.amp)-22*v)*dt;t.amp+=v*dt;
    if(Math.abs(to-t.amp)<.003&&Math.abs(v)<.03){t.amp=to;apply(lane);done&&done();return}
    apply(lane);requestAnimationFrame(step)};requestAnimationFrame(step)};
const swallowClick=()=>{const kill=e=>{e.stopPropagation();e.preventDefault()};addEventListener('click',kill,true);setTimeout(()=>removeEventListener('click',kill,true),0)};
const drag=(e,move,end)=>{const mv=ev=>move(ev),up=ev=>{removeEventListener('pointermove',mv);removeEventListener('pointerup',up);removeEventListener('pointercancel',up);end(ev)};
  addEventListener('pointermove',mv);addEventListener('pointerup',up);addEventListener('pointercancel',up)};
addEventListener('dblclick',e=>{const el=e.target instanceof Element?e.target.closest('.px-tie'):null;if(!el)return;
  e.stopPropagation();e.preventDefault();const lane=el.closest('.px-wires'),s=state(lane),t=el.__tie;
  spring(lane,t,0,()=>{s.ties=s.ties.filter(x=>x!==t);t.g&&t.g.remove();apply(lane);save(lane)})},true);
addEventListener('pointerdown',e=>{if(e.button!==0||!(e.target instanceof Element))return;
  const lane=e.target.closest('.px-wires');if(!lane)return;
  const s=state(lane),loc=ev=>{const r=lane.getBoundingClientRect();return{x:ev.clientX-r.left,y:ev.clientY-r.top}},a=loc(e);
  const tieEl=e.target.closest('.px-tie');
  // drag a tie: the ribbon follows it
  if(tieEl){e.preventDefault();e.stopPropagation();swallowClick();const t=tieEl.__tie,from={...t.at};
    lane.classList.add('px-tie-moving');
    drag(e,ev=>{const b=loc(ev);t.at={x:from.x+b.x-a.x,y:from.y+b.y-a.y};apply(lane)},()=>{lane.classList.remove('px-tie-moving');swallowClick();save(lane)});return}
  if(e.target.closest('button'))return;
  let b=a,line=null,lit=[];e.preventDefault();
  // which wires the line crosses, in order along it
  const hits=()=>{const out=[];for(const p of lane.querySelectorAll('path[data-d]')){const d=p.getAttribute('data-d'),c=cross(a,b,sample(d,s.layer));
      if(c)out.push({p,d,c,u:(c.x-a.x)*(b.x-a.x)+(c.y-a.y)*(b.y-a.y)})}return out.sort((x,y)=>x.u-y.u)};
  drag(e,ev=>{b=loc(ev);if(!line&&Math.hypot(b.x-a.x,b.y-a.y)<5)return;
    if(!line){line=document.createElementNS(NS,'line');line.setAttribute('class','px-tie-draw');s.layer.append(line)}
    line.setAttribute('x1',a.x);line.setAttribute('y1',a.y);line.setAttribute('x2',b.x);line.setAttribute('y2',b.y);
    // the wires it would tie light up while you draw
    lit.forEach(p=>p.classList.remove('px-tie-pick'));lit=hits().map(h=>h.p);lit.forEach(p=>p.classList.add('px-tie-pick'))},
  ()=>{lit.forEach(p=>p.classList.remove('px-tie-pick'));if(!line)return;swallowClick();line.classList.add('px-fade');setTimeout(()=>line.remove(),200);
    const hs=hits();if(hs.length<2)return;
    const at={x:hs.reduce((n,h)=>n+h.c.x,0)/hs.length,y:hs.reduce((n,h)=>n+h.c.y,0)/hs.length};
    const t={at,ang:Math.atan2(b.y-a.y,b.x-a.x)*180/Math.PI,amp:0,g:null,wires:hs.map(h=>({d:h.d,f:h.c.f}))};
    s.ties.push(t);save(lane);spring(lane,t,1)})},true);
// the page drew or redrew some wires (loading, a new layout, a tab coming back): put the ties on them
let queued=false;new MutationObserver(ms=>{if(queued)return;
  if(!ms.some(m=>m.type==='childList'||m.attributeName==='data-d'))return;queued=true;
  requestAnimationFrame(()=>{queued=false;document.querySelectorAll('.px-wires').forEach(l=>{if(l.querySelector('path[data-d]')&&state(l).ties.length)apply(l)})})
}).observe(document.documentElement,{childList:true,subtree:true,attributes:true,attributeFilter:['data-d']});
})();
"#;

const MANIFEST_JSON: &str = r##"{"name":"Parallax","short_name":"Parallax","start_url":"/","display":"standalone","background_color":"#0c0c0c","theme_color":"#0c0c0c","icons":[{"src":"/icon-192.png","sizes":"192x192","type":"image/png","purpose":"any"},{"src":"/icon-512.png","sizes":"512x512","type":"image/png","purpose":"any"},{"src":"/icon-maskable-512.png","sizes":"512x512","type":"image/png","purpose":"maskable"}]}"##;

/// Official gateway favicons and PWA icons embedded from `assets/gateway/`.
const GATEWAY_ICONS: &[(&str, &str, &[u8])] = &[
    (
        "favicon.ico",
        "image/x-icon",
        include_bytes!("../../../../assets/gateway/favicon.ico"),
    ),
    (
        "favicon-32.png",
        "image/png",
        include_bytes!("../../../../assets/gateway/favicon-32.png"),
    ),
    (
        "favicon-180.png",
        "image/png",
        include_bytes!("../../../../assets/gateway/favicon-180.png"),
    ),
    (
        "favicon.svg",
        "image/svg+xml; charset=utf-8",
        include_bytes!("../../../../assets/gateway/favicon.svg"),
    ),
    (
        "apple-touch-icon.png",
        "image/png",
        include_bytes!("../../../../assets/gateway/apple-touch-icon.png"),
    ),
    (
        "icon-192.png",
        "image/png",
        include_bytes!("../../../../assets/gateway/icon-192.png"),
    ),
    (
        "icon-512.png",
        "image/png",
        include_bytes!("../../../../assets/gateway/icon-512.png"),
    ),
    (
        "icon-maskable-512.png",
        "image/png",
        include_bytes!("../../../../assets/gateway/icon-maskable-512.png"),
    ),
    (
        "favicon-connected.svg",
        "image/svg+xml; charset=utf-8",
        include_bytes!("../../../../assets/gateway/favicon-connected.svg"),
    ),
    (
        "favicon-connected-32.png",
        "image/png",
        include_bytes!("../../../../assets/gateway/favicon-connected-32.png"),
    ),
    (
        "favicon-connecting.svg",
        "image/svg+xml; charset=utf-8",
        include_bytes!("../../../../assets/gateway/favicon-connecting.svg"),
    ),
    (
        "favicon-connecting-32.png",
        "image/png",
        include_bytes!("../../../../assets/gateway/favicon-connecting-32.png"),
    ),
    (
        "favicon-disconnected.svg",
        "image/svg+xml; charset=utf-8",
        include_bytes!("../../../../assets/gateway/favicon-disconnected.svg"),
    ),
    (
        "favicon-disconnected-32.png",
        "image/png",
        include_bytes!("../../../../assets/gateway/favicon-disconnected-32.png"),
    ),
    (
        "favicon-attention.svg",
        "image/svg+xml; charset=utf-8",
        include_bytes!("../../../../assets/gateway/favicon-attention.svg"),
    ),
    (
        "favicon-attention-32.png",
        "image/png",
        include_bytes!("../../../../assets/gateway/favicon-attention-32.png"),
    ),
];

/// Official Parallax brand marks, wordmarks, and lockups embedded from `assets/`.
const BRAND_ASSETS: &[(&str, &str, &[u8])] = &[
    (
        "mark.svg",
        "image/svg+xml; charset=utf-8",
        include_bytes!("../../../../assets/brand/mark.svg"),
    ),
    (
        "mark-color.svg",
        "image/svg+xml; charset=utf-8",
        include_bytes!("../../../../assets/client/app.svg"),
    ),
    (
        "mark-color-32.png",
        "image/png",
        include_bytes!("../../../../assets/client/app-linux-32.png"),
    ),
    (
        "wordmark-dark.svg",
        "image/svg+xml; charset=utf-8",
        include_bytes!("../../../../assets/brand/wordmark-dark.svg"),
    ),
    (
        "wordmark-light.svg",
        "image/svg+xml; charset=utf-8",
        include_bytes!("../../../../assets/brand/wordmark-light.svg"),
    ),
    (
        "lockup-dark.svg",
        "image/svg+xml; charset=utf-8",
        include_bytes!("../../../../assets/brand/lockup-dark.svg"),
    ),
    (
        "lockup-light.svg",
        "image/svg+xml; charset=utf-8",
        include_bytes!("../../../../assets/brand/lockup-light.svg"),
    ),
    (
        "lockup-stacked-dark.svg",
        "image/svg+xml; charset=utf-8",
        include_bytes!("../../../../assets/brand/lockup-stacked-dark.svg"),
    ),
    (
        "lockup-stacked-light.svg",
        "image/svg+xml; charset=utf-8",
        include_bytes!("../../../../assets/brand/lockup-stacked-light.svg"),
    ),
];

pub(crate) async fn healthz() -> Response {
    with_security((StatusCode::OK, "ok").into_response(), "no-store")
}

pub(crate) async fn gateway_icon(uri: Uri) -> Response {
    let name = uri.path().trim_start_matches('/');
    if let Some(&(_, mime, bytes)) = GATEWAY_ICONS.iter().find(|&&(p, _, _)| p == name) {
        let mut resp = (StatusCode::OK, [(CONTENT_TYPE, mime)], bytes).into_response();
        security_headers(resp.headers_mut(), "no-cache");
        return resp;
    }
    with_security(
        (StatusCode::NOT_FOUND, "not found").into_response(),
        "no-store",
    )
}

pub(crate) async fn brand_asset(AxumPath(name): AxumPath<String>) -> Response {
    let clean = name.trim_start_matches('/');
    if let Some(&(_, mime, bytes)) = BRAND_ASSETS.iter().find(|&&(p, _, _)| p == clean) {
        let mut resp = (StatusCode::OK, [(CONTENT_TYPE, mime)], bytes).into_response();
        security_headers(resp.headers_mut(), "no-cache");
        return resp;
    }
    with_security(
        (StatusCode::NOT_FOUND, "not found").into_response(),
        "no-store",
    )
}

pub(crate) async fn manifest_webmanifest() -> Response {
    let mut resp = (
        StatusCode::OK,
        [(CONTENT_TYPE, "application/manifest+json; charset=utf-8")],
        MANIFEST_JSON,
    )
        .into_response();
    security_headers(resp.headers_mut(), "no-cache");
    resp
}

pub(crate) async fn asset_boot_js() -> Response {
    let mut resp = (
        StatusCode::OK,
        [(CONTENT_TYPE, "text/javascript; charset=utf-8")],
        ASSET_BOOT_JS,
    )
        .into_response();
    security_headers(resp.headers_mut(), "no-cache");
    resp
}

pub(crate) async fn asset_bead_js() -> Response {
    let mut resp = (
        StatusCode::OK,
        [(CONTENT_TYPE, "text/javascript; charset=utf-8")],
        ASSET_BEAD_JS,
    )
        .into_response();
    security_headers(resp.headers_mut(), "no-cache");
    resp
}

pub(crate) async fn asset_signin_js() -> Response {
    let mut resp = (
        StatusCode::OK,
        [(CONTENT_TYPE, "text/javascript; charset=utf-8")],
        ASSET_SIGNIN_JS,
    )
        .into_response();
    security_headers(resp.headers_mut(), "no-cache");
    resp
}

pub(crate) async fn asset_allo_woff2() -> Response {
    let mut resp = (
        StatusCode::OK,
        [(CONTENT_TYPE, "font/woff2")],
        ASSET_ALLO_WOFF2,
    )
        .into_response();
    security_headers(resp.headers_mut(), "public, max-age=86400");
    resp
}

pub(crate) async fn asset_theme_js() -> Response {
    let mut resp = (
        StatusCode::OK,
        [(CONTENT_TYPE, "text/javascript; charset=utf-8")],
        ASSET_THEME_JS,
    )
        .into_response();
    security_headers(resp.headers_mut(), "no-cache");
    resp
}

/// Kubai Icons (MIT, assets/vendor/kubai): the `<kubai-icon>` element and the line icons the
/// sidebar uses. Same origin, so the CSP needs no exception; the element imports each icon
/// module next to itself.
const KUBAI_ASSETS: &[(&str, &str)] = &[
    (
        "element.js",
        include_str!("../../../../assets/vendor/kubai/element.js"),
    ),
    (
        "line/icons/activity.js",
        include_str!("../../../../assets/vendor/kubai/line/icons/activity.js"),
    ),
    (
        "line/icons/globe.js",
        include_str!("../../../../assets/vendor/kubai/line/icons/globe.js"),
    ),
    (
        "line/icons/layout-grid.js",
        include_str!("../../../../assets/vendor/kubai/line/icons/layout-grid.js"),
    ),
    (
        "line/icons/log-out.js",
        include_str!("../../../../assets/vendor/kubai/line/icons/log-out.js"),
    ),
    (
        "line/icons/monitor.js",
        include_str!("../../../../assets/vendor/kubai/line/icons/monitor.js"),
    ),
    (
        "line/icons/share-2.js",
        include_str!("../../../../assets/vendor/kubai/line/icons/share-2.js"),
    ),
    (
        "line/icons/settings.js",
        include_str!("../../../../assets/vendor/kubai/line/icons/settings.js"),
    ),
    (
        "line/icons/shield.js",
        include_str!("../../../../assets/vendor/kubai/line/icons/shield.js"),
    ),
    (
        "line/icons/sun.js",
        include_str!("../../../../assets/vendor/kubai/line/icons/sun.js"),
    ),
];

pub(crate) async fn asset_kubai(AxumPath(path): AxumPath<String>) -> Response {
    match KUBAI_ASSETS
        .iter()
        .find(|(p, _)| *p == path.trim_start_matches('/'))
    {
        Some((_, body)) => {
            let mut resp = (
                StatusCode::OK,
                [(CONTENT_TYPE, "text/javascript; charset=utf-8")],
                *body,
            )
                .into_response();
            security_headers(resp.headers_mut(), "no-cache");
            resp
        }
        None => with_security(
            (StatusCode::NOT_FOUND, "not found").into_response(),
            "no-store",
        ),
    }
}

pub(crate) async fn asset_embedded(AxumPath(path): AxumPath<String>) -> Response {
    let clean = path.trim_start_matches('/');
    if let Ok(idx) = EMBEDDED_ASSETS.binary_search_by_key(&clean, |&(p, _, _)| p) {
        let (_, mime, bytes) = EMBEDDED_ASSETS[idx];
        let mut resp = (StatusCode::OK, [(CONTENT_TYPE, mime)], bytes).into_response();
        security_headers(resp.headers_mut(), "no-cache");
        return resp;
    }
    with_security(
        (StatusCode::NOT_FOUND, "not found").into_response(),
        "no-store",
    )
}

pub(crate) async fn index_page(
    State(state): State<GuiState>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let auth = match resolve_auth(&state, &headers).await {
        Ok(st) => st,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let snapshot = if auth.authenticated {
        state
            .backend
            .snapshot()
            .and_then(|v| build_snapshot(&v).ok())
    } else {
        None
    };
    let initial_view = NavView::from_path(uri.path());
    let title = format!("{} · Parallax", initial_view.title());
    let rendered = dioxus_ssr::render_element(rsx! {
        SsrApp { auth, snapshot, initial_view }
    });
    let boot_tag = if HAS_BUNDLED_ASSETS {
        r#"<script type="module" src="/assets/boot.js"></script>"#
    } else {
        ""
    };
    let html = format!(
        "<!DOCTYPE html>\
         <html lang=\"en\">\
         <head>\
           <meta charset=\"utf-8\">\
           <meta name=\"viewport\" content=\"width=device-width, initial-scale=1, viewport-fit=cover\">\
           <meta name=\"theme-color\" content=\"#0c0c0c\">\
           <meta name=\"mobile-web-app-capable\" content=\"yes\">\
           <meta name=\"apple-mobile-web-app-capable\" content=\"yes\">\
           <meta name=\"apple-mobile-web-app-status-bar-style\" content=\"black-translucent\">\
           <meta name=\"apple-mobile-web-app-title\" content=\"Parallax\">\
           <title>{title}</title>\
           <link id=\"px-fav-32\" rel=\"icon\" type=\"image/png\" sizes=\"32x32\" href=\"/brand/mark-color-32.png\">\
           <link id=\"px-fav-svg\" rel=\"icon\" type=\"image/svg+xml\" href=\"/brand/mark-color.svg\">\
           <link rel=\"apple-touch-icon\" sizes=\"180x180\" href=\"/apple-touch-icon.png\">\
           <link rel=\"manifest\" href=\"/manifest.webmanifest\">\
           <script src=\"/assets/theme.js\"></script>\
           <script src=\"/assets/bead.js\" defer></script>\
           <script src=\"/assets/signin.js\" defer></script>\
           <script type=\"module\" src=\"/assets/kubai/element.js\"></script>\
           <link rel=\"stylesheet\" href=\"/assets/app.css\">\
         </head>\
         <body>\
           <div id=\"main\">{rendered}</div>\
           {boot_tag}\
         </body>\
         </html>"
    );
    with_security(Html(html).into_response(), "no-store")
}
