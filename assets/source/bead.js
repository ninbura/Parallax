// Part of the Parallax brand assets: see ../LICENSE (not the code license).
// Bead, Parallax's mascot, drawn live with WebGL. No dependencies.
// WebGL 2 (GLSL ES 3.00) with real bloom on the beams where the device has it. If frames run slower than about
// 45 a second for two seconds, the beams drop the bloom (one pass, like WebGL 1). No WebGL 2: the WebGL 1 renderer.
// Usage:
//   const bead = Bead.mount(element, { state: 'watching' });   // the element needs a size; Bead sits centred at half its shorter side
//   bead.setState('connecting');                               // 'watching' | 'connecting' | 'off' | 'asleep'
//   bead.destroy();
(()=>{
function fDripEyes(apply,{wander,glance=true,slow=1}={}){
 const reduced=typeof matchMedia==='function'&&matchMedia('(prefers-reduced-motion: reduce)').matches;
 const s={blink:0,look:[0,0],target:[0,0],blinks:[],raf:0,last:0,followUntil:0,wander:wander??!reduced,pace:16,blinking:true,timers:{blink:0,glance:0}};
 const ease=t=>t*t*(3-2*t);
 // slow stretches the whole blink (Bead lasers blinks at 2.2 times the usual length).
 const shut=t=>{t/=slow;return t<0?0:t<75?ease(t/75):t<115?1:t<265?1-ease((t-115)/150):0};
 const frame=now=>{
  s.raf=0;const dt=Math.min(.05,s.last?(now-s.last)/1000:.016);s.last=now;
  s.blinks=s.blinks.filter(start=>now-start<265*slow);
  s.blink=s.blinks.reduce((most,start)=>Math.max(most,shut(now-start)),0);
  const k=1-Math.exp(-dt*s.pace);for(const i of [0,1])s.look[i]+=(s.target[i]-s.look[i])*k;
  apply(s.blink,s.look[0],s.look[1]);
  if(s.blinks.length||Math.abs(s.target[0]-s.look[0])>.002||Math.abs(s.target[1]-s.look[1])>.002)run();else s.last=0;
 };
 const run=()=>{if(!s.raf)s.raf=requestAnimationFrame(frame)};
 const blink=()=>{const now=performance.now();s.blinks.push(now);if(Math.random()<.2)s.blinks.push(now+300*slow);run()};
 const glances=[[-1,0],[1,0],[0,0],[-.7,.35],[.75,-.25],[0,0],[-.4,-.2],[.5,.3]];
 const nextBlink=()=>{clearTimeout(s.timers.blink);if(!s.wander)return;s.timers.blink=setTimeout(()=>{if(s.blinking)blink();nextBlink()},(2200+Math.random()*4300)*(s.gap||1))};
 const nextGlance=()=>{clearTimeout(s.timers.glance);if(!s.wander||!glance)return;s.timers.glance=setTimeout(()=>{
  if(performance.now()>s.followUntil){const pick=glances[Math.floor(Math.random()*glances.length)];s.target=[pick[0],pick[1]];run()}
  nextGlance()},1300+Math.random()*2900)};
 nextBlink();nextGlance();
 return {
  follow(x,y){s.followUntil=performance.now()+1800;s.target=[Math.max(-1,Math.min(1,x)),Math.max(-1,Math.min(1,y))];run()},
  release(){s.followUntil=0;s.target=[0,0];run()},
  blink,
  // How quickly the eyes reach where they are going (16 is an eye's quick dart; lower is a slow drift), and whether
  // they blink on their own (blink() still works either way).
  setPace(k){s.pace=k},
  setBlinking(on){s.blinking=!!on},
  // Stretches the wait between his own blinks (1 is the usual 2.2 to 6.5 s; 2 is twice as long).
  setBlinkGap(k){s.gap=k},
  // Jump straight to a gaze with eyes open (used to freeze cleanly on blur and resume without easing from center).
  snap(x,y){s.blinks=[];s.blink=0;s.look=[Math.max(-1,Math.min(1,x)),Math.max(-1,Math.min(1,y))];s.target=[...s.look];apply(0,s.look[0],s.look[1])},
  stop(){clearTimeout(s.timers.blink);clearTimeout(s.timers.glance);if(s.raf){cancelAnimationFrame(s.raf);s.raf=0}},
  get state(){return {blink:s.blink,look:[...s.look]}}};
}
const dripMarkVertex="attribute vec2 a;varying vec2 v;void main(){v=a*.5+.5;gl_Position=vec4(a,0.,1.);}";
const dripMarkFragment="precision highp float;\nvarying vec2 v;\nuniform float uPx,uTurn,uWear,uLift,uNear,uCursorSize;\nuniform int uShape;\nuniform vec2 uPointer,uHot;\nuniform vec3 uPage,uTint;\nuniform sampler2D uCursor;\nconst float TIP=3.6,JOIN=8.5,CY=13.4288,RAD=6.95;\n// Squared radius at height y (y down, 0 to 24). Negative outside the solid; kept continuous so its slope is good.\nfloat r2(float y){\n if(uShape==0){if(y<=TIP)return y-TIP;if(y<=JOIN)return (y-TIP)*(y-TIP);return RAD*RAD-(y-CY)*(y-CY);}    // Drip: the drop\n if(uShape==1){return 7.4*7.4-(y-13.)*(y-13.);}                                                            // Bead: a sphere\n if(uShape==2){float t=(y-12.2)/8.2,w=6.2*(1.+.16*t);return w*w*(1.-t*t);}                                // Pip: an egg, wide end down\n if(uShape==3){float R=4.8;if(y<8.8)return R*R-(y-8.8)*(y-8.8);if(y>15.6)return R*R-(y-15.6)*(y-15.6);return R*R;} // Tic: a capsule\n float t=(y-15.2)/5.2;return 9.6*9.6*(1.-pow(abs(t),2.6));                                                  // Bun: a squat pebble\n}\nfloat hash(vec2 p){return fract(sin(dot(p,vec2(127.1,311.7)))*43758.5453);}\nfloat noise(vec2 p){vec2 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);return mix(mix(hash(i),hash(i+vec2(1,0)),f.x),mix(hash(i+vec2(0,1)),hash(i+vec2(1,1)),f.x),f.y);}\nfloat box(vec2 p,vec2 ext,float soft){vec2 d=abs(p)-ext;float out_=length(max(d,0.))+min(max(d.x,d.y),0.);return smoothstep(soft,-soft,out_);}\nuniform float uBlink;uniform vec2 uLook;\nuniform float uCut,uCutBlink,uCutDark,uLaser,uBeams;uniform vec4 uBeamDir;uniform vec2 uCutLook;\n// The eyes' spacing (each eye's middle from the centre line) and half-height, and the colour each burns, left and\n// right; uEyeHot is the colour their middles burn toward. Red, 2.3 apart and 1.6 tall unless a page says otherwise.\nuniform float uEyeGap,uEyeTall;uniform vec3 uDeepL,uDeepR,uEyeHot;\n// The camera's pitch (Connecting raises it a little, looking down on him): view space to his own space and back.\nuniform float uTilt;\n// Roaming: a floor under him, seen in his chrome (lines sliding past as he moves). uFloorT moves it.\nuniform float uFloor,uFloorT;\n// Roaming in daylight (Briton, 2026-11-26): an open sky, the sun, clouds and grass in place of the dark studio.\nuniform float uDay;\n// Each eye's own offset from where he looks (left xy, right xy), for posing them apart.\nuniform vec4 uEyeOff;\n// How reflective his chrome is, a property of his own (0 matte, 1 mirror): tighter, brighter highlights and more of\n// the room in him as it rises.\nuniform float uGloss,uRough,uLight;\n// A small glowing orb near him (off unless a page asks): where it is, in his radii from his centre (x right, y up,\n// z toward the camera), its strength in w, and its colour. It shows in his chrome as a light that close would.\nuniform vec4 uOrb;uniform vec3 uOrbCol;\n// A light room round him in place of the dark studio (0 to 1; off unless a page asks), for sitting on a white page:\n// bright above and in front, greyer below and behind, so his chrome is pale silver and his outline still reads.\nuniform float uBright;\nvec3 tiltV(vec3 p){float c=cos(uTilt),s=sin(uTilt);return vec3(p.x,p.y*c+p.z*s,-p.y*s+p.z*c);}\nvec3 untiltV(vec3 p){float c=cos(uTilt),s=sin(uTilt);return vec3(p.x,p.y*c-p.z*s,p.y*s+p.z*c);}\n// The beams seen in the chrome. Each is a real line in space: it leaves its cut eye (where cutEyes puts it on the\n// sphere, looking ahead) and runs toward the camera and out to its side, widening as it goes, as the overlay draws it.\n// A point on the surface shows a beam when its reflected ray passes close to that line, so the reflections start at\n// the eyes and run the way the beams do.\nfloat beamGlint(vec3 P,vec3 R,float side,vec2 dir){\n // The eye where cutEyes has it now: moved by where he looks, its middle lowered as it shuts.\n vec2 eo=side<0.?uEyeOff.xy:uEyeOff.zw;float v=.75+(uCutLook.y+eo.y)*1.1-uEyeTall*(1.-max(1.-uCutBlink,.07)),ry=sqrt(max(7.4*7.4-(v+1.)*(v+1.),0.)),a=(side*uEyeGap+(uCutLook.x+eo.x)*2.4)/ry;\n vec3 E=vec3(ry*sin(a),v,ry*cos(a)),B=normalize(tiltV(vec3(dir,1.1)));\n vec3 w=P-E;float b=dot(R,B),d=dot(R,w),e=dot(B,w),den=max(1.-b*b,1e-4);\n float s=max((b*e-d)/den,0.),t=max(dot(w+R*s,B),0.);\n float hw=1.05*(1.+.083*t*length(B.xy)),dist=length(w+R*s-B*t),x=dist/hw;\n return (exp(-x*x*6.)*2.2+exp(-x*x*1.2)*.5)*smoothstep(0.,1.4,t)*(1.-uCutBlink);\n}\nfloat roundBox(vec2 p,vec2 b,float rad){vec2 q=abs(p)-b+rad;return length(max(q,0.))+min(max(q.x,q.y),0.)-rad;}\n// Distance to the nearer cut eye, in surface units. A blink brings the top edge down to the bottom one; a look slides\n// both round the body and up or down.\nfloat cutEyes(vec2 uv){\n float open=max(1.-uCutBlink,.07);vec2 ext=vec2(1.05,uEyeTall*open);\n vec2 at0=vec2(uCutLook.x*2.4,.75+uCutLook.y*1.1-uEyeTall*(1.-open));\n return min(roundBox(uv-at0-vec2(-uEyeGap,0.)-uEyeOff.xy*vec2(2.4,1.1),ext,min(.95,ext.y)),roundBox(uv-at0-vec2(uEyeGap,0.)-uEyeOff.zw*vec2(2.4,1.1),ext,min(.95,ext.y)));\n}\nvec3 gaze(vec3 d){float a=uLook.x*.55,b=uLook.y*.22,c=cos(a),s=sin(a);d=vec3(c*d.x+s*d.z,d.y,-s*d.x+c*d.z);c=cos(b);s=sin(b);return normalize(vec3(d.x,c*d.y+s*d.z,-s*d.y+c*d.z));}\nfloat lidWindow(vec3 r,vec3 dir,vec3 right,vec3 up,vec2 ext,float soft){float t=dot(r,dir);if(t<=.02)return 0.;vec2 uv=vec2(dot(r,right),dot(r,up))/t;float open=max(1.-uBlink,.035);return box(uv+vec2(0.,ext.y*(1.-open)),vec2(ext.x,ext.y*open),soft*mix(1.,.45,uBlink))*smoothstep(.02,.25,t);}\n// The canyon in his chrome: warm sky above, banded red rock walls rising either side and sliding past, the sand floor\n// streaking by under him, all hazed toward orange.\nvec3 canyonRefl(vec3 r){float rr=clamp(uRough*3.,0.,1.);\n vec3 c=mix(vec3(1.,.91,.72),vec3(.86,.72,.58),smoothstep(0.,.8,r.y));\n c+=vec3(1.,.9,.7)*pow(max(dot(r,normalize(vec3(.2,1.,-.1))),0.),mix(160.,18.,rr))*1.6;\n // a slot canyon: the walls fill nearly everything, leaving a narrow strip of sky overhead\n float az=atan(r.x,r.z),top=.8+.14*noise(vec2(az*4.,uFloorT*.05))+.06*noise(vec2(az*13.,uFloorT*.12));\n float wall=smoothstep(.03,.18,abs(r.x+.12*sin(r.y*3.+uFloorT*.05)))*smoothstep(top+.04,top-.04,r.y);\n float lay=.5+.5*sin(r.y*38.+sin(az*3.+uFloorT*.08)*1.5);\n vec3 rock=mix(vec3(.35,.12,.08),vec3(.75,.37,.2),lay*.35+.3)*(.7+.9*smoothstep(-.2,.6,-r.x));\n c=mix(c,rock,wall);\n if(r.y<.02){float t=1./max(-r.y,.02);vec2 g=r.xz*t;\n  vec3 sand=vec3(.68,.48,.32)*(.8+.35*noise(vec2(g.x*2.,g.y*.1-uFloorT*.4)));\n  c=mix(c,mix(sand,vec3(1.,.6,.32),1.-exp(-t*.05)),smoothstep(.02,-.05,r.y));}\n return c*.85;}\nvec3 daylight(vec3 r,float rough){\n float h=max(r.y,0.),rr=clamp(rough*3.,0.,1.);\n vec3 sky=mix(vec3(.62,.72,.82),vec3(.16,.32,.66),pow(h,.55));\n vec3 sd=normalize(vec3(-.5,.72,.48));float sk=max(dot(r,sd),0.);\n sky+=vec3(1.,.96,.88)*(pow(sk,mix(900.,60.,rr))*mix(40.,6.,rr)+pow(sk,8.)*.35);\n vec2 cuv=r.xz/max(r.y,.06);\n float cl=noise(cuv*.9+vec2(.3,-uFloorT*.0015))*.6+noise(cuv*2.3+4.)*.4*(1.-rough);\n sky=mix(sky,vec3(.96,.97,.98),smoothstep(.5,.85,cl)*.75*smoothstep(.02,.3,r.y));\n // the rows of trees he passes between, mirrored in his sides as a dark, broken band rising off the field\n {float az=atan(r.x,r.z),tl=.12+.22*noise(vec2(az*5.,uFloorT*.06))+.08*noise(vec2(az*17.,uFloorT*.15));\n  vec3 tc=mix(vec3(.03,.07,.02),vec3(.20,.29,.09),noise(vec2(az*30.,r.y*40.)));\n  sky=mix(sky,tc,smoothstep(tl+.03,tl-.03,r.y)*smoothstep(.1,.55,abs(r.x)));}\n if(r.y<.02){float t=1./max(-r.y,.02);vec2 g=r.xz*t,mg=vec2(g.x*.9,g.y*.11-uFloorT*.22);\n  // the grass, streaked along his travel as the ground under him is, so the two agree\n  float n=noise(mg*vec2(2.2,1.))*.5+noise(vec2(mg.x*7.,mg.y*1.7)+5.)*.3*(1.-rough*.8)+noise(vec2(mg.x*19.,mg.y*3.)+9.)*.2*(1.-rough);\n  vec3 grass=mix(vec3(.025,.06,.012),vec3(.16,.27,.05),n)*(.75+.5*noise(mg*.35+2.));\n  // ...and the rows of trees he passes between, mirrored in his sides as a dark, broken band above the field\n\n  grass+=vec3(.08,.1,.03)*smoothstep(.6,.9,n)*exp(-t*.4);\n  grass=mix(grass,vec3(.55,.64,.7),1.-exp(-t*.05));\n  sky=mix(sky,grass,smoothstep(.02,-.05,r.y));}\n return sky;\n}\n// The slot canyon's own picture as his surroundings (Briton, 2026-11-27: \"it doesn't feel like it's actually reflecting\"):\n// what he mirrors is the canyon frame itself, flipped, blurred a little by the satin, moving as the canyon moves.\n// The canyon all round him, worked out per direction as the daylight is (Briton, 2026-11-27: \"as good as the daylight\n// one\"): two banded sandstone walls either side, lit warmer and brighter toward the top, sand below sliding past, and a\n// strip of sky and sun overhead. The old two-tone version read flat.\nvec3 canyonEnv(vec3 r){\n float W=1.,H=1.2,T=8.;\n vec3 sky=mix(vec3(.98,.86,.7),vec3(.42,.62,.95),clamp(r.y*1.4,0.,1.))+vec3(1.,.9,.72)*pow(max(dot(r,normalize(vec3(.25,.9,-.3))),0.),36.)*2.5;\n float tw=W/max(abs(r.x),.001),tf=r.y<0.?H/-r.y:1e9;\n if(tf<tw){vec2 g=vec2(r.x,r.z)*tf;g.y+=uFloorT;\n  float n=noise(g*vec2(3.,.8))*.6+noise(g*vec2(9.,2.)+3.)*.4,lit=smoothstep(.35,.65,noise(vec2(g.x*.7,g.y*.12)+7.));\n  vec3 sand=mix(vec3(.6,.42,.28),vec3(.88,.7,.5),n)*mix(.5,1.15,lit);\n  return mix(sand,vec3(.72,.52,.38),1.-exp(-tf*.05));}\n float h=r.y*tw+H;if(h>T)return sky;\n float z=r.z*tw+uFloorT,band=sin(h*4.5+noise(vec2(z*.25,h*.4))*4.+z*.2)*.5+.5;\n float fine=noise(vec2(z*1.6,h*9.))*.5+noise(vec2(z*.5,h*2.6)+4.)*.5;\n vec3 wall=mix(vec3(.42,.15,.07),vec3(.97,.53,.28),smoothstep(0.,T,h)*.65+band*.45+(fine-.5)*.35);\n wall*=mix(.4,1.4,smoothstep(.5,T*.85,h))*(r.x>0.?1.08:.82);\n wall=mix(wall,vec3(1.,.78,.55),smoothstep(T*.65,T,h)*.4);\n return mix(wall,vec3(.75,.5,.36),1.-exp(-tw*.03));}\n// The jungle all round him (Briton, 2026-11-27): the path's bright green haze ahead and behind, walls of leaves dappled\n// with sun on every side, gaps of white sky in the canopy, leaf litter below.\nvec3 jungleEnv(vec3 r){\n vec3 fogc=vec3(.55,.66,.38);\n vec2 g=vec2(atan(r.x,r.z)*2.2,r.y*2.6);\n float lf=noise(g*3.)*.6+noise(g*9.+3.)*.4,spot=smoothstep(.55,.8,noise(g*1.2+7.));\n vec3 c=mix(vec3(.02,.06,.02),vec3(.3,.47,.13),lf)*(.35+.9*spot)*(.6+.6*smoothstep(-.5,.8,r.y));\n float tunnel=smoothstep(.55,.2,length(vec2(r.x,r.y-.03))/max(abs(r.z),.05));\n c=mix(c,fogc*1.15,tunnel);\n c=mix(c,vec3(.95,1.,.85),smoothstep(.62,.72,noise(r.xz/max(r.y,.2)*2.5+9.))*smoothstep(.35,.8,r.y));\n if(r.y<-.06){float t=1.5/-r.y;vec2 f=vec2(r.x,r.z)*t;f.y+=uFloorT;float n=noise(f*1.3);\n  vec3 soil=mix(vec3(.05,.035,.02),vec3(.16,.12,.05),n)*(.6+1.2*smoothstep(.6,.8,noise(f*.4+4.)));\n  c=mix(c,mix(soil,fogc,1.-exp(-t*.03)),smoothstep(-.06,-.2,r.y)*(1.-tunnel*.5));}\n return c;}\n// The moon all round him (2026-11-27): black sky with a few stars and the blue glow of Earth low behind, and grey,\n// pitted regolith to a sharp horizon, sliding past under him. Per direction, as the daylight is.\nvec3 moonEnv(vec3 r){\n vec3 sky=vec3(.004,.005,.008)+vec3(.9)*step(.992,noise(r.xy*300.+r.z*210.))*smoothstep(0.,.15,r.y)+vec3(.3,.45,.8)*pow(max(dot(r,normalize(vec3(-.55,.22,-.6))),0.),24.)*1.2;\n if(r.y>=0.)return sky;\n float t=1.2/-r.y;vec2 g=vec2(r.x,r.z)*t;g.y+=uFloorT*.4;\n float cr=noise(g*1.3)*.55+noise(g*3.9+7.)*.3+noise(g*11.+3.)*.15,pit=smoothstep(.62,.42,noise(g*.8+11.));\n vec3 gr=vec3(.5,.5,.52)*(cr*.8+.25-pit*.35)*(.75+.5*smoothstep(.3,.7,noise(g*.25+2.)));\n gr=mix(gr,vec3(.16,.16,.17),1.-exp(-t*.04));\n return mix(sky,gr,smoothstep(0.,-.025,r.y));}\nuniform sampler2D uEnv;\n// What he mirrors is the canyon in front of him (Briton, 2026-11-27: \"he feels like glass\"), a small second view the\n// canyon draws looking the way he flies, mirrored. It rushes toward him, so it runs the other way to the canyon behind,\n// as in real metal. (Its rows come bottom first.)\n// (2026-11-27, \"as good as the daylight one\") Now two very wide views side by side, ahead on the left and behind on\n// the right; each ray is looked up by its direction in the one that faces its way, so the canyon wraps round him.\n// (later the same day: the two wide views warped where they met) Now a cube of six square views, three by two: ahead,\n// behind, each side, up, down. A ray picks the face it points through, so there are no seams or stretched edges.\nvec3 envAt(vec3 r){vec3 a=vec3(-r.x,r.y,r.z),b=abs(a);float u,v,k;\n if(b.z>=b.x&&b.z>=b.y){u=a.x/a.z;if(a.z>0.){k=0.;v=a.y/a.z;}else{k=1.;v=-a.y/a.z;}}\n else if(b.x>=b.y){u=-a.z/a.x;if(a.x>0.){k=2.;v=a.y/a.x;}else{k=3.;v=-a.y/a.x;}}\n else{if(a.y>0.){k=4.;u=a.x/a.y;v=-a.z/a.y;}else{k=5.;u=-a.x/a.y;v=-a.z/a.y;}}\n float col=mod(k,3.),row=floor(k/3.);\n return texture2D(uEnv,vec2((col+.5+.48*u)/3.,(row+.5+.48*v)/2.)).rgb;}\nvec3 room(vec3 r,float rough){\n if(uDay>4.5){float sr=uRough+.12;vec2 j=(vec2(noise(r.xy*90.+r.z*40.),noise(r.yz*90.+7.))-.5)*sr*.3;\n  vec3 d=(jungleEnv(normalize(r+vec3(j,0.)))*2.+jungleEnv(normalize(r+vec3(sr*.1,0.,0.)))+jungleEnv(normalize(r+vec3(0.,-sr*.1,sr*.06))))/4.;\n  d*=.88+.24*noise(r.xy*140.+r.z*60.);float l=dot(d,vec3(.3,.59,.11));d=mix(vec3(l),d,1.4);return pow(max(d,0.),vec3(1.2))*1.05;}\n if(uDay>3.5){float sr=uRough+.12;vec2 j=(vec2(noise(r.xy*90.+r.z*40.),noise(r.yz*90.+7.))-.5)*sr*.3;\n  vec3 d=(moonEnv(normalize(r+vec3(j,0.)))*2.+moonEnv(normalize(r+vec3(sr*.1,0.,0.)))+moonEnv(normalize(r+vec3(0.,-sr*.1,sr*.06))))/4.;\n  d*=.88+.24*noise(r.xy*140.+r.z*60.);return pow(max(d,0.),vec3(1.2))*1.1;}\n if(uDay>2.5){float sr=uRough+.12;vec2 j=(vec2(noise(r.xy*90.+r.z*40.),noise(r.yz*90.+7.))-.5)*sr*.12;\n  vec3 d=(envAt(r+vec3(j,0.))*2.+envAt(r+vec3(sr*.07,0.,0.))+envAt(r+vec3(0.,-sr*.07,0.))+envAt(r+vec3(-sr*.05,sr*.05,0.)))/5.;\n  d=pow(max(d,0.),vec3(2.2))*1.7;d*=.9+.2*noise(r.xy*140.+r.z*60.);return d;}\n if(uDay>1.5){float sr=uRough+.12;vec2 j=(vec2(noise(r.xy*90.+r.z*40.),noise(r.yz*90.+7.))-.5)*sr*.5;\n  vec3 d=(canyonEnv(normalize(r+vec3(j,0.)))*2.+canyonEnv(normalize(r+vec3(sr*.1,0.,0.)))+canyonEnv(normalize(r+vec3(0.,-sr*.1,sr*.06))))/4.;\n  d*=.86+.28*noise(r.xy*140.+r.z*60.);float l=dot(d,vec3(.3,.59,.11));d=mix(vec3(l),d,1.35);return pow(max(d,0.),vec3(1.25))*1.05;}\n // In daylight he read as nickel (Briton, 2026-11-26): pale and flat. Now the deep silver of his studio look: what he\n // mirrors is darker and richer (more saturated, more contrast), with the sun still burning bright in him.\n // ...and satin, not a mirror (Briton, 2026-11-26: \"too smooth\"): the same worn surface as in the studio, so what he\n // mirrors is softened (nearby directions averaged) and broken by a fine, mottled grain in the metal.\n if(uDay>.5){float sr=rough+.12;vec2 j=(vec2(noise(r.xy*90.+r.z*40.),noise(r.yz*90.+7.))-.5)*sr*.5;\n  vec3 d=(daylight(normalize(r+vec3(j,0.)),sr)*2.+daylight(normalize(r+vec3(sr*.12,0.,0.)),sr)+daylight(normalize(r+vec3(-sr*.12,sr*.1,0.)),sr)+daylight(normalize(r+vec3(0.,-sr*.12,sr*.08)),sr))/5.;\n  d*=.86+.28*noise(r.xy*140.+r.z*60.);float l=dot(d,vec3(.3,.59,.11));d=mix(vec3(l),d,1.55);d=pow(max(d,0.),vec3(1.35))*.75;return d;}\n float soft=.045+rough*.9;\n vec3 col=mix(vec3(.004,.0045,.006),vec3(.022,.024,.029),smoothstep(-.6,.9,r.y))*(1.+uLift*3.2);\n col+=vec3(.10,.104,.115)*smoothstep(-.3,-.98,r.y)*(.5+.5*r.z);\n float behind=smoothstep(-.35,-.96,r.z);\n col+=vec3(.42,.44,.48)*behind*(.45+.55*smoothstep(.7,-.6,r.y))*(1.+uLift*.7)*mix(.6,1.9,uGloss);\n vec3 kd=gaze(normalize(vec3(-.56,.60,.57))),kr=normalize(cross(vec3(0,1,0),kd)),ku=cross(kd,kr);\n // No window shapes in the chrome any more (Briton, 2026-11-25: they read as confusing): the key light is a soft\n // round glow, tighter on polished metal and wider where it's worn.\n float kk=max(dot(r,kd),0.);\n col+=vec3(1.,.99,.97)*(pow(kk,mix(mix(6.,40.,uGloss),5.,clamp(rough*4.,0.,1.)))*mix(.6,2.4,uGloss)+pow(kk,3.)*.12)*uLight;\n vec3 fd=gaze(normalize(vec3(.78,.40,.54))),fr=normalize(cross(vec3(0,1,0),fd)),fu=cross(fd,fr);\n col+=vec3(.86,.9,1.)*pow(max(dot(r,fd),0.),10.)*mix(.15,.85,uGloss)*uLight;\n // Polished (roughness below its usual quarter) he mirrors the studio again: the two windows come back as crisp\n // shapes, sharper the smoother he is, and brighter the more reflective.\n // (only when really polished, and softer: Briton, 2026-11-26, \"make the reflections more blurred, he's too shiny\")\n float pol=smoothstep(.14,0.,uRough);soft*=mix(2.2,1.,pol);\n if(pol>0.){float wg=pol*mix(.5,1.3,uGloss)*uLight;\n  float key=lidWindow(r,kd,kr,ku,vec2(.46,.33),soft);vec2 kuv=vec2(dot(r,kr),dot(r,ku))/max(dot(r,kd),.02);\n  col+=vec3(1.,.99,.97)*key*(5.2-1.6*length(kuv*vec2(1.1,1.5)))*wg;\n  col+=vec3(.86,.9,1.)*lidWindow(r,fd,fr,fu,vec2(.15,.31),soft*1.2)*1.9*wg;}\n if(uBright>0.){float hz=(r.y+.3)/.4;vec3 lr=mix(vec3(.5),vec3(1.75),smoothstep(-.6,.75,r.y))*(1.-.4*exp(-hz*hz))*mix(.35,1.,smoothstep(-.95,.15,r.z))*vec3(1.2,1.1,1.);\n  lr+=vec3(.9)*pow(max(dot(r,kd),0.),8.);col=mix(col,lr+col*.35,uBright);}\n float side=smoothstep(.35,-.25,r.z);\n col+=uPage*side*.35;\n if(uFloor>0.&&r.y<0.){\n  float t=1./max(-r.y,.03);vec2 g=r.xz*t;\n  // The moon's surface: grey regolith with pits, soft in his satin chrome, sliding past.\n  // Drawn as streaks along his travel, as the blurred ground under him is, so the two agree (2026-11-26).\n  vec2 mg=vec2(g.x*.9,g.y*.11-uFloorT*.22);float cr=noise(mg)*.55+noise(vec2(mg.x*2.7,mg.y*1.6)+7.)*.3+noise(vec2(mg.x*7.,mg.y*2.2)+3.)*.15;\n  float pit=smoothstep(.62,.42,noise(vec2(mg.x*1.6,mg.y)+11.));\n  float ln=(cr*.8+.2-pit*.35)*exp(-t*.12);\n  vec3 ground=vec3(.006,.006,.008)+vec3(.30,.30,.32)*ln*.8+uDeepL*uLaser*(cr*.6+.4)*(.04+1.1*exp(-t*.9));\n  col=mix(col,ground,smoothstep(0.,-.18,r.y)*uFloor*.92);\n }\n return col;\n}\nvoid main(){\n vec2 s=vec2(v.x*24.-12.,(1.-v.y)*24.);float y=s.y,x=s.x;\n float q=r2(y);\n if(q<=0.){gl_FragColor=vec4(0.);return;}\n float r=sqrt(q),e=.02,rr=(r2(y+e)-r2(y-e))/(4.*e);\n // How far this pixel is from the outline, measured across it rather than only sideways, so the round tops and\n // bottoms are as smooth as the sides.\n float edge=(r-abs(x))/sqrt(1.+(rr/max(r,1e-3))*(rr/max(r,1e-3)));\n float alpha=smoothstep(-uPx*.6,uPx*.9,edge);\n // Right at his top (and bottom) the slope-corrected distance goes to nothing across the whole row, which drew a faint\n // line the width of the canvas tangent to him (Briton, 2026-11-26). Plain sideways distance cuts it off.\n alpha*=smoothstep(uPx*1.5,0.,abs(x)-r);\n if(uShape==0)alpha*=smoothstep(TIP-uPx*.5,TIP+uPx,y);\n if(alpha<=0.){gl_FragColor=vec4(0.);return;}\n float xx=clamp(x,-r,r),z=sqrt(max(r*r-xx*xx,0.));\n vec3 P=vec3(xx,12.-y,z),N=normalize(vec3(xx,rr,z)+vec3(0.,0.,1e-4));\n float c=cos(uTurn),sn=sin(uTurn);\n vec3 Po=vec3(c*P.x-sn*P.z,P.y,sn*P.x+c*P.z),No=vec3(c*N.x-sn*N.z,N.y,sn*N.x+c*N.z);\n float ang=atan(Po.x,Po.z),hgt=Po.y;vec2 at=vec2(ang*5.2,hgt);\n vec3 ta=normalize(vec3(cos(ang),0.,-sin(ang))),th=normalize(cross(No,ta));\n float rb=mix(.01,.3,uRough),rough=rb;vec2 bend=vec2(0.);\n for(int i=0;i<7;i++){\n  float f=float(i);\n  vec2 c0=vec2(mix(-5.2,5.6,hash(vec2(f,1.7))),mix(-6.4,2.6,hash(vec2(f,4.1))));\n  float dir=mix(-1.3,1.3,hash(vec2(f,9.3))),len=mix(.35,1.5,hash(vec2(f,2.9))),wid=mix(.010,.024,hash(vec2(f,6.2))),deep=mix(.018,.06,hash(vec2(f,7.7)));\n  vec2 d=vec2(cos(dir),sin(dir)),q2=at-c0;float u=dot(q2,d),w=dot(q2,vec2(-d.y,d.x));\n  float m=smoothstep(len,len*.55,abs(u))*exp(-(w*w)/(wid*wid));\n  bend+=vec2(-d.y,d.x)*(-w/wid)*m*deep;rough+=m*.07;\n }\n {vec2 q2=at-vec2(1.35,-3.1);vec2 d=normalize(vec2(.93,.37));float u=dot(q2,d),w=dot(q2,vec2(-d.y,d.x)),wid=.028;\n  float m=smoothstep(.9,.6,abs(u))*smoothstep(wid,wid*.7,abs(w));\n  bend+=vec2(-d.y,d.x)*-sign(w)*m*.16;rough+=m*.03;}\n {vec2 q2=at-vec2(-2.1,-4.3);float patch=smoothstep(2.3,.4,length(q2*vec2(1.,1.25)))*smoothstep(.25,.7,noise(at*1.7+3.));\n  float ridge=sin(length(q2-vec2(.7,-.5))*23.+noise(at*2.4)*2.5);\n  rough+=patch*(.045+.02*ridge);bend+=normalize(q2+1e-3)*ridge*patch*.005;}\n {vec2 q2=at-vec2(2.4,-1.2);float rad=1.15,g=exp(-dot(q2,q2)/(rad*rad));bend+=q2/(rad*rad)*g*.05;}\n rough+=(noise(at*38.)-.5)*.012;\n // Roughness, a property of his own: a fine grain in the surface that breaks reflections up as it rises.\n bend+=(vec2(noise(at*60.),noise(at*60.+9.))-.5)*uRough*uRough*.5;\n No=normalize(No+(ta*bend.x+th*bend.y)*uWear);rough=mix(rb,rough,uWear);\n vec3 Nw=vec3(c*No.x+sn*No.z,No.y,-sn*No.x+c*No.z);\n vec3 V=normalize(vec3(-P.x*.02,-P.y*.02,1.));\n // Cut eyes (second set): two rounded shapes where the chrome layer has been taken off, showing the duller metal under\n // it. They are laid out on the surface itself, by arc length round the body and height, so they wrap the curve; the\n // chrome's edge is a small fillet, a slope in the surface that tilts the normal and so catches the lights as a line.\n float under=0.,ao=1.,dEye=1e3,eyeRight=0.;vec3 Pt=tiltV(P+vec3(0.,1.,0.))-vec3(0.,1.,0.);\n if(uCut>.5){\n  float rt=length(Pt.xz),angP=atan(Pt.x,Pt.z);vec2 uv=vec2(angP*rt,Pt.y);eyeRight=step(uCutLook.x*2.4,uv.x);\n  float d=cutEyes(uv),h=.02;dEye=d;vec2 g=vec2(cutEyes(uv+vec2(h,0.))-d,cutEyes(uv+vec2(0.,h))-d)/h;\n  float bev=.16,depth=.3,t=clamp((bev-d)/(2.*bev),0.,1.),slope=depth*3.*t*(1.-t)/bev;\n  vec3 Nt=tiltV(Nw),taW=normalize(vec3(cos(angP),0.,-sin(angP))),thW=normalize(cross(Nt,taW));\n  Nw=untiltV(normalize(Nt-slope*(taW*g.x+thW*g.y)));\n  under=smoothstep(uPx*.7,-uPx*.7,d+bev*.35);\n  ao=mix(.4,1.,smoothstep(-.05,-.75,d));\n }\n vec3 R=reflect(-V,Nw);\n vec3 Rt=tiltV(R),col=room(Rt,rough);\n if(uOrb.w>0.){vec3 od=vec3(0.,-1.,0.)+uOrb.xyz*7.4-P;float dd=length(od);od/=dd;float ok=max(dot(R,od),0.),fall=1./(1.+dd*dd*.012);\n  col+=uOrbCol*((pow(ok,mix(60.,260.,uGloss))*9.+pow(ok,14.)*1.1+pow(ok,3.)*.4)*fall+pow(max(dot(Nw,od),0.),2.5)*.2*fall)*uOrb.w*(1.-under*.8);}\n if(uBeams>0.)col+=(uDeepL*beamGlint(Pt,Rt,-1.,uBeamDir.xy)+uDeepR*beamGlint(Pt,Rt,1.,uBeamDir.zw))*uBeams*(1.-under);\n // Under the chrome is dull graphite: lit mostly by how it faces the two lights, with only a faint smear of reflection.\n if(under>0.){\n  vec3 Nl=tiltV(Nw);float lit=.3+1.2*max(dot(Nl,normalize(vec3(-.56,.60,.57))),0.)+.45*max(dot(Nl,normalize(vec3(.78,.40,.54))),0.);\n  vec3 dull=vec3(.045,.047,.052)*lit+room(Rt,.9)*.035;\n  // uCutDark: a variant with the metal under the chrome nearly black, so the eyes stand out from across a room.\n  dull*=mix(1.,.28,uCutDark)*mix(1.,.55,uFloor)*mix(1.,3.5,uDay);ao=mix(ao,ao*ao,uCutDark);\n  col=mix(col,dull*ao,under);\n }\n // Lasers: the eyes burn red, hottest (nearly white) in their middle, and light the chrome just around them. A blink\n // puts them out.\n if(uLaser>0.&&uCut>.5){\n  float on=uLaser*(1.-uCutBlink*.95);\n  // Inside the cut is the emitter: white-hot in its middle, deep red toward the walls, brighter than anything else.\n  float core=smoothstep(-.1,-.85,dEye);\n  vec3 deep=mix(uDeepL,uDeepR,eyeRight);\n  vec3 hot=mix(deep*3.2,uEyeHot*9.,core);\n  col=mix(col,hot,under*on);\n  // The cut's own wall and fillet are lit by it, a hard red rim; past that the chrome takes a tight glow and a wide one.\n  float wall=exp(-abs(dEye+.05)/.12);\n  col+=(deep+uEyeHot*.06)*wall*1.6*on*(1.-under);\n  col+=(deep+uEyeHot*.03)*(exp(-max(dEye,0.)*5.)*.9+exp(-max(dEye,0.)*1.1)*.22)*on*(1.-under);\n }\n if(uNear>0.&&R.z>.05&&under<1.){\n  float t=(16.-P.z)/R.z;vec2 qq=P.xy+R.xy*t;\n  vec2 uv=(qq-uPointer)/uCursorSize+uHot;uv.y=1.-uv.y;\n  if(uv.x>0.&&uv.x<1.&&uv.y>0.&&uv.y<1.){vec4 tex=texture2D(uCursor,uv);col=mix(col,tex.rgb*1.15,tex.a*uNear*clamp(1.-rough*2.4,0.,1.)*smoothstep(0.,.8,uGloss)*(1.-under));}\n }\n float rim=pow(1.-max(dot(Nw,V),0.),5.);\n // The metal: what it reflects is coloured by it, less so at the grazing rim, where every metal turns whiter.\n col*=mix(uTint*vec3(.90,.905,.915),mix(uTint,vec3(1.),.5),rim);\n col=1.-exp(-col*1.25);col=pow(col,vec3(1./2.2));\n // Bright windows burn to white in the tone curve; tint again after it so a gold buddy's eyes are warm too.\n col*=mix(vec3(1.),uTint,.45);\n gl_FragColor=vec4(col*alpha,alpha);\n}";
function fDripCursorPicture(kind){
 const canvas=document.createElement('canvas');canvas.width=canvas.height=192;const g=canvas.getContext('2d');
 g.lineJoin='round';g.lineCap='round';g.scale(8,8);
 if(kind==='hand'){
  const bars=[[9,2.4,3.4,12,1.7],[12.2,8,3.1,7,1.55],[15.1,8.8,3,7,1.5],[17.9,9.9,2.8,6.5,1.4],[4.9,11.6,6,3.5,1.75],[8.1,11.2,12.6,10,4.2]];
  const all=()=>{g.beginPath();for(const [x,y,w,h,r] of bars){if(g.roundRect)g.roundRect(x,y,w,h,r);else g.rect(x,y,w,h)}};
  g.strokeStyle='#111';g.lineWidth=2;all();g.stroke();g.fillStyle='#fff';all();g.fill();
  g.strokeStyle='#111';g.lineWidth=.9;for(const x of [12.3,15.2,18]){g.beginPath();g.moveTo(x,13.4);g.lineTo(x,17.2);g.stroke()}
 }else{
  const path=new Path2D('M5.2 2.6v15.8l4.3-4.1 2.7 6.3 2.6-1.1-2.7-6.2h5.8Z');
  g.fillStyle='#111';g.strokeStyle='#fff';g.lineWidth=1.5;g.stroke(path);g.fill(path);
 }
 return canvas;
}
// ---- WebGL 2 for the sphere and eyes (2026-11-30): the same shader in GLSL ES 3.00, checked once on a throwaway canvas
// and used only when it compiles; otherwise the WebGL 1 shader above, unchanged.
const dripMarkVertex2='#version 300 es\nin vec2 a;out vec2 v;void main(){v=a*.5+.5;gl_Position=vec4(a,0.,1.);}';
const dripMarkFragment2=dripMarkFragment.replace('precision highp float;','#version 300 es\nprecision highp float;\nout vec4 fragOut;')
 .replace(/varying /g,'in ').replace(/texture2D\(/g,'texture(').replace(/gl_FragColor/g,'fragOut').replace(/\bpatch\b/g,'patchV');   // "patch" is a reserved word in GLSL ES 3.00
let chrome2ok=null;
const chrome2=()=>{
 if(chrome2ok!==null)return chrome2ok;chrome2ok=false;
 try{const c=document.createElement('canvas');c.width=c.height=8;const g=c.getContext('webgl2');
  if(g){const mk=(t,src)=>{const sh=g.createShader(t);g.shaderSource(sh,src);g.compileShader(sh);if(!g.getShaderParameter(sh,g.COMPILE_STATUS))throw Error(g.getShaderInfoLog(sh));return sh};
   const p=g.createProgram();g.attachShader(p,mk(g.VERTEX_SHADER,dripMarkVertex2));g.attachShader(p,mk(g.FRAGMENT_SHADER,dripMarkFragment2));g.linkProgram(p);
   chrome2ok=!!g.getProgramParameter(p,g.LINK_STATUS);const lc=g.getExtension('WEBGL_lose_context');lc&&lc.loseContext()}}
 catch(e){console.warn('Bead chrome: WebGL 2 unavailable, using WebGL 1:',e)}
 return chrome2ok};
function fDripChrome(host,{size=22,shape=0,tint=[1,1,1],cut=false,laser=false,glance=true,blinks=true,beams=null,slowBlink=1}={}){
 const canvas=document.createElement('canvas');let gl=null;
 const v2=chrome2();
 try{gl=canvas.getContext(v2?'webgl2':'webgl',{alpha:true,premultipliedAlpha:true,antialias:false,preserveDrawingBuffer:true})}catch(e){}
 if(!gl)return null;
 const make=(type,source)=>{const shader=gl.createShader(type);gl.shaderSource(shader,source);gl.compileShader(shader);if(!gl.getShaderParameter(shader,gl.COMPILE_STATUS))throw Error(gl.getShaderInfoLog(shader)||'shader');return shader};
 let program;
 try{program=gl.createProgram();gl.attachShader(program,make(gl.VERTEX_SHADER,v2?dripMarkVertex2:dripMarkVertex));gl.attachShader(program,make(gl.FRAGMENT_SHADER,v2?dripMarkFragment2:dripMarkFragment));gl.linkProgram(program);if(!gl.getProgramParameter(program,gl.LINK_STATUS))throw Error(gl.getProgramInfoLog(program)||'link')}
 catch(error){console.error('Drip gang:',error);return null}
 gl.useProgram(program);
 // A picture to mirror (the slot canyon's canvas), copied in on texture unit 1 each frame it is given.
 {const envTex=gl.createTexture(),envLoc=gl.getUniformLocation(program,'uEnv');let n=0;
  canvas._env=src=>{if(!envLoc||!src||!src.width)return false;gl.useProgram(program);gl.activeTexture(gl.TEXTURE1);gl.bindTexture(gl.TEXTURE_2D,envTex);
   if(!n++){for(const [k,v] of [[gl.TEXTURE_MIN_FILTER,gl.LINEAR],[gl.TEXTURE_MAG_FILTER,gl.LINEAR],[gl.TEXTURE_WRAP_S,gl.CLAMP_TO_EDGE],[gl.TEXTURE_WRAP_T,gl.CLAMP_TO_EDGE]])gl.texParameteri(gl.TEXTURE_2D,k,v);gl.uniform1i(envLoc,1)}
   let ok=true;try{gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL,false);gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,src)}catch(e){ok=false}
   gl.activeTexture(gl.TEXTURE0);return ok}}
 const buffer=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,buffer);gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,1,-1,-1,1,1,1]),gl.STATIC_DRAW);
 const where=gl.getAttribLocation(program,'a');gl.enableVertexAttribArray(where);gl.vertexAttribPointer(where,2,gl.FLOAT,false,0,0);
 const u=name=>gl.getUniformLocation(program,name),at={px:u('uPx'),turn:u('uTurn'),wear:u('uWear'),near:u('uNear'),lift:u('uLift'),pointer:u('uPointer'),hot:u('uHot'),page:u('uPage'),cursor:u('uCursor'),blink:u('uBlink'),look:u('uLook'),csize:u('uCursorSize'),shape:u('uShape'),tint:u('uTint'),cut:u('uCut'),eyeGap:u('uEyeGap'),eyeTall:u('uEyeTall'),deepL:u('uDeepL'),deepR:u('uDeepR'),eyeHot:u('uEyeHot'),cutBlink:u('uCutBlink'),cutDark:u('uCutDark'),laser:u('uLaser'),beams:u('uBeams'),beamDir:u('uBeamDir'),cutLook:u('uCutLook'),tilt:u('uTilt'),eyeOff:u('uEyeOff'),gloss:u('uGloss'),rough:u('uRough'),light:u('uLight'),orb:u('uOrb'),orbCol:u('uOrbCol'),bright:u('uBright'),floor:u('uFloor'),floorT:u('uFloorT'),day:u('uDay')};
 const texture=picture=>{const made=gl.createTexture();gl.bindTexture(gl.TEXTURE_2D,made);gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL,false);gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,picture);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAG_FILTER,gl.LINEAR);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_S,gl.CLAMP_TO_EDGE);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_T,gl.CLAMP_TO_EDGE);return made};
 const cursors={arrow:{texture:texture(fDripCursorPicture('arrow')),hot:[5.2/24,2.6/24]},hand:{texture:texture(fDripCursorPicture('hand')),hot:[10.7/24,2.6/24]}};
 const colour=value=>{const hit=/(\d+(?:\.\d+)?)[ ,]+(\d+(?:\.\d+)?)[ ,]+(\d+(?:\.\d+)?)/.exec(value||'');return hit?[hit[1]/255,hit[2]/255,hit[3]/255].map(part=>Math.pow(part,2.2)):[.02,.02,.025]};
 const ground=colour(getComputedStyle(document.body).backgroundColor);
 canvas.className='drip-chrome';canvas.setAttribute('aria-hidden','true');host.append(canvas);
 const state={x:0,y:0,near:0,kind:'arrow',turn:0,wear:1,queued:false,size,blink:0,lx:0,ly:0,cb:0,cx:0,cy:0,tilt:0,eyeOff:[0,0,0,0],gloss:.4,rough:.27,light:1,beams,laser:laser?1:0,eyes:{gap:2.3,tall:1.6,deepL:[1,.05,.02],deepR:[1,.05,.02],hot:[1,.62,.5]}};
 const fit=()=>{const scale=Math.min(3,Math.max(1,devicePixelRatio||1))*(state.size<64?2:1),pixels=Math.min(1600,Math.round(state.size*scale));if(canvas.width!==pixels){canvas.width=canvas.height=pixels}canvas.style.width=canvas.style.height=state.size+'px';gl.viewport(0,0,pixels,pixels);return pixels};
 const draw=()=>{
  state.queued=false;if(!canvas.isConnected)return;
  const pixels=fit(),cursor=cursors[state.kind]||cursors.arrow;
  gl.clearColor(0,0,0,0);gl.clear(gl.COLOR_BUFFER_BIT);
  const cursorUnits=Math.max(6.5,Math.min(13,24*24/state.size));
  gl.uniform1f(at.px,24/pixels);gl.uniform1f(at.turn,state.turn);gl.uniform1f(at.wear,state.wear);gl.uniform1f(at.near,state.noPointer?0:state.near);gl.uniform1f(at.lift,state.size<64?1:0);gl.uniform1f(at.blink,state.blink);gl.uniform2f(at.look,state.lx,state.ly);gl.uniform1f(at.csize,cursorUnits);
  gl.uniform1i(at.shape,shape);gl.uniform3f(at.tint,tint[0],tint[1],tint[2]);
  gl.uniform1f(at.cut,cut?1:0);gl.uniform1f(at.cutDark,cut==='dark'?1:0);gl.uniform1f(at.laser,state.laser);
  const ey=state.eyes;gl.uniform1f(at.eyeGap,ey.gap);gl.uniform1f(at.eyeTall,ey.tall);gl.uniform3fv(at.deepL,ey.deepL);gl.uniform3fv(at.deepR,ey.deepR);gl.uniform3fv(at.eyeHot,ey.hot);const bd=state.beams;gl.uniform1f(at.beams,0);if(bd)gl.uniform4f(at.beamDir,bd[0],bd[1],bd[2],bd[3]);gl.uniform1f(at.cutBlink,state.cb);gl.uniform2f(at.cutLook,state.cx,state.cy);gl.uniform1f(at.tilt,state.tilt);gl.uniform4fv(at.eyeOff,state.eyeOff);gl.uniform1f(at.gloss,state.gloss);gl.uniform1f(at.rough,state.rough);gl.uniform1f(at.light,state.light);gl.uniform1f(at.bright,state.bright||0);{const o=state.orb;gl.uniform4f(at.orb,o?o.at[0]:0,o?o.at[1]:0,o?o.at[2]:1,o?(o.power==null?1:o.power):0);if(o)gl.uniform3fv(at.orbCol,o.color)}gl.uniform1f(at.floor,state.floor||0);gl.uniform1f(at.day,state.day||0);gl.uniform1f(at.floorT,4000-(performance.now()/1000*32*(state.day?5.5:1))%4000);
  gl.uniform2f(at.pointer,state.x,state.y);gl.uniform2f(at.hot,cursor.hot[0],cursor.hot[1]);
  gl.uniform3f(at.page,ground[0],ground[1],ground[2]);
  gl.activeTexture(gl.TEXTURE0);gl.bindTexture(gl.TEXTURE_2D,cursor.texture);gl.uniform1i(at.cursor,0);
  gl.drawArrays(gl.TRIANGLE_STRIP,0,4);
 };
 const queue=()=>{if(state.queued)return;state.queued=true;requestAnimationFrame(draw)};
 const mark={canvas,
  point(clientX,clientY,kind='arrow'){
   const box=canvas.getBoundingClientRect();if(!box.width)return;
   const unit=24/box.width,dx=(clientX-(box.left+box.width/2))*unit,dy=-(clientY-(box.top+box.height/2))*unit;
   state.x=dx;state.y=dy;state.kind=kind;state.near=1;
   state.turn=Math.max(-.3,Math.min(.3,dx/(24*3)));
   const reach=Math.max(box.width*1.6,240);eyes.follow((clientX-(box.left+box.width/2))/reach,-(clientY-(box.top+box.height/2))/reach);
   queue();
  },
  // The pointer seen in his chrome, and nothing else (no turn, no change to where he looks).
  reflect(clientX,clientY,kind='arrow'){const box=canvas.getBoundingClientRect();if(!box.width)return;const unit=24/box.width;
   state.x=(clientX-(box.left+box.width/2))*unit;state.y=-(clientY-(box.top+box.height/2))*unit;state.kind=kind;
   // Only when the pointer is fairly near him: full within about two of his radii, gone by about four.
   state.near=Math.max(0,Math.min(1,(28-Math.hypot(state.x,state.y))/12));queue()},
  unreflect(){state.near=0;queue()},
  away(){state.near=0;state.turn=0;eyes.release();queue()},
  resize(next){state.size=next;queue()},draw,
  // Where the beams point now (x and y of each, y up), for their reflections in the chrome.
  setBeams(dirs){state.beams=dirs;queue()},
  // How lit the laser eyes are, 0 to 1 (Parallax's Connecting mode turns them down).
  setLaser(amount){if(state.laser!==amount){state.laser=amount;queue()}},
  // The camera's pitch in radians (0 level; more looks down on him from higher up).
  setTilt(t){if(state.tilt!==t){state.tilt=t;queue()}},
  // Turns the marks and wear on his chrome round with his head.
  setTurn(t){if(state.turn!==t){state.turn=t;queue()}},
  // The floor seen in his chrome (Roaming), 0 or 1; while it is on he is redrawn every frame so it slides by.
  setFloor(v){state.floor=v;queue()},
  // Daylight (0 or 1): sky, sun and grass in his chrome instead of the studio.
  setDay(v){state.day=v;queue()},
  setEyeOff(o){state.eyeOff=o;queue()},
  setGloss(v){if(state.gloss!==v){state.gloss=v;queue()}},
  setRough(v){if(state.rough!==v){state.rough=v;queue()}},
  // How bright the studio's two lights (its windows) are in him; 1 is the usual.
  setLight(v){if(state.light!==v){state.light=v;queue()}},
  // A small glowing orb near him that lights his chrome: {at:[x,y,z] in his radii from his centre (x right, y up,
  // z toward the camera), color:[r,g,b], power (1 unless given)}; null takes it away. Off unless a page calls this.
  setOrb(o){state.orb=o;queue()},
  // Whether the pointer shows in his chrome (it does unless a page turns it off).
  setPointerShown(v){state.noPointer=!v;queue()},
  // A light room in his chrome in place of the dark studio (0 to 1), for a white page. Off unless a page calls this.
  setBright(v){if(state.bright!==v){state.bright=v;queue()}},
  // Eyelids held part shut (0 open, 1 shut); blinks still close them the rest of the way.
  setLid(v){if(state.lid!==v){state.lid=v;state.cb=v;queue()}},
  // The cut eyes' spacing, height and colours ({gap,tall,deepL,deepR,hot}); any left out stay as they are.
  setEyes(next){Object.assign(state.eyes,next);queue()},
  get eyeShape(){return {...state.eyes}},
  // Where the two cut eyes are on the page now (sphere only: their middles, from the same layout as cutEyes in the
  // shader), and how shut they are.
  eyesOnScreen(){
   const box=canvas.getBoundingClientRect(),k=box.width/24,open=Math.max(1-state.cb,.07);
   const gap=state.eyes.gap,tall=state.eyes.tall;
   const py=.75+state.cy*1.1-tall*(1-open),y=12-py,ry=Math.sqrt(Math.max(7.4*7.4-(y-13)*(y-13),0));
   return {blink:state.cb,points:[-gap,gap].map((side,i)=>{const ox=state.eyeOff[i*2],oy=state.eyeOff[i*2+1],py=.75+(state.cy+oy)*1.1-tall*(1-open),ry=Math.sqrt(Math.max(7.4*7.4-(py+1)*(py+1),.01)),a=(side+(state.cx+ox)*2.4)/ry;
    const c=Math.cos(state.tilt),s=Math.sin(state.tilt),yc=py+1,z=ry*Math.cos(a),yv=yc*c-z*s,zv=yc*s+z*c;
    return {x:box.left+(12+ry*Math.sin(a))*k,y:box.top+(13-yv)*k,facing:zv/Math.max(ry,1e-3)}})};
  }};
 // With cut eyes the blinking and looking move the cut-outs; the studio's windows hold still as plain lights.
 const eyes=fDripEyes((blink,x,y)=>{if(cut){state.cb=Math.max(blink,state.lid||0);state.cx=x;state.cy=y}else{state.blink=blink;state.lx=x;state.ly=y}queue()},{glance,wander:blinks?undefined:false,slow:slowBlink});mark.eyes=eyes;
 draw();
 return mark;
}
const beamVertex="attribute vec2 a;void main(){gl_Position=vec4(a,0.,1.);}";
const beamFragment="precision highp float;\nuniform vec2 uRes,uP0,uP1,uD0,uD1;\nuniform float uU,uGrow,uHaze,uOpen,uFace,uTime,uTall;\n// How each beam's light reads on camera (red: strong in red, weak in green and blue), and the flare's colour.\nuniform vec3 uRespA,uRespB,uFlare;\n// Where each beam ends (pixels along it; 0 runs on out of frame), the point both meet on, and how lit that point is.\nuniform float uL0,uL1,uHit;uniform vec2 uT;\n// Laser speckle: how strong (0 none, 1 full) and how big each grain is, in pixels.\nuniform float uSpk,uSpkSize;\n// How far each beam is turned toward the camera (0 across the frame, 1 straight down the lens): it shortens, swells,\n// and at 1 is a white-hot disc over its eye.\nuniform vec2 uTw;\n// A wall of glass in front of him with a clear port in it (px, from the top left; its corner radius), and how much of\n// his light the glass lets through (1: no glass).\nuniform vec4 uPort;uniform float uPortRad,uGlass;\n// The port's lip, a band of clear glass round it: how wide (px; 0 none) and how much it gathers his light (1: as in the port).\nuniform vec2 uLip;\n// How fast the streaks of energy run along the beams (1: as drawn).\nuniform float uFlow;\nfloat roundBox(vec2 p,vec2 b,float rad){vec2 q=abs(p)-b+rad;return length(max(q,0.))+min(max(q.x,q.y),0.)-rad;}\nfloat hash(vec2 p){return fract(sin(dot(p,vec2(127.1,311.7)))*43758.5453);}\nfloat noise(vec2 p){vec2 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);return mix(mix(hash(i),hash(i+vec2(1,0)),f.x),mix(hash(i+vec2(0,1)),hash(i+vec2(1,1)),f.x),f.y);}\n// The beam as its eye pushed toward the camera: the eye's rounded outline carried along the beam's way, growing as it\n// comes closer. Returns how far this pixel is from that outline (eye units, below 0 inside), where across the beam it\n// is, and how far along. Only outlines near the pixel's own place along the beam can reach it, so only those are tried.\nvec3 swept(vec2 q,vec2 p,vec2 d,float tw){\n // Squeezed by a blink the beam narrows too, and spreads less as it comes toward us (Briton, 2026-11-25).\n float thin=smoothstep(.07,.75,uOpen),gr=uGrow*mix(.3,1.,thin)*(1.+tw*tw*3.5);\n vec2 ext=vec2(1.18*mix(.4,1.,thin),uTall*uOpen*1.06);float rad=min(.95,min(ext.x,ext.y));\n vec2 v=q-p;float t0=max(dot(v,d),0.),win=2.4*uU*(1.+t0*gr),best=1e3,bt=t0;\n for(int i=0;i<13;i++){float t=max(t0+(float(i)/12.-.5)*2.*win,0.),s=1.+t*gr,f=roundBox((q-(p+d*t))/(uU*s),ext,rad);if(f<best){best=f;bt=t;}}\n // A second, finer pass round the best outline, so a fast-widening beam (one coming at the camera) keeps smooth edges.\n float c0=bt;for(int i=0;i<7;i++){float t=max(c0+(float(i)/6.-.5)*win/3.,0.),s=1.+t*gr,f=roundBox((q-(p+d*t))/(uU*s),ext,rad);if(f<best){best=f;bt=t;}}\n return vec3(best,(v.x*d.y-v.y*d.x)/(uU*(1.+bt*gr)),bt);\n}\n// Light from one beam (Briton, 2026-11-24, after a reference frame: \"it feels layered\"): no flat body with a rim, but\n// one column of light, brightest deep inside and falling off smoothly through its edge into the air, with streaks of\n// energy running along it that drift outward. Red that strong reads white-yellow in the middle, then orange, then red.\nfloat beam(vec2 q,vec2 p,vec2 d,float L,float tw){\n vec3 s=swept(q,p,d,tw);float f=s.x,inside=max(-f,0.),o=max(f,0.);\n // A blink squeezes the beam to a thin, still white-hot line before it goes out (Briton, 2026-11-25), so the core is\n // measured against how open the eye is: a thin beam burns as hot as a full one.\n // (Briton, 2026-11-27: \"the beam is supposed to fill the eye\") white-hot right across the eye where it leaves him\n float core=1.-exp(-inside*2.2*mix(5.,1.,smoothstep(0.,uU*4.,s.z))/max(uOpen,.08));\n float along=s.z/(uU*10.)-uTime*1.4*uFlow;\n float fil=noise(vec2(s.y*2.4,along))*.6+noise(vec2(s.y*6.,along*2.3-uTime*.7*uFlow))*.4;\n float body=(9.5*core*(.72+.56*fil))*step(f,0.);\n // It eases in over its first eye-width or two out of the eye (Briton, 2026-11-24: \"a fade, not a harsh cutoff\",\n // then \"the lasers hide near the eyes\"): already half lit where it leaves the eye, full a little way out.\n float rise=mix(.5,1.,smoothstep(-uU,uU*2.6,s.z));\n // Turned at the camera the beam's own shape fades away (no stub, no stepped edges) and the round bloom takes over.\n float stop=L>0.?smoothstep(L*1.5+uU,L*.4,s.z)*smoothstep(.62,.15,tw):L<0.?0.:1.;\n // Laser speckle (Briton, 2026-11-26: \"way more noise, that's what lasers look like\"): a fine, boiling grain over the\n // whole beam. Its brightness follows speckle's own spread (mostly near the mean, some grains dark, a few very bright),\n // strong enough that dark grains show even in the white-hot middle.\n vec2 sc=floor(q/max(uSpkSize,.5))+floor(mod(uTime*18.,64.))*vec2(17.,31.);vec3 p3=fract(vec3(sc.xyx)*.1031);p3+=dot(p3,p3.yzx+33.33);\n float h=fract((p3.x+p3.y)*p3.z),spk=max(mix(1.,-log(max(h,.02)),uSpk),0.);\n return ((body+.9*exp(-o*o*2.2))*rise+(.35*exp(-o*o*.35)+.1*exp(-o*.5))*mix(.5,1.,rise)*mix(.35,1.,uOpen))*stop*spk;\n}\n// A beam turned at the camera, seen end on (Briton, 2026-11-26: it should look as it does side on, only bigger): the\n// eye's own outline, grown, lit just like the beam's body, white-hot inside with the same streaks and glow.\nfloat cap(vec2 q,vec2 p,float tw){\n if(tw<=0.)return 0.;\n float S=1.+tw*2.6;vec2 ext=vec2(1.05,uTall*uOpen),u=(q-p)/(uU*S);float rad=min(.95,min(ext.x,ext.y));\n float f=roundBox(u,ext,rad)*mix(1.,S,.5),inside=max(-f,0.),o=max(f,0.);\n float core=1.-exp(-inside*2.2/max(uOpen,.08));\n float fil=noise(u*1.6+uTime*vec2(.3,-.9))*.6+noise(u*4.-uTime*.7)*.4;\n float body=9.5*core*(.72+.56*fil)*step(f,0.);\n return (body+.9*exp(-o*o*2.2)+.35*exp(-o*o*.35)+.1*exp(-o*.5))*smoothstep(0.,.35,tw);\n}\nvoid main(){\n vec2 q=vec2(gl_FragCoord.x,uRes.y-gl_FragCoord.y);\n float shut=smoothstep(.07,.1,uOpen),Ia=beam(q,uP0,uD0,uL0,uTw.x)*shut,Ib=beam(q,uP1,uD1,uL1,uTw.y)*shut;\n float da=length(q-uP0)/uU,db=length(q-uP1)/uU;\n \n float hd=length(q-uT)/uU,H=uHit*shut*(7.*exp(-hd*hd*.9)+1.1*exp(-hd*.55));Ia+=H*.5;Ib+=H*.5;\n // Behind the glass less of his light comes through. It is dimmed before the camera's response, so it turns orange, then\n // red, and loses its white core as dim light does, instead of greying.\n float gD=roundBox(q-(uPort.xy+uPort.zw*.5),uPort.zw*.5,uPortRad),gG=mix(uGlass,1.,smoothstep(1.5,-1.5,gD));\n // ...and where a beam crosses the lip, the glass's edge catches it and lights up.\n gG=mix(gG,uLip.y,smoothstep(-1.5,1.5,gD)*smoothstep(uLip.x+1.5,uLip.x-1.5,gD)*step(.5,uLip.x));Ia*=gG;Ib*=gG;\n // His light fills the air: a bloom round his face and a faint wash over the whole frame, in both beams' colours.\n vec2 m=q-(uP0+uP1)*.5;float haze=(exp(-length(m)/(uHaze*.3))*.06)*uOpen*gG;\n vec3 c=min((1.-exp(-(Ia+haze*.5)*uRespA))+(1.-exp(-(Ib+haze*.5)*uRespB)),1.);\n float I=Ia+Ib+haze;\n // The anamorphic flare, kept quiet and in the beams' own colour: one thin horizontal streak from each eye, strongest\n // when he looks down the lens, and faint ghosts on the line through the middle of the frame.\n vec3 flare=vec3(0.);vec2 C=uRes*.5;\n for(int i=0;i<2;i++){\n  vec2 e=i==0?uP0:uP1,v=q-e;\n  flare+=uFlare*exp(-abs(v.y)/(uU*.42))*exp(-abs(v.x)/(uRes.x*.2))*.3;\n  flare+=uFlare*.85*exp(-abs(v.y)/(uU*1.3))*exp(-abs(v.x)/(uRes.x*.28))*.08;\n  for(int j=0;j<2;j++){\n   float sc=j==0?-.6:-1.3;vec2 g=C+(C-e)*sc,w=q-g;float r=uU*(1.5+abs(sc)*1.5),dd=length(vec2(w.x,w.y/1.7))/r;\n   flare+=uFlare*smoothstep(1.,.5,dd)*.025;\n  }\n }\n flare*=gG*uOpen*uFace*(1.+2.5*max(uTw.x,uTw.y));\n gl_FragColor=vec4(min(c+flare,1.),1.-exp(-I*.95));\n}";
const fBeams1=canvas=>{
 let gl=null;try{gl=canvas.getContext('webgl',{alpha:true,antialias:false,premultipliedAlpha:true,preserveDrawingBuffer:true})}catch(e){}
 if(!gl)return null;
 const make=(type,src)=>{const s=gl.createShader(type);gl.shaderSource(s,src);gl.compileShader(s);if(!gl.getShaderParameter(s,gl.COMPILE_STATUS))throw Error(gl.getShaderInfoLog(s));return s};
 const prog=gl.createProgram();
 try{gl.attachShader(prog,make(gl.VERTEX_SHADER,beamVertex));gl.attachShader(prog,make(gl.FRAGMENT_SHADER,beamFragment));gl.linkProgram(prog);if(!gl.getProgramParameter(prog,gl.LINK_STATUS))throw Error(gl.getProgramInfoLog(prog))}
 catch(error){console.error('Bead lasers beams:',error);return null}
 gl.useProgram(prog);
 const buf=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,buf);gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,1,-1,-1,1,1,1]),gl.STATIC_DRAW);
 const loc=gl.getAttribLocation(prog,'a');gl.enableVertexAttribArray(loc);gl.vertexAttribPointer(loc,2,gl.FLOAT,false,0,0);
 const u=n=>gl.getUniformLocation(prog,n);
 const at={res:u('uRes'),p0:u('uP0'),p1:u('uP1'),d0:u('uD0'),d1:u('uD1'),u:u('uU'),grow:u('uGrow'),haze:u('uHaze'),open:u('uOpen'),face:u('uFace'),time:u('uTime'),tall:u('uTall'),respA:u('uRespA'),respB:u('uRespB'),flare:u('uFlare'),l0:u('uL0'),l1:u('uL1'),hit:u('uHit'),tg:u('uT'),tw:u('uTw'),spk:u('uSpk'),spkSize:u('uSpkSize'),port:u('uPort'),lip:u('uLip'),flow:u('uFlow'),portRad:u('uPortRad'),glass:u('uGlass')};
 return ({eyes,ways,unitPx,iconPx,open,face,time,look,growPx,len=[0,0],hit=0,target={x:0,y:0},toward=[0,0],glass=null,flow=1})=>{
  const W=canvas.width,H=canvas.height;gl.viewport(0,0,W,H);gl.clearColor(0,0,0,0);gl.clear(gl.COLOR_BUFFER_BIT);
  gl.uniform2f(at.res,W,H);gl.uniform2f(at.p0,eyes[0].x,eyes[0].y);gl.uniform2f(at.p1,eyes[1].x,eyes[1].y);
  gl.uniform2f(at.d0,ways[0].x,ways[0].y);gl.uniform2f(at.d1,ways[1].x,ways[1].y);
  // One eye unit is a 24th of the mark. The beam doubles its size every 45% of an icon's width that it travels.
  gl.uniform1f(at.u,unitPx);gl.uniform1f(at.grow,1/(growPx||iconPx*.45));gl.uniform1f(at.haze,iconPx);gl.uniform1f(at.open,open);gl.uniform1f(at.face,face);gl.uniform1f(at.time,time);
  gl.uniform1f(at.tall,look.tall);gl.uniform3fv(at.respA,look.respA);gl.uniform3fv(at.respB,look.respB);gl.uniform3fv(at.flare,look.flare);gl.uniform1f(at.l0,len[0]);gl.uniform1f(at.l1,len[1]);gl.uniform1f(at.hit,hit);gl.uniform2f(at.tg,target.x,target.y);gl.uniform2f(at.tw,toward[0],toward[1]);
  // The grain is set for every picture at once from the Character page's sliders (window.beadGrain).
  gl.uniform1f(at.flow,flow);
  if(glass){gl.uniform4f(at.port,glass.x,glass.y,glass.w,glass.h);gl.uniform1f(at.portRad,glass.r);gl.uniform1f(at.glass,glass.through);gl.uniform2f(at.lip,glass.lip||0,glass.lipGain==null?1:glass.lipGain)}else{gl.uniform2f(at.lip,0,1);gl.uniform4f(at.port,0,0,0,0);gl.uniform1f(at.portRad,0);gl.uniform1f(at.glass,1)}
  const G=(typeof window!=='undefined'&&window.beadGrain)||{};gl.uniform1f(at.spk,G.beam==null?.31:G.beam);gl.uniform1f(at.spkSize,G.size==null?.8:G.size);
  gl.drawArrays(gl.TRIANGLE_STRIP,0,4);
 };
};
// ---- WebGL 2 beams (2026-11-30): the same beam light, drawn unclamped into a half-float buffer, then real bloom (only
// what's brighter than white spreads, at five sizes) and the same exposure curve at the end. Falls back to the WebGL 1
// version (fBeams1) when WebGL 2 or float render targets aren't there, so every device gets a Bead.
// Whether WebGL 2 beams work here is checked once, on a throwaway canvas: a canvas that has given out a WebGL 2
// context can't then give a WebGL 1 one, so the real canvas is only asked for the version that will work.
let beams2ok=null;
const fBeams=canvas=>{
 if(beams2ok===null){beams2ok=false;try{const c=document.createElement('canvas');c.width=c.height=8;const d=fBeams2(c);beams2ok=!!d;
  const g=c.getContext('webgl2');g&&g.getExtension('WEBGL_lose_context')&&g.getExtension('WEBGL_lose_context').loseContext()}catch(e){console.warn('Bead beams: WebGL 2 unavailable, using WebGL 1:',e)}}
 return beams2ok?fBeams2(canvas):fBeams1(canvas);
};
const fBeams2=canvas=>{
 let gl=null;try{gl=canvas.getContext('webgl2',{alpha:true,antialias:false,premultipliedAlpha:true,preserveDrawingBuffer:true})}catch(e){}
 if(!gl)return null;
 const hdr=!!gl.getExtension('EXT_color_buffer_float');gl.getExtension('OES_texture_float_linear');
 const IF=hdr?gl.RGBA16F:gl.RGBA8,TY=hdr?gl.HALF_FLOAT:gl.UNSIGNED_BYTE;
 const make=(type,src)=>{const s=gl.createShader(type);gl.shaderSource(s,src);gl.compileShader(s);if(!gl.getShaderParameter(s,gl.COMPILE_STATUS))throw Error(gl.getShaderInfoLog(s));return s};
 const VS='#version 300 es\nin vec2 a;out vec2 v;void main(){v=a*.5+.5;gl_Position=vec4(a,0.,1.);}';
 const program=fs=>{const p=gl.createProgram();gl.attachShader(p,make(gl.VERTEX_SHADER,VS));gl.attachShader(p,make(gl.FRAGMENT_SHADER,fs));gl.bindAttribLocation(p,0,'a');gl.linkProgram(p);
  if(!gl.getProgramParameter(p,gl.LINK_STATUS))throw Error(gl.getProgramInfoLog(p));return p};
 // the beam shader in GLSL ES 3.00: same maths, but it hands back light (unclamped) and its strength, not a finished colour
 const beamFS=beamFragment.replace('precision highp float;','#version 300 es\nprecision highp float;\nout vec4 fragOut;')
  .replace(' vec3 c=min((1.-exp(-(Ia+haze*.5)*uRespA))+(1.-exp(-(Ib+haze*.5)*uRespB)),1.);',' vec3 c=(Ia+haze*.5)*uRespA+(Ib+haze*.5)*uRespB;')
  .replace('gl_FragColor=vec4(min(c+flare,1.),1.-exp(-I*.95));','fragOut=vec4(c+flare*1.2,I);')
  .replace(/gl_FragColor/g,'fragOut');
 // bloom: keep what's over white, then blur by halving and doubling (four taps down, a nine-tap tent up)
 const brightFS='#version 300 es\nprecision highp float;in vec2 v;out vec4 o;uniform sampler2D t;uniform vec2 px;void main(){vec4 s=(texture(t,v+px*vec2(-.5,-.5))+texture(t,v+px*vec2(.5,-.5))+texture(t,v+px*vec2(-.5,.5))+texture(t,v+px*vec2(.5,.5)))*.25;vec3 e=1.-exp(-s.rgb);o=vec4(max(e-.82,0.)*4.,0.);}';
 const downFS='#version 300 es\nprecision highp float;in vec2 v;out vec4 o;uniform sampler2D t;uniform vec2 px;void main(){o=(texture(t,v)*4.+texture(t,v+px*vec2(-1,-1))+texture(t,v+px*vec2(1,-1))+texture(t,v+px*vec2(-1,1))+texture(t,v+px*vec2(1,1)))/8.;}';
 const upFS='#version 300 es\nprecision highp float;in vec2 v;out vec4 o;uniform sampler2D t;uniform vec2 px;void main(){vec4 s=texture(t,v)*4.;s+=(texture(t,v+px*vec2(-1,0))+texture(t,v+px*vec2(1,0))+texture(t,v+px*vec2(0,-1))+texture(t,v+px*vec2(0,1)))*2.;s+=texture(t,v+px*vec2(-1,-1))+texture(t,v+px*vec2(1,-1))+texture(t,v+px*vec2(-1,1))+texture(t,v+px*vec2(1,1));o=s/16.;}';
 // the finish: the beams' light plus the bloom through the same exposure curve the WebGL 1 shader used
 const outFS='#version 300 es\nprecision highp float;in vec2 v;out vec4 o;uniform sampler2D t,b;uniform float k;void main(){vec4 s=texture(t,v);vec3 g=texture(b,v).rgb*k;vec3 c=min(1.-exp(-(s.rgb+g)),1.);float a=1.-exp(-(s.a+dot(g,vec3(.6,.3,.1))*1.4)*.95);o=vec4(c,a);}';
 const liteFS=beamFragment.replace('precision highp float;','#version 300 es\nprecision highp float;\nout vec4 fragOut;').replace(/gl_FragColor/g,'fragOut');
 let pB,pBright,pDown,pUp,pOut,pLite;
 try{pB=program(beamFS);pLite=program(liteFS);pBright=program(brightFS);pDown=program(downFS);pUp=program(upFS);pOut=program(outFS)}
 catch(error){console.warn('Bead beams: WebGL 2 shaders failed:',error);return null}
 const buf=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,buf);gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,1,-1,-1,1,1,1]),gl.STATIC_DRAW);
 gl.enableVertexAttribArray(0);gl.vertexAttribPointer(0,2,gl.FLOAT,false,0,0);
 const u=(p,n)=>gl.getUniformLocation(p,n);
 const locs=p=>({res:u(p,'uRes'),p0:u(p,'uP0'),p1:u(p,'uP1'),d0:u(p,'uD0'),d1:u(p,'uD1'),u:u(p,'uU'),grow:u(p,'uGrow'),haze:u(p,'uHaze'),open:u(p,'uOpen'),face:u(p,'uFace'),time:u(p,'uTime'),tall:u(p,'uTall'),respA:u(p,'uRespA'),respB:u(p,'uRespB'),flare:u(p,'uFlare'),l0:u(p,'uL0'),l1:u(p,'uL1'),hit:u(p,'uHit'),tg:u(p,'uT'),tw:u(p,'uTw'),spk:u(p,'uSpk'),spkSize:u(p,'uSpkSize'),port:u(p,'uPort'),lip:u(p,'uLip'),flow:u(p,'uFlow'),portRad:u(p,'uPortRad'),glass:u(p,'uGlass')});
 const atLite=locs(pLite);
 const at0={res:u(pB,'uRes'),p0:u(pB,'uP0'),p1:u(pB,'uP1'),d0:u(pB,'uD0'),d1:u(pB,'uD1'),u:u(pB,'uU'),grow:u(pB,'uGrow'),haze:u(pB,'uHaze'),open:u(pB,'uOpen'),face:u(pB,'uFace'),time:u(pB,'uTime'),tall:u(pB,'uTall'),respA:u(pB,'uRespA'),respB:u(pB,'uRespB'),flare:u(pB,'uFlare'),l0:u(pB,'uL0'),l1:u(pB,'uL1'),hit:u(pB,'uHit'),tg:u(pB,'uT'),tw:u(pB,'uTw'),spk:u(pB,'uSpk'),spkSize:u(pB,'uSpkSize'),port:u(pB,'uPort'),lip:u(pB,'uLip'),flow:u(pB,'uFlow'),portRad:u(pB,'uPortRad'),glass:u(pB,'uGlass')};
 const LEVELS=5;let targets=[],tw=0,th=0;
 const target=(w,h)=>{const tex=gl.createTexture();gl.bindTexture(gl.TEXTURE_2D,tex);gl.texImage2D(gl.TEXTURE_2D,0,IF,w,h,0,gl.RGBA,TY,null);
  for(const [k,val] of [[gl.TEXTURE_MIN_FILTER,gl.LINEAR],[gl.TEXTURE_MAG_FILTER,gl.LINEAR],[gl.TEXTURE_WRAP_S,gl.CLAMP_TO_EDGE],[gl.TEXTURE_WRAP_T,gl.CLAMP_TO_EDGE]])gl.texParameteri(gl.TEXTURE_2D,k,val);
  const fb=gl.createFramebuffer();gl.bindFramebuffer(gl.FRAMEBUFFER,fb);gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,tex,0);return {tex,fb,w,h}};
 const resize=(W,H)=>{if(W===tw&&H===th)return;for(const t of targets){gl.deleteTexture(t.tex);gl.deleteFramebuffer(t.fb)}targets=[target(W,H)];
  let w=W,h=H;for(let i=0;i<LEVELS;i++){w=Math.max(1,w>>1);h=Math.max(1,h>>1);targets.push(target(w,h))}tw=W;th=H};
 const pass=(p,src,dst,extra)=>{gl.useProgram(p);gl.bindFramebuffer(gl.FRAMEBUFFER,dst?dst.fb:null);const W=dst?dst.w:canvas.width,H=dst?dst.h:canvas.height;gl.viewport(0,0,W,H);
  gl.activeTexture(gl.TEXTURE0);gl.bindTexture(gl.TEXTURE_2D,src.tex);gl.uniform1i(u(p,'t'),0);gl.uniform2f(u(p,'px'),1/src.w,1/src.h);if(extra)extra();gl.drawArrays(gl.TRIANGLE_STRIP,0,4)};
 const draw=({eyes,ways,unitPx,iconPx,open,face,time,look,growPx,len=[0,0],hit=0,target:tg={x:0,y:0},toward=[0,0],glass=null,flow=1})=>{
  const W=canvas.width,H=canvas.height,lite=draw.lite;
  gl.disable(gl.BLEND);const at=lite?atLite:at0;
  if(lite){gl.useProgram(pLite);gl.bindFramebuffer(gl.FRAMEBUFFER,null)}else{resize(W,H);gl.useProgram(pB);gl.bindFramebuffer(gl.FRAMEBUFFER,targets[0].fb)}
  gl.viewport(0,0,W,H);gl.clearColor(0,0,0,0);gl.clear(gl.COLOR_BUFFER_BIT);
  gl.uniform2f(at.res,W,H);gl.uniform2f(at.p0,eyes[0].x,eyes[0].y);gl.uniform2f(at.p1,eyes[1].x,eyes[1].y);
  gl.uniform2f(at.d0,ways[0].x,ways[0].y);gl.uniform2f(at.d1,ways[1].x,ways[1].y);
  gl.uniform1f(at.u,unitPx);gl.uniform1f(at.grow,1/(growPx||iconPx*.45));gl.uniform1f(at.haze,iconPx);gl.uniform1f(at.open,open);gl.uniform1f(at.face,face);gl.uniform1f(at.time,time);
  gl.uniform1f(at.tall,look.tall);gl.uniform3fv(at.respA,look.respA);gl.uniform3fv(at.respB,look.respB);gl.uniform3fv(at.flare,look.flare);gl.uniform1f(at.l0,len[0]);gl.uniform1f(at.l1,len[1]);gl.uniform1f(at.hit,hit);gl.uniform2f(at.tg,tg.x,tg.y);gl.uniform2f(at.tw,toward[0],toward[1]);
  gl.uniform1f(at.flow,flow);
  if(glass){gl.uniform4f(at.port,glass.x,glass.y,glass.w,glass.h);gl.uniform1f(at.portRad,glass.r);gl.uniform1f(at.glass,glass.through);gl.uniform2f(at.lip,glass.lip||0,glass.lipGain==null?1:glass.lipGain)}else{gl.uniform2f(at.lip,0,1);gl.uniform4f(at.port,0,0,0,0);gl.uniform1f(at.portRad,0);gl.uniform1f(at.glass,1)}
  const G=(typeof window!=='undefined'&&window.beadGrain)||{};gl.uniform1f(at.spk,G.beam==null?.31:G.beam);gl.uniform1f(at.spkSize,G.size==null?.8:G.size);
  gl.drawArrays(gl.TRIANGLE_STRIP,0,4);
  if(lite)return;
  pass(pBright,targets[0],targets[1]);
  for(let i=1;i<LEVELS;i++)pass(pDown,targets[i],targets[i+1]);
  gl.enable(gl.BLEND);gl.blendFunc(gl.ONE,gl.ONE);
  for(let i=LEVELS;i>1;i--)pass(pUp,targets[i],targets[i-1]);
  gl.disable(gl.BLEND);
  const strength=(typeof window!=='undefined'&&window.beadBloom!=null)?window.beadBloom:.45;
  gl.useProgram(pOut);gl.activeTexture(gl.TEXTURE1);gl.bindTexture(gl.TEXTURE_2D,targets[1].tex);gl.uniform1i(u(pOut,'b'),1);
  pass(pOut,targets[0],null,()=>gl.uniform1f(u(pOut,'k'),strength));
 };
 draw.webgl=2;draw.hdr=hdr;draw.lite=false;
 return draw;
};
const looks={"watching":{"respA":[1.5,0.2,0.11],"respB":[1.5,0.2,0.11],"deepL":[1,0.05,0.02],"deepR":[1,0.05,0.02],"hot":[1,0.62,0.5],"flare":[1,0.22,0.12]},"connecting":{"respA":[0.2,0.62,1.6],"respB":[0.3,0.26,1.6],"deepL":[0.06,0.42,1],"deepR":[0.26,0.22,1],"hot":[0.72,0.86,1],"flare":[0.32,0.5,1]}};
const eyeGeo=g=>({gap:2.3+.6*g,tall:1.6+.32*g});
const unit=v=>{const l=Math.hypot(v.x,v.y);return {x:v.x/l,y:v.y/l}};
const baseWays=[{"x":-1,"y":0.62},{"x":1,"y":0.38}];
const waysFor=look=>baseWays.map(b=>unit({x:b.x+look[0]*.9,y:b.y-look[1]*.7}));
// Posed by hand, as on the brand page's Character tab (the app icon is one such pose).
const splay=(x0,y0,th)=>{const r0=Math.hypot(x0,y0),k=r0>1?1/r0:1,dx=x0*k,dy=y0*k,dz=Math.sqrt(Math.max(0,1-dx*dx-dy*dy));
  let rx=1-dx*dx,ry=-dx*dy,rz=-dx*dz;const rl=Math.hypot(rx,ry,rz);if(rl<1e-3){rx=0;ry=0;rz=-Math.sign(dx)}else{rx/=rl;ry/=rl;rz/=rl}
  const c=Math.cos(th),s=Math.sin(th);return {x:dx*c+rx*s,y:dy*c+ry*s,z:dz*c+rz*s}};
const aimWay=(toward,i,x0,y0,th)=>{const d=splay(x0,y0,th),r=Math.hypot(d.x,d.y);toward[i]=d.z<0?0:Math.max(0,Math.min(1,1-r));return r<.03?{x:0,y:1}:{x:d.x/r,y:-d.y/r}};
// aim: [left eye x,y, right eye x,y, head turn x,y, place x,y], each -1..1 (the Character tab's four pads).
const heroPoses=[{x:.55,fx:.4,lx:-.25,ly:-.2},{x:-.55,fx:.45,lx:-.2,ly:-.2},{x:.5,fx:-.2,lx:-.15,ly:-.1},{x:-.5,fx:-.4,lx:.2,ly:-.15},{x:0,fx:0,lx:0,ly:-.25}];
const easeIO=t=>t<.5?4*t*t*t:1-Math.pow(-2*t+2,3)/2,mixW=(a,b,t)=>unit({x:a.x+(b.x-a.x)*t,y:a.y+(b.y-a.y)*t});
const poses={icon:{aim:[-.19,-.2,-.19,-.2,-.36,-.26,.51,.34],rig:{spread:.18,gap:3,tall:1.6,lid:0,auto:true,blinkGap:11/4.35}}};
const beadMount=(plate,{state='watching',size=0,look=null,reach=0,pose=null,place=true,lookAround=false,drift=null,driftBounds=null,follow=false,blur=true}={})=>{
  const P=typeof pose==='string'?poses[pose]:pose,R=P&&P.rig||{};
  if(getComputedStyle(plate).position==='static')plate.style.position='relative';
  const P0=plate.getBoundingClientRect(),markPx=size||Math.round(Math.min(P0.width,P0.height)*.5)||200;
  const well=document.createElement('div');well.style.cssText='position:absolute;left:50%;top:50%;translate:-50% -54.17%;line-height:0';
  const beams=document.createElement('canvas');beams.style.cssText='position:absolute;inset:0;width:100%;height:100%;pointer-events:none';
  if(P&&place&&P.aim.length>6){well.style.left=(.5+P.aim[6]*.38)*100+'%';well.style.top=(.45-P.aim[7]*.38)*100+'%'}
  plate.append(well,beams);
  const mark=fDripChrome(well,{size:markPx,shape:1,tint:[.8,.88,1],cut:'dark',laser:true,slowBlink:2.2,beams:[-.85,-.53,.93,-.36]});
  if(!mark){well.remove();beams.remove();return null}
  const draw=fBeams(beams);let st=state,geo=0,raf=0,set='',pane=null,flowK=1;
  const fit=()=>{const b=plate.getBoundingClientRect(),d=Math.min(2,devicePixelRatio||1);beams.width=Math.max(1,Math.round(b.width*d));beams.height=Math.max(1,Math.round(b.height*d))};fit();addEventListener('resize',fit);
  let lastT=0,slowFor=0;
  if(P){mark.setGloss(R.gloss==null?.4:R.gloss);mark.setRough(R.rough==null?.27:R.rough);mark.setLight(R.light==null?1:R.light);mark.setLid(R.lid||0);mark.eyes.setBlinkGap(R.blinkGap||2.5)}
  // glance: now and then he looks a little elsewhere from his pose, both eyes together, and eases back.
  // Looking about, as the brand page's hero does: every 7 to 11 s he glides to a new place, turns his head and looks
  // somewhere new; with a pose he also comes home to it now and then and holds it.
  const D={x:0,fx:0,tx:0,tfx:0,w:P?1:0,home:!!P,i:-1,next:performance.now()+(P?4000:2500),t:0};
  if(lookAround)mark.eyes.setPace(3.5);
  const onPointer=e=>{const r=well.getBoundingClientRect(),cx=r.left+r.width/2,cy=r.top+r.height/2,pb=plate.getBoundingClientRect();
    mark.eyes.follow(Math.max(-1,Math.min(1,(e.clientX-cx)/(innerWidth/2)))*.55,-Math.max(-1,Math.min(1,(e.clientY-cy)/(innerHeight/2)))*.4);mark.reflect(e.clientX,e.clientY);
    if(D.home){D.home=false;D.tx=0;D.tfx=0}D.next=performance.now()+3000};
  const offPointer=()=>mark.unreflect();
  if(follow){addEventListener('pointermove',onPointer,{passive:true});document.documentElement.addEventListener('pointerleave',offPointer)}
  const still=matchMedia('(prefers-reduced-motion: reduce)'),mb={bx:0,by:0,mx:0,my:0,t:0,W:null,P:null};
  const tick=()=>{raf=requestAnimationFrame(tick);
   {const now=performance.now(),dt=lastT?now-lastT:0;lastT=now;
    if(draw&&draw.webgl===2&&!draw.lite&&document.visibilityState==='visible'&&dt>0&&dt<250){
     slowFor=dt>1000/45?slowFor+dt:Math.max(0,slowFor-dt*.5);
     if(slowFor>2000){draw.lite=true;console.info('Bead: frames were slow, so the beams dropped their bloom (WebGL 2 lite).')}}}
   const off=st==='off'||st==='asleep',mode=st==='connecting'?'connecting':'watching';
   if(set!==st){set=st;mark.eyes.setBlinking(P?!!R.auto&&st!=='asleep':st==='watching'||st==='off');mark.eyes.setPace(st==='connecting'?2.2:lookAround?3.5:16);mark.setLaser(off?0:1)}
   if(st==='asleep')mark.eyes.follow(0,-.6);
   if(look){mark.eyes.follow(look[0],look[1]);const q=mark.eyes.state;q.look=[look[0],look[1]];q.target=[look[0],look[1]];}
   geo+=((mode==='connecting'?1:0)-geo)*.08;
   const lk=looks[mode],g=st==='asleep'?{gap:2.3,tall:.22}:P&&mode==='watching'?{gap:R.gap==null?3:R.gap,tall:R.tall==null?1.6:R.tall}:eyeGeo(geo);
   mark.setEyes({...g,deepL:lk.deepL,deepR:lk.deepR,hot:lk.hot});
   const gl=beams.getContext(draw&&draw.webgl===2?'webgl2':'webgl');
   if(off){mark.setBeams(null);if(gl){gl.clearColor(0,0,0,0);gl.clear(gl.COLOR_BUFFER_BIT)}return}
   const s=mark.eyes.state,toward=[0,0];let ways;
   const tNow=performance.now(),dts=Math.min(.1,D.t?(tNow-D.t)/1000:1/60);D.t=tNow;
   // easing per 60th of a second, so he moves at the same speed whatever the screen's refresh rate
   const ez=k=>1-Math.pow(1-k,dts*60);
   const posed=P&&mode==='watching'&&st!=='asleep',roam=lookAround&&mode==='watching'&&st!=='asleep';
   let pw=null,pt=[0,0],po=[0,0,0,0],ptl=0;
   if(posed){const m=P.aim,ax=(m[0]+m[2])/2,ay=(m[1]+m[3])/2,sp=R.spread||0,fx=m[4]||0,fy=m[5]||0;
    po=[(m[0]-ax)*.35+fx*3,(m[1]-ay)*.35,(m[2]-ax)*.35+fx*3,(m[3]-ay)*.35];ptl=fy?-fy*.7:0;
    pw=[0,1].map(i=>aimWay(pt,i,m[i*2]+fx*.9,m[i*2+1]+fy*.9,sp*Math.PI/2*(i?1:-1)));
    if(R.widen!=null){pt[0]*=R.widen;pt[1]*=R.widen}}
   if(roam){
    if(tNow>D.next&&!still.matches){
     if(P&&!D.home&&Math.random()<.4){D.home=true;D.tx=0;D.tfx=0;const m=P.aim;mark.eyes.follow((m[0]+m[2])/2*.8,(m[1]+m[3])/2*.8);D.next=tNow+4000+Math.random()*3000}
     else{D.home=false;let n;do n=Math.random()*heroPoses.length|0;while(n===D.i&&heroPoses.length>1);D.i=n;const q=heroPoses[n];D.tx=q.x;D.tfx=q.fx;mark.eyes.follow(q.lx,q.ly);D.next=tNow+7000+Math.random()*4000}}
    D.x+=(D.tx-D.x)*ez(.012);D.fx+=(D.tfx-D.fx)*ez(.02);
    // driftBounds: [furthest left, furthest right] in px from his place, for a frame he must stay inside
    const dpx=drift==null?plate.getBoundingClientRect().width*.3:drift,dx=driftBounds?Math.max(driftBounds[0],Math.min(driftBounds[1],D.x*dpx)):D.x*dpx;well.style.transform=Math.abs(dx)>.01?`translate(${dx.toFixed(2)}px,0)`:'';
    // his gaze: beams where he looks (a little below the lens at rest), each eye turned up to 18% outward, the swelling
    // toward the camera stopped at a third, his head turned with his eyes and tipped with them
    const L=s.look,gx=L[0]*.8+D.fx*.9,gt=[0,0],
    // the outward turn fades out as he looks to the side: turned eyes rotate toward and away from
    // the camera there, which drew one beam short and low instead of beside the other
    gsp=.18*Math.max(0,1-Math.abs(gx)*1.8),gw=[0,1].map(i=>aimWay(gt,i,gx,L[1]*.6-.3,gsp*Math.PI/2*(i?1:-1)));
    gt[0]=Math.min(gt[0],.12);gt[1]=Math.min(gt[1],.12);
    const go=[L[0]*1.6+D.fx*3,0,L[0]*1.6+D.fx*3,0],gtl=-L[1]*.35;
    D.w+=((posed&&D.home?1:0)-D.w)*ez(.04);const k=easeIO(Math.max(0,Math.min(1,D.w)));
    if(pw&&k>.001){ways=gw.map((w,i)=>mixW(w,pw[i],k));for(const i of [0,1])toward[i]=gt[i]+(pt[i]-gt[i])*k;
     mark.setEyeOff(go.map((v,i)=>v+(po[i]-v)*k));mark.setTilt(gtl+(ptl-gtl)*k)}
    else{ways=gw;toward[0]=gt[0];toward[1]=gt[1];mark.setEyeOff(go);mark.setTilt(gtl)}}
   else if(posed){const m=P.aim;mark.eyes.follow((m[0]+m[2])/2*.8,(m[1]+m[3])/2*.8);ways=pw;toward[0]=pt[0];toward[1]=pt[1];mark.setEyeOff(po);mark.setTilt(ptl)}
   else{if(P||lookAround){mark.setEyeOff([0,0,0,0]);mark.setTilt(0);well.style.transform=''}ways=waysFor(s.look)}mark.setBeams([ways[0].x,-ways[0].y,ways[1].x,-ways[1].y]);
   // Motion blur: how far the beams and his body moved since the last frame, halved, along each axis; on above a third of a pixel.
   if(blur&&!still.matches){const now=performance.now(),dt=Math.min(.1,Math.max(.004,(now-(mb.t||now-16))/1000));mb.t=now;
    const pb=plate.getBoundingClientRect(),wb=well.getBoundingClientRect(),L=Math.min(pb.width*.35,markPx*2),k=.016/dt;let bx=0,by=0,mx=0,my=0;
    if(mb.W){for(let i=0;i<2;i++){bx+=Math.abs(ways[i].x-mb.W[i].x);by+=Math.abs(ways[i].y-mb.W[i].y)}bx*=L/2*k;by*=L/2*k;mx=Math.abs(wb.left-pb.left-mb.P[0])*k;my=Math.abs(wb.top-pb.top-mb.P[1])*k}
    mb.W=ways.map(w=>({x:w.x,y:w.y}));mb.P=[wb.left-pb.left,wb.top-pb.top];
    mb.bx+=(Math.min(8,bx*.5)-mb.bx)*.5;mb.by+=(Math.min(8,by*.5)-mb.by)*.5;mb.mx+=(Math.min(4,mx*.5)-mb.mx)*.5;mb.my+=(Math.min(4,my*.5)-mb.my)*.5;
    const bf=mb.bx+mb.by>.35?`blur(${(.45+Math.hypot(mb.bx,mb.by)*.7).toFixed(2)}px)`:'',mf=mb.mx+mb.my>.35?`blur(${(.4+Math.hypot(mb.mx,mb.my)*.5).toFixed(2)}px)`:'';
    if(beams.style.filter!==bf)beams.style.filter=bf;if(mark.canvas.style.filter!==mf)mark.canvas.style.filter=mf}
   const b=plate.getBoundingClientRect();if(!b.width||!draw)return;
   const dpr=beams.width/b.width,e=mark.eyesOnScreen(),open=Math.max(1-e.blink,.07);
   draw({eyes:e.points.map(p=>({x:(p.x-b.left)*dpr,y:(p.y-b.top)*dpr})),ways,unitPx:markPx/24*dpr,iconPx:markPx/.9*dpr,growPx:reach?reach*dpr:0,toward,open,face:1-Math.min(1,Math.hypot(s.look[0],s.look[1])*.55),time:performance.now()/1000,look:{...lk,tall:g.tall},glass:pane&&{x:pane.x*dpr,y:pane.y*dpr,w:pane.width*dpr,h:pane.height*dpr,r:pane.radius*dpr,through:pane.through,lip:(pane.lip||0)*dpr,lipGain:pane.lipGain},flow:flowK});
  };tick();
  return {mark,beams,draw,get lite(){return !!(draw&&draw.lite)},setState(n){st=n},
  // centre him at (x, y) px from the plate's top left
  moveTo(x,y){well.style.left=x+'px';well.style.top=y+'px'},
  // a wall of glass in front of him with one clear port: {x, y, width, height, radius} in px from the plate's top left, and
  // through, how much of his beams' light the glass lets by (0 to 1). lip (px) and lipGain give the port a lip of clear
  // glass that width, which gathers his light that many times over where a beam crosses it. null takes the glass away.
  setGlass(g){pane=g},
  // how fast the streaks of energy run along his beams (1: as drawn)
  setFlow(k){flowK=k},destroy(){cancelAnimationFrame(raf);if(mark.eyes&&mark.eyes.stop)mark.eyes.stop();removeEventListener('resize',fit);removeEventListener('pointermove',onPointer);document.documentElement.removeEventListener('pointerleave',offPointer);for(const c of [mark.canvas,beams]){try{(c.getContext('webgl2')||c.getContext('webgl')).getExtension('WEBGL_lose_context').loseContext()}catch(e){}}well.remove();beams.remove()}};
 };
window.Bead={mount:beadMount,
 // named poses for mount's `pose` option: 'icon' is the app icon's (the Character tab's default)
 poses,
 // which WebGL each part runs on: {beams: 2, sphere: 2} where WebGL 2 works, 1 on older devices.
 // A mounted Bead's .lite is true once slow frames made his beams drop their bloom.
 version:()=>({beams:beams2ok===false?1:2,sphere:chrome2()?2:1}),
 // call before the first mount to use the WebGL 1 renderer everywhere
 useWebGL1:()=>{beams2ok=false;chrome2ok=false}};
})();
