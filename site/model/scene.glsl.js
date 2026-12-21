// The model of a small company's ground, as distance functions, and the path tracer that lights it.
// One unit is 100 px of the wide drawing. +x is right, +y is up, +z comes towards the camera.
export const SCENE = /* glsl */ `#version 300 es
precision highp float;
precision highp int;
uniform vec2 uRes;
uniform vec3 uView;        // half width and half height in units, elevation of the camera
uniform int uFrame;
uniform int uMode;         // 0 day, 1 sky only, 2 night, 3 normals and heights
uniform vec2 uPoly[7];
uniform vec2 uFence[7];
uniform vec4 uObj[7];      // x, z, turn, scale: shop, mail, gate, camera, cabinet, database, page
uniform vec4 uTree[14];
uniform int uTrees;
uniform int uTank;
uniform vec2 uRoad[12];
uniform vec4 uLamp[2];
uniform sampler2D uDecal;
out vec4 o;

const float PI = 3.14159265;
const float BASE = -.36;
uint seed;
float rnd(){ seed = seed*747796405u+2891336453u; uint w=((seed>>((seed>>28u)+4u))^seed)*277803737u; w=(w>>22u)^w; return float(w)/4294967296.; }
vec3 S(float r,float g,float b){ return pow(vec3(r,g,b)/255., vec3(2.2)); }
mat2 rot(float a){ float c=cos(a), s=sin(a); return mat2(c,-s,s,c); }

vec2 R;
void U(float d,float m){ if(d<R.x) R=vec2(d,m); }
float box(vec3 p,vec3 b,float r){ vec3 q=abs(p)-b+r; return length(max(q,0.))+min(max(q.x,max(q.y,q.z)),0.)-r; }
float cyl(vec3 p,float h,float ra,float r){ vec2 d=abs(vec2(length(p.xz),p.y))-vec2(ra,h)+r; return min(max(d.x,d.y),0.)+length(max(d,0.))-r; }
float cap(vec3 p,vec3 a,vec3 b,float r){ vec3 q=p-a,l=b-a; return length(q-l*clamp(dot(q,l)/dot(l,l),0.,1.))-r; }
float smin(float a,float b,float k){ float h=max(k-abs(a-b),0.)/k; return min(a,b)-h*h*k*.25; }

// Distance to the edge of the ground, and how far along it (for the fence).
vec2 poly(vec2 p){
  float d=1e9, s=1., along=0., acc=0.;
  for(int i=0,j=6;i<7;j=i,i++){
    vec2 a=uPoly[j], b=uPoly[i], e=b-a, w=p-a;
    float t=clamp(dot(w,e)/dot(e,e),0.,1.); vec2 q=w-e*t; float k=dot(q,q), L=length(e);
    if(k<d){ d=k; along=acc+t*L; }
    acc+=L;
    bvec3 c=bvec3(p.y>=a.y,p.y<b.y,e.x*w.y>e.y*w.x);
    if(all(c)||all(not(c))) s=-s;
  }
  return vec2(s*sqrt(d),along);
}
float seg(vec2 p,vec2 a,vec2 b){ vec2 q=p-a,l=b-a; return length(q-l*clamp(dot(q,l)/dot(l,l),0.,1.)); }
float road(vec2 p){ float d=1e9; for(int i=0;i<11;i++){ if(uRoad[i].x>90.||uRoad[i+1].x>90.) continue; d=min(d,seg(p,uRoad[i],uRoad[i+1])); } return d; }

// Materials
const float STONE=1.,SIDE=2.,BRASS=3.,WALL=4.,BURG=5.,INK=6.,GLASS=7.,AWN=8.,LEAF=9.,WOOD=10.,PAPER=11.,SIGN=12.,STEEL=13.,
  LEDR=14.,CORR=15.,ROLL=16.,MANILA=17.,PAGE=18.,ENV=19.,DARK=20.,STAFF=21.,LAMP=22.,PAD=23.,TERRA=24.,LENS=25.,CARD=26.,SAGE=27.,DOCKN=28.,FIELD=29.,INV=30.,WARM=31.;

void shop(vec3 p){
  float d=box(p-vec3(0,.47,0),vec3(.74,.47,.47),.012);
  d=max(d,-box(p-vec3(-.25,.36,.5),vec3(.37,.215,.09),.004));
  d=max(d,-box(p-vec3(.43,.31,.5),vec3(.165,.30,.06),.004));
  U(d,WALL);
  U(box(p-vec3(-.25,.36,.418),vec3(.37,.215,.006),.001),GLASS);
  U(box(p-vec3(-.25,.36,.45),vec3(.009,.215,.012),.002),INK);
  U(box(p-vec3(-.25,.47,.45),vec3(.37,.007,.012),.002),INK);
  for(int i=0;i<3;i++) U(box(p-vec3(-.49+.24*float(i),.215,.452),vec3(.05+.012*float(i),.05+.02*float(i&1),.012),.004),i==1?BURG:MANILA);
  U(box(p-vec3(-.25,.128,.49),vec3(.40,.018,.05),.006),TERRA);
  U(box(p-vec3(.43,.30,.455),vec3(.158,.29,.012),.004),BURG);
  U(box(p-vec3(.43,.41,.468),vec3(.10,.12,.004),.002),GLASS);
  U(length(p-vec3(.32,.28,.48))-.017,BRASS);
  float r=box(p-vec3(0,.985,0),vec3(.79,.065,.52),.01);
  U(max(r,-box(p-vec3(0,1.05,0),vec3(.73,.075,.46),.004)),TERRA);
  U(box(p-vec3(-.38,1.02,-.1),vec3(.15,.085,.13),.015),STEEL);
  U(cyl(p-vec3(-.38,1.11,-.1),.012,.09,.004),INK);
  U(box(p-vec3(.32,1.0,-.08),vec3(.17,.05,.2),.01),GLASS);
  U(box(p-vec3(0,.835,.485),vec3(.60,.075,.022),.006),SIGN);
  vec3 q=p-vec3(0,.685,.565); q.yz*=rot(-.62);
  U(box(q,vec3(.76,.011,.125),.004),AWN);
  float sc=.024+.014*abs(sin(p.x*PI/.0951));
  U(box(p-vec3(0,.614-sc*.5,.667),vec3(.76,sc,.006),.002)*.8,AWN);
  U(cap(p,vec3(-.74,.62,.66),vec3(-.74,.64,.47),.008),INK);
  U(cap(p,vec3(.74,.62,.66),vec3(.74,.64,.47),.008),INK);
  for(int i=0;i<2;i++){
    vec3 a=p-vec3(i==0?-.70:.14,.0,.66);
    U(box(a-vec3(0,.075,0),vec3(.07,.075,.07),.01),TERRA);
    U((length(a-vec3(0,.21,0))-.092-.008*sin(a.x*70.)*sin(a.y*70.)*sin(a.z*70.))*.8,LEAF);
  }
  U(box(p-vec3(.43,.02,.60),vec3(.2,.02,.12),.006),STONE);
}
float mb(vec2 p,float w){ vec2 q=abs(p-vec2(0,-w*.36))-vec2(w,w*.36); float b=length(max(q,0.))+min(max(q.x,q.y),0.); return min(b,length(p)-w); }
void mail(vec3 p){
  U(box(p-vec3(0,.22,-.05),vec3(.055,.22,.055),.008),WOOD);
  U(box(p-vec3(0,.415,0),vec3(.20,.02,.38),.006),WOOD);
  vec3 q=p-vec3(0,.70,0);
  float d2=mb(q.xy,.30), z=abs(q.z)-.47;
  vec2 w=vec2(d2,z)+.02; float d=min(max(w.x,w.y),0.)+length(max(w,0.))-.02;
  float in2=mb(q.xy,.268);
  d=max(d,-max(in2,-(q.z-.02)));
  U(d,BURG);
  U(max(max(in2-.002,-(q.z-.0)),q.z-.03),DARK);
  // the open lid
  vec3 l=p-vec3(0,.475,.475); l.yz*=rot(-1.32); l.y-=.225;
  float L=mb(l.xy,.292); U(max(L,abs(l.z)-.010)-.004,BURG);
  U(box(l-vec3(0,.24,.02),vec3(.05,.014,.014),.005),BRASS);
  // envelopes
  vec3 e=p-vec3(-.03,.60,.44); e.xz*=rot(.16); e.yz*=rot(-.12);
  U(box(e,vec3(.20,.014,.25),.004),ENV);
  e=p-vec3(.05,.66,.33); e.xz*=rot(-.22); e.yz*=rot(-.05);
  U(box(e,vec3(.17,.012,.24),.004),ENV);
  e=p-vec3(.0,.72,.28); e.xz*=rot(.05); e.yz*=rot(.12);
  U(box(e,vec3(.18,.012,.22),.004),ENV);
  // the flag, up
  U(cyl((p-vec3(.31,.70,.05)).yxz,.014,.035,.004),BRASS);
  U(box(p-vec3(.325,.86,.05),vec3(.008,.17,.02),.004),BRASS);
  U(box(p-vec3(.325,.985,.12),vec3(.008,.055,.085),.004),BRASS);
  U(box(p-vec3(0,.02,-.05),vec3(.16,.02,.16),.006),STONE);
}
void gate(vec3 p){
  for(int i=0;i<2;i++){
    float s=i==0?-1.:1.;
    U(box(p-vec3(s*.68,.24,0),vec3(.26,.24,.06),.006),WALL);
    U(box(p-vec3(s*.68,.495,0),vec3(.28,.018,.085),.006),TERRA);
    U(box(p-vec3(s*.355,.47,0),vec3(.085,.47,.10),.008),WALL);
  }
  U(box(p-vec3(0,.995,0),vec3(.50,.075,.125),.01),TERRA);
  U(box(p-vec3(0,1.09,0),vec3(.54,.02,.155),.006),WALL);
  U(box(p-vec3(0,.995,.13),vec3(.33,.05,.010),.004),STAFF);
  U(box(p-vec3(0,.03,.02),vec3(.29,.03,.20),.006),STONE);
  // the door, left ajar
  vec3 q=p-vec3(-.262,.485,.03); q.xz*=rot(-.95); q.x-=.255;
  float d=box(q,vec3(.255,.425,.02),.005);
  d=max(d,-(box(q-vec3(0,.19,.02),vec3(.17,.14,.008),.002)));
  d=max(d,-(box(q-vec3(0,-.19,.02),vec3(.17,.14,.008),.002)));
  U(d,BURG);
  U(length(q-vec3(.20,-.01,.045))-.026,BRASS);
  // the card reader and its red light
  U(box(p-vec3(.355,.52,.108),vec3(.045,.075,.014),.006),INK);
  U(length(p-vec3(.355,.565,.124))-.013,LEDR);
  U(box(p-vec3(.355,.505,.122),vec3(.026,.026,.004),.002),STEEL);
}
void dock(vec3 p){
  vec3 a=p-vec3(.24,0,-.22);
  float d=box(a-vec3(0,.50,0),vec3(.70,.50,.42),.008);
  d=max(d,-box(a-vec3(.06,.40,.42),vec3(.36,.29,.10),.003));
  U(d,CORR);
  U(box(a-vec3(0,1.02,0),vec3(.74,.028,.46),.008),INK);
  U(box(a-vec3(.06,.545,.36),vec3(.36,.145,.012),.002),ROLL);
  U(box(a-vec3(.06,.40,.31),vec3(.37,.30,.006),.001),DARK);
  U(box(a-vec3(.06,.71,.43),vec3(.40,.022,.03),.006),BRASS);
  U(box(a-vec3(.06,.055,.60),vec3(.52,.055,.18),.008),STONE);
  U(box(a-vec3(-.28,.055,.785),vec3(.04,.045,.012),.006),INK);
  U(box(a-vec3(.40,.055,.785),vec3(.04,.045,.012),.006),INK);
  U(box(a-vec3(.06,.83,.424),vec3(.26,.055,.008),.004),DOCKN);
  vec3 c=a-vec3(.40,.21,.60); c.xz*=rot(.25); U(box(c,vec3(.10,.10,.10),.008),CARD);
  c=a-vec3(.40,.375,.60); c.xz*=rot(-.3); U(box(c,vec3(.075,.065,.075),.008),CARD);
  c=a-vec3(-.24,.19,.62); c.xz*=rot(-.1); U(box(c,vec3(.085,.08,.085),.008),CARD);
  // the camera
  vec3 k=p-vec3(-.70,0,.30);
  U(cyl(k-vec3(0,.02,0),.02,.10,.006),INK);
  U(cyl(k-vec3(0,.52,0),.50,.026,.006),STEEL);
  U(length(k-vec3(0,1.04,0))-.05,INK);
  vec3 q=(k-vec3(-.02,1.15,.02))/1.22; q.xz*=rot(-1.12); q.yz*=rot(-.02);
  vec2 was=R; R=vec2(1e9,0.);
  U(box(q,vec3(.095,.09,.23),.026),WALL);
  U(box(q-vec3(0,.108,.05),vec3(.115,.012,.27),.006),BURG);
  U(cyl((q-vec3(0,-.005,.24)).xzy,.04,.072,.01),INK);
  U(cyl((q-vec3(0,-.005,.279)).xzy,.006,.050,.003),LENS);
  U(length(q-vec3(.066,.055,.230))-.014,LEDR);
  R.x*=1.22; if(was.x<R.x) R=was;
}
void cabinet(vec3 p){
  float d=box(p-vec3(0,.585,0),vec3(.37,.555,.35),.014);
  d=max(d,-box(p-vec3(0,.93,.10),vec3(.32,.145,.32),.004));
  U(d,SAGE);
  U(box(p-vec3(0,.02,0),vec3(.33,.03,.31),.004),INK);
  for(int i=0;i<2;i++){
    float y=.21+float(i)*.36;
    U(box(p-vec3(0,y,.357),vec3(.33,.155,.014),.008),SAGE);
    U(box(p-vec3(0,y+.06,.378),vec3(.085,.032,.006),.003),BRASS);
    U(box(p-vec3(0,y+.06,.383),vec3(.07,.020,.004),.002),PAPER);
    U(cap(p,vec3(-.07,y-.035,.40),vec3(.07,y-.035,.40),.013),BRASS);
  }
  // the top drawer, wide open
  vec3 q=p-vec3(0,.93,.42);
  float b=box(q,vec3(.31,.135,.40),.006); b=max(b,-box(q-vec3(0,.05,0),vec3(.29,.16,.38),.003)); U(b,STEEL);
  vec3 f=q-vec3(0,0,.405);
  U(box(f,vec3(.33,.155,.014),.008),SAGE);
  U(box(f-vec3(0,.06,.021),vec3(.085,.032,.006),.003),BRASS);
  U(box(f-vec3(0,.06,.026),vec3(.07,.020,.004),.002),PAPER);
  U(cap(f,vec3(-.07,-.035,.043),vec3(.07,-.035,.043),.013),BRASS);
  for(int i=0;i<9;i++){
    float k=float(i), z=-.33+k*.078, h=fract(k*.618);
    vec3 g=q-vec3((h-.5)*.02,.065+h*.03,z); g.yz*=rot(.16+.06*sin(k*3.));
    U(box(g,vec3(.265,.145,.006),.003),i%3==1?INV:MANILA);
    if(i%3!=1) U(box(g-vec3(-.17+.17*mod(k,3.),.155,0),vec3(.06,.024,.006),.003),MANILA);
  }
  // sheets that got out
  vec3 s=p-vec3(.50,.008,.60); s.xz*=rot(.5); U(box(s,vec3(.13,.004,.17),.002),INV);
  s=p-vec3(-.52,.008,.62); s.xz*=rot(-.35); U(box(s,vec3(.13,.004,.17),.002),INV);
  s=p-vec3(.43,.016,.80); s.xz*=rot(-.2); U(box(s,vec3(.13,.004,.17),.002),INV);
  s=p-vec3(-.02,1.155,-.12); s.xz*=rot(.2); U(box(s,vec3(.22,.014,.16),.004),PAPER);
  s=p-vec3(.0,1.185,-.12); s.xz*=rot(-.1); U(box(s,vec3(.20,.014,.15),.004),MANILA);
}
void database(vec3 p){
  U(cyl(p-vec3(0,.04,0),.04,.55,.012),STONE);
  for(int i=0;i<3;i++){
    float y=.225+float(i)*.315;
    U(cyl(p-vec3(0,y,0),.128,.45,.030),INK);
    U(cyl(p-vec3(0,y+.055,0),.012,.455,.004),BRASS);
    U(cyl(p-vec3(0,y+.158,0),.034,.405,.004),STEEL);
    for(int j=0;j<4;j++){
      float a=.18+float(j)*.13;
      vec3 c=vec3(sin(a)*.452,y-.035,cos(a)*.452);
      U(length(p-c)-.017,j==0?LEDR:BRASS);
    }
  }
  U(cyl(p-vec3(0,1.02,0),.02,.30,.008),STEEL);
  U(cap(p,vec3(-.40,.16,.10),vec3(-.60,.06,.22),.028),INK);
  U(cap(p,vec3(-.60,.05,.22),vec3(-.80,.02,.30),.028),INK);
}
void tank(vec3 p){
  for(int i=0;i<2;i++){
    float s=i==0?-.36:.36;
    U(box(p-vec3(s,.14,0),vec3(.06,.14,.30),.008),TERRA);
    U(cyl((p-vec3(s,.55,0)).yxz,.022,.352,.004),BURG);
  }
  U(cap(p,vec3(-.44,.55,0),vec3(.44,.55,0),.335),WALL);
  U(cyl(p-vec3(0,.90,0),.035,.10,.008),STEEL);
  U(cyl(p-vec3(0,.945,0),.012,.12,.004),INK);
  U(cap(p,vec3(.22,.88,0),vec3(.22,1.02,0),.018),BRASS); U(cap(p,vec3(.22,1.02,0),vec3(.32,1.02,0),.018),BRASS);
  U(cap(p,vec3(.60,.42,.14),vec3(.60,.10,.42),.02),BRASS);
  vec3 q=p-vec3(.60,0,.50);
  U(box(q-vec3(0,.12,0),vec3(.025,.12,.025),.004),INK);
  U(box(q-vec3(0,.36,0),vec3(.14,.15,.07),.012),STEEL);
  U(box(q-vec3(0,.40,.068),vec3(.10,.055,.008),.003),INK);
  U(length(q-vec3(-.07,.28,.072))-.016,LEDR); U(length(q-vec3(0,.28,.072))-.014,BRASS); U(length(q-vec3(.06,.28,.072))-.014,BRASS);
  U(box(p-vec3(0,.015,.05),vec3(.86,.015,.66),.006),STONE);
}
void page(vec3 p){
  vec3 q=p; q.xy*=rot(-.075); q.yz*=rot(.05);
  U(box(q-vec3(-.44,.30,-.03),vec3(.035,.32,.03),.006),WOOD);
  U(box(q-vec3(.44,.26,-.03),vec3(.035,.36,.03),.006),WOOD);
  vec3 b=q-vec3(0,.76,0);
  float d=box(b,vec3(.70,.40,.030),.012);
  U(d,PAGE);
  U(box(b-vec3(0,0,-.035),vec3(.72,.42,.014),.008),WOOD);
  vec3 s=p-vec3(.12,.02,.42); s.xz*=rot(.5); U(box(s,vec3(.26,.018,.035),.006),WOOD);
  for(int i=0;i<18;i++){
    float k=float(i), a=fract(k*.618)*1.6-.8, z=.02+.34*fract(k*.37);
    vec3 r=vec3(a,0.,z), t=r+vec3(.07*sin(k*2.3),.13+.17*fract(k*.71),.05*cos(k*1.7));
    U(cap(p,r,t,.012*(1.2-clamp(p.y*3.,0.,.9)))*.7,LEAF);
  }
}
float bnd(vec3 p,vec3 c,vec3 h){ return box(p-c,h,0.); }

vec2 map(vec3 p){
  R=vec2(1e9,0.);
  vec2 e=poly(p.xz);
  vec2 w=vec2(e.x,abs(p.y-BASE*.5)+BASE*.5)+.02;
  U(min(max(w.x,w.y),0.)+length(max(w,0.))-.02,STONE);
  if(p.y>=.5) U(p.y-.26,0.);
  else for(int i=0,j=6;i<7;j=i,i++){
    vec2 a=uFence[j], l=uFence[i]-a, q=p.xz-a; float L=length(l); l/=L;
    float x=dot(q,l), z=l.x*q.y-l.y*q.x;
    if(abs(z)>R.x) continue;
    float gap=L/floor(L/.32+.5), at=clamp(floor(x/gap+.5),0.,floor(L/gap+.5))*gap;
    U(cyl(vec3(x-at,p.y-.11,z),.13,.017,.004),BRASS);
    float in1=x-clamp(x,0.,L);
    U(length(vec3(in1,p.y-.19,z))-.008,BRASS); U(length(vec3(in1,p.y-.11,z))-.008,BRASS);
  }
  for(int i=0;i<7;i++){
    vec4 ob=uObj[i];
    vec3 q=(p-vec3(ob.x,0,ob.y))/ob.w; q.xz*=rot(ob.z);
    float b=bnd(q,vec3(-.05,.70,.16),vec3(1.16,.74,.96));
    if(b*ob.w>=R.x) continue;
    if(b>.12){ U(b*ob.w,0.); continue; }
    vec2 keep=R; R=vec2(1e9,0.);
    if(i==0) shop(q); else if(i==1) mail(q); else if(i==2) gate(q); else if(i==3) dock(q); else if(i==4) cabinet(q); else if(i==5){ if(uTank==1) tank(q); else database(q); } else page(q);
    R.x*=ob.w; if(keep.x<R.x) R=keep;
  }
  for(int i=0;i<uTrees;i++){
    vec4 t=uTree[i]; vec3 q=(p-vec3(t.x,0,t.y))/t.z;
    float b=length(q-vec3(0,.36,0))-.52;
    if(b*t.z>=R.x) continue;
    if(b>.1){ U(b*t.z,0.); continue; }
    U(cyl(q-vec3(0,.13,0),.14,.028,.005)*t.z,WOOD);
    float k=t.w*6.28;
    float c=length(q-vec3(0,.46,0))-.22;
    c=smin(c,length(q-vec3(.15*cos(k),.35,.15*sin(k)))-.16,.08);
    c=smin(c,length(q-vec3(.15*cos(k+2.1),.38,.15*sin(k+2.1)))-.155,.08);
    c=smin(c,length(q-vec3(.14*cos(k+4.2),.33,.14*sin(k+4.2)))-.15,.08);
    c-=.0065*sin(q.x*29.+1.7*sin(q.y*17.))*sin(q.y*27.+k)*sin(q.z*31.+1.4*sin(q.x*15.+k));
    U(c*t.z*.8,LEAF);
  }
  for(int i=0;i<2;i++){
    vec4 l=uLamp[i];
    vec3 q=p-vec3(l.x,0,l.y);
    float b=bnd(q,vec3(0,.36,0),vec3(.10,.38,.10)); if(b>=R.x) continue; if(b>.1){ U(b,0.); continue; }
    U(cyl(q-vec3(0,.02,0),.02,.05,.006),INK);
    U(cyl(q-vec3(0,.31,0),.30,.013,.003),INK);
    U(length(q-vec3(0,.655,0))-.055,LAMP);
    U(cyl(q-vec3(0,.70,0),.012,.062,.005),INK);
  }
  return R;
}
float hit(vec3 ro,vec3 rd,float tm){
  float t=.002;
  for(int i=0;i<190;i++){ float d=map(ro+rd*t).x; if(d<.0004) return t; t+=max(d,.0006); if(t>tm) break; }
  return -1.;
}
vec3 normal(vec3 p){ vec3 n=vec3(0); for(int i=min(uFrame,0);i<4;i++){ vec3 e=.5773*(2.*vec3((((i+3)>>1)&1),((i>>1)&1),(i&1))-1.); n+=e*map(p+e*.0009).x; } return normalize(n); }

vec4 decal(vec4 r,vec2 uv){ if(any(lessThan(uv,vec2(0)))||any(greaterThan(uv,vec2(1)))) return vec4(0); vec2 q=(r.xy+vec2(uv.x,1.-uv.y)*r.zw)/2048.; vec4 c=textureLod(uDecal,q,0.); return vec4(pow(c.rgb,vec3(2.2)),c.a); }
vec3 loc(vec3 p,int i){ vec4 ob=uObj[i]; vec3 q=(p-vec3(ob.x,0,ob.y))/ob.w; q.xz*=rot(ob.z); return q; }
float hash(vec2 p){ return fract(sin(dot(p,vec2(12.9898,78.233)))*43758.5453); }
float noise(vec2 p){ vec2 i=floor(p),f=fract(p); f=f*f*(3.-2.*f); return mix(mix(hash(i),hash(i+vec2(1,0)),f.x),mix(hash(i+vec2(0,1)),hash(i+vec2(1,1)),f.x),f.y); }

// Colour, light given out and gloss of a point.
void surface(vec3 p,vec3 n,float m,out vec3 c,out vec3 em,out float gl){
  em=vec3(0); gl=0.; c=vec3(.7);
  float night=uMode==2?1.:0.;
  if(m==STONE){
    if(p.y>-.012 && n.y>.6 && p.y<.012){
      vec2 e=poly(p.xz); float r=road(p.xz);
      vec2 gp=p.xz*rot(.7); float g=noise(gp*1.7)*.45+noise(gp*rot(1.1)*3.9+7.)*.33+noise(gp*rot(2.)*9.1)*.22;
      c=mix(S(157.,161.,121.),S(171.,173.,132.),smoothstep(.2,.8,g))*(.95+.1*noise(gp*75.));
      for(int i=0;i<6;i++){
        vec4 ob=uObj[i]; vec2 q=(p.xz-ob.xy)/ob.w*rot(-ob.z);
        vec2 h=i==5?vec2(.80,.72):i==1?vec2(.62,.86):i==4?vec2(.80,.98):vec2(1.02,.82);
        vec2 k=abs(q-vec2(0,i==5?0.:.20))-h+.14; float dd=length(max(k,0.))+min(max(k.x,k.y),0.)-.14;
        if(dd<0.){ vec2 f=abs(fract(q*3.1+.5)-.5); vec2 id=floor(q*3.1+.5); c=S(229.,218.,196.)*(.97+.05*hash(id)); c*=mix(1.,.90,smoothstep(.470,.482,max(f.x,f.y))); if(dd>-.035) c=S(214.,200.,172.); }
      }
      if(r<.235){ c=S(176.,164.,146.)*(.97+.06*noise(p.xz*60.)); }
      else if(r<.265) c=S(240.,232.,214.);
      if(e.x>-.19) c=S(224.,213.,190.);
    } else if(p.y<-.03){
      float y=p.y; c=S(52.,40.,33.); gl=.04;
      if(y>-.085&&y<-.062){ c=S(190.,152.,84.); gl=.35; }
    } else c=S(222.,211.,188.);
  }
  else if(m==WALL) c=S(238.,230.,212.);
  else if(m==TERRA) c=S(205.,187.,156.);
  else if(m==BRASS){ c=S(196.,152.,78.); gl=.45; }
  else if(m==BURG){ c=S(134.,30.,46.); gl=.05; }
  else if(m==INK){ c=S(46.,39.,35.); gl=.05; }
  else if(m==STEEL){ c=S(168.,164.,155.); gl=.16; }
  else if(m==GLASS){ c=S(96.,112.,112.); gl=.14; if(night>0.) em=vec3(1.,.62,.28)*.95; }
  else if(m==AWN){ vec3 q=loc(p,0); c=mod(floor((q.x+.76)/.0951),2.)<.5?S(140.,30.,47.):S(244.,237.,221.); }
  else if(m==LEAF){ c=mix(S(104.,116.,76.),S(132.,140.,94.),noise(p.xz*19.+p.y*13.)); }
  else if(m==WOOD) c=S(133.,103.,74.)*(.9+.2*noise(vec2(p.y*8.,p.x*60.+p.z*60.)));
  else if(m==PAPER) c=S(246.,241.,228.);
  else if(m==MANILA) c=S(222.,186.,122.);
  else if(m==CARD) c=S(190.,150.,103.);
  else if(m==SAGE){ c=S(112.,122.,104.); gl=.045; }
  else if(m==DARK) c=S(28.,23.,21.);
  else if(m==SIGN){ vec3 q=loc(p,0); c=S(112.,24.,38.); vec4 t=decal(vec4(0,0,1024,128),(q.xy-vec2(-.60,.76))/vec2(1.2,.15)); if(q.z>.5) c=mix(c,t.rgb,t.a); }
  else if(m==STAFF){ vec3 q=loc(p,2); c=S(112.,24.,38.); vec4 t=decal(vec4(0,128,1024,155),(q.xy-vec2(-.33,.945))/vec2(.66,.10)); if(q.z>.13) c=mix(c,t.rgb,t.a); }
  else if(m==DOCKN){ vec3 q=loc(p,3)-vec3(.24,0,-.22); c=S(238.,230.,212.); vec4 t=decal(vec4(0,300,1024,216),(q.xy-vec2(-.20,.775))/vec2(.52,.11)); c=mix(c,t.rgb,t.a); }
  else if(m==CORR){ vec3 q=loc(p,3); c=S(210.,199.,176.)*(.93+.07*sin((q.x+q.z)*90.)); }
  else if(m==ROLL){ vec3 q=loc(p,3); c=S(150.,146.,136.)*(.82+.18*sin(q.y*190.)); gl=.05; }
  else if(m==PAGE){ vec3 q=loc(p,6); q.xy*=rot(-.075); q.yz*=rot(.05); q-=vec3(0,.76,0); c=S(214.,204.,184.); vec4 t=decal(vec4(0,600,1024,585),(q.xy+vec2(.70,.40))/vec2(1.4,.8)); if(q.z>.0) c=mix(c,t.rgb,t.a); }
  else if(m==ENV){ vec3 q=loc(p,1); c=S(244.,238.,222.);
    vec3 e=q-vec3(-.03,.60,.44); e.xz*=rot(.16); e.yz*=rot(-.12); vec2 uv;
    if(abs(e.y)<.02) uv=vec2(e.x/.40+.5,-e.z/.50+.5);
    else { e=q-vec3(.05,.66,.33); e.xz*=rot(-.22); e.yz*=rot(-.05); if(abs(e.y)<.018) uv=vec2(e.x/.34+.5,-e.z/.48+.5); else { e=q-vec3(.0,.72,.28); e.xz*=rot(.05); e.yz*=rot(.12); uv=vec2(e.x/.36+.5,-e.z/.44+.5);} }
    if(n.y>.5){ vec4 t=decal(vec4(1100,0,400,500),uv); c=mix(c,t.rgb,t.a); } }
  else if(m==INV){ vec3 q=loc(p,4); c=S(248.,244.,233.); vec3 s; vec2 uv=vec2(-1);
    if(q.y<.1&&n.y>.5){ s=q-vec3(.50,.008,.60); s.xz*=rot(.5); uv=vec2(s.x/.26+.5,-s.z/.34+.5);
      if(any(greaterThan(abs(uv-.5),vec2(.5)))){ s=q-vec3(-.52,.008,.62); s.xz*=rot(-.35); uv=vec2(s.x/.26+.5,-s.z/.34+.5); }
      if(any(greaterThan(abs(uv-.5),vec2(.5)))||q.y>.014){ s=q-vec3(.43,.016,.80); s.xz*=rot(-.2); uv=vec2(s.x/.26+.5,-s.z/.34+.5); }
      vec4 t=decal(vec4(1100,520,390,510),uv); c=mix(c,t.rgb,t.a); } }
  else if(m==LEDR){ c=S(214.,51.,60.); if(uMode!=1) em=vec3(1.,.10,.08)*(night>0.?5.:1.2); }
  else if(m==LENS){ c=S(30.,26.,40.); gl=.3; }
  else if(m==LAMP){ c=S(250.,240.,214.); if(night>0.) em=vec3(1.,.66,.32)*4.; }
}
vec3 cosdir(vec3 n){ float a=rnd()*2.*PI, z=rnd()*2.-1.; return normalize(n+vec3(sqrt(1.-z*z)*vec2(cos(a),sin(a)),z)*.9999); }
vec3 sky(vec3 d){
  if(uMode==2) return vec3(.0125,.0135,.0185)*(.7+.6*max(d.y,0.));
  if(uMode==1) return vec3(1.);
  return mix(vec3(1.,.95,.87),vec3(.86,.93,1.),clamp(d.y,0.,1.))*.74;
}
const vec3 SUN=vec3(-.62,.66,.34);
const vec3 MOON=vec3(.62,.60,-.42);
vec3 around(vec3 l,float r){ vec3 a=normalize(cross(l,vec3(0,1,.01))), b=cross(l,a); float t=rnd()*2.*PI, k=sqrt(rnd())*r; return normalize(l+a*cos(t)*k+b*sin(t)*k); }

void main(){
  seed=uint(gl_FragCoord.x)*1973u+uint(gl_FragCoord.y)*9277u+uint(uFrame)*26699u+7u; rnd(); rnd();
  float el=uView.z; vec3 dir=vec3(0,-sin(el),-cos(el)), up=vec3(0,cos(el),-sin(el));
  vec2 j=uMode==3?vec2(.5):vec2(rnd(),rnd())*1.3-.15;
  vec2 s=((floor(gl_FragCoord.xy)+j)/uRes*2.-1.)*uView.xy;
  vec3 ro=vec3(s.x,0,0)+up*s.y-dir*9.; vec3 rd=dir;
  float tp=(BASE-ro.y)/rd.y;
  float t=hit(ro,rd,tp);
  if(uMode==3){
    if(t<0.){ o=vec4(.5,.5,0,1); return; }
    vec3 p=ro+rd*t, n=normal(p); o=vec4(n.x*.5+.5,n.z*.5+.5,(p.y-BASE)/1.76,1); return;
  }
  if(t<0.){
    // the page itself: only the shadow the model leaves on it
    vec3 p=ro+rd*tp+vec3(0,.002,0);
    float a=hit(p,cosdir(vec3(0,1,0)),9.)<0.?1.:0., b=hit(p,around(normalize(SUN),.12),9.)<0.?1.:0.;
    float k=(1.-(a*.55+b*.45))*.62;
    o=vec4(S(84.,62.,46.)*k,k); return;
  }
  vec3 L=vec3(0), T=vec3(1);
  for(int b=0;b<5;b++){
    if(b>0){
      t=hit(ro,rd,12.);
      if(rd.y<0.){ float q=(BASE-ro.y)/rd.y; if(t<0.||q<t){ L+=T*S(244.,238.,224.)*sky(vec3(0,1,0))*(uMode==2?1.:.8); break; } }
      if(t<0.){ L+=T*sky(rd); break; }
    }
    vec3 p=ro+rd*t, n=normal(p); float m=map(p).y; if(dot(n,rd)>0.) n=-n;
    vec3 c,em; float gl; surface(p,n,m,c,em,gl);
    if(b==0||uMode==0) L+=T*em; else L+=T*min(em,vec3(1.2))*.5;
    vec3 q=p+n*.0025;
    float fr=gl+(1.-gl)*pow(1.-max(dot(n,-rd),0.),5.)*(gl>0.?.6:0.);
    bool metal=(m==BRASS||m==STEEL);
    if(rnd()<fr){
      if(metal) T*=c;
      vec3 h=normalize(n+(vec3(rnd(),rnd(),rnd())-.5)*(metal?.42:.10));
      rd=reflect(rd,h); if(dot(rd,n)<0.) rd=reflect(rd,n); ro=q; continue;
    }
    T*=c;
    vec3 l=vec3(0), I=vec3(0); float far=9.;
    if(uMode==0){ l=around(normalize(SUN),.045); I=vec3(1.,.93,.80)*1.55; }
    if(uMode==2){
      if(rnd()<.4){ l=around(normalize(MOON),.05); I=vec3(.62,.74,1.)*.034/.4; }
      else {
        vec4 la=uLamp[int(rnd()*2.)];
        vec3 v=vec3(la.x,.62,la.y)+(vec3(rnd(),rnd(),rnd())-.5)*.07-q; float r2=dot(v,v), r=sqrt(r2);
        l=v/r; far=r-.14; I=vec3(1.,.64,.32)*la.z*2./.6/(r2+.03);
      }
    }
    float k=dot(n,l); if(uMode!=1&&k>0.&&hit(q,l,far)<0.) L+=T*k*I;
    ro=q; rd=cosdir(n);
    if(b>1){ float s1=max(T.r,max(T.g,T.b)); if(rnd()>s1) break; T/=s1; }
  }
  L=min(L,vec3(8.));
  if(any(isnan(L))) L=vec3(0);
  o=vec4(L,1);
}`;


// The ward on its own: the strokes of the mark as round enamelled bars.
export const WARD = /* glsl */ `#version 300 es
precision highp float; precision highp int;
uniform vec2 uRes; uniform int uFrame; uniform vec4 uSeg[220]; uniform int uDark; uniform int uRing; uniform int uCount;
out vec4 o;
uint seed; float rnd(){ seed=seed*747796405u+2891336453u; uint w=((seed>>((seed>>28u)+4u))^seed)*277803737u; w=(w>>22u)^w; return float(w)/4294967296.; }
float m;
float map(vec3 p){
  float a=1e9,b=1e9;
  for(int i=0;i<uCount;i++){ vec4 s=uSeg[i]; vec2 l=s.zw-s.xy; float f=i>=uRing?.35:0.; vec3 q=p-vec3(s.xy,(s.y-51.)*f); vec3 v=vec3(l,l.y*f);
    float d=length(q-v*clamp(dot(q,v)/max(dot(v,v),1e-5),0.,1.)); if(i<uDark) a=min(a,d); else b=min(b,d); }
  a=min(a-1.45,length(p-vec3(32,6.5,0))-2.3); b-=1.65; m=a<b?1.:0.; return min(a,b);
}
vec3 sky(vec3 d){ float k=smoothstep(.55,.75,dot(d,normalize(vec3(-.5,-.7,.6))))*2.6+smoothstep(.90,.95,dot(d,normalize(vec3(.8,-.1,.5))))*1.2; return vec3(1.,.97,.92)*(.55+.35*max(-d.y,0.))+k; }
void main(){
  seed=uint(gl_FragCoord.x)*1973u+uint(gl_FragCoord.y)*9277u+uint(uFrame)*26699u; rnd(); rnd();
  vec2 s=(floor(gl_FragCoord.xy)+vec2(rnd(),rnd())*1.2-.1)/uRes; vec3 ro=vec3(s.x*68.-2.,66.-s.y*68.,20.), rd=vec3(0,0,-1);
  vec3 T=vec3(1), L=vec3(0);
  for(int b=0;b<4;b++){
    float t=.05; bool h=false; for(int i=0;i<90;i++){ float d=map(ro+rd*t); if(d<.01){ h=true; break; } t+=d; if(t>90.) break; }
    if(!h){ if(b==0){ o=vec4(0); return; } L+=T*sky(rd); break; }
    vec3 p=ro+rd*t, n=vec3(0); for(int i=0;i<4;i++){ vec3 e=.5773*(2.*vec3((((i+3)>>1)&1),((i>>1)&1),(i&1))-1.); n+=e*map(p+e*.02); } n=normalize(n); map(p);
    vec3 c=m>.5?vec3(.66,.026,.195):vec3(.0085,.0062,.0052); if(m>.5) L+=T*c*.3;
    float fr=.045+.955*pow(1.-max(dot(n,-rd),0.),5.)*.7;
    ro=p+n*.05;
    if(rnd()<fr){ rd=reflect(rd,normalize(n+(vec3(rnd(),rnd(),rnd())-.5)*.07)); }
    else { T*=c; float a=rnd()*6.2832,z=rnd()*2.-1.; rd=normalize(n+vec3(sqrt(1.-z*z)*vec2(cos(a),sin(a)),z)*.999); }
  }
  o=vec4(min(L,vec3(4.)),1);
}`;
