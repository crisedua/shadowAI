/* Demonstration dashboard and Scroll Craft start-up. */
(()=>{const D=JSON.parse(document.getElementById("dd").textContent),$=i=>document.getElementById(i),R={high:"Alto",medium:"Medio",low:"Bajo"},S={};
D.services.forEach(s=>S[s.name]=s);let sel=null,names=true,met=3;
const nf=n=>n.toLocaleString("es-CL"),by=b=>!b?"sin dato":b>=1048576?nf(Math.round(b/1048576))+" MB":b>=1024?nf(Math.round(b/1024))+" KB":nf(b)+" B",fm=v=>met===3?nf(v):by(v);
const code=s=>{let a=0x811c9dc5,b=0x1b873593;for(const c of s){a=Math.imul(a^c.charCodeAt(0),16777619)>>>0;b=Math.imul(b^c.charCodeAt(0),2654435761)>>>0}
return (/^\d+\.|:/.test(s)?"ip-":"user-")+(a.toString(16).padStart(8,"0")+b.toString(16).padStart(8,"0")).slice(0,12)};
const el=(t,x,c)=>{const n=document.createElement(t);if(x!=null)n.textContent=x;if(c)n.className=c;return n};
for(const a of [...new Set(D.pairs.map(p=>p[1]))].sort()){$("fa").append(new Option(a,a))}
function draw(){const a=$("fa").value,r=$("fr").value,o=$("fo").value;
const P=D.pairs.filter(p=>{const s=S[p[2]];return s&&(!a||p[1]===a)&&(!r||s.risk===r)&&(!o||(o==="si")===s.sanctioned)});
const T={};P.forEach(p=>T[p[2]]=(T[p[2]]||0)+p[met]);const L=Object.entries(T).sort((x,y)=>y[1]-x[1]),M=L.length?Math.max(1,L[0][1]):1;
if(!L.some(x=>x[0]===sel))sel=L.length?L[0][0]:null;
$("k1").textContent=L.length;$("k2").textContent=new Set(P.map(p=>p[0])).size;$("k3").textContent=by(P.reduce((x,p)=>x+p[4],0));
$("k4").textContent=L.filter(x=>!S[x[0]].sanctioned).length;
const b=$("sv");b.textContent="";if(!L.length)b.append(el("p","Ningún servicio coincide con estos filtros.","meta"));
for(const [n,v] of L){const q=el("button",null,"sv");q.type="button";q.setAttribute("aria-pressed",n===sel);q.title=n+": "+fm(v)+(met===3?" registros":" enviados");
q.append(el("span",n));const t=el("span",null,"t"),f=el("span");f.style.width=(v/M*100)+"%";t.append(f);q.append(t,el("span",fm(v),"v"));
q.onclick=()=>{sel=n;const y=b.scrollTop;draw();b.scrollTop=y;const z=[...b.children].find(c=>c.getAttribute("aria-pressed")==="true");if(z)z.focus({preventScroll:true})};b.append(q)}
const w=$("wt");w.textContent="";$("wh").textContent=sel?"Quién usa "+sel:"Quién lo usa";const s=S[sel];
$("wm").textContent=s?`${s.vendor} · riesgo ${R[s.risk].toLowerCase()} · ${s.sanctioned?"aprobado":"no aprobado"}`:"";
P.filter(p=>p[2]===sel).sort((x,y)=>y[met]-x[met]).slice(0,60).forEach(p=>{const t=el("tr");t.append(el("td",names?(D.names[p[0]]||p[0]):code(p[0])),el("td",p[1]),el("td",fm(p[met])));w.append(t)});
$("wc").textContent=met===3?"Registros":"Enviado"}
const seg=(ids,f)=>ids.forEach((i,n)=>$(i).onclick=()=>{ids.forEach((j,m)=>$(j).setAttribute("aria-pressed",m===n));f(n);draw()});
seg(["v1","v2"],n=>names=n===0);seg(["m1","m2"],n=>met=n?4:3);["fa","fr","fo"].forEach(i=>$(i).onchange=draw);draw()})();
ScrollCraft.mount(document.body);
