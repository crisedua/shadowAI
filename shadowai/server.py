"""Local web interface: drop log files, get the report. Binds to localhost by default."""
from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from . import __version__

ROOT = os.path.join(tempfile.gettempdir(), "shadowai_jobs")
JOB_RE = re.compile(r"^[0-9a-f]{32}$")
TYPES = {".html": "text/html; charset=utf-8", ".json": "application/json", ".md": "text/markdown; charset=utf-8",
         ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}
LOCK = threading.Lock()

PAGE = r"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Shadow AI Audit</title><style>
*{box-sizing:border-box}body{margin:0;font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif;background:#f6f7f9;color:#191919}
header{background:#10233f;color:#fff;padding:26px 0}.wrap{max-width:1100px;margin:0 auto;padding:0 24px}
h1{margin:0;font-size:24px}header p{margin:4px 0 0;color:#c5d2e4}
.card{background:#fff;border:1px solid #e3e7ec;border-radius:10px;padding:20px;margin:18px 0}
#drop{border:2px dashed #9db4d0;border-radius:10px;padding:34px;text-align:center;color:#5b6570;cursor:pointer;transition:.15s}
#drop.over{background:#e9f2fd;border-color:#257de0;color:#191919}
label{display:block;font-size:12px;font-weight:600;color:#5b6570;margin:0 0 4px;text-transform:uppercase;letter-spacing:.4px}
input[type=text],select{width:100%;padding:8px 10px;border:1px solid #cfd6de;border-radius:6px;font:inherit}
.grid{display:grid;grid-template-columns:1fr 1fr 1fr;gap:14px}.grid .wide{grid-column:span 2}
button{background:#257de0;color:#fff;border:0;border-radius:6px;padding:11px 22px;font:inherit;font-weight:600;cursor:pointer}
button:disabled{background:#a9b6c5;cursor:default}ul{list-style:none;padding:0;margin:12px 0 0}li{display:flex;justify-content:space-between;padding:5px 0;border-bottom:1px solid #eef1f4;font-size:14px}
li span{color:#5b6570}.x{cursor:pointer;color:#dc3c3d;margin-left:10px}
#status{margin-left:14px;color:#5b6570}.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}.kpi{border:1px solid #e3e7ec;border-radius:8px;padding:10px 14px}
.kpi b{display:block;font-size:22px}.kpi small{color:#5b6570}.dl a{display:inline-block;margin:10px 12px 0 0;color:#257de0;font-weight:600;text-decoration:none}
iframe{width:100%;height:900px;border:1px solid #e3e7ec;border-radius:10px;background:#fff}.hint{font-size:13px;color:#5b6570;margin:8px 0 0}
.err{color:#b3261e;font-weight:600}@media(max-width:760px){.grid,.kpis{grid-template-columns:1fr 1fr}}
</style></head><body><header><div class="wrap"><h1>Shadow AI Audit</h1><p data-i="sub"></p></div></header><div class="wrap">
<div class="card"><div id="drop"><b data-i="drop"></b><div class="hint" data-i="formats"></div></div>
<input type="file" id="pick" multiple hidden><ul id="files"></ul></div>
<div class="card"><div class="grid">
<div><label data-i="org"></label><input type="text" id="org"></div>
<div><label data-i="lang"></label><select id="lang"><option value="en">English</option><option value="es">Español</option></select></div>
<div><label data-i="tz"></label><input type="text" id="tz" placeholder="America/Santiago"></div>
<div class="wide"><label data-i="sanc"></label><input type="text" id="sanctioned" placeholder="Microsoft Copilot, GitHub Copilot"></div>
<div><label data-i="assets"></label><input type="file" id="assets"></div>
</div><p style="margin:14px 0 0"><label style="display:inline;text-transform:none;font-weight:400;font-size:14px;color:#191919">
<input type="checkbox" id="anon"> <span data-i="anon"></span></label></p>
<p style="margin:16px 0 0"><button id="go" disabled data-i="go"></button><span id="status"></span></p>
<p class="hint" data-i="privacy"></p></div>
<div id="result" hidden><div class="card"><div class="kpis" id="kpis"></div><div class="dl" id="dl"></div></div><iframe id="frame"></iframe></div>
</div><script>
const TXT={en:{sub:"Find AI tool usage in firewall, proxy and DNS logs and produce a managerial report.",drop:"Drop log files here or click to choose",
formats:"Any format: syslog, key=value, CEF, LEEF, JSON, W3C, Squid, Zeek, Palo Alto, FortiGate, ASA, DNS, delimited exports, .gz / .zip / .tar / .xlsx",
org:"Organisation",lang:"Report language",tz:"Timezone",sanc:"Approved AI tools (comma separated)",assets:"Directory CSV (optional)",
anon:"Pseudonymise users and IP addresses",go:"Run audit",privacy:"Everything runs on this computer. Uploaded logs are deleted after the analysis.",
up:"Uploading",an:"Analysing…",done:"Done",k1:"people / devices using AI",k2:"AI services",k3:"exposure",k4:"findings",
html:"Open report",xlsx:"Excel workbook",json:"JSON data",md:"Summary (Markdown)"},
es:{sub:"Detecta el uso de herramientas de IA en logs de firewall, proxy y DNS y genera un informe gerencial.",drop:"Suelte aquí los archivos de log o haga clic para elegir",
formats:"Cualquier formato: syslog, clave=valor, CEF, LEEF, JSON, W3C, Squid, Zeek, Palo Alto, FortiGate, ASA, DNS, exportaciones delimitadas, .gz / .zip / .tar / .xlsx",
org:"Organización",lang:"Idioma del informe",tz:"Zona horaria",sanc:"Herramientas de IA aprobadas (separadas por coma)",assets:"CSV de directorio (opcional)",
anon:"Seudonimizar usuarios y direcciones IP",go:"Ejecutar auditoría",privacy:"Todo se ejecuta en este computador. Los logs cargados se eliminan después del análisis.",
up:"Cargando",an:"Analizando…",done:"Listo",k1:"personas / equipos usan IA",k2:"servicios de IA",k3:"exposición",k4:"hallazgos",
html:"Abrir informe",xlsx:"Libro Excel",json:"Datos JSON",md:"Resumen (Markdown)"}};
const $=id=>document.getElementById(id);let files=[];
function tr(){const l=TXT[$("lang").value];document.querySelectorAll("[data-i]").forEach(e=>e.textContent=l[e.dataset.i]);return l}
$("lang").value=(navigator.language||"en").startsWith("es")?"es":"en";$("lang").onchange=tr;tr();
try{$("tz").value=Intl.DateTimeFormat().resolvedOptions().timeZone||""}catch(e){}
function size(n){return n>1e9?(n/1e9).toFixed(1)+" GB":n>1e6?(n/1e6).toFixed(1)+" MB":Math.ceil(n/1e3)+" KB"}
function draw(){const ul=$("files");ul.textContent="";files.forEach((f,i)=>{const li=document.createElement("li");const a=document.createElement("div");a.textContent=f.name;
const b=document.createElement("span");b.textContent=size(f.size);const x=document.createElement("a");x.className="x";x.textContent="✕";x.onclick=()=>{files.splice(i,1);draw()};
b.appendChild(x);li.append(a,b);ul.appendChild(li)});$("go").disabled=!files.length}
function add(list){for(const f of list)files.push(f);draw()}
const d=$("drop");d.onclick=()=>$("pick").click();$("pick").onchange=e=>add(e.target.files);
d.ondragover=e=>{e.preventDefault();d.classList.add("over")};d.ondragleave=()=>d.classList.remove("over");
d.ondrop=e=>{e.preventDefault();d.classList.remove("over");add(e.dataTransfer.files)};
$("go").onclick=async()=>{const l=tr(),st=$("status");$("go").disabled=true;st.className="";$("result").hidden=true;
try{const job=(await (await fetch("/api/job",{method:"POST"})).json()).job;let n=0;
for(const f of files){st.textContent=`${l.up} ${++n}/${files.length}: ${f.name}`;
const r=await fetch(`/api/upload?job=${job}&name=${encodeURIComponent(f.name)}`,{method:"POST",body:f});if(!r.ok)throw new Error(await r.text())}
const as=$("assets").files[0];if(as){const r=await fetch(`/api/upload?job=${job}&kind=assets&name=assets.csv`,{method:"POST",body:as});if(!r.ok)throw new Error(await r.text())}
st.textContent=l.an;const r=await fetch("/api/analyze",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({job,org:$("org").value,
lang:$("lang").value,tz:$("tz").value,sanctioned:$("sanctioned").value,anonymize:$("anon").checked})});
const out=await r.json();if(!r.ok)throw new Error(out.error||"error");st.textContent=l.done;const k=$("kpis");k.textContent="";
[[out.ai_identities,l.k1],[out.services,l.k2],[out.exposure,l.k3],[out.findings,l.k4]].forEach(([v,t])=>{const e=document.createElement("div");e.className="kpi";
const b=document.createElement("b");b.textContent=v;const s=document.createElement("small");s.textContent=t;e.append(b,s);k.appendChild(e)});
const dl=$("dl");dl.textContent="";for(const kind of ["html","xlsx","json","md"]){const a=document.createElement("a");a.href=out.files[kind];a.textContent=l[kind];
a.target="_blank";dl.appendChild(a)}$("frame").src=out.files.html;$("result").hidden=false;$("result").scrollIntoView({behavior:"smooth"})}
catch(e){st.textContent=e.message;st.className="err"}$("go").disabled=false};
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = f"ShadowAI/{__version__}"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="application/json", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _job_dir(self, job):
        if not job or not JOB_RE.match(job):
            return None
        path = os.path.join(ROOT, job)
        return path if os.path.isdir(path) else None

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path in ("/", "/index.html"):
            return self._send(200, PAGE, "text/html; charset=utf-8")
        m = re.match(r"^/job/([0-9a-f]{32})/(shadow_ai_[a-z_]+\.(html|xlsx|json|md))$", url.path)
        if m:
            jd = self._job_dir(m.group(1))
            path = os.path.join(jd, "out", m.group(2)) if jd else None
            if path and os.path.isfile(path):
                with open(path, "rb") as fh:
                    data = fh.read()
                ext = os.path.splitext(path)[1]
                extra = {} if ext == ".html" else {"Content-Disposition": f'attachment; filename="{m.group(2)}"'}
                return self._send(200, data, TYPES[ext], extra)
        self._send(404, {"error": "not found"})

    def do_POST(self):
        url = urlsplit(self.path)
        qs = parse_qs(url.query)
        length = int(self.headers.get("Content-Length") or 0)
        if url.path == "/api/job":
            job = uuid.uuid4().hex
            os.makedirs(os.path.join(ROOT, job, "logs"))
            return self._send(200, {"job": job})
        if url.path == "/api/upload":
            jd = self._job_dir((qs.get("job") or [""])[0])
            if not jd:
                return self._send(400, {"error": "unknown job"})
            name = os.path.basename(unquote((qs.get("name") or ["upload.log"])[0]).replace("\\", "/")) or "upload.log"
            name = re.sub(r"[^\w.\- ()\[\]]", "_", name)[:150]
            target = os.path.join(jd, "assets.csv") if (qs.get("kind") or [""])[0] == "assets" else os.path.join(jd, "logs", name)
            n = 1
            base = target
            while os.path.exists(target) and target != os.path.join(jd, "assets.csv"):
                root, ext = os.path.splitext(base)
                target = f"{root}_{n}{ext}"
                n += 1
            with open(target, "wb") as fh:
                remaining = length
                while remaining > 0:
                    chunk = self.rfile.read(min(1 << 20, remaining))
                    if not chunk:
                        break
                    fh.write(chunk)
                    remaining -= len(chunk)
            return self._send(200, {"ok": True, "bytes": length - remaining})
        if url.path == "/api/analyze":
            try:
                opts = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return self._send(400, {"error": "bad request"})
            jd = self._job_dir(str(opts.get("job", "")))
            if not jd:
                return self._send(400, {"error": "unknown job"})
            from .exports import write_outputs
            from .pipeline import run_audit
            assets = os.path.join(jd, "assets.csv")
            try:
                with LOCK:                          # timezone / date-order settings are process-wide
                    res = run_audit([os.path.join(jd, "logs")], org=str(opts.get("org", ""))[:120],
                                    lang="es" if opts.get("lang") == "es" else "en",
                                    sanctioned=[s for s in str(opts.get("sanctioned", "")).split(",") if s.strip()],
                                    anonymize=bool(opts.get("anonymize")), tz=(str(opts.get("tz") or "").strip() or None),
                                    assets_path=assets if os.path.exists(assets) else None)
                    for f in res["quality"]["files"]:
                        f["name"] = os.path.basename(f["name"])
                    write_outputs(res, os.path.join(jd, "out"))
            except Exception as exc:
                return self._send(500, {"error": f"{exc.__class__.__name__}: {exc}"})
            finally:
                shutil.rmtree(os.path.join(jd, "logs"), ignore_errors=True)       # raw logs are not kept
                os.makedirs(os.path.join(jd, "logs"), exist_ok=True)
            names = {"html": "shadow_ai_report.html", "xlsx": "shadow_ai_data.xlsx", "json": "shadow_ai_data.json", "md": "shadow_ai_summary.md"}
            return self._send(200, {"ai_identities": res["kpis"]["ai_identities"], "services": res["kpis"]["services"],
                                    "exposure": res["exposure"]["level"].upper() if res["services"] else "-", "findings": len(res["findings"]),
                                    "files": {k: f"/job/{opts['job']}/{v}" for k, v in names.items()}})
        self._send(404, {"error": "not found"})


def serve(host="127.0.0.1", port=8765):
    os.makedirs(ROOT, exist_ok=True)
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"Shadow AI Audit {__version__} — open http://{host}:{port} (Ctrl+C to stop)")
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("WARNING: listening on a network interface. There is no authentication; anyone who can reach this port can upload logs and read reports.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        httpd.server_close()
