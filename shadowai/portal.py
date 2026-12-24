"""Hosted portal: each client signs in, uploads logs over HTTPS, the server analyses them and
keeps the report private to that client. Raw logs are deleted as soon as the analysis ends.

Meant to run on a server behind a TLS reverse proxy (see deploy/), or with --cert/--key.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import queue
import re
import secrets
import shutil
import ssl
import threading
import time
import unicodedata
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from . import __version__

ID_RE = re.compile(r"^[0-9a-f]{12,32}$")
FILE_RE = re.compile(r"^shadow_ai_[a-z_]+\.(html|xlsx|json|md)$")
TYPES = {".html": "text/html; charset=utf-8", ".json": "application/json", ".md": "text/markdown; charset=utf-8",
         ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}
OUT_NAMES = {"html": "shadow_ai_report.html", "xlsx": "shadow_ai_data.xlsx", "json": "shadow_ai_data.json", "md": "shadow_ai_summary.md"}
SESSION_HOURS = 12
MAX_FAILS, LOCK_MIN = 5, 15
SCRYPT = dict(n=2 ** 14, r=8, p=1, dklen=32)


def _hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), **SCRYPT).hex()


def _write_json(path, data):
    tmp = f"{path}.{secrets.token_hex(4)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1)
    os.replace(tmp, path)


def _read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


class Store:
    """Accounts and per-client job folders under one data directory (mode 700)."""

    def __init__(self, root):
        self.root = os.path.abspath(root)
        os.makedirs(os.path.join(self.root, "clients"), mode=0o700, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass
        self.path = os.path.join(self.root, "accounts.json")
        self.lock = threading.RLock()
        self._cache, self._mtime = {}, None

    # ---- accounts
    def accounts(self):
        with self.lock:
            try:
                mtime = os.stat(self.path).st_mtime_ns
            except OSError:
                return {}
            if mtime != self._mtime:
                self._cache, self._mtime = _read_json(self.path, {}) or {}, mtime
            return self._cache

    def _save(self, accounts):
        with self.lock:
            _write_json(self.path, accounts)
            self._mtime = None

    def add(self, name, admin=False, lang="en", user=None):
        name = " ".join(str(name).split())[:80]
        if not name:
            raise ValueError("a name is required")
        with self.lock:
            accounts = dict(self.accounts())
            if not user:
                plain = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()
                base = re.sub(r"[^a-z0-9]+", "-", plain).strip("-")[:24] or "client"
                user, n = base, 2
                while user in accounts:
                    user, n = f"{base}-{n}", n + 1
            elif not re.match(r"^[a-z0-9][a-z0-9._-]{1,31}$", user):
                raise ValueError("user names use a-z, 0-9, dot, dash or underscore (2 to 32 characters)")
            elif user in accounts:
                raise ValueError(f"user {user!r} already exists")
            password, salt = secrets.token_urlsafe(15), secrets.token_hex(16)
            accounts[user] = {"name": name, "cid": secrets.token_hex(8), "admin": bool(admin), "lang": lang,
                              "salt": salt, "hash": _hash(password, salt), "created": int(time.time())}
            self._save(accounts)
            os.makedirs(self.client_dir(accounts[user]["cid"]), mode=0o700, exist_ok=True)
            return user, password

    def reset(self, user):
        with self.lock:
            accounts = dict(self.accounts())
            if user not in accounts:
                raise ValueError(f"no such user: {user}")
            password, salt = secrets.token_urlsafe(15), secrets.token_hex(16)
            accounts[user] = dict(accounts[user], salt=salt, hash=_hash(password, salt))
            self._save(accounts)
            return password

    def remove(self, user, purge=False):
        with self.lock:
            accounts = dict(self.accounts())
            acct = accounts.pop(user, None)
            if not acct:
                raise ValueError(f"no such user: {user}")
            self._save(accounts)
            if purge:
                shutil.rmtree(self.client_dir(acct["cid"]), ignore_errors=True)

    def verify(self, user, password):
        acct = self.accounts().get(user)
        ref = acct or {"salt": "00" * 16, "hash": ""}           # same work for unknown users
        ok = hmac.compare_digest(_hash(password, ref["salt"]), ref["hash"] or "x")
        return acct if (acct and ok) else None

    def by_cid(self, cid):
        for user, acct in self.accounts().items():
            if acct["cid"] == cid:
                return user, acct
        return None, None

    # ---- jobs
    def client_dir(self, cid):
        return os.path.join(self.root, "clients", cid)

    def job_dir(self, cid, job):
        if not (ID_RE.match(cid or "") and ID_RE.match(job or "")):
            return None
        path = os.path.join(self.client_dir(cid), job)
        return path if os.path.isdir(path) else None

    def meta(self, cid, job):
        jd = self.job_dir(cid, job)
        return _read_json(os.path.join(jd, "meta.json")) if jd else None

    def update(self, cid, job, **changes):
        with self.lock:
            meta = self.meta(cid, job)
            if meta is None:
                return None
            meta.update(changes)
            _write_json(os.path.join(self.job_dir(cid, job), "meta.json"), meta)
            return meta

    def new_job(self, cid, by):
        job = secrets.token_hex(16)
        jd = os.path.join(self.client_dir(cid), job)
        os.makedirs(os.path.join(jd, "logs"), mode=0o700)
        _write_json(os.path.join(jd, "meta.json"), {"id": job, "cid": cid, "created": int(time.time()), "status": "uploading",
                                                    "by": by, "bytes": 0, "files": []})
        return job

    def jobs(self, cid):
        out = []
        try:
            names = os.listdir(self.client_dir(cid))
        except OSError:
            return out
        for job in names:
            meta = self.meta(cid, job)
            if meta:
                out.append(meta)
        return out

    def delete_job(self, cid, job):
        jd = self.job_dir(cid, job)
        if jd:
            shutil.rmtree(jd, ignore_errors=True)
        return bool(jd)

    def audit(self, event, user="-", ip="-", **detail):
        line = json.dumps({"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event, "user": user, "ip": ip, **detail})
        with self.lock:
            fd = os.open(os.path.join(self.root, "audit.log"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")


class Limiter:
    """Locks a user name or an address for LOCK_MIN minutes after MAX_FAILS failed sign-ins."""

    def __init__(self):
        self.lock, self.state = threading.Lock(), {}

    def blocked(self, *keys):
        now = time.time()
        with self.lock:
            return any(self.state.get(k, (0, 0, 0))[2] > now for k in keys)

    def fail(self, *keys):
        now = time.time()
        with self.lock:
            for k in keys:
                count, first, until = self.state.get(k, (0, now, 0))
                if now - first > LOCK_MIN * 60:
                    count, first = 0, now
                count += 1
                self.state[k] = (count, first, now + LOCK_MIN * 60 if count >= MAX_FAILS else until)
            if len(self.state) > 20000:
                self.state = {k: v for k, v in self.state.items() if v[2] > now or now - v[1] < LOCK_MIN * 60}

    def clear(self, *keys):
        with self.lock:
            for k in keys:
                self.state.pop(k, None)


class Portal:
    """Shared state: store, sessions, analysis queue and clean-up."""

    def __init__(self, data, retention_days=30, max_upload_gb=10.0, behind_proxy=False, secure_cookie=True):
        self.store = Store(data)
        self.retention_days, self.max_bytes = retention_days, int(max_upload_gb * 1e9)
        self.behind_proxy, self.secure_cookie = behind_proxy, secure_cookie
        self.sessions, self.slock = {}, threading.Lock()
        self.limiter = Limiter()
        self.queue = queue.Queue()
        self._recover()
        threading.Thread(target=self._worker, daemon=True).start()
        threading.Thread(target=self._janitor, daemon=True).start()

    def _recover(self):
        for acct in self.store.accounts().values():
            for meta in self.store.jobs(acct["cid"]):
                if meta["status"] in ("queued", "running"):
                    self._drop_logs(meta["cid"], meta["id"])
                    self.store.update(meta["cid"], meta["id"], status="error", error="interrupted by a server restart; please upload again")

    def _drop_logs(self, cid, job):
        jd = self.store.job_dir(cid, job)
        if jd:
            shutil.rmtree(os.path.join(jd, "logs"), ignore_errors=True)
            try:
                os.remove(os.path.join(jd, "assets.csv"))
            except OSError:
                pass

    def _worker(self):
        from .exports import write_outputs
        from .pipeline import run_audit
        while True:
            cid, job, opts = self.queue.get()
            jd = self.store.job_dir(cid, job)
            if not jd:
                continue
            self.store.update(cid, job, status="running", started=int(time.time()))
            assets = os.path.join(jd, "assets.csv")
            try:
                res = run_audit([os.path.join(jd, "logs")], org=opts["org"], lang=opts["lang"], sanctioned=opts["sanctioned"],
                                anonymize=opts["anonymize"], tz=opts["tz"], assets_path=assets if os.path.exists(assets) else None,
                                pseudonymized=opts.get("agent", False))
                for f in res["quality"]["files"]:
                    f["name"] = os.path.basename(f["name"])
                write_outputs(res, os.path.join(jd, "out"))
                self.store.update(cid, job, status="done", finished=int(time.time()), lines=res["quality"]["lines"],
                                  unparsed=res["quality"]["unparsed"], ai_identities=res["kpis"]["ai_identities"],
                                  services=res["kpis"]["services"], findings=len(res["findings"]),
                                  exposure=res["exposure"]["level"] if res["services"] else "")
            except Exception as exc:
                self.store.update(cid, job, status="error", finished=int(time.time()), error=f"{exc.__class__.__name__}: {exc}"[:300])
            finally:
                self._drop_logs(cid, job)              # raw logs never outlive the analysis
                self.store.audit("analysis_finished", cid=cid, job=job)

    def _janitor(self):
        while True:
            try:
                self.purge()
            except Exception:
                pass
            time.sleep(3600)

    def purge(self, now=None):
        now = now or time.time()
        removed = 0
        for cid in os.listdir(os.path.join(self.store.root, "clients")):
            for meta in self.store.jobs(cid):
                age = now - meta.get("created", now)
                stale_upload = meta["status"] == "uploading" and age > 86400
                if stale_upload or (meta["status"] in ("done", "error") and age > self.retention_days * 86400):
                    removed += self.store.delete_job(cid, meta["id"])
        with self.slock:
            self.sessions = {k: v for k, v in self.sessions.items() if v["exp"] > now}
        return removed

    def login(self, user):
        token = secrets.token_urlsafe(32)
        with self.slock:
            self.sessions[token] = {"user": user, "exp": time.time() + SESSION_HOURS * 3600}
        return token

    def session(self, token):
        with self.slock:
            sess = self.sessions.get(token or "")
            if not sess or sess["exp"] < time.time():
                self.sessions.pop(token or "", None)
                return None, None
        acct = self.store.accounts().get(sess["user"])
        return (sess["user"], acct) if acct else (None, None)

    def logout(self, token):
        with self.slock:
            self.sessions.pop(token or "", None)


PAGE = r"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Shadow AI Audit</title><style>
*{box-sizing:border-box}body{margin:0;font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif;background:#f6f7f9;color:#191919}
header{background:#10233f;color:#fff;padding:22px 0}.wrap{max-width:1100px;margin:0 auto;padding:0 24px}
.top{display:flex;justify-content:space-between;align-items:center;gap:16px}h1{margin:0;font-size:22px}header p{margin:2px 0 0;color:#c5d2e4;font-size:14px}
header button{background:transparent;border:1px solid #6f86a6;padding:6px 14px;font-weight:400}h2{font-size:17px;margin:0 0 12px}
.card{background:#fff;border:1px solid #e3e7ec;border-radius:10px;padding:20px;margin:18px 0}
#login{max-width:380px;margin:60px auto}
#drop{border:2px dashed #9db4d0;border-radius:10px;padding:30px;text-align:center;color:#5b6570;cursor:pointer;transition:.15s}
#drop.over{background:#e9f2fd;border-color:#257de0;color:#191919}
label{display:block;font-size:12px;font-weight:600;color:#5b6570;margin:0 0 4px;text-transform:uppercase;letter-spacing:.4px}
input[type=text],input[type=password],select{width:100%;padding:8px 10px;border:1px solid #cfd6de;border-radius:6px;font:inherit;margin-bottom:12px}
.grid{display:grid;grid-template-columns:1fr 1fr 1fr;gap:0 14px}.grid .wide{grid-column:span 2}
button{background:#257de0;color:#fff;border:0;border-radius:6px;padding:10px 20px;font:inherit;font-weight:600;cursor:pointer}
button:disabled{background:#a9b6c5;cursor:default}ul{list-style:none;padding:0;margin:12px 0 0}
li{display:flex;justify-content:space-between;padding:5px 0;border-bottom:1px solid #eef1f4;font-size:14px}li span{color:#5b6570}
.x{cursor:pointer;color:#b3261e;margin-left:10px}#status{margin-left:14px;color:#5b6570}.hint{font-size:13px;color:#5b6570;margin:8px 0 0}
.err{color:#b3261e;font-weight:600}table{width:100%;border-collapse:collapse;font-size:14px}
th{text-align:left;font-size:12px;text-transform:uppercase;letter-spacing:.4px;color:#5b6570;padding:6px 8px;border-bottom:1px solid #d5dbe2}
td{padding:9px 8px;border-bottom:1px solid #eef1f4;vertical-align:top}td a{color:#257de0;font-weight:600;text-decoration:none;margin-right:12px;cursor:pointer}
td a.del{color:#b3261e;font-weight:400}.pill{display:inline-block;border-radius:10px;padding:1px 9px;font-size:12px;font-weight:600;background:#eef1f4;color:#3c4650}
.pill.done{background:#e2f4e6;color:#17642b}.pill.error{background:#fbe6e4;color:#b3261e}.pill.running,.pill.queued{background:#e9f2fd;color:#1a5fb0}
.check{display:inline;text-transform:none;font-weight:400;font-size:14px;color:#191919;letter-spacing:0}
@media(max-width:760px){.grid{grid-template-columns:1fr}.grid .wide{grid-column:auto}}
</style></head><body><header><div class="wrap top"><div><h1>Shadow AI Audit</h1><p id="who"></p></div>
<div><select id="lang" style="width:auto;margin:0 8px 0 0;padding:5px 8px"><option value="en">English</option><option value="es">Español</option></select>
<button id="out" hidden data-i="out"></button></div></div></header><div class="wrap">
<div id="login" class="card" hidden><h2 data-i="signin"></h2><form id="lf"><label data-i="user"></label><input type="text" id="lu" autocomplete="username" required>
<label data-i="pass"></label><input type="password" id="lp" autocomplete="current-password" required>
<button data-i="signin"></button><p id="lerr" class="err"></p></form><p class="hint" data-i="private"></p></div>
<div id="app" hidden>
<div class="card" id="agentcard"><h2 data-i="ag_t"></h2><p style="margin:0 0 10px" data-i="ag_p"></p>
<ol style="margin:0 0 10px;padding-left:20px"><li style="display:list-item;border:0"><a href="/agent/shadowai-agent.pyz" data-i="ag_dl" style="color:#257de0;font-weight:600"></a></li>
<li style="display:list-item;border:0"><span data-i="ag_run" style="color:#191919"></span><pre id="agcmd" style="background:#10233f;color:#e6edf7;padding:10px 12px;border-radius:6px;overflow:auto;margin:6px 0 0;font-size:13px"></pre></li></ol>
<p class="hint" data-i="ag_h"></p></div>
<div class="card"><h2 data-i="new"></h2><p class="hint" style="margin:-6px 0 12px" data-i="new_h"></p><div id="drop"><b data-i="drop"></b><div class="hint" data-i="formats"></div></div>
<input type="file" id="pick" multiple hidden><ul id="files"></ul>
<div class="grid" style="margin-top:16px">
<div id="clientbox" hidden><label data-i="client"></label><select id="client"></select></div>
<div><label data-i="org"></label><input type="text" id="org"></div>
<div><label data-i="tz"></label><input type="text" id="tz" placeholder="America/Santiago"></div>
<div class="wide"><label data-i="sanc"></label><input type="text" id="sanctioned" placeholder="Microsoft Copilot, GitHub Copilot"></div>
<div><label data-i="assets"></label><input type="file" id="assets" style="margin-bottom:12px"></div></div>
<p style="margin:2px 0 0"><label class="check"><input type="checkbox" id="anon"> <span data-i="anon"></span></label></p>
<p style="margin:16px 0 0"><button id="go" disabled data-i="go"></button><span id="status"></span></p><p class="hint" id="privacy"></p></div>
<div class="card"><h2 data-i="reports"></h2><table><thead><tr><th data-i="date"></th><th class="adm" data-i="client"></th><th data-i="orgcol"></th>
<th data-i="state"></th><th data-i="result"></th><th></th></tr></thead><tbody id="jobs"></tbody></table><p class="hint" id="none" data-i="none"></p></div>
</div></div><script nonce="__NONCE__">
const TXT={en:{signin:"Sign in",user:"User",pass:"Password",out:"Sign out",private:"Private access. Each organisation sees only its own uploads and reports.",
ag_t:"Recommended: analyse with the local agent",ag_p:"The agent reads the logs on your own computer, replaces every user, IP address and device with a token, and sends only that. This portal never receives names or internal addresses. The agent then builds the report with real names on your computer.",
ag_dl:"Download the agent (needs Python 3.10 or newer)",ag_run:"Run it where the log files are:",ag_h:"Reports sent by the agent show tokens here, marked “tokens only”. The token table stays in identity_key.csv on your computer.",
new_h:"Alternative: upload the original log files. They reach this server with names and addresses, and are deleted when the analysis ends.",tok:"tokens only",new:"Upload log files directly",drop:"Drop log files here or click to choose",formats:"Any format: syslog, key=value, CEF, LEEF, JSON, W3C, Squid, Zeek, Palo Alto, FortiGate, ASA, DNS, delimited exports, .gz / .zip / .tar / .xlsx",
client:"Client",orgcol:"Organisation",lv:{critical:"CRITICAL",high:"HIGH",moderate:"MODERATE",low:"LOW"},org:"Organisation name on the report",tz:"Timezone",sanc:"Approved AI tools (comma separated)",assets:"Directory CSV (optional)",
anon:"Pseudonymise users and IP addresses",go:"Upload and run audit",privacy:"Files travel encrypted. Uploaded logs are deleted from the server as soon as the analysis ends; reports are deleted after {d} days.",
up:"Uploading",queued:"Queued",running:"Analysing",done:"Done",error:"Failed",uploading:"Uploading",reports:"Reports",date:"Date",state:"Status",result:"Result",
toobig:"These files exceed the limit of {g} GB per audit. Compress them (.gz or .zip) or send fewer days.",none:"No reports yet.",html:"Open report",xlsx:"Excel",json:"JSON",md:"Summary",del:"Delete",confirm:"Delete this report permanently?",
res:"{p} people / devices · {s} AI services · {f} findings · exposure {e}",bad:"Wrong user or password.",locked:"Too many attempts. Try again in 15 minutes."},
es:{signin:"Iniciar sesión",user:"Usuario",pass:"Contraseña",out:"Cerrar sesión",private:"Acceso privado. Cada organización ve solo sus propias cargas e informes.",
ag_t:"Recomendado: analizar con el agente local",ag_p:"El agente lee los logs en su propio computador, reemplaza cada usuario, dirección IP y equipo por un token, y envía solo eso. Este portal nunca recibe nombres ni direcciones internas. Luego el agente arma el informe con los nombres reales en su computador.",
ag_dl:"Descargar el agente (requiere Python 3.10 o superior)",ag_run:"Ejecútelo donde están los archivos de log:",ag_h:"Los informes enviados por el agente muestran tokens aquí, marcados “solo tokens”. La tabla de tokens queda en identity_key.csv en su computador.",
new_h:"Alternativa: cargar los archivos de log originales. Llegan a este servidor con nombres y direcciones, y se eliminan al terminar el análisis.",tok:"solo tokens",new:"Cargar archivos de log directamente",drop:"Suelte aquí los archivos de log o haga clic para elegir",formats:"Cualquier formato: syslog, clave=valor, CEF, LEEF, JSON, W3C, Squid, Zeek, Palo Alto, FortiGate, ASA, DNS, exportaciones delimitadas, .gz / .zip / .tar / .xlsx",
client:"Cliente",orgcol:"Organización",lv:{critical:"CRÍTICA",high:"ALTA",moderate:"MODERADA",low:"BAJA"},org:"Nombre de la organización en el informe",tz:"Zona horaria",sanc:"Herramientas de IA aprobadas (separadas por coma)",assets:"CSV de directorio (opcional)",
anon:"Seudonimizar usuarios y direcciones IP",go:"Cargar y ejecutar auditoría",privacy:"Los archivos viajan cifrados. Los logs cargados se eliminan del servidor apenas termina el análisis; los informes se eliminan después de {d} días.",
up:"Cargando",queued:"En cola",running:"Analizando",done:"Listo",error:"Falló",uploading:"Cargando",reports:"Informes",date:"Fecha",state:"Estado",result:"Resultado",
toobig:"Estos archivos superan el límite de {g} GB por auditoría. Comprímalos (.gz o .zip) o envíe menos días.",none:"Aún no hay informes.",html:"Abrir informe",xlsx:"Excel",json:"JSON",md:"Resumen",del:"Eliminar",confirm:"¿Eliminar este informe de forma permanente?",
res:"{p} personas / equipos · {s} servicios de IA · {f} hallazgos · exposición {e}",bad:"Usuario o contraseña incorrectos.",locked:"Demasiados intentos. Intente de nuevo en 15 minutos."}};
const $=id=>document.getElementById(id);let files=[],me=null,timer=null,L=TXT.en;
const H={"Content-Type":"application/json","X-Requested-With":"shadowai"};
function tr(){L=TXT[$("lang").value];document.querySelectorAll("[data-i]").forEach(e=>e.textContent=L[e.dataset.i]);
if(me)$("agcmd").textContent=`python3 shadowai-agent.pyz ${location.origin} /path/to/logs --user ${me.user} --lang ${$("lang").value}`;if(me)$("privacy").textContent=L.privacy.replace("{d}",me.retention_days);if(me)jobs()}
$("lang").value=(navigator.language||"en").startsWith("es")?"es":"en";$("lang").onchange=tr;
async function api(path,body){const r=await fetch(path,{method:body===undefined?"GET":"POST",headers:H,body:body===undefined?undefined:JSON.stringify(body)});
let j={};try{j=await r.json()}catch(e){}if(r.status===401&&path!=="/api/login"){show(null);throw new Error("")}if(!r.ok)throw new Error(j.error||"error");return j}
function show(m){me=m;$("login").hidden=!!m;$("app").hidden=!m;$("out").hidden=!m;$("who").textContent=m?m.name:"";clearInterval(timer);if(!m)return;
$("lang").value=m.lang==="es"?"es":"en";$("org").value=m.admin?"":m.name;$("clientbox").hidden=!m.admin;$("agentcard").hidden=m.admin;
document.querySelectorAll(".adm").forEach(e=>e.hidden=!m.admin);const c=$("client");c.textContent="";
(m.clients||[]).forEach(x=>{const o=document.createElement("option");o.value=x.cid;o.textContent=x.name;c.appendChild(o)});
c.onchange=()=>{$("org").value=c.selectedOptions[0]?c.selectedOptions[0].textContent:""};if(m.admin)c.onchange();
try{$("tz").value=Intl.DateTimeFormat().resolvedOptions().timeZone||""}catch(e){}tr();timer=setInterval(jobs,4000)}
$("lf").onsubmit=async e=>{e.preventDefault();$("lerr").textContent="";try{show(await api("/api/login",{user:$("lu").value.trim(),password:$("lp").value}));$("lp").value=""}
catch(x){$("lerr").textContent=x.message==="locked"?L.locked:L.bad}};
$("out").onclick=async()=>{try{await api("/api/logout",{})}catch(e){}show(null)};
function size(n){return n>1e9?(n/1e9).toFixed(1)+" GB":n>1e6?(n/1e6).toFixed(1)+" MB":Math.ceil(n/1e3)+" KB"}
function draw(){const ul=$("files");ul.textContent="";files.forEach((f,i)=>{const li=document.createElement("li");const a=document.createElement("div");a.textContent=f.name;
const b=document.createElement("span");b.textContent=size(f.size);const x=document.createElement("a");x.className="x";x.textContent="✕";x.onclick=()=>{files.splice(i,1);draw()};
b.appendChild(x);li.append(a,b);ul.appendChild(li)});$("go").disabled=!files.length}
const d=$("drop");d.onclick=()=>$("pick").click();$("pick").onchange=e=>{for(const f of e.target.files)files.push(f);draw()};
d.ondragover=e=>{e.preventDefault();d.classList.add("over")};d.ondragleave=()=>d.classList.remove("over");
d.ondrop=e=>{e.preventDefault();d.classList.remove("over");for(const f of e.dataTransfer.files)files.push(f);draw()};
async function put(url,f){const r=await fetch(url,{method:"POST",headers:{"X-Requested-With":"shadowai"},body:f});
if(!r.ok){let j={};try{j=await r.json()}catch(e){}throw new Error(j.error||"upload failed")}}
$("go").onclick=async()=>{const st=$("status");$("go").disabled=true;st.className="";
try{if(files.reduce((a,f)=>a+f.size,0)>me.max_bytes)throw new Error(L.toobig.replace("{g}",Math.round(me.max_bytes/1e9)));const j=await api("/api/job",{client:me.admin?$("client").value:""});const q=`cid=${j.cid}&job=${j.job}`;let n=0;
for(const f of files){st.textContent=`${L.up} ${++n}/${files.length}: ${f.name}`;await put(`/api/upload?${q}&name=${encodeURIComponent(f.name)}`,f)}
const as=$("assets").files[0];if(as)await put(`/api/upload?${q}&kind=assets&name=assets.csv`,as);
await api("/api/analyze",{cid:j.cid,job:j.job,org:$("org").value,lang:$("lang").value,tz:$("tz").value,sanctioned:$("sanctioned").value,anonymize:$("anon").checked});
st.textContent="";files=[];draw();$("assets").value="";jobs()}catch(e){st.textContent=e.message;st.className="err";$("go").disabled=!files.length}};
function cell(tr,text){const td=document.createElement("td");if(text!==undefined)td.textContent=text;tr.appendChild(td);return td}
async function jobs(){let list;try{list=(await api("/api/jobs")).jobs}catch(e){return}const tb=$("jobs");tb.textContent="";$("none").hidden=list.length>0;
for(const j of list){const r=document.createElement("tr");cell(r,new Date(j.created*1000).toLocaleString());const c=cell(r,j.client);c.hidden=!me.admin;cell(r,j.org||"");
const s=cell(r);const p=document.createElement("span");p.className="pill "+j.status;p.textContent=L[j.status]||j.status;s.appendChild(p);
if(j.agent){const g=document.createElement("span");g.className="pill";g.style.marginLeft="6px";g.textContent=L.tok;s.appendChild(g)}
const res=cell(r);if(j.status==="done")res.textContent=L.res.replace("{p}",j.ai_identities).replace("{s}",j.services).replace("{f}",j.findings).replace("{e}",L.lv[j.exposure]||"-");
if(j.status==="error")res.textContent=j.error||"";const a=cell(r);a.style.whiteSpace="nowrap";
if(j.status==="done")for(const k of ["html","xlsx","json","md"]){const l=document.createElement("a");l.href=`/r/${j.cid}/${j.id}/${j.files[k]}`;l.target="_blank";l.rel="noopener";l.textContent=L[k];a.appendChild(l)}
if(j.status==="done"||j.status==="error"){const x=document.createElement("a");x.className="del";x.textContent=L.del;
x.onclick=async()=>{if(confirm(L.confirm)){await api("/api/delete",{cid:j.cid,job:j.id});jobs()}};a.appendChild(x)}tb.appendChild(r)}}
tr();api("/api/me").then(show).catch(()=>show(null));
</script></body></html>"""


_AGENT = None


def agent_archive():
    """The package as one runnable file: python3 shadowai-agent.pyz PORTAL LOGS..."""
    global _AGENT
    if _AGENT is None:
        import io
        import zipfile
        buf = io.BytesIO()
        buf.write(b"#!/usr/bin/env python3\n")
        pkg = os.path.dirname(os.path.abspath(__file__))
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for name in sorted(os.listdir(pkg)):
                if name.endswith(".py") and name not in ("portal.py", "server.py", "demo.py"):
                    zf.write(os.path.join(pkg, name), "shadowai/" + name)
            zf.writestr("__main__.py", "import sys\nfrom shadowai.agent import main\nsys.exit(main())\n")
        _AGENT = buf.getvalue()
    return _AGENT


def make_handler(portal: Portal):
    store = portal.store

    class Handler(BaseHTTPRequestHandler):
        server_version = "ShadowAI"
        sys_version = ""
        timeout = 300

        def log_message(self, fmt, *args):
            pass

        # ---- plumbing
        def _ip(self):
            if portal.behind_proxy:
                fwd = self.headers.get("X-Forwarded-For", "")
                if fwd:
                    return fwd.split(",")[-1].strip()[:64]
            return self.client_address[0]

        def _send(self, code, body, ctype="application/json", extra=None, csp="default-src 'none'"):
            if isinstance(body, (dict, list)):
                body = json.dumps(body).encode()
            elif isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", csp + "; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
            if portal.secure_cookie:
                self.send_header("Strict-Transport-Security", "max-age=31536000")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _fail(self, code, msg):
            self.close_connection = True           # the request body may not have been read
            self._send(code, {"error": msg})

        def _token(self):
            try:
                morsel = SimpleCookie(self.headers.get("Cookie", "")).get("sid")
            except Exception:
                morsel = None
            return morsel.value if morsel else ""

        def _auth(self):
            return portal.session(self._token())

        def _cookie(self, token, age):
            return f"sid={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}" + ("; Secure" if portal.secure_cookie else "")

        def _may(self, acct, cid):
            return bool(acct) and (acct["admin"] or acct["cid"] == cid)

        def _view(self, meta):
            _, owner = store.by_cid(meta["cid"])
            keep = ("id", "cid", "created", "status", "org", "error", "agent", "lines", "ai_identities", "services", "findings", "exposure", "bytes")
            return dict({k: meta[k] for k in keep if k in meta}, client=owner["name"] if owner else "", files=OUT_NAMES)

        # ---- GET
        def do_GET(self):
            path = urlsplit(self.path).path
            if path in ("/", "/index.html"):
                nonce = secrets.token_urlsafe(16)
                return self._send(200, PAGE.replace("__NONCE__", nonce), "text/html; charset=utf-8",
                                  csp=f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; connect-src 'self'")
            if path == "/healthz":
                return self._send(200, {"ok": True})
            user, acct = self._auth()
            if not acct:
                return self._send(401, {"error": "sign in required"})
            if path == "/api/me":
                return self._send(200, self._me(user, acct))
            if path == "/agent/shadowai-agent.pyz":
                store.audit("agent_downloaded", user, self._ip())
                return self._send(200, agent_archive(), "application/octet-stream",
                                  {"Content-Disposition": 'attachment; filename="shadowai-agent.pyz"'})
            if path == "/api/jobs":
                cids = [a["cid"] for a in store.accounts().values()] if acct["admin"] else [acct["cid"]]
                metas = [m for cid in cids for m in store.jobs(cid)]
                metas.sort(key=lambda m: -m.get("created", 0))
                return self._send(200, {"jobs": [self._view(m) for m in metas[:300]]})
            m = re.match(r"^/r/([0-9a-f]+)/([0-9a-f]+)/([a-z_.]+)$", path)
            if m and self._may(acct, m.group(1)) and FILE_RE.match(m.group(3)):
                jd = store.job_dir(m.group(1), m.group(2))
                full = os.path.join(jd, "out", m.group(3)) if jd else None
                if full and os.path.isfile(full):
                    with open(full, "rb") as fh:
                        data = fh.read()
                    ext = os.path.splitext(full)[1]
                    store.audit("report_opened", user, self._ip(), cid=m.group(1), job=m.group(2), file=m.group(3))
                    if ext == ".html":      # the report has no scripts; forbid any
                        return self._send(200, data, TYPES[ext], csp="default-src 'none'; style-src 'unsafe-inline'; img-src data:")
                    return self._send(200, data, TYPES[ext], {"Content-Disposition": f'attachment; filename="{m.group(3)}"'})
            self._send(404, {"error": "not found"})

        # ---- POST
        def do_POST(self):
            url = urlsplit(self.path)
            qs = parse_qs(url.query)
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._fail(400, "bad request")
            # cross-site request forgery: custom header (forms cannot set it) plus same-origin check
            origin = self.headers.get("Origin")
            if self.headers.get("X-Requested-With") != "shadowai" or (origin and urlsplit(origin).netloc != self.headers.get("Host")):
                return self._fail(403, "forbidden")
            ip = self._ip()

            if url.path == "/api/login":
                body = self._json(length)
                user, password = str(body.get("user", ""))[:64].lower(), str(body.get("password", ""))[:200]
                keys = (f"ip:{ip}", f"user:{user}")
                if portal.limiter.blocked(*keys):
                    store.audit("login_blocked", user, ip)
                    return self._send(429, {"error": "locked"})
                acct = store.verify(user, password)
                if not acct:
                    portal.limiter.fail(*keys)
                    store.audit("login_failed", user, ip)
                    return self._send(403, {"error": "bad credentials"})
                portal.limiter.clear(*keys)
                store.audit("login", user, ip)
                token = portal.login(user)
                return self._send(200, self._me(user, acct), extra={"Set-Cookie": self._cookie(token, SESSION_HOURS * 3600)})

            user, acct = self._auth()
            if not acct:
                return self._fail(401, "sign in required")

            if url.path == "/api/logout":
                portal.logout(self._token())
                self._json(length)
                return self._send(200, {"ok": True}, extra={"Set-Cookie": self._cookie("", 0)})

            if url.path == "/api/job":
                body = self._json(length)
                cid = acct["cid"]
                if acct["admin"]:
                    cid = str(body.get("client") or "")
                    _, target = store.by_cid(cid)
                    if not target or target["admin"]:
                        return self._send(400, {"error": "choose a client"})
                job = store.new_job(cid, user)
                store.audit("job_created", user, ip, cid=cid, job=job)
                return self._send(200, {"cid": cid, "job": job})

            if url.path == "/api/upload":
                cid, job = (qs.get("cid") or [""])[0], (qs.get("job") or [""])[0]
                meta = store.meta(cid, job) if self._may(acct, cid) else None
                if not meta or meta["status"] != "uploading":
                    return self._fail(404, "unknown job")
                if length <= 0:
                    return self._fail(400, "empty upload")
                if meta["bytes"] + length > portal.max_bytes:
                    return self._fail(413, f"upload limit is {portal.max_bytes / 1e9:.0f} GB per audit")
                if shutil.disk_usage(store.root).free < length + (1 << 30):
                    return self._fail(507, "the server is out of disk space")
                jd = store.job_dir(cid, job)
                is_assets = (qs.get("kind") or [""])[0] == "assets"
                name = os.path.basename(unquote((qs.get("name") or ["upload.log"])[0]).replace("\\", "/")) or "upload.log"
                name = re.sub(r"[^\w.\- ()\[\]]", "_", name).lstrip(".")[:150] or "upload.log"
                target = os.path.join(jd, "assets.csv") if is_assets else os.path.join(jd, "logs", name)
                base, n = target, 1
                while not is_assets and os.path.exists(target):
                    root, ext = os.path.splitext(base)
                    target, n = f"{root}_{n}{ext}", n + 1
                remaining = length
                try:
                    with open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as fh:
                        while remaining > 0:
                            chunk = self.rfile.read(min(1 << 20, remaining))
                            if not chunk:
                                break
                            fh.write(chunk)
                            remaining -= len(chunk)
                except OSError:
                    remaining = remaining or 1
                if remaining:
                    try:
                        os.remove(target)
                    except OSError:
                        pass
                    return self._fail(400, "upload interrupted")
                with store.lock:
                    meta = store.meta(cid, job)
                    store.update(cid, job, bytes=meta["bytes"] + length, files=meta["files"] + [{"name": os.path.basename(target), "bytes": length}])
                store.audit("upload", user, ip, cid=cid, job=job, bytes=length)
                return self._send(200, {"ok": True, "bytes": length})

            if url.path in ("/api/analyze", "/api/delete"):
                body = self._json(length)
                cid, job = str(body.get("cid", "")), str(body.get("job", ""))
                meta = store.meta(cid, job) if self._may(acct, cid) else None
                if not meta:
                    return self._send(404, {"error": "unknown job"})
                if url.path == "/api/delete":
                    if meta["status"] in ("queued", "running"):
                        return self._send(409, {"error": "analysis in progress"})
                    store.delete_job(cid, job)
                    store.audit("job_deleted", user, ip, cid=cid, job=job)
                    return self._send(200, {"ok": True})
                if meta["status"] != "uploading" or not meta["files"]:
                    return self._send(409, {"error": "nothing to analyse"})
                _, owner = store.by_cid(cid)
                opts = {"org": (str(body.get("org") or "").strip() or owner["name"])[:120], "lang": "es" if body.get("lang") == "es" else "en",
                        "tz": (str(body.get("tz") or "").strip()[:64] or None), "anonymize": bool(body.get("anonymize")),
                        "sanctioned": [s.strip()[:80] for s in str(body.get("sanctioned", "")).split(",") if s.strip()][:50],
                        "agent": bool(body.get("agent"))}
                if opts["agent"]:
                    opts["anonymize"] = False           # identities are already tokens; hashing again would break the client's key
                store.update(cid, job, status="queued", org=opts["org"], agent=opts["agent"])
                portal.queue.put((cid, job, opts))
                store.audit("analysis_queued", user, ip, cid=cid, job=job)
                return self._send(200, {"ok": True})
            self._fail(404, "not found")

        def _me(self, user, acct):
            out = {"user": user, "name": acct["name"], "admin": acct["admin"], "lang": acct.get("lang", "en"),
                   "retention_days": portal.retention_days, "max_bytes": portal.max_bytes, "version": __version__}
            if acct["admin"]:
                out["clients"] = sorted(({"cid": a["cid"], "name": a["name"]} for a in store.accounts().values() if not a["admin"]),
                                        key=lambda c: c["name"].lower())
            return out

        def _json(self, length):
            if length > 65536:
                self.close_connection = True
                return {}
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return {}
            return body if isinstance(body, dict) else {}

    return Handler


def make_server(data, host="127.0.0.1", port=8770, cert=None, key=None, **options):
    portal = Portal(data, **options)
    httpd = ThreadingHTTPServer((host, port), make_handler(portal))
    httpd.daemon_threads = True
    if cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    httpd.portal = portal
    return httpd


def serve(data, host="127.0.0.1", port=8770, cert=None, key=None, dev=False, **options):
    local = host in ("127.0.0.1", "localhost", "::1")
    if not local and not cert:
        raise SystemExit("Refusing to listen on a network interface without TLS.\n"
                         "Either keep --host 127.0.0.1 behind an HTTPS reverse proxy with --behind-proxy (see deploy/), or pass --cert and --key.")
    httpd = make_server(data, host, port, cert, key, secure_cookie=not dev, **options)
    accounts = httpd.portal.store.accounts()
    print(f"Shadow AI Audit portal {__version__} on {'https' if cert else 'http'}://{host}:{port}  (data: {httpd.portal.store.root})")
    print(f"  accounts: {len(accounts)} ({sum(a['admin'] for a in accounts.values())} admin). Reports kept {httpd.portal.retention_days} days; raw logs deleted after analysis.")
    if not accounts:
        print("  No accounts yet. Create one with: python3 -m shadowai account add \"Client name\" --data " + httpd.portal.store.root)
    if dev:
        print("  --dev: session cookie is sent without the Secure flag. Use only for local testing.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        httpd.server_close()
