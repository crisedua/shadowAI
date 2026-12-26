"""Web portal for serverless hosting (Vercel + Postgres). Each client signs in, the local agent sends
pseudonymised records in small parts, the analysis runs inside the request, and reports stay private to that client.

Storage is a database (DATABASE_URL: postgres://… in production, sqlite:///file for local runs and tests).
The WSGI entry point is `app`.
"""
from __future__ import annotations

import gzip
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import tempfile
import threading
import time
import unicodedata
import zipfile
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, unquote, urlsplit

from . import __version__, homepage

ID_RE = re.compile(r"^[0-9a-f]{32}$")
OUT_NAMES = {"html": "shadow_ai_report.html", "xlsx": "shadow_ai_data.xlsx", "json": "shadow_ai_data.json", "md": "shadow_ai_summary.md"}
TYPES = {".html": "text/html; charset=utf-8", ".json": "application/json", ".md": "text/markdown; charset=utf-8",
         ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}
SESSION_HOURS = 12
MAX_FAILS, LOCK_MIN = 5, 15
REQUEST_DAYS = 365                           # contact requests are kept this long
REQUESTS_PER_HOUR = 5                        # per address
REQUESTS_PER_DAY = 200                       # in total
PART_BYTES = 3_000_000                       # serverless hosts cap a request body at about 4.5 MB
RUN_TIMEOUT = 20 * 60
ANALYSIS_LOCK = threading.Lock()             # timezone / date-order settings are process-wide

SCHEMA = """
CREATE TABLE IF NOT EXISTS sa_accounts (usr TEXT PRIMARY KEY, name TEXT NOT NULL, cid TEXT NOT NULL UNIQUE, admin INTEGER NOT NULL,
  lang TEXT NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL, created BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS sa_sessions (token TEXT PRIMARY KEY, usr TEXT NOT NULL, exp BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS sa_fails (k TEXT PRIMARY KEY, n INTEGER NOT NULL, first BIGINT NOT NULL, until BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS sa_jobs (id TEXT PRIMARY KEY, cid TEXT NOT NULL, created BIGINT NOT NULL, status TEXT NOT NULL, org TEXT,
  by_usr TEXT, bytes BIGINT NOT NULL, agent INTEGER NOT NULL, summary TEXT, error TEXT, started BIGINT, finished BIGINT);
CREATE TABLE IF NOT EXISTS sa_parts (job TEXT NOT NULL, seq INTEGER NOT NULL, name TEXT NOT NULL, data {BLOB} NOT NULL, PRIMARY KEY (job, seq));
CREATE TABLE IF NOT EXISTS sa_files (job TEXT NOT NULL, name TEXT NOT NULL, data {BLOB} NOT NULL, PRIMARY KEY (job, name));
CREATE TABLE IF NOT EXISTS sa_audit (t BIGINT NOT NULL, event TEXT NOT NULL, usr TEXT, ip TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS sa_requests (id TEXT PRIMARY KEY, t BIGINT NOT NULL, ip TEXT, data TEXT NOT NULL)
"""


# ---------------------------------------------------------------------------------------------
# storage
# ---------------------------------------------------------------------------------------------
class DB:
    """One connection per request. SQL is written with ? placeholders and works on SQLite and Postgres."""
    _ready = set()

    def __init__(self, url):
        self.url = url
        self.pg = not url.startswith("sqlite:")
        if self.pg:
            import pg8000.dbapi
            u = urlsplit(url)
            self.conn = pg8000.dbapi.connect(user=unquote(u.username or ""), password=unquote(u.password or ""), host=u.hostname,
                                             port=u.port or 5432, database=u.path.lstrip("/") or "postgres",
                                             ssl_context=(None if u.hostname in ("localhost", "127.0.0.1") else True), timeout=30)
        else:
            import sqlite3
            self.conn = sqlite3.connect(url.split("sqlite:///", 1)[1], timeout=30)
        if url not in DB._ready:
            for stmt in SCHEMA.replace("{BLOB}", "BYTEA" if self.pg else "BLOB").split(";"):
                if stmt.strip():
                    self.run(stmt)
            self.conn.commit()
            DB._ready.add(url)

    def run(self, sql, params=()):
        cur = self.conn.cursor()
        cur.execute(sql.replace("?", "%s") if self.pg else sql, tuple(params))
        return cur

    def all(self, sql, params=()):
        return [tuple(r) for r in self.run(sql, params).fetchall()]

    def one(self, sql, params=()):
        rows = self.all(sql, params)
        return rows[0] if rows else None

    def close(self, ok=True):
        try:
            self.conn.commit() if ok else self.conn.rollback()
        finally:
            self.conn.close()


def _hash(password, salt):
    try:
        return "s1$" + hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1, dklen=32).hex()
    except (AttributeError, ValueError):            # Python built without scrypt
        return "p1$" + hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 600_000).hex()


def _verify(password, salt, stored):
    if stored.startswith("p1$"):
        calc = "p1$" + hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 600_000).hex()
    else:
        calc = _hash(password, salt)
    return hmac.compare_digest(calc, stored)


ACCT_COLS = "usr, name, cid, admin, lang, salt, hash"


def _acct(row):
    return dict(zip(("user", "name", "cid", "admin", "lang", "salt", "hash"), row)) if row else None


def add_account(db, name, admin=False, lang="en", user=None, password=None):
    """Create an account; returns (user, password). The password is generated unless given."""
    name = " ".join(str(name).split())[:80]
    if not name:
        raise ValueError("a name is required")
    taken = {r[0] for r in db.all("SELECT usr FROM sa_accounts")}
    if not user:
        plain = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()
        base = re.sub(r"[^a-z0-9]+", "-", plain).strip("-")[:24] or "client"
        user, n = base, 2
        while user in taken:
            user, n = f"{base}-{n}", n + 1
    elif not re.match(r"^[a-z0-9][a-z0-9._-]{1,31}$", user):
        raise ValueError("user names use a-z, 0-9, dot, dash or underscore (2 to 32 characters)")
    elif user in taken:
        raise ValueError(f"user {user!r} already exists")
    password = password or secrets.token_urlsafe(15)
    salt = secrets.token_hex(16)
    db.run("INSERT INTO sa_accounts (usr, name, cid, admin, lang, salt, hash, created) VALUES (?,?,?,?,?,?,?,?)",
           (user, name, secrets.token_hex(8), int(bool(admin)), "es" if lang == "es" else "en", salt, _hash(password, salt), int(time.time())))
    return user, password


def set_password(db, user, password=None):
    password = password or secrets.token_urlsafe(15)
    salt = secrets.token_hex(16)
    if db.run("UPDATE sa_accounts SET salt=?, hash=? WHERE usr=?", (salt, _hash(password, salt), user)).rowcount != 1:
        raise ValueError(f"no such user: {user}")
    db.run("DELETE FROM sa_sessions WHERE usr=?", (user,))
    return password


def delete_job(db, job):
    for table, col in (("sa_parts", "job"), ("sa_files", "job"), ("sa_jobs", "id")):
        db.run(f"DELETE FROM {table} WHERE {col}=?", (job,))


def audit(db, event, user="-", ip="-", **detail):
    db.run("INSERT INTO sa_audit (t, event, usr, ip, detail) VALUES (?,?,?,?,?)", (int(time.time()), event, user, ip, json.dumps(detail) if detail else ""))


_last_purge = [0.0]


def purge(db, retention_days, now=None):
    now = int(now or time.time())
    old = db.all("SELECT id FROM sa_jobs WHERE (status IN ('done','error') AND created < ?) OR (status = 'uploading' AND created < ?)",
                 (now - retention_days * 86400, now - 86400))
    for (job,) in old:
        delete_job(db, job)
    for (job,) in db.all("SELECT id FROM sa_jobs WHERE status = 'running' AND started < ?", (now - RUN_TIMEOUT,)):
        db.run("DELETE FROM sa_parts WHERE job=?", (job,))
        db.run("UPDATE sa_jobs SET status='error', error=?, finished=? WHERE id=?", ("the analysis ran out of time; send fewer days of logs", now, job))
    db.run("DELETE FROM sa_sessions WHERE exp < ?", (now,))
    db.run("DELETE FROM sa_fails WHERE until < ? AND first < ?", (now, now - LOCK_MIN * 60))
    db.run("DELETE FROM sa_audit WHERE t < ?", (now - 400 * 86400,))
    db.run("DELETE FROM sa_requests WHERE t < ?", (now - REQUEST_DAYS * 86400,))
    return len(old)


_AGENT = None


def agent_archive():
    """The package as one runnable file: python3 shadowai-agent.pyz PORTAL LOGS..."""
    global _AGENT
    if _AGENT is None:
        buf = io.BytesIO()
        buf.write(b"#!/usr/bin/env python3\n")
        pkg = os.path.dirname(os.path.abspath(__file__))
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for name in sorted(os.listdir(pkg)):
                if name.endswith(".py") and name not in ("webapp.py", "homepage.py", "server.py", "demo.py"):
                    zf.write(os.path.join(pkg, name), "shadowai/" + name)
            zf.writestr("__main__.py", "import sys\nfrom shadowai.agent import main\nsys.exit(main())\n")
        _AGENT = buf.getvalue()
    return _AGENT


def analyse(db, job, opts):
    """Rebuild the uploaded files in a temp folder, run the audit, store the gzipped outputs. Uploaded parts are always removed."""
    from .exports import write_outputs
    from .pipeline import run_audit
    work = tempfile.mkdtemp(prefix="shadowai_")
    try:
        logs = os.path.join(work, "logs")
        os.makedirs(logs)
        assets = None
        for seq, name in db.all("SELECT seq, name FROM sa_parts WHERE job=? ORDER BY seq", (job,)):
            (data,) = db.one("SELECT data FROM sa_parts WHERE job=? AND seq=?", (job, seq))
            target = os.path.join(work, "assets.csv") if name == ":assets" else os.path.join(logs, name)
            if name == ":assets":
                assets = target
            with open(target, "ab") as fh:
                fh.write(bytes(data))
        db.run("DELETE FROM sa_parts WHERE job=?", (job,))
        db.conn.commit()                                    # raw uploads are gone before the analysis starts
        with ANALYSIS_LOCK:
            res = run_audit([logs], org=opts["org"], lang=opts["lang"], sanctioned=opts["sanctioned"], anonymize=opts["anonymize"],
                            tz=opts["tz"], assets_path=assets, pseudonymized=opts["agent"])
            for f in res["quality"]["files"]:
                f["name"] = os.path.basename(f["name"])
            out = write_outputs(res, os.path.join(work, "out"))
        for path in out.values():
            with open(path, "rb") as fh:
                db.run("INSERT INTO sa_files (job, name, data) VALUES (?,?,?)", (job, os.path.basename(path), gzip.compress(fh.read(), 6)))
        summary = {"lines": res["quality"]["lines"], "ai_identities": res["kpis"]["ai_identities"], "services": res["kpis"]["services"],
                   "findings": len(res["findings"]), "exposure": res["exposure"]["level"] if res["services"] else ""}
        db.run("UPDATE sa_jobs SET status='done', summary=?, finished=? WHERE id=?", (json.dumps(summary), int(time.time()), job))
        return summary
    except Exception as exc:
        db.conn.rollback()
        db.run("DELETE FROM sa_parts WHERE job=?", (job,))
        db.run("UPDATE sa_jobs SET status='error', error=?, finished=? WHERE id=?", (f"{exc.__class__.__name__}: {exc}"[:300], int(time.time()), job))
        return None
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------------------------
class Reply(Exception):
    def __init__(self, code, body, ctype="application/json", headers=None, csp="default-src 'none'"):
        self.code, self.body, self.ctype, self.headers, self.csp = code, body, ctype, headers or {}, csp


STATUS = {200: "OK", 303: "See Other", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 409: "Conflict",
          413: "Payload Too Large", 429: "Too Many Requests", 500: "Internal Server Error", 503: "Service Unavailable"}


def public_page(html, code=200, cache="public, max-age=300"):
    # same-origin referrer: with no-referrer browsers send "Origin: null" on the request form
    return Reply(code, html, "text/html; charset=utf-8", {"Cache-Control": cache, "Referrer-Policy": "same-origin"}, csp=homepage.CSP)


def make_app(database_url=None, retention_days=None, max_upload_mb=None, secure_cookie=True):
    retention = int(retention_days or os.environ.get("SHADOWAI_RETENTION_DAYS") or 30)
    max_bytes = int(float(max_upload_mb or os.environ.get("SHADOWAI_MAX_UPLOAD_MB") or 100) * 1e6)

    def app(environ, start_response):
        url = database_url or os.environ.get("DATABASE_URL") or os.environ.get("POSTGRES_URL")
        db = None
        try:
            path = environ.get("PATH_INFO") or "/"
            method = environ.get("REQUEST_METHOD", "GET")
            if path == "/healthz":
                raise Reply(200, {"ok": True, "version": __version__})
            if method == "GET" and path in ("/", "/index.html"):
                raise public_page(homepage.render())
            if method == "GET" and path == "/demostracion":
                raise public_page(homepage.render_demo())
            if method == "GET" and path == "/evaluacion":
                raise public_page(homepage.render_eval())
            if method == "GET" and path == "/ficha-ti":
                origin = ("https://" if secure_cookie else "http://") + re.sub(r"[^\w.:-]", "", environ.get("HTTP_HOST", "your-portal"))
                raise public_page(homepage.render_it(origin))
            if method == "GET" and path == "/privacidad":
                raise public_page(homepage.render_privacy(retention))
            if method == "GET" and path == "/solicitar":
                asked = parse_qs(environ.get("QUERY_STRING", ""))           # the self-evaluation passes the country on
                raise public_page(homepage.render_request({"pais": asked.get("pais", [""])[0]}, sent=asked.get("ok") == ["1"]))
            if method == "GET" and path in homepage.SAMPLES:
                data, ctype, name = homepage.sample(path)
                raise Reply(200, data, ctype, {"Cache-Control": "public, max-age=3600", "Content-Disposition": f'attachment; filename="{name}"'})
            if method == "GET" and path.startswith("/static/") and path[8:] in homepage.STATIC:
                raise Reply(200, homepage.static(path[8:]), homepage.STATIC[path[8:]], {"Cache-Control": "public, max-age=31536000, immutable"})
            if method == "GET" and path == "/app":
                nonce = secrets.token_urlsafe(16)
                raise Reply(200, PAGE.replace("__NONCE__", nonce), "text/html; charset=utf-8",
                            csp=f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; connect-src 'self'")
            if path.startswith("/favicon"):
                raise Reply(404, {"error": "not found"})
            if not url:
                raise Reply(503, {"error": "the database is not configured"})
            db = DB(url)
            handle(db, environ, method, path)
            raise Reply(404, {"error": "not found"})
        except Reply as r:
            if db:
                db.close(True)
            reply = r
        except Exception as exc:
            if db:
                db.close(False)
            print(f"shadowai error: {exc.__class__.__name__}: {exc}", flush=True)
            reply = Reply(500, {"error": "server error"})
        body = reply.body
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        public = "Cache-Control" in reply.headers and "no-store" not in reply.headers["Cache-Control"]      # public pages and files
        headers = [("Content-Type", reply.ctype), ("Content-Length", str(len(body))),
                   ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                   ("X-Robots-Tag", "all" if public else "noindex, nofollow"),
                   ("Content-Security-Policy", reply.csp + "; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")]
        if secure_cookie:
            headers.append(("Strict-Transport-Security", "max-age=31536000"))
        if "Cache-Control" not in reply.headers:
            headers.append(("Cache-Control", "no-store"))
        if "Referrer-Policy" not in reply.headers:
            headers.append(("Referrer-Policy", "no-referrer"))
        headers += list(reply.headers.items())
        start_response(f"{reply.code} {STATUS.get(reply.code, 'OK')}", headers)
        return [body]

    def cookie(token, age):
        return f"sid={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}" + ("; Secure" if secure_cookie else "")

    def me_view(acct, db):
        out = {"user": acct["user"], "name": acct["name"], "admin": bool(acct["admin"]), "lang": acct["lang"], "retention_days": retention,
               "max_bytes": max_bytes, "part_bytes": PART_BYTES, "version": __version__}
        if acct["admin"]:
            out["clients"] = [{"user": u, "cid": c, "name": n, "lang": l, "audits": a} for u, c, n, l, a in db.all(
                "SELECT a.usr, a.cid, a.name, a.lang, (SELECT COUNT(*) FROM sa_jobs j WHERE j.cid = a.cid) FROM sa_accounts a "
                "WHERE a.admin = 0 ORDER BY LOWER(a.name)")]
        return out

    def contact_request(db, environ, length, ip, now):
        """Public form: plain HTML post, stored for the administrator. Nothing is e-mailed."""
        origin = environ.get("HTTP_ORIGIN")
        if (origin and urlsplit(origin).netloc != environ.get("HTTP_HOST")) or environ.get("HTTP_SEC_FETCH_SITE", "same-origin") not in ("same-origin", "none"):
            raise Reply(403, {"error": "forbidden"})
        if length > 20000:
            raise Reply(413, {"error": "too large"})
        form = {k: v[0] for k, v in parse_qs(environ["wsgi.input"].read(length).decode("utf-8", "replace"), max_num_fields=30).items()}
        clean = lambda k, n: re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", form.get(k, "")).strip()[:n]
        data = {k: clean(k, n) for k, _, _, n, _ in homepage.FIELDS}
        data.update(tamano=form.get("tamano", "") if form.get("tamano") in homepage.SIZES else "",
                    pais=form.get("pais", "") if form.get("pais") in homepage.PLACES else "", mensaje=clean("mensaje", 1500))
        done = Reply(303, "", "text/plain", {"Location": "/solicitar?ok=1"})
        fail = lambda code, text: public_page(homepage.render_request(data, text), code, "no-store")
        if form.get("sitio"):                                   # hidden field: only robots fill it
            raise done
        if not all(data[k] for k, _, _, _, req in homepage.FIELDS if req):
            raise fail(400, "Complete su nombre, empresa y correo.")
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$", data["correo"]):
            raise fail(400, "Revise el correo: parece incompleto.")
        if form.get("acepto") != "1":
            raise fail(400, "Falta aceptar el uso de sus datos para responder la solicitud.")
        db.run("DELETE FROM sa_requests WHERE t < ?", (now - REQUEST_DAYS * 86400,))
        if (db.one("SELECT COUNT(*) FROM sa_requests WHERE ip = ? AND t > ?", (ip, now - 3600))[0] >= REQUESTS_PER_HOUR
                or db.one("SELECT COUNT(*) FROM sa_requests WHERE t > ?", (now - 86400,))[0] >= REQUESTS_PER_DAY):
            raise fail(429, "Recibimos demasiadas solicitudes. Intente de nuevo más tarde.")
        db.run("INSERT INTO sa_requests (id, t, ip, data) VALUES (?,?,?,?)", (secrets.token_hex(16), now, ip, json.dumps(data)))
        raise done

    def handle(db, environ, method, path):
        qs = parse_qs(environ.get("QUERY_STRING", ""))
        ip = (environ.get("HTTP_X_REAL_IP") or environ.get("HTTP_X_FORWARDED_FOR", "").split(",")[0].strip() or environ.get("REMOTE_ADDR") or "-")[:64]
        now = int(time.time())
        try:
            length = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            raise Reply(400, {"error": "bad request"})

        def body_json():
            if length > 65536:
                raise Reply(413, {"error": "too large"})
            try:
                data = json.loads(environ["wsgi.input"].read(length) or b"{}")
            except ValueError:
                data = None
            if not isinstance(data, dict):
                raise Reply(400, {"error": "bad request"})
            return data

        token = ""
        try:
            morsel = SimpleCookie(environ.get("HTTP_COOKIE", "")).get("sid")
            token = morsel.value if morsel else ""
        except Exception:
            pass
        token_key = hashlib.sha256(token.encode()).hexdigest() if token else ""

        def session():
            if not token:
                return None
            return _acct(db.one(f"SELECT {', '.join('a.' + c.strip() for c in ACCT_COLS.split(','))} FROM sa_sessions s JOIN sa_accounts a "
                                "ON a.usr = s.usr WHERE s.token = ? AND s.exp > ?", (token_key, now)))

        if method == "POST" and path == "/solicitar":
            contact_request(db, environ, length, ip, now)

        if method == "POST":
            # cross-site request forgery: custom header (forms cannot set it) plus same-origin check
            origin = environ.get("HTTP_ORIGIN")
            if environ.get("HTTP_X_REQUESTED_WITH") != "shadowai" or (origin and urlsplit(origin).netloc != environ.get("HTTP_HOST")):
                raise Reply(403, {"error": "forbidden"})

        if method == "POST" and path == "/api/login":
            data = body_json()
            user, password = str(data.get("user", ""))[:64].strip().lower(), str(data.get("password", ""))[:200]
            keys = (f"ip:{ip}", f"user:{user}")
            if db.one("SELECT 1 FROM sa_fails WHERE k IN (?, ?) AND until > ?", (*keys, now)):
                audit(db, "login_blocked", user, ip)
                raise Reply(429, {"error": "locked"})
            acct = _acct(db.one(f"SELECT {ACCT_COLS} FROM sa_accounts WHERE usr = ?", (user,)))
            ref = acct or {"salt": "00" * 16, "hash": "s1$x"}                 # same work for unknown users
            if not (_verify(password, ref["salt"], ref["hash"]) and acct):
                for k in keys:
                    row = db.one("SELECT n, first FROM sa_fails WHERE k = ?", (k,))
                    n, first = (row[0] + 1, row[1]) if row and now - row[1] <= LOCK_MIN * 60 else (1, now)
                    until = now + LOCK_MIN * 60 if n >= MAX_FAILS else 0
                    if row:
                        db.run("UPDATE sa_fails SET n=?, first=?, until=? WHERE k=?", (n, first, until, k))
                    else:
                        db.run("INSERT INTO sa_fails (k, n, first, until) VALUES (?,?,?,?)", (k, n, first, until))
                audit(db, "login_failed", user, ip)
                raise Reply(403, {"error": "bad credentials"})
            db.run("DELETE FROM sa_fails WHERE k IN (?, ?)", keys)
            new = secrets.token_urlsafe(32)
            db.run("INSERT INTO sa_sessions (token, usr, exp) VALUES (?,?,?)", (hashlib.sha256(new.encode()).hexdigest(), user, now + SESSION_HOURS * 3600))
            audit(db, "login", user, ip)
            raise Reply(200, me_view(acct, db), headers={"Set-Cookie": cookie(new, SESSION_HOURS * 3600)})

        acct = session()
        if not acct:
            raise Reply(401, {"error": "sign in required"})
        user, admin = acct["user"], bool(acct["admin"])

        def job_row(job):
            if not ID_RE.match(job or ""):
                return None
            row = db.one("SELECT id, cid, status, bytes, org FROM sa_jobs WHERE id = ?", (job,))
            return row if row and (admin or row[1] == acct["cid"]) else None

        if method == "GET":
            if path == "/api/me":
                raise Reply(200, me_view(acct, db))
            if path == "/api/jobs":
                if now - _last_purge[0] > 600:
                    _last_purge[0] = now
                    purge(db, retention, now)
                where, args = ("", ()) if admin else ("WHERE j.cid = ?", (acct["cid"],))
                rows = db.all("SELECT j.id, j.created, j.status, j.org, j.agent, j.summary, j.error, a.name FROM sa_jobs j "
                              f"LEFT JOIN sa_accounts a ON a.cid = j.cid {where} ORDER BY j.created DESC LIMIT 300", args)
                jobs = []
                for jid, created, status, org, agent, summary, error, client in rows:
                    item = {"id": jid, "created": created, "status": status, "org": org or "", "agent": bool(agent), "client": client or "",
                            "error": error or "", "files": OUT_NAMES}
                    item.update(json.loads(summary) if summary else {})
                    jobs.append(item)
                raise Reply(200, {"jobs": jobs})
            if path == "/api/requests":
                if not admin:
                    raise Reply(403, {"error": "forbidden"})
                raise Reply(200, {"requests": [{"id": i, "created": t, **json.loads(d)} for i, t, d in db.all(
                    "SELECT id, t, data FROM sa_requests ORDER BY t DESC LIMIT 300")]})
            if path == "/agent/shadowai-agent.pyz":
                audit(db, "agent_downloaded", user, ip)
                raise Reply(200, agent_archive(), "application/octet-stream", {"Content-Disposition": 'attachment; filename="shadowai-agent.pyz"'})
            m = re.match(r"^/r/([0-9a-f]{32})/(shadow_ai_[a-z_]+\.(?:html|xlsx|json|md))$", path)
            if m and job_row(m.group(1)):
                row = db.one("SELECT data FROM sa_files WHERE job = ? AND name = ?", (m.group(1), m.group(2)))
                if row:
                    audit(db, "report_opened", user, ip, job=m.group(1), file=m.group(2))
                    ext = os.path.splitext(m.group(2))[1]
                    headers = {"Content-Encoding": "gzip"}
                    if ext != ".html":
                        headers["Content-Disposition"] = f'attachment; filename="{m.group(2)}"'
                    # the report has no scripts; forbid any
                    raise Reply(200, bytes(row[0]), TYPES[ext], headers, csp="default-src 'none'; style-src 'unsafe-inline'; img-src data:")
            return

        if method != "POST":
            return
        if path == "/api/upload":
            row = job_row((qs.get("job") or [""])[0])
            if not row or row[2] != "uploading":
                raise Reply(404, {"error": "unknown job"})
            if length <= 0 or length > PART_BYTES + 1024:
                if 0 < length < 16_000_000:
                    environ["wsgi.input"].read(length)          # take the body so the client gets a clean answer
                raise Reply(413, {"error": "each part must be 1 byte to 3 MB"})
            if row[3] + length > max_bytes:
                raise Reply(413, {"error": f"upload limit is {max_bytes / 1e6:.0f} MB per audit"})
            try:
                seq = int((qs.get("seq") or ["0"])[0])
            except ValueError:
                raise Reply(400, {"error": "bad request"})
            if (qs.get("kind") or [""])[0] == "assets":
                name = ":assets"
            else:
                name = os.path.basename(unquote((qs.get("name") or ["upload.log"])[0]).replace("\\", "/")) or "upload.log"
                name = re.sub(r"[^\w.\- ()\[\]]", "_", name).lstrip(".")[:150] or "upload.log"
            data = environ["wsgi.input"].read(length)
            if len(data) != length or not 0 <= seq < 100000:
                raise Reply(400, {"error": "upload interrupted"})
            if db.one("SELECT 1 FROM sa_parts WHERE job = ? AND seq = ?", (row[0], seq)):
                raise Reply(200, {"ok": True, "duplicate": True})          # a retried part
            db.run("INSERT INTO sa_parts (job, seq, name, data) VALUES (?,?,?,?)", (row[0], seq, name, data))
            db.run("UPDATE sa_jobs SET bytes = bytes + ? WHERE id = ?", (length, row[0]))
            raise Reply(200, {"ok": True, "bytes": length})

        data = body_json()
        if path == "/api/requests/remove":
            if not admin:
                raise Reply(403, {"error": "forbidden"})
            db.run("DELETE FROM sa_requests WHERE id = ?", (str(data.get("id", ""))[:32],))
            audit(db, "request_removed", user, ip)
            raise Reply(200, {"ok": True})
        if path == "/api/logout":
            db.run("DELETE FROM sa_sessions WHERE token = ?", (token_key,))
            raise Reply(200, {"ok": True}, headers={"Set-Cookie": cookie("", 0)})
        if path == "/api/password":
            new = str(data.get("new", ""))
            if not _verify(str(data.get("old", ""))[:200], acct["salt"], acct["hash"]):
                raise Reply(403, {"error": "bad credentials"})
            if not 12 <= len(new) <= 200:
                raise Reply(400, {"error": "short"})
            set_password(db, user, new)
            audit(db, "password_changed", user, ip)
            raise Reply(200, {"ok": True}, headers={"Set-Cookie": cookie("", 0)})
        if path == "/api/job":
            cid = acct["cid"]
            if admin:
                cid = str(data.get("client") or "")
                if not db.one("SELECT 1 FROM sa_accounts WHERE cid = ? AND admin = 0", (cid,)):
                    raise Reply(400, {"error": "choose a client"})
            job = secrets.token_hex(16)
            db.run("INSERT INTO sa_jobs (id, cid, created, status, by_usr, bytes, agent) VALUES (?,?,?,?,?,0,0)", (job, cid, now, "uploading", user))
            audit(db, "job_created", user, ip, job=job)
            raise Reply(200, {"job": job, "part_bytes": PART_BYTES})
        if path in ("/api/analyze", "/api/delete"):
            row = job_row(str(data.get("job", "")))
            if not row:
                raise Reply(404, {"error": "unknown job"})
            if path == "/api/delete":
                if row[2] == "running":
                    raise Reply(409, {"error": "analysis in progress"})
                delete_job(db, row[0])
                audit(db, "job_deleted", user, ip, job=row[0])
                raise Reply(200, {"ok": True})
            if row[2] != "uploading" or not db.one("SELECT 1 FROM sa_parts WHERE job = ? AND name <> ?", (row[0], ":assets")):
                raise Reply(409, {"error": "nothing to analyse"})
            owner = db.one("SELECT name FROM sa_accounts WHERE cid = ?", (row[1],))
            agent = bool(data.get("agent"))
            opts = {"org": (str(data.get("org") or "").strip() or (owner[0] if owner else ""))[:120], "lang": "es" if data.get("lang") == "es" else "en",
                    "tz": (str(data.get("tz") or "").strip()[:64] or None), "agent": agent,
                    "anonymize": bool(data.get("anonymize")) and not agent,      # tokens must not be hashed again
                    "sanctioned": [s.strip()[:80] for s in str(data.get("sanctioned", "")).split(",") if s.strip()][:50]}
            db.run("UPDATE sa_jobs SET status='running', org=?, agent=?, started=? WHERE id=?", (opts["org"], int(agent), now, row[0]))
            audit(db, "analysis_started", user, ip, job=row[0])
            db.conn.commit()
            summary = analyse(db, row[0], opts)
            if summary is None:
                raise Reply(200, {"status": "error", "error": db.one("SELECT error FROM sa_jobs WHERE id = ?", (row[0],))[0]})
            raise Reply(200, dict(summary, status="done", files=OUT_NAMES))
        if admin and path == "/api/clients":
            try:
                new_user, password = add_account(db, data.get("name", ""), lang=data.get("lang", "en"))
            except ValueError as exc:
                raise Reply(400, {"error": str(exc)})
            audit(db, "client_added", user, ip, client=new_user)
            raise Reply(200, {"user": new_user, "password": password})
        if admin and path in ("/api/clients/reset", "/api/clients/remove"):
            target = _acct(db.one(f"SELECT {ACCT_COLS} FROM sa_accounts WHERE usr = ? AND admin = 0", (str(data.get("user", "")),)))
            if not target:
                raise Reply(404, {"error": "unknown client"})
            if path.endswith("reset"):
                audit(db, "client_password_reset", user, ip, client=target["user"])
                raise Reply(200, {"user": target["user"], "password": set_password(db, target["user"])})
            for (job,) in db.all("SELECT id FROM sa_jobs WHERE cid = ?", (target["cid"],)):
                delete_job(db, job)
            db.run("DELETE FROM sa_sessions WHERE usr = ?", (target["user"],))
            db.run("DELETE FROM sa_accounts WHERE usr = ?", (target["user"],))
            audit(db, "client_removed", user, ip, client=target["user"])
            raise Reply(200, {"ok": True})

    return app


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
<button id="pwb" hidden data-i="pw_t"></button> <button id="out" hidden data-i="out"></button></div></div></header><div class="wrap">
<div id="login" class="card" hidden><h2 data-i="signin"></h2><form id="lf"><label data-i="user"></label><input type="text" id="lu" autocomplete="username" required>
<label data-i="pass"></label><input type="password" id="lp" autocomplete="current-password" required>
<button data-i="signin"></button><p id="lerr" class="err"></p></form><p class="hint" data-i="private"></p><p class="hint"><a href="/solicitar" data-i="noacc" style="color:#1a5fb0;font-weight:600"></a> · <a href="/" data-i="home" style="color:#1a5fb0"></a></p></div>
<div id="app" hidden>
<div class="card" id="pwcard" hidden><h2 data-i="pw_t"></h2><form id="pf"><div class="grid"><div><label data-i="pw_old"></label><input type="password" id="po" autocomplete="current-password" required></div>
<div><label data-i="pw_new"></label><input type="password" id="pn" autocomplete="new-password" minlength="12" required></div></div>
<button data-i="pw_go"></button><span id="pmsg" style="margin-left:14px"></span></form></div>
<div class="card" id="reqcard" hidden><h2 data-i="rq_t"></h2><table><thead><tr><th data-i="date"></th><th data-i="orgcol"></th><th data-i="rq_c"></th><th data-i="rq_d"></th><th></th></tr></thead><tbody id="reqs"></tbody></table><p class="hint" id="noreq" data-i="rq_n"></p></div>
<div class="card" id="admincard" hidden><h2 data-i="cl_t"></h2><table><thead><tr><th data-i="client"></th><th data-i="user"></th><th data-i="cl_n"></th><th></th></tr></thead><tbody id="clients"></tbody></table>
<form id="cf" style="margin-top:16px"><div class="grid"><div class="wide"><label data-i="cl_name"></label><input type="text" id="cn" maxlength="80" required></div>
<div><label data-i="cl_lang"></label><select id="cl"><option value="es">Español</option><option value="en">English</option></select></div></div>
<button data-i="cl_add"></button></form><pre id="cred" hidden style="background:#fff8e1;border:1px solid #e6c65c;padding:12px;border-radius:6px;white-space:pre-wrap;margin:14px 0 0"></pre></div>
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
const TXT={en:{noacc:"No account? Request an audit",home:"Home page",rq_t:"Audit requests",rq_c:"Contact",rq_d:"Details",rq_n:"No requests yet.",rq_x:"Delete this request?",signin:"Sign in",user:"User",pass:"Password",out:"Sign out",private:"Private access. Each organisation sees only its own uploads and reports.",
ag_t:"Recommended: analyse with the local agent",ag_p:"The agent reads the logs on your own computer, replaces every user, IP address and device with a token, and sends only that. This portal never receives names or internal addresses. The agent then builds the report with real names on your computer.",
ag_dl:"Download the agent (needs Python 3.10 or newer)",ag_run:"Run it where the log files are:",ag_h:"Reports sent by the agent show tokens here, marked “tokens only”. The token table stays in identity_key.csv on your computer.",
new_h:"For small samples only: upload the original log files. They reach this server with names and addresses, and are deleted when the analysis starts.",tok:"tokens only",pw_t:"Change password",pw_old:"Current password",pw_new:"New password (12 characters or more)",pw_go:"Save",pw_ok:"Saved. Sign in again with the new password.",pw_bad:"The current password is wrong, or the new one is shorter than 12 characters.",
cl_t:"Clients",cl_n:"Audits",cl_name:"New client: organisation name",cl_lang:"Language",cl_add:"Create client account",cl_reset:"New password",cl_del:"Remove",
cl_confirm:"Remove this client and all its reports permanently?",cl_cred:"Account for {n}\nUser: {u}\nPassword: {p}\n\nThis password is shown only now. Send it through a different channel than the portal address.",
new:"Upload log files directly",drop:"Drop log files here or click to choose",formats:"Any format: syslog, key=value, CEF, LEEF, JSON, W3C, Squid, Zeek, Palo Alto, FortiGate, ASA, DNS, delimited exports, .gz / .zip / .tar / .xlsx",
client:"Client",orgcol:"Organisation",lv:{critical:"CRITICAL",high:"HIGH",moderate:"MODERATE",low:"LOW"},org:"Organisation name on the report",tz:"Timezone",sanc:"Approved AI tools (comma separated)",assets:"Directory CSV (optional)",
anon:"Pseudonymise users and IP addresses",go:"Upload and run audit",privacy:"Files travel encrypted. Uploaded data is deleted from the server when the analysis starts; reports are deleted after {d} days.",
up:"Uploading",queued:"Queued",running:"Analysing",done:"Done",error:"Failed",uploading:"Uploading",reports:"Reports",date:"Date",state:"Status",result:"Result",
toobig:"These files exceed the limit of {g} MB. Use the local agent for full log sets.",none:"No reports yet.",html:"Open report",xlsx:"Excel",json:"JSON",md:"Summary",del:"Delete",confirm:"Delete this report permanently?",
res:"{p} people / devices · {s} AI services · {f} findings · exposure {e}",bad:"Wrong user or password.",locked:"Too many attempts. Try again in 15 minutes."},
es:{noacc:"¿No tiene cuenta? Solicite una auditoría",home:"Página principal",rq_t:"Solicitudes de auditoría",rq_c:"Contacto",rq_d:"Detalle",rq_n:"Aún no hay solicitudes.",rq_x:"¿Eliminar esta solicitud?",signin:"Iniciar sesión",user:"Usuario",pass:"Contraseña",out:"Cerrar sesión",private:"Acceso privado. Cada organización ve solo sus propias cargas e informes.",
ag_t:"Recomendado: analizar con el agente local",ag_p:"El agente lee los logs en su propio computador, reemplaza cada usuario, dirección IP y equipo por un token, y envía solo eso. Este portal nunca recibe nombres ni direcciones internas. Luego el agente arma el informe con los nombres reales en su computador.",
ag_dl:"Descargar el agente (requiere Python 3.10 o superior)",ag_run:"Ejecútelo donde están los archivos de log:",ag_h:"Los informes enviados por el agente muestran tokens aquí, marcados “solo tokens”. La tabla de tokens queda en identity_key.csv en su computador.",
new_h:"Solo para muestras pequeñas: cargar los archivos de log originales. Llegan a este servidor con nombres y direcciones, y se eliminan al iniciar el análisis.",tok:"solo tokens",pw_t:"Cambiar contraseña",pw_old:"Contraseña actual",pw_new:"Nueva contraseña (12 caracteres o más)",pw_go:"Guardar",pw_ok:"Guardada. Inicie sesión de nuevo con la nueva contraseña.",pw_bad:"La contraseña actual es incorrecta, o la nueva tiene menos de 12 caracteres.",
cl_t:"Clientes",cl_n:"Auditorías",cl_name:"Nuevo cliente: nombre de la organización",cl_lang:"Idioma",cl_add:"Crear cuenta de cliente",cl_reset:"Nueva contraseña",cl_del:"Eliminar",
cl_confirm:"¿Eliminar este cliente y todos sus informes de forma permanente?",cl_cred:"Cuenta para {n}\nUsuario: {u}\nContraseña: {p}\n\nEsta contraseña se muestra solo ahora. Envíela por un canal distinto al de la dirección del portal.",
new:"Cargar archivos de log directamente",drop:"Suelte aquí los archivos de log o haga clic para elegir",formats:"Cualquier formato: syslog, clave=valor, CEF, LEEF, JSON, W3C, Squid, Zeek, Palo Alto, FortiGate, ASA, DNS, exportaciones delimitadas, .gz / .zip / .tar / .xlsx",
client:"Cliente",orgcol:"Organización",lv:{critical:"CRÍTICA",high:"ALTA",moderate:"MODERADA",low:"BAJA"},org:"Nombre de la organización en el informe",tz:"Zona horaria",sanc:"Herramientas de IA aprobadas (separadas por coma)",assets:"CSV de directorio (opcional)",
anon:"Seudonimizar usuarios y direcciones IP",go:"Cargar y ejecutar auditoría",privacy:"Los archivos viajan cifrados. Los datos cargados se eliminan del servidor al iniciar el análisis; los informes se eliminan después de {d} días.",
up:"Cargando",queued:"En cola",running:"Analizando",done:"Listo",error:"Falló",uploading:"Cargando",reports:"Informes",date:"Fecha",state:"Estado",result:"Resultado",
toobig:"Estos archivos superan el límite de {g} MB. Use el agente local para conjuntos completos de logs.",none:"Aún no hay informes.",html:"Abrir informe",xlsx:"Excel",json:"JSON",md:"Resumen",del:"Eliminar",confirm:"¿Eliminar este informe de forma permanente?",
res:"{p} personas / equipos · {s} servicios de IA · {f} hallazgos · exposición {e}",bad:"Usuario o contraseña incorrectos.",locked:"Demasiados intentos. Intente de nuevo en 15 minutos."}};
const $=id=>document.getElementById(id);let files=[],me=null,timer=null,L=TXT.en,seq=0;
const H={"Content-Type":"application/json","X-Requested-With":"shadowai"};
function tr(){L=TXT[$("lang").value];document.documentElement.lang=$("lang").value;document.querySelectorAll("[data-i]").forEach(e=>e.textContent=L[e.dataset.i]);
if(me)$("agcmd").textContent=`python3 shadowai-agent.pyz ${location.origin} /path/to/logs --user ${me.user} --lang ${$("lang").value}`;if(me)$("privacy").textContent=L.privacy.replace("{d}",me.retention_days);if(me){jobs();clients()}}
const QL=["es","en"].includes(new URLSearchParams(location.search).get("lang"))?new URLSearchParams(location.search).get("lang"):"";
$("lang").value=QL||((navigator.language||"en").startsWith("es")?"es":"en");$("lang").onchange=tr;
async function api(path,body){const r=await fetch(path,{method:body===undefined?"GET":"POST",headers:H,body:body===undefined?undefined:JSON.stringify(body)});
let j={};try{j=await r.json()}catch(e){}if(r.status===401&&path!=="/api/login"){show(null);throw new Error("")}if(!r.ok)throw new Error(j.error||"error");return j}
function show(m){me=m;$("login").hidden=!!m;$("app").hidden=!m;$("out").hidden=!m;$("pwb").hidden=!m;$("pwcard").hidden=true;$("cred").hidden=true;$("who").textContent=m?m.name:"";clearInterval(timer);if(!m)return;
$("lang").value=QL||(m.lang==="es"?"es":"en");$("reqcard").hidden=!m.admin;requests();$("org").value=m.admin?"":m.name;$("clientbox").hidden=!m.admin;$("agentcard").hidden=m.admin;$("admincard").hidden=!m.admin;clients();
document.querySelectorAll(".adm").forEach(e=>e.hidden=!m.admin);const c=$("client");c.textContent="";
(m.clients||[]).forEach(x=>{const o=document.createElement("option");o.value=x.cid;o.textContent=x.name;c.appendChild(o)});
c.onchange=()=>{$("org").value=c.selectedOptions[0]?c.selectedOptions[0].textContent:""};if(m.admin)c.onchange();
try{$("tz").value=Intl.DateTimeFormat().resolvedOptions().timeZone||""}catch(e){}tr();timer=setInterval(jobs,30000)}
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
async function put(job,f,kind){const n=Math.ceil(f.size/me.part_bytes);for(let i=0;i<n;i++){const blob=f.slice(i*me.part_bytes,(i+1)*me.part_bytes);let r=null,tries=0;
do{r=await fetch(`/api/upload?job=${job}&seq=${seq}&name=${encodeURIComponent(f.name)}${kind?"&kind="+kind:""}`,{method:"POST",headers:{"X-Requested-With":"shadowai"},body:blob}).catch(()=>null)}
while((!r||r.status>=500)&&++tries<3);if(!r||!r.ok){let j={};try{j=await r.json()}catch(e){}throw new Error(j.error||"upload failed")}seq++}}
$("go").onclick=async()=>{const st=$("status");$("go").disabled=true;st.className="";
try{if(files.reduce((a,f)=>a+f.size,0)>me.max_bytes)throw new Error(L.toobig.replace("{g}",Math.round(me.max_bytes/1e6)));const j=await api("/api/job",{client:me.admin?$("client").value:""});seq=0;let n=0;
for(const f of files){st.textContent=`${L.up} ${++n}/${files.length}: ${f.name}`;await put(j.job,f)}
const as=$("assets").files[0];if(as)await put(j.job,as,"assets");st.textContent=L.running+" …";jobs();
const out=await api("/api/analyze",{job:j.job,org:$("org").value,lang:$("lang").value,tz:$("tz").value,sanctioned:$("sanctioned").value,anonymize:$("anon").checked});
if(out.status==="error")throw new Error(out.error);
st.textContent="";files=[];draw();$("assets").value="";jobs()}catch(e){st.textContent=e.message;st.className="err";$("go").disabled=!files.length}};
function cell(tr,text){const td=document.createElement("td");if(text!==undefined)td.textContent=text;tr.appendChild(td);return td}
async function jobs(){let list;try{list=(await api("/api/jobs")).jobs}catch(e){return}const tb=$("jobs");tb.textContent="";$("none").hidden=list.length>0;
for(const j of list){const r=document.createElement("tr");cell(r,new Date(j.created*1000).toLocaleString());const c=cell(r,j.client);c.hidden=!me.admin;cell(r,j.org||"");
const s=cell(r);const p=document.createElement("span");p.className="pill "+j.status;p.textContent=L[j.status]||j.status;s.appendChild(p);
if(j.agent){const g=document.createElement("span");g.className="pill";g.style.marginLeft="6px";g.textContent=L.tok;s.appendChild(g)}
const res=cell(r);if(j.status==="done")res.textContent=L.res.replace("{p}",j.ai_identities).replace("{s}",j.services).replace("{f}",j.findings).replace("{e}",L.lv[j.exposure]||"-");
if(j.status==="error")res.textContent=j.error||"";const a=cell(r);a.style.whiteSpace="nowrap";
if(j.status==="done")for(const k of ["html","xlsx","json","md"]){const l=document.createElement("a");l.href=`/r/${j.id}/${j.files[k]}`;l.target="_blank";l.rel="noopener";l.textContent=L[k];a.appendChild(l)}
if(j.status==="done"||j.status==="error"){const x=document.createElement("a");x.className="del";x.textContent=L.del;
x.onclick=async()=>{if(confirm(L.confirm)){await api("/api/delete",{job:j.id});jobs()}};a.appendChild(x)}tb.appendChild(r)}}
function cred(n,o){const c=$("cred");c.textContent=L.cl_cred.replace("{n}",n).replace("{u}",o.user).replace("{p}",o.password);c.hidden=false}
async function requests(){const tb=$("reqs");tb.textContent="";if(!me||!me.admin)return;let q;try{q=(await api("/api/requests")).requests}catch(e){return}tb.textContent="";$("noreq").hidden=q.length>0;
for(const x of q){const r=document.createElement("tr");cell(r,new Date(x.created*1000).toLocaleString());cell(r,x.empresa+(x.tamano?" · "+x.tamano:""));const c=cell(r,x.nombre);c.append(document.createElement("br"));
const m=document.createElement("a");m.href="mailto:"+encodeURIComponent(x.correo).replace("%40","@");m.textContent=x.correo;c.append(m);if(x.telefono)c.append(document.createElement("br"),x.telefono);cell(r,[x.pais||x.modalidad,x.mensaje].filter(Boolean).join(": "));
const a=cell(r);const d=document.createElement("a");d.className="del";d.textContent=L.del;d.onclick=async()=>{if(confirm(L.rq_x)){await api("/api/requests/remove",{id:x.id});requests()}};a.append(d);tb.append(r)}}
function clients(){const tb=$("clients");tb.textContent="";if(!me||!me.admin)return;for(const c of me.clients){const r=document.createElement("tr");cell(r,c.name);cell(r,c.user);cell(r,c.audits);
const a=cell(r);a.style.whiteSpace="nowrap";const x=document.createElement("a");x.textContent=L.cl_reset;x.onclick=async()=>{cred(c.name,await api("/api/clients/reset",{user:c.user}))};
const d=document.createElement("a");d.className="del";d.textContent=L.cl_del;d.onclick=async()=>{if(confirm(L.cl_confirm)){await api("/api/clients/remove",{user:c.user});refresh()}};a.append(x,d);tb.appendChild(r)}}
async function refresh(){const keep=$("cred").hidden?null:$("cred").textContent;const lang=$("lang").value;show(await api("/api/me"));$("lang").value=lang;tr();if(keep){$("cred").textContent=keep;$("cred").hidden=false}}
$("cf").onsubmit=async e=>{e.preventDefault();const name=$("cn").value.trim();try{const o=await api("/api/clients",{name,lang:$("cl").value});$("cn").value="";await refresh();cred(name,o)}catch(x){alert(x.message)}};
$("pwb").onclick=()=>{$("pwcard").hidden=!$("pwcard").hidden;$("pmsg").textContent=""};
$("pf").onsubmit=async e=>{e.preventDefault();const m=$("pmsg");try{await api("/api/password",{old:$("po").value,new:$("pn").value});$("po").value=$("pn").value="";show(null);$("lerr").textContent=L.pw_ok}
catch(x){m.textContent=L.pw_bad;m.className="err"}};
tr();api("/api/me").then(show).catch(()=>show(null));
</script></body></html>"""


app = make_app()


def serve(database_url, host="127.0.0.1", port=8770, dev=False):
    """Run the same app locally with the standard library server (for trials; production runs on the web host)."""
    from socketserver import ThreadingMixIn
    from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

    class Server(ThreadingMixIn, WSGIServer):
        daemon_threads = True

    class Quiet(WSGIRequestHandler):
        def log_message(self, *args):
            pass

    if host not in ("127.0.0.1", "localhost", "::1"):
        raise SystemExit("The local runner listens on this computer only. Deploy to the web host for remote access.")
    httpd = make_server(host, port, make_app(database_url, secure_cookie=not dev), server_class=Server, handler_class=Quiet)
    print(f"Shadow AI Audit web app {__version__} on http://{host}:{port}  (database: {database_url.split('@')[-1]})")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        httpd.server_close()
