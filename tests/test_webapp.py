"""Web portal: sign-in, isolation between clients, chunked upload -> analysis -> report, agent round trip.

Runs on SQLite by default. Set SHADOWAI_TEST_DB=postgres://… to run the same tests on Postgres.
"""
import csv
import gzip
import http.client
import io
import json
import os
import re
import tempfile
import threading
import time
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from shadowai import agent
from shadowai import webapp as W
from shadowai.demo import write_demo
from shadowai.pipeline import run_audit

H = {"X-Requested-With": "shadowai", "Content-Type": "application/json"}
RAW = {"X-Requested-With": "shadowai"}


class Client:
    def __init__(self, port):
        self.port, self.cookie = port, ""

    def call(self, method, path, body=None, headers=None, raw=False):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=120)
        hdr = dict(H if headers is None else headers)
        if self.cookie:
            hdr["Cookie"] = self.cookie
        if body is not None and not isinstance(body, bytes):
            body = json.dumps(body).encode()
        conn.request(method, path, body=body, headers=hdr)
        resp = conn.getresponse()
        data = resp.read()
        if resp.getheader("Content-Encoding") == "gzip":
            data = gzip.decompress(data)
        setc = resp.getheader("Set-Cookie")
        if setc:
            self.cookie = setc.split(";")[0]
        conn.close()
        if raw:
            return resp.status, data, resp
        try:
            return resp.status, json.loads(data)
        except ValueError:
            return resp.status, data


class WebTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.url = os.environ.get("SHADOWAI_TEST_DB") or "sqlite:///" + os.path.join(cls.tmp.name, "portal.db")
        db = W.DB(cls.url)
        for table in ("sa_accounts", "sa_sessions", "sa_fails", "sa_jobs", "sa_parts", "sa_files", "sa_audit"):
            db.run(f"DELETE FROM {table}")
        cls.acme = W.add_account(db, "Acme S.A.", lang="es")
        cls.beta = W.add_account(db, "Beta Ltda")
        cls.admin = W.add_account(db, "Auditor", admin=True)
        db.close()

        class Server(ThreadingMixIn, WSGIServer):
            daemon_threads = True

        class Quiet(WSGIRequestHandler):
            def log_message(self, *a):
                pass

        cls.httpd = make_server("127.0.0.1", 0, W.make_app(cls.url, max_upload_mb=8), server_class=Server, handler_class=Quiet)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.logdir = os.path.join(cls.tmp.name, "logs")
        _, cls.assets = write_demo(cls.logdir)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.tmp.cleanup()

    def db(self):
        d = W.DB(self.url)
        self.addCleanup(d.close)
        return d

    def _signed_in(self, who):
        c = Client(self.port)
        status, me = c.call("POST", "/api/login", {"user": who[0], "password": who[1]})
        self.assertEqual(status, 200, me)
        return c

    def _audit(self, c, client_cid=""):
        status, made = c.call("POST", "/api/job", {"client": client_cid})
        self.assertEqual(status, 200, made)
        job, seq = made["job"], 0
        for name in ("fortigate_hq.log", "squid_finance_access.log"):
            with open(os.path.join(self.logdir, name), "rb") as fh:
                data = fh.read()
            for i in range(0, len(data), 200_000):                  # several parts per file
                status, out = c.call("POST", f"/api/upload?job={job}&seq={seq}&name={name}", data[i:i + 200_000], RAW)
                self.assertEqual(status, 200, out)
                seq += 1
        status, out = c.call("POST", "/api/analyze", {"job": job, "lang": "es"})
        self.assertEqual(status, 200, out)
        return job, out

    def test_passwords_and_session_tokens_are_not_stored(self):
        c = self._signed_in(self.beta)
        dump = json.dumps(self.db().all("SELECT * FROM sa_accounts") + self.db().all("SELECT * FROM sa_sessions"))
        for _, password in (self.acme, self.beta, self.admin):
            self.assertNotIn(password, dump)
        self.assertNotIn(c.cookie.split("=", 1)[1], dump)

    def test_everything_needs_a_session(self):
        c = Client(self.port)
        for path in ("/api/me", "/api/jobs", "/r/" + "b" * 32 + "/shadow_ai_report.html", "/agent/shadowai-agent.pyz"):
            self.assertEqual(c.call("GET", path)[0], 401, path)
        for path in ("/api/job", "/api/clients", "/api/analyze", "/api/password"):
            self.assertEqual(c.call("POST", path, {})[0], 401, path)
        self.assertEqual(c.call("POST", "/api/upload?job=" + "b" * 32 + "&seq=0&name=x.log", b"data", RAW)[0], 401)
        status, home, resp = c.call("GET", "/", raw=True)
        self.assertEqual(status, 200)
        self.assertIn("¿Qué datos de sus clientes terminan en la IA?", home.decode())
        self.assertIn(b'href="/app?lang=es"', home)
        text = re.sub(r"<(style|script).*?</\1>|<[^>]+>", " ", home.decode(), flags=re.S).lower()
        for word in ("firewall", "proxy", "python", "logs"):                    # written for managers; IT has its own page
            self.assertNotIn(word, text)
        sheet = c.call("GET", "/ficha-ti", raw=True)[1].decode()
        self.assertIn(f"127.0.0.1:{self.port} /ruta/a/los/logs", sheet)
        self.assertIn("no demuestra que se haya compartido información confidencial", sheet)
        self.assertIn('id="dd"', c.call("GET", "/demostracion", raw=True)[1].decode())
        for path in set(re.findall(r'(?:src|href)="(/[^"#]*)"', home.decode())):
            status, data, resp = c.call("GET", path, raw=True)
            self.assertEqual(status, 200, path)
            self.assertTrue(data, path)
        self.assertEqual(c.call("GET", "/static/../webapp.py")[0], 401)
        self.assertEqual(c.call("GET", "/ejemplo/resumen-ejecutivo.pdf", raw=True)[1][:5], b"%PDF-")
        status, page, resp = c.call("GET", "/app", raw=True)
        self.assertEqual((status, resp.getheader("Cache-Control")), (200, "no-store"))
        self.assertIn(b'id="lf"', page)
        self.assertEqual(c.call("GET", "/healthz")[0], 200)

    def test_audit_request_form(self):
        from urllib.parse import urlencode
        c, form = Client(self.port), {"Content-Type": "application/x-www-form-urlencoded"}
        ok = {"nombre": "Ana <b>Pérez</b>", "empresa": "Acme", "correo": "ana@acme.cl", "pais": "Chile", "mensaje": "Ley 21.719", "acepto": "1"}
        send = lambda data, **h: c.call("POST", "/solicitar", urlencode(data).encode(), {**form, **h}, raw=True)
        host = f"127.0.0.1:{self.port}"
        status, page, _ = send({**ok, "correo": "ana"})
        self.assertEqual(status, 400)
        self.assertIn("Ana &lt;b&gt;Pérez&lt;/b&gt;", page.decode())             # keeps what was typed, escaped
        self.assertEqual(send({**ok, "acepto": ""})[0], 400)
        self.assertEqual(send(ok, Origin="https://evil.example")[0], 403)
        self.assertEqual(send({**ok, "sitio": "spam"})[0], 303)                  # robot: looks accepted, is not stored
        status, _, resp = send(ok, Origin="http://" + host)
        self.assertEqual((status, resp.getheader("Location")), (303, "/solicitar?ok=1"))
        self.assertIn("Recibimos su solicitud", c.call("GET", "/solicitar?ok=1", raw=True)[1].decode())
        self.assertEqual(c.call("GET", "/api/requests")[0], 401)
        beta = self._signed_in(self.beta)
        self.assertEqual(beta.call("GET", "/api/requests")[0], 403)
        self.assertEqual(beta.call("POST", "/api/requests/remove", {"id": "x"})[0], 403)
        admin = self._signed_in(self.admin)
        rows = admin.call("GET", "/api/requests")[1]["requests"]
        self.assertEqual([(r["empresa"], r["pais"]) for r in rows], [("Acme", "Chile")])
        codes = [send(ok)[0] for _ in range(W.REQUESTS_PER_HOUR)]
        self.assertEqual(codes[-1], 429)
        for r in admin.call("GET", "/api/requests")[1]["requests"]:
            admin.call("POST", "/api/requests/remove", {"id": r["id"]})
        self.assertEqual(admin.call("GET", "/api/requests")[1]["requests"], [])

    def test_self_evaluation_page(self):
        from shadowai import homepage
        c = Client(self.port)
        page = c.call("GET", "/evaluacion", raw=True)[1].decode()
        data = json.loads(re.search(r'id="ev">(.*?)</script>', page, re.S).group(1))
        self.assertLessEqual(set(data["countries"]), set(homepage.PLACES))
        self.assertNotRegex(page.lower(), r"\bmultas?\b|\butm\b")             # informs without scaring
        lenses = [q["lens"] for q in data["questions"] if "lens" in q]
        self.assertEqual({k: lenses.count(k) for k in lenses}, {key: 2 for key, *_ in data["lenses"]})
        self.assertTrue(all(q["todo"] for q in data["questions"] if "lens" in q))
        self.assertIn('<option value="Perú" selected>', c.call("GET", "/solicitar?pais=Per%C3%BA", raw=True)[1].decode())
        self.assertNotIn("<x>", c.call("GET", "/solicitar?pais=%3Cx%3E", raw=True)[1].decode())

    def test_chile_card_counts_down_and_then_says_in_force(self):
        import datetime
        from shadowai import homepage
        self.assertIn("10 días", homepage.render(datetime.date(2027, 10, 5)))
        self.assertIn("Ya rige", homepage.render(datetime.date(2027, 10, 15)))

    def test_privacy_page_shows_only_configured_identity(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {"SHADOWAI_OPERATOR": "Acme <SpA>", "SHADOWAI_CONTACT_EMAIL": "hola@acme.cl"}):
            page = Client(self.port).call("GET", "/privacidad", raw=True)[1].decode()
        self.assertIn("Acme &lt;SpA&gt;", page)
        self.assertIn("mailto:hola@acme.cl", page)
        self.assertNotIn("mailto:", Client(self.port).call("GET", "/privacidad", raw=True)[1].decode())

    def test_agent_local_mode_opens_no_connection(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as tmp:
            logs, assets = write_demo(os.path.join(tmp, "demo"), days=2)
            with mock.patch("socket.socket", side_effect=AssertionError("network used")), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(agent.main(["--local", *logs, "--lang", "es", "--assets", assets, "-o", os.path.join(tmp, "out")]), 0)
            self.assertTrue(os.path.exists(os.path.join(tmp, "out", "shadow_ai_report.html")))

    def test_wrong_password_and_lockout(self):
        c = Client(self.port)
        login = lambda u, p: c.call("POST", "/api/login", {"user": u, "password": p})[0]
        clear = lambda: (lambda d: (d.run("DELETE FROM sa_fails"), d.close()))(W.DB(self.url))
        self.assertEqual(login(self.beta[0], "nope"), 403)
        self.assertEqual(login("ghost", "nope"), 403)
        clear()
        for _ in range(W.MAX_FAILS):
            self.assertEqual(login("victim", "nope"), 403)
        self.assertEqual(login("victim", "nope"), 429)
        self.assertEqual(login(*self.beta), 429)                 # the address is locked, even with the right password
        clear()
        self.assertEqual(login(*self.beta), 200)

    def test_posts_need_the_custom_header_and_same_origin(self):
        c = self._signed_in(self.acme)
        self.assertEqual(c.call("POST", "/api/job", {}, {"Content-Type": "application/json"})[0], 403)
        self.assertEqual(c.call("POST", "/api/job", {}, dict(H, Origin="https://evil.example"))[0], 403)
        self.assertEqual(c.call("POST", "/api/job", {}, dict(H, Origin=f"http://127.0.0.1:{self.port}", Host=f"127.0.0.1:{self.port}"))[0], 200)

    def test_audit_end_to_end_and_isolation(self):
        acme = self._signed_in(self.acme)
        job, out = self._audit(acme)
        self.assertEqual(out["status"], "done", out)
        self.assertGreater(out["services"], 3)
        self.assertIsNone(self.db().one("SELECT 1 FROM sa_parts WHERE job = ?", (job,)), "uploaded parts must be deleted")
        listed = acme.call("GET", "/api/jobs")[1]["jobs"]
        self.assertEqual([(j["id"], j["status"], j["org"]) for j in listed if j["id"] == job], [(job, "done", "Acme S.A.")])
        url = f"/r/{job}/shadow_ai_report.html"
        status, html, resp = acme.call("GET", url, raw=True)
        self.assertEqual(status, 200)
        self.assertIn(b"Acme S.A.", html)
        self.assertIn("default-src 'none'", resp.getheader("Content-Security-Policy"))
        status, xlsx, _ = acme.call("GET", url.replace("report.html", "data.xlsx"), raw=True)
        self.assertEqual((status, xlsx[:2]), (200, b"PK"))

        beta = self._signed_in(self.beta)
        self.assertEqual(beta.call("GET", url)[0], 404)                                   # another client's report
        self.assertEqual(beta.call("GET", "/api/jobs")[1]["jobs"], [])
        self.assertEqual(beta.call("POST", "/api/delete", {"job": job})[0], 404)
        self.assertEqual(beta.call("POST", "/api/analyze", {"job": job})[0], 404)
        self.assertEqual(beta.call("POST", f"/api/upload?job={job}&seq=99&name=x.log", b"x", RAW)[0], 404)
        self.assertEqual(beta.call("POST", "/api/clients", {"name": "Sneaky"})[0], 404)   # admin only
        self.assertEqual(acme.call("GET", f"/r/{job}/../meta.json")[0], 404)
        self.assertEqual(acme.call("GET", f"/r/{job}/shadow_ai_secret.html")[0], 404)

        admin = self._signed_in(self.admin)
        self.assertEqual(admin.call("GET", url, raw=True)[0], 200)
        me = admin.call("GET", "/api/me")[1]
        self.assertLessEqual({"Acme S.A.", "Beta Ltda"}, {c["name"] for c in me["clients"]})
        beta_cid = [c["cid"] for c in me["clients"] if c["name"] == "Beta Ltda"][0]
        job2, out2 = self._audit(admin, beta_cid)                                        # admin uploads for Beta
        self.assertEqual(out2["status"], "done")
        self.assertEqual([j["id"] for j in beta.call("GET", "/api/jobs")[1]["jobs"]], [job2])

        acme.call("POST", "/api/logout", {})
        self.assertEqual(acme.call("GET", url)[0], 401)
        events = {r[0] for r in self.db().all("SELECT DISTINCT event FROM sa_audit")}
        self.assertLessEqual({"login", "job_created", "analysis_started", "report_opened"}, events)

    def test_admin_manages_clients_and_users_change_passwords(self):
        admin = self._signed_in(self.admin)
        status, made = admin.call("POST", "/api/clients", {"name": "Délta Ñandú SpA", "lang": "es"})
        self.assertEqual((status, made["user"]), (200, "delta-nandu-spa"))
        c = self._signed_in((made["user"], made["password"]))
        self.assertEqual(c.call("POST", "/api/password", {"old": "wrong", "new": "x" * 14})[0], 403)
        self.assertEqual(c.call("POST", "/api/password", {"old": made["password"], "new": "short"})[0], 400)
        self.assertEqual(c.call("POST", "/api/password", {"old": made["password"], "new": "correct horse battery"})[0], 200)
        self.assertEqual(c.call("GET", "/api/me")[0], 401)                               # every session of that user ended
        c = self._signed_in((made["user"], "correct horse battery"))
        status, reset = admin.call("POST", "/api/clients/reset", {"user": made["user"]})
        self.assertEqual(status, 200)
        self.assertEqual(c.call("GET", "/api/me")[0], 401)
        c = self._signed_in((made["user"], reset["password"]))
        job, _ = self._audit(c)
        self.assertEqual(admin.call("POST", "/api/clients/reset", {"user": self.admin[0]})[0], 404)   # admins are not clients
        self.assertEqual(admin.call("POST", "/api/clients/remove", {"user": made["user"]})[0], 200)
        self.assertEqual(c.call("GET", "/api/me")[0], 401)
        self.assertIsNone(self.db().one("SELECT 1 FROM sa_files WHERE job = ?", (job,)))

    def test_agent_sends_tokens_only_and_restores_names_locally(self):
        db = W.DB(self.url)
        user, password = W.add_account(db, "Gamma SpA")
        cid = db.one("SELECT cid FROM sa_accounts WHERE usr = ?", (user,))[0]
        db.close()
        out, key = os.path.join(self.tmp.name, "agent_out"), os.path.join(self.tmp.name, "agent.key")

        # dry run: nothing is sent, and the file that would be sent holds no real identity
        with redirect_stderr(io.StringIO()):
            self.assertEqual(agent.main(["https://portal.invalid", self.logdir, "--dry-run", "--key-file", key, "-o", out]), 0)
        real = [r[2] for r in csv.reader(open(os.path.join(out, "identity_key.csv"), encoding="utf-8")) if r[0] != "token"]
        self.assertGreater(len(real), 50)
        bundle = gzip.open(os.path.join(out, agent.BUNDLE_NAME), "rt", encoding="utf-8").read()
        words = lambda text: set(re.split(r"[^\w.:@\\-]+", text.lower()))
        self.assertEqual(sorted(set(v.lower() for v in real) & words(bundle)), [])
        self.assertNotIn('"ua"', "".join(l for l in bundle.splitlines() if "other.invalid" in l))
        self.assertIsNone(self.db().one("SELECT 1 FROM sa_jobs WHERE cid = ?", (cid,)))

        os.environ["SHADOWAI_PASSWORD"] = password
        try:
            with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                rc = agent.main([f"http://127.0.0.1:{self.port}", self.logdir, "--user", user, "-y", "--key-file", key, "-o", out,
                                 "--assets", self.assets, "--org", "Gamma SpA"])
        finally:
            del os.environ["SHADOWAI_PASSWORD"]
        self.assertEqual(rc, 0)
        job, is_agent = self.db().one("SELECT id, agent FROM sa_jobs WHERE cid = ?", (cid,))
        self.assertTrue(is_agent)
        server_copy = gzip.decompress(bytes(self.db().one("SELECT data FROM sa_files WHERE job = ? AND name = ?", (job, "shadow_ai_data.json"))[0])).decode()
        self.assertEqual(sorted(set(v.lower() for v in real) & words(server_copy)), [])
        self.assertTrue(json.loads(server_copy)["meta"]["anonymized"])
        self.assertIn("user-", server_copy)

        local = json.load(open(os.path.join(out, "shadow_ai_data.json"), encoding="utf-8"))
        direct = json.loads(json.dumps(run_audit([self.logdir], org="Gamma SpA", assets_path=self.assets)))
        for part in ("kpis", "identities", "departments", "pairs", "findings", "exposure", "timeline", "uploads"):
            norm = lambda v: sorted(json.dumps(x, sort_keys=True) for x in v) if isinstance(v, list) else v   # ties may order differently
            self.assertEqual(norm(local[part]), norm(direct[part]), part)
        html = open(os.path.join(out, "shadow_ai_report.html"), encoding="utf-8").read()
        self.assertIsNone(agent.TOKEN_RE.search(html))
        self.assertFalse(local["meta"]["anonymized"])

        c = self._signed_in((user, password))
        status, pyz, _ = c.call("GET", "/agent/shadowai-agent.pyz", raw=True)
        names = zipfile.ZipFile(io.BytesIO(pyz)).namelist()
        self.assertEqual(status, 200)
        self.assertIn("__main__.py", names)
        self.assertIn("shadowai/agent.py", names)
        self.assertNotIn("shadowai/webapp.py", names)

    def test_agent_refuses_plain_http(self):
        with self.assertRaises(SystemExit):
            agent.PortalClient("http://portal.example.com")
        self.assertEqual(agent.PortalClient("portal.example.com").base, "https://portal.example.com")

    def test_upload_limits_and_bad_names(self):
        c = self._signed_in(self.beta)
        job = c.call("POST", "/api/job", {})[1]["job"]
        up = lambda seq, name, data: c.call("POST", f"/api/upload?job={job}&seq={seq}&name={name}", data, RAW)
        self.assertEqual(up(0, "big.log", b"x" * (W.PART_BYTES + 2000))[0], 413)           # one part too large
        self.assertEqual(up(0, "..%2F..%2Fescape.log", b"hello")[0], 200)
        self.assertEqual(up(0, "again.log", b"hello")[1].get("duplicate"), True)           # retried part is not stored twice
        self.assertEqual(self.db().all("SELECT name FROM sa_parts WHERE job = ?", (job,)), [("escape.log",)])
        for seq in (1, 2):
            self.assertEqual(up(seq, "a.log", b"x" * W.PART_BYTES)[0], 200)
        self.assertEqual(up(3, "a.log", b"x" * W.PART_BYTES)[0], 413)                      # over the 8 MB limit of this test server
        self.assertEqual(c.call("POST", "/api/analyze", {"job": "f" * 32})[0], 404)
        self.assertEqual(c.call("POST", "/api/delete", {"job": job})[0], 200)
        self.assertIsNone(self.db().one("SELECT 1 FROM sa_parts WHERE job = ?", (job,)))

    def test_retention_purge(self):
        c = self._signed_in(self.beta)
        job = c.call("POST", "/api/job", {})[1]["job"]
        db = W.DB(self.url)
        db.run("UPDATE sa_jobs SET status='done' WHERE id = ?", (job,))
        W.purge(db, 30, now=time.time() + 29 * 86400)
        self.assertIsNotNone(db.one("SELECT 1 FROM sa_jobs WHERE id = ?", (job,)))
        W.purge(db, 30, now=time.time() + 31 * 86400)
        self.assertIsNone(db.one("SELECT 1 FROM sa_jobs WHERE id = ?", (job,)))
        db.close()


if __name__ == "__main__":
    unittest.main()
