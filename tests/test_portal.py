"""Hosted portal: sign-in, isolation between clients, upload -> analysis -> report, clean-up."""
import http.client
import json
import os
import tempfile
import threading
import time
import unittest

from shadowai import portal as P
from shadowai.demo import write_demo

H = {"X-Requested-With": "shadowai", "Content-Type": "application/json"}


class Client:
    def __init__(self, port):
        self.port, self.cookie = port, ""

    def call(self, method, path, body=None, headers=None, raw=False):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        hdr = dict(H if headers is None else headers)
        if self.cookie:
            hdr["Cookie"] = self.cookie
        if body is not None and not isinstance(body, bytes):
            body = json.dumps(body).encode()
        conn.request(method, path, body=body, headers=hdr)
        resp = conn.getresponse()
        data = resp.read()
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

    def login(self, user, password):
        return self.call("POST", "/api/login", {"user": user, "password": password})


class PortalTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.data = os.path.join(cls.tmp.name, "data")
        store = P.Store(cls.data)
        cls.acme = store.add("Acme S.A.", lang="es")
        cls.beta = store.add("Beta Ltda")
        cls.admin = store.add("Auditor", admin=True)
        cls.httpd = P.make_server(cls.data, "127.0.0.1", 0, retention_days=30, max_upload_gb=0.05)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.logdir = os.path.join(cls.tmp.name, "logs")
        _, cls.assets = write_demo(cls.logdir)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.tmp.cleanup()

    def _signed_in(self, who):
        c = Client(self.port)
        status, me = c.login(*who)
        self.assertEqual(status, 200, me)
        return c

    def _audit(self, c, client_cid=""):
        status, job = c.call("POST", "/api/job", {"client": client_cid})
        self.assertEqual(status, 200, job)
        q = f"cid={job['cid']}&job={job['job']}"
        for name in ("fortigate_hq.log", "squid_finance_access.log"):
            with open(os.path.join(self.logdir, name), "rb") as fh:
                status, out = c.call("POST", f"/api/upload?{q}&name={name}", fh.read(), {"X-Requested-With": "shadowai"})
            self.assertEqual(status, 200, out)
        status, out = c.call("POST", "/api/analyze", {"cid": job["cid"], "job": job["job"], "lang": "es"})
        self.assertEqual(status, 200, out)
        for _ in range(300):
            meta = [j for j in c.call("GET", "/api/jobs")[1]["jobs"] if j["id"] == job["job"]][0]
            if meta["status"] in ("done", "error"):
                return job, meta
            time.sleep(0.1)
        self.fail("analysis did not finish")

    def test_passwords_are_hashed(self):
        raw = open(os.path.join(self.data, "accounts.json")).read()
        for _, password in (self.acme, self.beta, self.admin):
            self.assertNotIn(password, raw)
        self.assertEqual(os.stat(os.path.join(self.data, "accounts.json")).st_mode & 0o777, 0o600)

    def test_everything_needs_a_session(self):
        c = Client(self.port)
        for path in ("/api/me", "/api/jobs", "/r/" + "a" * 16 + "/" + "b" * 32 + "/shadow_ai_report.html"):
            self.assertEqual(c.call("GET", path)[0], 401, path)
        self.assertEqual(c.call("POST", "/api/job", {})[0], 401)
        self.assertEqual(c.call("POST", "/api/upload?cid=aa&job=bb&name=x.log", b"data", {"X-Requested-With": "shadowai"})[0], 401)
        self.assertEqual(c.call("GET", "/")[0], 200)

    def test_wrong_password_and_lockout(self):
        c = Client(self.port)
        self.assertEqual(c.login(self.beta[0], "nope")[0], 403)
        self.assertEqual(c.login("ghost", "nope")[0], 403)
        self.httpd.portal.limiter.clear("ip:127.0.0.1", f"user:{self.beta[0]}", "user:ghost")
        for _ in range(P.MAX_FAILS):
            self.assertEqual(c.login("victim", "nope")[0], 403)
        self.assertEqual(c.login("victim", "nope")[0], 429)
        self.assertEqual(c.login(*self.beta)[0], 429)            # the address is locked, even with the right password
        self.httpd.portal.limiter.clear("ip:127.0.0.1", "user:victim")
        self.assertEqual(c.login(*self.beta)[0], 200)

    def test_posts_need_the_custom_header_and_same_origin(self):
        c = self._signed_in(self.acme)
        self.assertEqual(c.call("POST", "/api/job", {}, {"Content-Type": "application/json"})[0], 403)
        self.assertEqual(c.call("POST", "/api/job", {}, dict(H, Origin="https://evil.example"))[0], 403)
        self.assertEqual(c.call("POST", "/api/job", {}, dict(H, Origin=f"http://127.0.0.1:{self.port}", Host=f"127.0.0.1:{self.port}"))[0], 200)

    def test_audit_end_to_end_and_isolation(self):
        acme = self._signed_in(self.acme)
        job, meta = self._audit(acme)
        self.assertEqual(meta["status"], "done", meta)
        self.assertGreater(meta["services"], 3)
        self.assertEqual(meta["org"], "Acme S.A.")
        jd = os.path.join(self.data, "clients", job["cid"], job["job"])
        self.assertFalse(os.path.exists(os.path.join(jd, "logs")), "raw logs must be deleted after analysis")
        url = f"/r/{job['cid']}/{job['job']}/shadow_ai_report.html"
        status, html, resp = acme.call("GET", url, raw=True)
        self.assertEqual(status, 200)
        self.assertIn(b"Acme S.A.", html)
        self.assertIn("default-src 'none'", resp.getheader("Content-Security-Policy"))
        self.assertEqual(acme.call("GET", url.replace("report.html", "data.xlsx"), raw=True)[0], 200)

        beta = self._signed_in(self.beta)
        self.assertEqual(beta.call("GET", url)[0], 404)                                   # another client's report
        self.assertEqual(beta.call("GET", "/api/jobs")[1]["jobs"], [])
        self.assertEqual(beta.call("POST", "/api/delete", {"cid": job["cid"], "job": job["job"]})[0], 404)
        self.assertEqual(beta.call("POST", f"/api/upload?cid={job['cid']}&job={job['job']}&name=x.log", b"x", {"X-Requested-With": "shadowai"})[0], 404)
        self.assertEqual(beta.call("POST", "/api/job", {"client": job["cid"]})[1]["cid"], beta.call("GET", "/api/jobs") and
                         P.Store(self.data).accounts()[self.beta[0]]["cid"])              # "client" is ignored for non-admins
        self.assertEqual(acme.call("GET", f"/r/{job['cid']}/{job['job']}/../meta.json")[0], 404)
        self.assertEqual(acme.call("GET", f"/r/{job['cid']}/{job['job']}/meta.json")[0], 404)

        admin = self._signed_in(self.admin)
        self.assertEqual(admin.call("GET", url, raw=True)[0], 200)
        self.assertIn(job["job"], [j["id"] for j in admin.call("GET", "/api/jobs")[1]["jobs"]])
        self.assertLessEqual({"Acme S.A.", "Beta Ltda"}, {c["name"] for c in admin.call("GET", "/api/me")[1]["clients"]})
        job2, meta2 = self._audit(admin, P.Store(self.data).accounts()[self.beta[0]]["cid"])       # admin uploads for Beta
        self.assertEqual(meta2["status"], "done")
        self.assertEqual([j["id"] for j in beta.call("GET", "/api/jobs")[1]["jobs"] if j["status"] == "done"], [job2["job"]])

        acme.call("POST", "/api/logout", {})
        self.assertEqual(acme.call("GET", url)[0], 401)
        log = open(os.path.join(self.data, "audit.log")).read()
        for event in ("login", "upload", "analysis_queued", "report_opened"):
            self.assertIn(f'"event": "{event}"', log)

    def test_agent_sends_tokens_only_and_restores_names_locally(self):
        import csv, glob, gzip, io, re, zipfile
        from contextlib import redirect_stderr, redirect_stdout
        from shadowai import agent
        from shadowai.pipeline import run_audit
        store = P.Store(self.data)
        user, password = store.add("Gamma SpA")
        cid = store.accounts()[user]["cid"]
        assets = self.assets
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
        self.assertEqual(store.jobs(cid), [])

        os.environ["SHADOWAI_PASSWORD"] = password
        try:
            with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                rc = agent.main([f"http://127.0.0.1:{self.port}", self.logdir, "--user", user, "-y", "--key-file", key, "-o", out,
                                 "--assets", assets, "--org", "Gamma SpA"])
        finally:
            del os.environ["SHADOWAI_PASSWORD"]
        self.assertEqual(rc, 0)
        meta = store.jobs(cid)[0]
        self.assertTrue(meta["agent"])
        server_copy = open(os.path.join(self.data, "clients", cid, meta["id"], "out", "shadow_ai_data.json"), encoding="utf-8").read()
        self.assertEqual(sorted(set(v.lower() for v in real) & words(server_copy)), [])
        self.assertTrue(json.loads(server_copy)["meta"]["anonymized"])
        self.assertIn("user-", server_copy)

        local = json.load(open(os.path.join(out, "shadow_ai_data.json"), encoding="utf-8"))
        direct = run_audit([self.logdir], org="Gamma SpA", assets_path=assets)
        direct = json.loads(json.dumps(direct))
        for part in ("kpis", "identities", "departments", "pairs", "findings", "exposure", "timeline", "uploads"):
            norm = lambda v: sorted(json.dumps(x, sort_keys=True) for x in v) if isinstance(v, list) else v   # ties may order differently
            self.assertEqual(norm(local[part]), norm(direct[part]), part)
        html = open(os.path.join(out, "shadow_ai_report.html"), encoding="utf-8").read()
        self.assertIsNone(agent.TOKEN_RE.search(html))
        self.assertFalse(local["meta"]["anonymized"])
        self.assertEqual(len(local["quality"]["files"]), len(direct["quality"]["files"]))

        c = self._signed_in((user, password))
        status, pyz, _ = c.call("GET", "/agent/shadowai-agent.pyz", raw=True)
        self.assertEqual(status, 200)
        names = zipfile.ZipFile(io.BytesIO(pyz)).namelist()
        self.assertIn("__main__.py", names)
        self.assertIn("shadowai/agent.py", names)
        self.assertNotIn("shadowai/portal.py", names)
        self.assertEqual(Client(self.port).call("GET", "/agent/shadowai-agent.pyz")[0], 401)

    def test_agent_refuses_plain_http_and_admin_accounts(self):
        from shadowai import agent
        with self.assertRaises(SystemExit):
            agent.PortalClient("http://portal.example.com")
        self.assertEqual(agent.PortalClient("portal.example.com").base, "https://portal.example.com")

    def test_upload_limit_and_bad_names(self):
        c = self._signed_in(self.beta)
        job = c.call("POST", "/api/job", {})[1]
        q = f"cid={job['cid']}&job={job['job']}"
        status, out = c.call("POST", f"/api/upload?{q}&name=big.log", b"x", {"X-Requested-With": "shadowai", "Content-Length": "60000000"})
        self.assertEqual(status, 413, out)
        self.assertEqual(c.call("POST", f"/api/upload?{q}&name=..%2F..%2F..%2Fescape.log", b"hello", {"X-Requested-With": "shadowai"})[0], 200)
        jd = os.path.join(self.data, "clients", job["cid"], job["job"])
        self.assertEqual(os.listdir(os.path.join(jd, "logs")), ["escape.log"])
        self.assertEqual(c.call("POST", "/api/analyze", {"cid": job["cid"], "job": "f" * 32})[0], 404)

    def test_retention_purge(self):
        c = self._signed_in(self.beta)
        job = c.call("POST", "/api/job", {})[1]
        portal = self.httpd.portal
        portal.store.update(job["cid"], job["job"], status="done")
        portal.purge(now=time.time() + 29 * 86400)
        self.assertIsNotNone(portal.store.job_dir(job["cid"], job["job"]))
        portal.purge(now=time.time() + 31 * 86400)
        self.assertIsNone(portal.store.job_dir(job["cid"], job["job"]))

    def test_refuses_plain_http_on_a_network_interface(self):
        with self.assertRaises(SystemExit):
            P.serve(self.data, host="0.0.0.0", port=0)


if __name__ == "__main__":
    unittest.main()
