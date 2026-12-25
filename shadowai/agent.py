"""Local agent: read the logs on the client's own machine, replace every user, IP address and device
with a token, send only that to the portal, then fetch the result and put the real names back locally.

The token table never leaves this computer. Run:  python3 shadowai-agent.pyz https://portal.example.com LOGS...
"""
from __future__ import annotations

import argparse
import csv
import getpass
import gzip
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from . import __version__
from .analyzer import Analyzer, Assets
from .catalog import AI_HOST_HINT_RE, Catalog, registrable
from .parsers import BUNDLE_FIELDS, FileStats, LogParser, is_private
from .reader import iter_sources
from .timeparse import set_timezone

TOKEN_RE = re.compile(r"user-[0-9a-f]{12}|dev-[0-9a-f]{12}|fd00::[0-9a-f]{4}:[0-9a-f]{4}:[0-9a-f]{4}")
NOT_A_PERSON = ("-", "unknown", "anonymous", "n/a", "none", "system")
REDACTED_HOST = "other.invalid"
BUNDLE_NAME = "agent_bundle.jsonl.gz"
_SHORT = {name: short for short, name in BUNDLE_FIELDS.items()}


class Tokens:
    """Stable tokens for identities, keyed by a secret that stays on this machine."""

    def __init__(self, key: bytes):
        self.key = key
        self.table = {}                 # token -> (kind, original)
        self._cache = {}

    def _digest(self, kind, value):
        return hmac.new(self.key, f"{kind}:{value}".encode(), hashlib.sha256).hexdigest()[:12]

    def make(self, kind, value):
        hit = self._cache.get((kind, value))
        if hit is None:
            d = self._digest(kind, value)
            hit = f"fd00::{d[:4]}:{d[4:8]}:{d[8:]}" if kind == "ip" else f"{'user' if kind == 'user' else 'dev'}-{d}"
            self._cache[(kind, value)] = hit
            self.table[hit] = (kind, value)
        return hit


def load_key(path):
    try:
        with open(path, "rb") as fh:
            key = fh.read().strip()
        if len(key) >= 32:
            return key
    except OSError:
        pass
    key = secrets.token_hex(32).encode()
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as fh:
        fh.write(key)
    return key


def build_bundle(paths, out_path, tokens: Tokens, tz=None, lang="en", date_order="auto", progress=None):
    """Parse logs locally and write the pseudonymised bundle. Returns (file stats, warnings, counters)."""
    set_timezone(tz)
    catalog = Catalog()
    probe = Analyzer(catalog)                     # used only to classify; nothing is aggregated here
    parser = LogParser(catalog, day_first_default=(date_order == "dmy" or (date_order == "auto" and lang == "es")))
    warnings, files = [], []
    counts = {"events": 0, "ai": 0, "other": 0, "dns": 0}
    hint_cache = {}

    def hinted(host):
        v = hint_cache.get(host)
        if v is None:
            v = bool(AI_HOST_HINT_RE.search(registrable(host)) or AI_HOST_HINT_RE.search(host.split(".")[0] + "."))
            if len(hint_cache) > 300_000:
                hint_cache.clear()
            hint_cache[host] = v
        return v

    with gzip.open(out_path, "wt", encoding="utf-8", compresslevel=6) as out:
        out.write("#shadowai-bundle 1\n")
        for source in iter_sources(paths, warnings.append):
            stats = FileStats(source.name)
            ai_here = 0
            try:
                for ev in parser.parse(source, stats):
                    rec = {"sa": 1, "k": ev.kind, "f": ev.fmt}
                    if ev.ts:
                        rec["t"] = ev.ts.isoformat(timespec="seconds")
                    if ev.kind == "dnsanswer":          # a DNS answer names a site and its addresses, never a person
                        is_ai = bool(ev.host and catalog.match_host(ev.host))
                        rec["h"] = ev.host if is_ai else REDACTED_HOST
                        rec["an"] = list(ev.answers or ())[:64]
                        counts["dns"] += 1
                    else:
                        user = Analyzer._user_key(ev.user) if ev.user else None
                        if user and user not in NOT_A_PERSON:
                            rec["u"] = tokens.make("user", user)
                        if ev.src:
                            rec["s"] = tokens.make("ip", ev.src)
                        if ev.device:
                            rec["d"] = tokens.make("device", ev.device.lower())
                        if ev.action != "observed":
                            rec["a"] = ev.action
                        if ev.sent:
                            rec["o"] = ev.sent
                        if ev.rcvd:
                            rec["r"] = ev.rcvd
                        if ev.total:
                            rec["tot"] = ev.total
                        if probe.classify(ev) is not None:          # AI traffic: keep what the audit needs
                            for name in ("host", "dst_ip", "port", "method", "app", "category", "ua"):
                                value = getattr(ev, name)
                                if value:
                                    rec[_SHORT[name]] = value
                            if ev.path:
                                rec["pa"] = ev.path.split("?", 1)[0].split("#", 1)[0][:200]
                            if ev.answers:
                                rec["an"] = list(ev.answers)[:64]
                            counts["ai"] += 1
                            ai_here += 1
                        else:                                       # everything else: no site, no path, no client software
                            if ev.host:
                                rec["h"] = ev.host if hinted(ev.host) else REDACTED_HOST
                                if ev.answers:
                                    rec["an"] = list(ev.answers)[:64]
                            elif ev.dst_ip and not is_private(ev.dst_ip):
                                rec["i"] = ev.dst_ip                # needed to match address-only flows to AI services
                                if ev.port:
                                    rec["p"] = ev.port
                            counts["other"] += 1
                    out.write(json.dumps(rec, separators=(",", ":"), ensure_ascii=False) + "\n")
                    counts["events"] += 1
                    if progress and stats.lines % 200_000 == 0:
                        progress(source.name, stats.lines)
            except Exception as exc:
                warnings.append(f"{source.name}: stopped after {stats.lines:,} lines ({exc.__class__.__name__}: {exc})")
            files.append({"name": os.path.basename(source.name), "lines": stats.lines, "parsed": stats.parsed, "unparsed": stats.unparsed,
                          "formats": dict(sorted(stats.formats.items(), key=lambda kv: -kv[1])), "ai_events": ai_here,
                          "unparsed_samples": stats.unparsed_samples})
            if stats.lines and not stats.parsed:
                warnings.append(f"{source.name}: no line could be interpreted as a network log record")
    return files, warnings, counts


def token_assets(assets: Assets, tokens: Tokens, out_path):
    """Directory for the server: token -> department only. Names stay here."""
    rows = 0
    with open(out_path, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["match", "label", "department"])
        for token, (kind, value) in tokens.table.items():
            hit = assets.lookup(value) if kind != "device" else None
            if hit and hit[1]:
                w.writerow([token, "", hit[1]])
                rows += 1
    return rows


def reidentify(res, tokens: Tokens, assets: Assets, files, warnings):
    """Put the real identities back into a result downloaded from the portal."""
    table = tokens.table

    def swap(text):
        return TOKEN_RE.sub(lambda m: table[m.group(0)][1] if m.group(0) in table else m.group(0), text)

    def walk(node):
        if isinstance(node, str):
            return swap(node)
        if isinstance(node, list):
            return [walk(x) for x in node]
        if isinstance(node, dict):
            return {(swap(k) if isinstance(k, str) else k): walk(v) for k, v in node.items()}
        return node

    res = walk(res)
    for row in res.get("identities", []):
        hit = assets.lookup(str(row.get("id", "")))
        if hit and hit[0]:
            row["name"] = hit[0]
    res["meta"]["anonymized"] = False
    formats = {}
    for f in files:
        for name, n in f["formats"].items():
            formats[name] = formats.get(name, 0) + n
    res["quality"] = {"files": files, "warnings": warnings, "lines": sum(f["lines"] for f in files),
                      "parsed": sum(f["parsed"] for f in files), "unparsed": sum(f["unparsed"] for f in files),
                      "formats": dict(sorted(formats.items(), key=lambda kv: -kv[1]))}
    return res


class PortalClient:
    def __init__(self, base):
        url = urlsplit(base if "://" in base else "https://" + base)
        if url.scheme != "https" and url.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise SystemExit("The portal address must start with https://")
        self.base, self.cookie = f"{url.scheme}://{url.netloc}", ""

    def call(self, method, path, body=None, raw=False, timeout=120):
        headers = {"X-Requested-With": "shadowai", "User-Agent": f"shadowai-agent/{__version__}"}
        if self.cookie:
            headers["Cookie"] = self.cookie
        if isinstance(body, bytes):
            headers["Content-Type"] = "application/octet-stream"
        elif body is not None:
            body = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read()
                if resp.headers.get("Content-Encoding") == "gzip":
                    data = gzip.decompress(data)
                setc = resp.headers.get("Set-Cookie")
                if setc:
                    self.cookie = setc.split(";")[0]
        except urllib.error.HTTPError as exc:
            try:
                msg = json.loads(exc.read()).get("error", "")
            except Exception:
                msg = ""
            raise RuntimeError(f"{exc.code} {msg or exc.reason}") from None
        except urllib.error.URLError as exc:
            raise RuntimeError(f"cannot reach {self.base}: {exc.reason}") from None
        return data if raw else json.loads(data or b"{}")

    def upload(self, job, path, seq, part_bytes, extra="", progress=None):
        """Send a file in small parts (web hosts cap the size of one request). Returns the next part number."""
        total, sent = os.path.getsize(path), 0
        with open(path, "rb") as fh:
            while True:
                part = fh.read(part_bytes)
                if not part:
                    break
                for attempt in range(4):
                    try:
                        self.call("POST", f"/api/upload?job={job}&seq={seq}{extra}", part, timeout=300)
                        break
                    except RuntimeError as exc:
                        if attempt == 3 or str(exc)[:1] == "4":        # our own mistake: do not retry
                            raise
                        time.sleep(2 * (attempt + 1))
                seq += 1
                sent += len(part)
                if progress:
                    progress(sent, total)
        return seq


def run_local(args, say):
    """The whole audit on this computer. This path opens no network connection."""
    from .exports import write_outputs
    from .pipeline import run_audit
    paths = [args.portal, *args.paths]
    if re.match(r"https?://", args.portal):
        raise SystemExit("--local does not use a portal: give only the log files or folders.")
    say(f"Shadow AI Audit agent {__version__}\nLocal mode: nothing leaves this computer.")
    res = run_audit(paths, org=args.org, lang=args.lang, sanctioned=[s.strip() for s in args.sanctioned.split(",") if s.strip()], tz=args.tz,
                    assets_path=args.assets, date_order=args.date_order, progress=lambda n, l: say(f"    {os.path.basename(n)}: {l:,} lines"))
    if not res["quality"]["parsed"]:
        raise SystemExit("No log records were recognised in the files given.")
    out = write_outputs(res, args.out)
    k = res["kpis"]
    print(f"\nAI services found : {k['services']} used by {k['ai_identities']} of {k['total_identities']} identities")
    print("\nOn this computer, with real names:")
    for kind, path in out.items():
        print(f"  {kind:5} {path}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="shadowai-agent", description="Analyse logs locally, send only pseudonymised data to the "
                                 "portal, and build the report with real names on this computer.")
    ap.add_argument("portal", metavar="PORTAL", help="portal address, e.g. https://audit.example.com (leave it out with --local)")
    ap.add_argument("paths", nargs="*", metavar="LOGS", help="log files, archives or folders (any format)")
    ap.add_argument("--user", help="portal user name (asked if omitted)")
    ap.add_argument("--org", default="", help="organisation name shown on the report")
    ap.add_argument("--lang", choices=["en", "es"], default="en")
    ap.add_argument("--tz", help="report timezone, e.g. America/Santiago")
    ap.add_argument("--date-order", choices=["auto", "dmy", "mdy"], default="auto")
    ap.add_argument("--sanctioned", default="", help="comma-separated approved AI tools")
    ap.add_argument("--assets", help="local CSV: user / IP / CIDR -> name, department. Only departments are sent.")
    ap.add_argument("--key-file", default=os.path.join(os.path.expanduser("~"), ".shadowai", "agent.key"),
                    help="secret used to make the tokens (created on first run; keep it to compare audits over time)")
    ap.add_argument("--local", action="store_true", help="do everything on this computer: no portal, no account, nothing is sent")
    ap.add_argument("--dry-run", action="store_true", help="write the pseudonymised file for inspection and stop; nothing is sent")
    ap.add_argument("-y", "--yes", action="store_true", help="do not ask before sending")
    ap.add_argument("-o", "--out", default="shadowai_report", help="output folder on this computer")
    args = ap.parse_args(argv)
    say = lambda *a: print(*a, file=sys.stderr, flush=True)
    if args.local:
        return run_local(args, say)
    if not args.paths:
        ap.error("give the portal address and at least one log file or folder (or use --local)")

    client = None if args.dry_run else PortalClient(args.portal)
    tokens = Tokens(load_key(args.key_file))
    assets = Assets(args.assets)
    os.makedirs(args.out, exist_ok=True)
    workdir = args.out if args.dry_run else tempfile.mkdtemp(prefix="shadowai_agent_")
    bundle = os.path.join(workdir, BUNDLE_NAME)

    say(f"Shadow AI Audit agent {__version__}\n1/4 Reading logs on this computer …")
    files, warnings, counts = build_bundle(args.paths, bundle, tokens, tz=args.tz, lang=args.lang, date_order=args.date_order,
                                           progress=lambda n, l: say(f"    {os.path.basename(n)}: {l:,} lines"))
    if not counts["events"]:
        raise SystemExit("No log records were recognised in the files given.")
    kinds = [k for k, _ in tokens.table.values()]
    say(f"    {sum(f['lines'] for f in files):,} lines, {counts['events']:,} records ({counts['ai']:,} AI-related).")
    say(f"    Replaced with tokens: {kinds.count('user'):,} users, {kinds.count('ip'):,} IP addresses, {kinds.count('device'):,} devices.")
    say(f"    File to send: {os.path.getsize(bundle) / 1e6:.1f} MB. It holds no names, no internal addresses, and no site names other than AI services.")
    key_csv = os.path.join(args.out, "identity_key.csv")
    with open(os.open(key_csv, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["token", "kind", "real_value"])
        for token, (kind, value) in sorted(tokens.table.items()):
            w.writerow([token, kind, value])
    if args.dry_run:
        say(f"Dry run: nothing was sent.\n  pseudonymised file: {bundle}\n  token table (keep private): {key_csv}")
        return 0
    try:
        if not args.yes and sys.stdin.isatty():
            if input(f"Send the pseudonymised file to {client.base}? [y/N] ").strip().lower() not in ("y", "yes", "s", "si", "sí"):
                say("Nothing was sent.")
                return 1
        user = args.user or input("Portal user: ").strip()
        password = os.environ.get("SHADOWAI_PASSWORD") or getpass.getpass("Portal password: ")
        me = client.call("POST", "/api/login", {"user": user, "password": password})
        if me.get("admin"):
            raise SystemExit("Use the client's own account with the agent, not the admin account.")
        say("2/4 Sending the pseudonymised file …")
        made = client.call("POST", "/api/job", {})
        job, part = made["job"], int(made.get("part_bytes") or 3_000_000)
        seq = client.upload(job, bundle, 0, part, f"&name={BUNDLE_NAME}",
                            progress=lambda done, total: say(f"    {done / 1e6:.1f} of {total / 1e6:.1f} MB") if total > part else None)
        if args.assets:
            dept_csv = os.path.join(workdir, "assets.csv")
            if token_assets(assets, tokens, dept_csv):
                client.upload(job, dept_csv, seq, part, "&kind=assets")
        say("3/4 The portal is analysing …")
        status = {}
        try:
            status = client.call("POST", "/api/analyze", {"job": job, "org": args.org or me.get("name", ""), "lang": args.lang, "tz": args.tz or "",
                                                         "sanctioned": args.sanctioned, "agent": True}, timeout=900)
        except RuntimeError as exc:
            if str(exc)[:1] == "4":
                raise
        waited = 0
        while status.get("status") not in ("done", "error"):     # the request was cut off: ask until the portal reports the outcome
            if waited > 1500:
                raise SystemExit("The portal did not finish the analysis. Try again with fewer days of logs.")
            time.sleep(10)
            waited += 10
            status = next((j for j in client.call("GET", "/api/jobs")["jobs"] if j["id"] == job), {"status": "error", "error": "job not found"})
        if status["status"] == "error":
            raise SystemExit("The analysis failed on the portal: " + (status.get("error") or "unknown error"))
        say("4/4 Fetching the result and restoring real names on this computer …")
        res = json.loads(client.call("GET", f"/r/{job}/shadow_ai_data.json", raw=True))
    except RuntimeError as exc:
        raise SystemExit(f"Portal error: {exc}")
    finally:
        if not args.dry_run:
            for name in (BUNDLE_NAME, "assets.csv"):
                try:
                    os.remove(os.path.join(workdir, name))
                except OSError:
                    pass
            try:
                os.rmdir(workdir)
            except OSError:
                pass
    from .exports import write_outputs
    res = reidentify(res, tokens, assets, files, warnings)
    out = write_outputs(res, args.out)
    k = res["kpis"]
    print(f"\nAI services found : {k['services']} used by {k['ai_identities']} of {k['total_identities']} identities")
    print(f"Exposure          : {res['exposure']['level'].upper()} ({res['exposure']['score']}/100), {len(res['findings'])} findings")
    print("\nOn this computer, with real names:")
    for kind, path in out.items():
        print(f"  {kind:5} {path}")
    print(f"  key   {key_csv}  (token table; keep private)")
    print(f"\nOn the portal, with tokens only: {client.base}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
