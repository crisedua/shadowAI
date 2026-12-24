"""Turns a stream of Events into the audit model consumed by the report writers."""
from __future__ import annotations

import csv
import hashlib
import hmac
import ipaddress
import re
from collections import Counter, defaultdict
from datetime import datetime

from . import __version__
from .catalog import (AI_CATEGORY_RE, AI_HOST_HINT_RE, CATEGORY_ACTIVITY, PATH_ACTIVITIES, TAG_ACTIVITY, UA_RULES,
                      Catalog, registrable)
from .parsers import Event, is_private

UPLOAD_EVENT_BYTES = 1_000_000          # one record sending >= 1 MB is treated as a file/data upload
BUCKET_MIN = 5                          # activity is measured in 5-minute buckets
SESSION_GAP_BUCKETS = 6                 # >30 min of silence starts a new session
WORK_START, WORK_END = 7, 20            # local working hours, Mon-Fri
MAX_DEFERRED = 1_500_000
UA_VENDOR = {"Claude Code": "Anthropic", "OpenAI Codex": "OpenAI", "GitHub Copilot": "Microsoft / GitHub",
             "Gemini Code Assist / CLI": "Google"}
RISK_ORDER = {"low": 1, "medium": 2, "high": 3}


class Pair:
    """Usage of one service by one identity."""
    __slots__ = ("events", "allowed", "blocked", "sent", "rcvd", "first", "last", "buckets", "days", "acts",
                 "evid", "hosts", "offhours", "hours", "day_sent", "clients", "conf")

    def __init__(self):
        self.events = self.allowed = self.blocked = self.sent = self.rcvd = self.offhours = self.hours = 0
        self.first = self.last = None
        self.buckets, self.days = set(), set()
        self.acts, self.evid, self.hosts, self.clients = Counter(), Counter(), Counter(), Counter()
        self.day_sent = Counter()
        self.conf = 0

    def merge(self, o: "Pair"):
        for f in ("events", "allowed", "blocked", "sent", "rcvd", "offhours"):
            setattr(self, f, getattr(self, f) + getattr(o, f))
        self.hours |= o.hours
        self.conf = max(self.conf, o.conf)
        if o.first and (self.first is None or o.first < self.first):
            self.first = o.first
        if o.last and (self.last is None or o.last > self.last):
            self.last = o.last
        self.buckets |= o.buckets
        self.days |= o.days
        for f in ("acts", "evid", "hosts", "clients", "day_sent"):
            getattr(self, f).update(getattr(o, f))


def sessions_from_buckets(buckets):
    if not buckets:
        return 0
    b = sorted(buckets)
    return 1 + sum(1 for i in range(1, len(b)) if b[i] - b[i - 1] > SESSION_GAP_BUCKETS)


class Assets:
    """Optional directory: user / IP / CIDR -> display label and department."""

    def __init__(self, path=None):
        self.exact, self.nets = {}, []
        if not path:
            return
        with open(path, encoding="utf-8-sig", newline="") as fh:
            sample = fh.read(2048)
            fh.seek(0)
            delim = max(",;\t|", key=sample.count)
            for row in csv.reader(fh, delimiter=delim):
                if len(row) < 2 or not row[0].strip() or row[0].strip().lower() in ("match", "key", "ip", "user", "id"):
                    continue
                key = row[0].strip().lower()
                label = row[1].strip()
                dept = row[2].strip() if len(row) > 2 else ""
                if "/" in key:
                    try:
                        self.nets.append((ipaddress.ip_network(key, strict=False), label, dept))
                        continue
                    except ValueError:
                        pass
                self.exact[key] = (label, dept)
        self.nets.sort(key=lambda n: -n[0].prefixlen)

    def lookup(self, ident: str, ips=()):
        for key in (ident.lower(), *ips):
            hit = self.exact.get(key)
            if hit:
                return hit
        for ip in ((ident,) if ident[:1].isdigit() else ()) + tuple(ips):
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            for net, label, dept in self.nets:
                if addr.version == net.version and addr in net:
                    return ("", dept or label)
        return None


class Analyzer:
    def __init__(self, catalog: Catalog | None = None, sanctioned=(), anonymize=False, org="", assets: Assets | None = None,
                 keep_samples=True):
        self.catalog = catalog or Catalog()
        self.sanctioned = [s.strip().lower() for s in sanctioned if s.strip()]
        self.anonymize, self.org = anonymize, org
        self.assets = assets or Assets()
        self.keep_samples = keep_samples and not anonymize
        self.pairs: dict[tuple, Pair] = {}
        self.total_events = self.ai_events = self.no_ts = 0
        self.cov = Counter()
        self.all_idents = set()
        self.ident_ips = defaultdict(set)
        self.ip_users = defaultdict(Counter)
        self.daily = defaultdict(Counter)
        self.daily_users = defaultdict(set)
        self.heat = Counter()
        self.samples = defaultdict(list)
        self.uploads = []
        self.candidates = {}
        self._cand_cache = {}
        self.deferred = {}
        self.deferred_dropped = 0
        self.pdns_ai = defaultdict(set)
        self.pdns_other = set()
        self.ipcorr_events = 0
        self.min_ts = self.max_ts = None
        self.all_min = self.all_max = None

    # -- identity -------------------------------------------------------------------------
    @staticmethod
    def _user_key(user: str):
        u = user.strip().strip('"').lower()
        if "\\" in u:
            u = u.rsplit("\\", 1)[1]
        if "," in u:
            u = u.split(",", 1)[0].strip()
        return u or None

    def identity(self, ev: Event):
        user = self._user_key(ev.user) if ev.user else None
        if user and user not in ("-", "unknown", "anonymous", "n/a", "none", "system"):
            if ev.src:
                self.ip_users[ev.src][user] += 1
                self.ident_ips[user].add(ev.src)
            return user
        if ev.src:
            return ev.src
        if ev.device:
            return ev.device.lower()
        return "(unidentified)"

    # -- classification -------------------------------------------------------------------
    def classify(self, ev: Event):
        """Return (Service, activity, confidence 1-3, client label, evidence kind) or None."""
        cat = self.catalog
        svc = tag = None
        conf, evid = 1, ev.kind if ev.kind in ("dns", "http") else "flow"
        if ev.host:
            hit = cat.match_host(ev.host)
            if hit:
                svc, tag = hit
            if ev.path:
                hit = cat.match_path(ev.host, ev.path)
                if hit:
                    svc, tag = hit
                    conf = 3
        if svc is None and ev.app:
            svc = cat.match_app(ev.app)
            if svc:
                conf, evid = 3, "appid"
        if svc is None:
            if ev.host and ((ev.category and AI_CATEGORY_RE.search(ev.category)) or
                            (ev.app and AI_CATEGORY_RE.search(ev.app))):
                svc, evid = cat.dynamic_service(ev.host), "category"
            else:
                return None
        client = None
        ua_act = None
        if ev.ua:
            for rx, ua_svc, act, label in UA_RULES:
                if rx.search(ev.ua):
                    client, ua_act = label, act
                    if ua_svc and (UA_VENDOR.get(ua_svc) == svc.vendor or svc.name == ua_svc):
                        svc = cat.services[ua_svc]
                        tag = "code"
                    break
        activity = TAG_ACTIVITY.get(tag) if tag else None
        if activity:
            conf = max(conf, 2)
        else:
            activity = CATEGORY_ACTIVITY.get(svc.category, "unknown")
            if svc.category not in ("chat", "uncatalogued", "extension"):
                conf = max(conf, 2)                       # single-purpose tool: purpose is inherent
        if ev.path:
            for rx, act in PATH_ACTIVITIES:
                if rx.search(ev.path):
                    generic = activity in ("chat", "unknown", "browse", "api")
                    if act in ("upload", "auth") or generic or (act in ("image", "audio") and svc.category != "coding"):
                        if not (act == "api" and svc.category == "coding"):
                            activity = act
                    conf = 3
                    break
        if ua_act and activity in ("chat", "api", "browse", "unknown", "coding"):
            if ua_act == "coding" or (ua_act == "api" and activity != "coding"):
                activity = ua_act
            conf = 3
        if ev.sent >= UPLOAD_EVENT_BYTES and activity in ("chat", "browse", "unknown", "productivity", "writing",
                                                         "translation", "search", "api", "coding", "meeting"):
            if activity not in ("api", "coding", "meeting"):
                activity = "upload"
            conf = max(conf, 2)
        return svc, activity, conf, client, evid

    # -- ingestion ------------------------------------------------------------------------
    def add(self, ev: Event, n: int = 1, corr=False):
        if ev.kind == "dnsanswer":
            self._learn_dns(ev, self.catalog.match_host(ev.host) if ev.host else None)
            return
        self.total_events += n
        ident = self.identity(ev)
        self.all_idents.add(ident)
        ts = ev.ts
        cov = Counter() if corr else self.cov
        if ev.user:
            cov["user"] += n
        if ev.sent or ev.rcvd:
            cov["bytes"] += n
        if ev.host:
            cov["host"] += n
        if ts:
            cov["ts"] += n
            if self.all_min is None or ts < self.all_min:
                self.all_min = ts
            if self.all_max is None or ts > self.all_max:
                self.all_max = ts
        if ev.path:
            cov["path"] += n
        if ev.ua:
            cov["ua"] += n
        res = self.classify(ev)
        if ev.answers and ev.host:
            self._learn_dns(ev, res)
        if res is None:
            if ev.host:
                self._candidate(ev.host, ident, n)
            elif ev.dst_ip and not corr and not is_private(ev.dst_ip):
                self._defer(ev, ident, n)
            return
        svc, activity, conf, client, evid = res
        if corr:
            evid, conf = "ipcorr", 1
        self.ai_events += n
        key = (ident, svc.name)
        p = self.pairs.get(key)
        if p is None:
            p = self.pairs[key] = Pair()
        p.events += n
        if ev.action == "blocked":
            p.blocked += n
        else:
            p.allowed += n
        p.sent += ev.sent
        p.rcvd += ev.rcvd
        p.acts[activity] += n
        p.evid[evid] += n
        if conf > p.conf:
            p.conf = conf
        if ev.host:
            p.hosts[ev.host] += n
        if client:
            p.clients[client] += n
        if ts:
            if p.first is None or ts < p.first:
                p.first = ts
            if p.last is None or ts > p.last:
                p.last = ts
            if self.min_ts is None or ts < self.min_ts:
                self.min_ts = ts
            if self.max_ts is None or ts > self.max_ts:
                self.max_ts = ts
            day = ts.date()
            p.days.add(day)
            p.buckets.add(int(ts.timestamp()) // (BUCKET_MIN * 60))
            p.hours |= 1 << ts.hour
            wd = ts.weekday()
            if wd >= 5 or ts.hour < WORK_START or ts.hour >= WORK_END:
                p.offhours += n
            self.daily[day][svc.name] += n
            self.daily_users[day].add(ident)
            self.heat[(wd, ts.hour)] += n
            if ev.sent:
                p.day_sent[day] += ev.sent
        else:
            self.no_ts += n
        if ev.sent >= UPLOAD_EVENT_BYTES:
            self.uploads.append((ev.sent, ident, svc.name, ts, ev.host or ev.dst_ip or ""))
            if len(self.uploads) > 400:
                self.uploads.sort(reverse=True, key=lambda u: u[0])
                del self.uploads[200:]
        if self.keep_samples and ev.raw:
            lst = self.samples[svc.name]
            if len(lst) < 3:
                lst.append(ev.raw[:400])

    def _learn_dns(self, ev, res):
        svc = res[0] if res else None
        for ip in ev.answers or ():
            if svc is not None:
                self.pdns_ai[ip].add(svc.name)
            elif len(self.pdns_other) < 2_000_000:
                self.pdns_other.add(ip)

    def _candidate(self, host, ident, n):
        verdict = self._cand_cache.get(host)
        if verdict is None:
            dom = registrable(host)
            verdict = dom if AI_HOST_HINT_RE.search(dom) or AI_HOST_HINT_RE.search(host.split(".")[0] + ".") else ""
            if len(self._cand_cache) > 500_000:
                self._cand_cache.clear()
            self._cand_cache[host] = verdict
        if verdict:
            c = self.candidates.get(verdict)
            if c is None:
                if len(self.candidates) > 20_000:
                    return
                c = self.candidates[verdict] = [0, set(), host]
            c[0] += n
            if len(c[1]) < 500:
                c[1].add(ident)

    def _defer(self, ev, ident, n):
        hour = ev.ts.replace(minute=0, second=0, microsecond=0) if ev.ts else None
        key = (ident, ev.src, ev.user, ev.dst_ip, ev.port, hour, ev.action)
        d = self.deferred.get(key)
        if d is None:
            if len(self.deferred) >= MAX_DEFERRED:
                self.deferred_dropped += n
                return
            d = self.deferred[key] = [0, 0, 0]
        d[0] += n
        d[1] += ev.sent
        d[2] += ev.rcvd

    # -- finalisation ---------------------------------------------------------------------
    def _correlate_ip_flows(self):
        """Attribute IP-only flows using DNS answers seen in the same data set (passive DNS)."""
        usable = {ip: next(iter(s)) for ip, s in self.pdns_ai.items() if len(s) == 1 and ip not in self.pdns_other}
        if not usable:
            return
        for (ident, src, user, dst_ip, port, hour, action), (n, sent, rcvd) in self.deferred.items():
            name = usable.get(dst_ip)
            if not name:
                continue
            svc = self.catalog.services[name]
            ev = Event()
            ev.src, ev.user, ev.dst_ip, ev.port, ev.ts, ev.action = src, user, dst_ip, port, hour, action
            ev.sent, ev.rcvd = sent, rcvd
            ev.host = svc.domains[0] if svc.domains else None
            self.total_events -= n                       # already counted when first seen
            self.add(ev, n, corr=True)
            self.ipcorr_events += n

    def _merge_identities(self):
        """Fold IP-only identities into the user who owns that IP elsewhere in the logs."""
        remap = {}
        for ip, users in self.ip_users.items():
            total = sum(users.values())
            user, cnt = users.most_common(1)[0]
            if cnt / total >= 0.9:
                remap[ip] = user
        if not remap:
            return 0
        merged = set()
        for (ident, svc) in list(self.pairs):
            target = remap.get(ident)
            if target:
                p = self.pairs.pop((ident, svc))
                dest = self.pairs.get((target, svc))
                if dest is None:
                    self.pairs[(target, svc)] = p
                else:
                    dest.merge(p)
                merged.add(ident)
        self.all_idents = {remap.get(i, i) for i in self.all_idents}
        for day, s in self.daily_users.items():
            self.daily_users[day] = {remap.get(i, i) for i in s}
        self.uploads = [(b, remap.get(i, i), s, t, h) for b, i, s, t, h in self.uploads]
        for c in self.candidates.values():
            c[1] = {remap.get(i, i) for i in c[1]}
        return len(merged)

    def _label(self, ident):
        if not self.anonymize or ident == "(unidentified)":
            return ident
        digest = hmac.new((self.org or "shadowai").encode(), ident.encode(), hashlib.sha256).hexdigest()[:8]
        return ("Host-" if re.match(r"^[\d.:a-f]+$", ident) else "User-") + digest

    def is_sanctioned(self, svc):
        for s in self.sanctioned:
            if s == svc.name.lower() or s == svc.vendor.lower() or (len(s) >= 4 and s in svc.name.lower()):
                return True
        return False

    def finalize(self, meta=None):
        self._correlate_ip_flows()
        merged = self._merge_identities()
        cat = self.catalog
        iso = lambda d: d.isoformat(sep=" ", timespec="seconds") if isinstance(d, datetime) else (d.isoformat() if d else None)
        services, idents = {}, {}
        pairs_out = []
        for (ident, name), p in self.pairs.items():
            svc = cat.services[name]
            s = services.setdefault(name, {"pair": Pair(), "ids": set(), "buckets": 0})
            s["pair"].merge(p)
            s["buckets"] += len(p.buckets)
            s["ids"].add(ident)
            i = idents.setdefault(ident, {"pair": Pair(), "svcs": {}})
            i["pair"].merge(p)
            i["svcs"][name] = p
        # ---- services
        svc_rows = []
        for name, s in services.items():
            svc, p = cat.services[name], s["pair"]
            evid = p.evid
            strength = "confirmed" if (evid["http"] or evid["flow"] or evid["appid"] or evid["category"]) else \
                ("dns_only" if evid["dns"] else "ip_correlation")
            svc_rows.append({
                "name": name, "vendor": svc.vendor, "category": svc.category, "risk": svc.risk, "reason": svc.reason,
                "origin": svc.origin, "sanctioned": self.is_sanctioned(svc), "dynamic": svc.dynamic,
                "events": p.events, "allowed": p.allowed, "blocked": p.blocked, "identities": len(s["ids"]),
                "bytes_out": p.sent, "bytes_in": p.rcvd, "first": iso(p.first), "last": iso(p.last),
                "active_days": len(p.days), "activities": dict(p.acts.most_common()),
                "top_hosts": [h for h, _ in p.hosts.most_common(5)], "evidence": dict(evid), "strength": strength,
                "est_hours": round(s["buckets"] * BUCKET_MIN / 60, 1),
                "clients": dict(p.clients.most_common(4)), "offhours": p.offhours,
                "samples": self.samples.get(name, []),
            })
        svc_rows.sort(key=lambda r: (-r["events"], r["name"]))
        # ---- identities
        id_rows = []
        dept_agg = defaultdict(lambda: {"events": 0, "ids": set(), "svcs": set(), "bytes_out": 0, "blocked": 0, "high": 0})
        for ident, i in idents.items():
            p = i["pair"]
            asset = self.assets.lookup(ident, tuple(self.ident_ips.get(ident, ())))
            dept = asset[1] if asset else ""
            names = sorted(i["svcs"], key=lambda n: -i["svcs"][n].events)
            risks = [cat.services[n].risk for n in names]
            unsanc = [n for n in names if not self.is_sanctioned(cat.services[n])]
            score = (sum({"low": 1, "medium": 3, "high": 8}[r] for r in risks)
                     + min(20, p.sent / 5e6) + (5 if p.blocked and p.allowed else 0) + len(unsanc))
            kind = "ip" if re.match(r"^\d+\.\d+\.\d+\.\d+$|^[0-9a-f:]+:[0-9a-f:]*$", ident) else "user"
            id_rows.append({
                "id": self._label(ident), "kind": kind, "name": (asset[0] if asset and not self.anonymize else ""),
                "department": dept, "events": p.events, "allowed": p.allowed, "blocked": p.blocked,
                "services": names, "n_services": len(names), "bytes_out": p.sent, "bytes_in": p.rcvd,
                "first": iso(p.first), "last": iso(p.last), "active_days": len(p.days),
                "est_hours": round(len(p.buckets) * BUCKET_MIN / 60, 1), "sessions": sessions_from_buckets(p.buckets),
                "activities": dict(p.acts.most_common()), "clients": dict(p.clients.most_common(3)),
                "highest_risk": max(risks, key=RISK_ORDER.get), "risk_score": round(score, 1),
                "offhours_pct": round(100 * p.offhours / p.events, 1) if p.events else 0,
                "hours_active": bin(p.hours).count("1"), "conf": p.conf,
            })
            d = dept_agg[dept or "(unmapped)"]
            d["events"] += p.events
            d["ids"].add(ident)
            d["svcs"].update(names)
            d["bytes_out"] += p.sent
            d["blocked"] += p.blocked
            d["high"] += sum(1 for r in risks if r == "high")
            for name, pp in i["svcs"].items():
                svc = cat.services[name]
                pairs_out.append({
                    "identity": self._label(ident), "department": dept, "service": name, "category": svc.category,
                    "risk": svc.risk, "events": pp.events, "allowed": pp.allowed, "blocked": pp.blocked,
                    "bytes_out": pp.sent, "bytes_in": pp.rcvd, "first": iso(pp.first), "last": iso(pp.last),
                    "active_days": len(pp.days), "sessions": sessions_from_buckets(pp.buckets),
                    "est_minutes": len(pp.buckets) * BUCKET_MIN, "top_activity": pp.acts.most_common(1)[0][0],
                    "activities": dict(pp.acts), "evidence": dict(pp.evid), "confidence": pp.conf,
                    "max_day_bytes_out": max(pp.day_sent.values(), default=0),
                    "max_day": (max(pp.day_sent, key=pp.day_sent.get).isoformat() if pp.day_sent else None),
                    "offhours": pp.offhours, "hours_active": bin(pp.hours).count("1"),
                    "clients": dict(pp.clients.most_common(3)),
                })
        id_rows.sort(key=lambda r: (-r["events"], r["id"]))
        pairs_out.sort(key=lambda r: -r["events"])
        # ---- categories and activities
        cats, acts = {}, {}
        for r in svc_rows:
            c = cats.setdefault(r["category"], {"key": r["category"], "events": 0, "services": 0, "bytes_out": 0, "ids": set()})
            c["events"] += r["events"]
            c["services"] += 1
            c["bytes_out"] += r["bytes_out"]
        for (ident, name), p in self.pairs.items():
            cats[cat.services[name].category]["ids"].add(ident)
            for act, n in p.acts.items():
                a = acts.setdefault(act, {"key": act, "events": 0, "ids": set(), "svcs": Counter(), "conf": Counter()})
                a["events"] += n
                a["ids"].add(ident)
                a["svcs"][name] += n
                a["conf"][p.conf] += n
        cat_rows = sorted(({**{k_: v for k_, v in c.items() if k_ != "ids"}, "identities": len(c["ids"])} for c in cats.values()),
                          key=lambda c: -c["events"])
        act_rows = []
        for a in acts.values():
            conf = a["conf"]
            lvl = "high" if conf[3] >= 0.5 * a["events"] else ("medium" if (conf[3] + conf[2]) >= 0.5 * a["events"] else "low")
            act_rows.append({"key": a["key"], "events": a["events"], "identities": len(a["ids"]),
                             "top_services": [n for n, _ in a["svcs"].most_common(4)], "confidence": lvl})
        act_rows.sort(key=lambda a: -a["events"])
        # ---- timeline
        days = sorted(self.daily)
        top_names = [r["name"] for r in svc_rows[:7]]
        timeline = {"days": [d.isoformat() for d in days],
                    "total": [sum(self.daily[d].values()) for d in days],
                    "users": [len(self.daily_users[d]) for d in days],
                    "series": {n: [self.daily[d].get(n, 0) for d in days] for n in top_names}}
        heat = [[self.heat.get((wd, h), 0) for h in range(24)] for wd in range(7)]
        self.uploads.sort(reverse=True, key=lambda u: u[0])
        uploads = [{"bytes_out": b, "identity": self._label(i), "service": s, "time": iso(t), "host": h}
                   for b, i, s, t, h in self.uploads[:25]]
        day_uploads = sorted(((r["max_day_bytes_out"], r["identity"], r["service"], r["max_day"]) for r in pairs_out
                              if r["max_day_bytes_out"]), reverse=True)[:25]
        cands = sorted(({"domain": d, "events": c[0], "identities": len(c[1]), "example_host": c[2]}
                        for d, c in self.candidates.items()), key=lambda c: -c["events"])[:40]
        depts = sorted(({"department": k, "events": v["events"], "identities": len(v["ids"]), "services": len(v["svcs"]),
                         "bytes_out": v["bytes_out"], "blocked": v["blocked"], "high_risk_uses": v["high"]}
                        for k, v in dept_agg.items()), key=lambda d: -d["events"])
        # ---- KPIs
        ai_ids = len(idents)
        total_ids = max(len(self.all_idents), ai_ids)
        ev_total = sum(r["events"] for r in svc_rows)
        unsanc = [r for r in svc_rows if not r["sanctioned"]]
        offhours = sum(r["offhours"] for r in svc_rows)
        te = max(self.total_events, 1)
        kpis = {
            "services": len(svc_rows), "vendors": len({r["vendor"] for r in svc_rows}),
            "ai_events": ev_total, "total_events": self.total_events,
            "ai_share_pct": round(100 * ev_total / te, 2),
            "ai_identities": ai_ids, "total_identities": total_ids,
            "adoption_pct": round(100 * ai_ids / total_ids, 1) if total_ids else 0,
            "bytes_out": sum(r["bytes_out"] for r in svc_rows), "bytes_in": sum(r["bytes_in"] for r in svc_rows),
            "blocked_events": sum(r["blocked"] for r in svc_rows),
            "blocked_pct": round(100 * sum(r["blocked"] for r in svc_rows) / ev_total, 1) if ev_total else 0,
            "sanctioned_defined": bool(self.sanctioned),
            "unsanctioned_services": len(unsanc),
            "unsanctioned_event_pct": round(100 * sum(r["events"] for r in unsanc) / ev_total, 1) if ev_total else 0,
            "high_risk_services": sum(1 for r in svc_rows if r["risk"] == "high"),
            "high_risk_identities": sum(1 for r in id_rows if r["highest_risk"] == "high"),
            "est_active_hours": round(sum(r["est_hours"] for r in id_rows), 1),
            "offhours_pct": round(100 * offhours / ev_total, 1) if ev_total else 0,
            "avg_services_per_user": round(sum(r["n_services"] for r in id_rows) / ai_ids, 1) if ai_ids else 0,
        }
        period_days = ((self.max_ts.date() - self.min_ts.date()).days + 1) if self.min_ts else 0
        result = {
            "meta": {"org": self.org, "generated": datetime.now().isoformat(timespec="seconds"), "version": __version__,
                     "period_start": iso(self.min_ts), "period_end": iso(self.max_ts), "period_days": period_days,
                     "log_start": iso(self.all_min), "log_end": iso(self.all_max),
                     "sanctioned": self.sanctioned, "anonymized": self.anonymize, "catalog_size": len(cat.services),
                     "work_hours": [WORK_START, WORK_END], **(meta or {})},
            "kpis": kpis, "services": svc_rows, "categories": cat_rows, "activities": act_rows,
            "identities": id_rows, "departments": depts if len(depts) > 1 or (depts and depts[0]["department"] != "(unmapped)") else [],
            "pairs": pairs_out, "timeline": timeline, "heatmap": heat, "uploads": uploads,
            "day_uploads": [{"bytes_out": b, "identity": i, "service": s, "day": d} for b, i, s, d in day_uploads],
            "candidates": cands,
            "coverage": {k: round(100 * self.cov[k] / te, 1) for k in ("user", "bytes", "host", "ts", "path", "ua")},
            "correlation": {"identities_merged": merged, "ip_flows_attributed": self.ipcorr_events,
                            "ip_only_flows_unresolved": sum(v[0] for v in self.deferred.values()) - self.ipcorr_events,
                            "no_timestamp_events": self.no_ts},
        }
        return result
