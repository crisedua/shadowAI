"""Format-agnostic log parsing.

Every line is dispatched independently (a syslog file can mix vendors), with
file-level state only for header-driven formats (W3C, Zeek, delimited, JSON
documents). Anything unrecognised goes through a generic extractor, so a line
that mentions an AI hostname is never silently lost.
"""
from __future__ import annotations

import collections
import csv
import io
import json
import re
from urllib.parse import urlsplit

import itertools

from .timeparse import find_ts, parse_ts, set_day_first, sniff_day_first

MAX_JSON_DOC = 400 * 1024 * 1024


class Event:
    __slots__ = ("ts", "src", "user", "device", "host", "dst_ip", "port", "path", "method", "action",
                 "sent", "rcvd", "total", "app", "category", "ua", "kind", "fmt", "answers", "raw")

    def __init__(self):
        self.ts = self.src = self.user = self.device = self.host = self.dst_ip = None
        self.port = self.path = self.method = self.app = self.category = self.ua = None
        self.action = "observed"
        self.sent = self.rcvd = self.total = 0
        self.kind = "flow"
        self.fmt = "generic"
        self.answers = None
        self.raw = ""


# ---------------------------------------------------------------------------------------
# Agent bundle: events already parsed and pseudonymised on the client's machine (see agent.py)
# ---------------------------------------------------------------------------------------
BUNDLE_PREFIX = '{"sa":1'
BUNDLE_FIELDS = {"s": "src", "u": "user", "d": "device", "h": "host", "i": "dst_ip", "p": "port", "pa": "path", "m": "method",
                 "ap": "app", "c": "category", "ua": "ua"}


def bundle_event(line):
    """Decode one bundle line into an Event, or None when it is malformed."""
    from datetime import datetime
    try:
        obj = json.loads(line)
        ev = Event()
        if obj.get("t"):
            ev.ts = datetime.fromisoformat(obj["t"])
        for short, name in BUNDLE_FIELDS.items():
            value = obj.get(short)
            if value is not None:
                setattr(ev, name, str(value)[:600])
        ev.action = obj.get("a") if obj.get("a") in ("allowed", "blocked", "observed") else "observed"
        ev.sent, ev.rcvd, ev.total = int(obj.get("o") or 0), int(obj.get("r") or 0), int(obj.get("tot") or 0)
        ev.kind = str(obj.get("k") or "flow")[:12]
        ev.fmt = str(obj.get("f") or "bundle")[:40]
        if obj.get("an"):
            ev.answers = [str(x)[:64] for x in obj["an"][:64]]
        return ev
    except (ValueError, TypeError, AttributeError):
        return None


# ---------------------------------------------------------------------------------------
# Field-name aliases (keys are compared lowercase with non-alphanumerics removed)
# ---------------------------------------------------------------------------------------
ALIASES = {
    "ts": "fecha fechahora hora timestamp eventtime time ts datetime date rt start starttime receivetime generatedtime devtime logtime "
          "eventtimestamp timegenerated datetimeutc flowstart eventreceivedtime logdate requesttime timestamputc "
          "edgestarttimestamp createdat occurred when utctime localtime timestampiso deviceReceiptTime itime".lower(),
    "src": "iporigen origen direccionorigen iporigin ipcliente direccionip srcip sourceip src sourceaddress srcaddr clientip cip idorigh client srcipaddr sourceipaddress "
           "clientaddress origh internalip saddr sourceipv4 srcipaddress clientipaddress srcendpointip ipsrc "
           "sourceip4 srcipv4 clientsourceip srcaddress localaddress privateip originalclientip cipaddr clientsrcip "
           "source ipaddress sourcehost remoteaddr",
    "dst_ip": "ipdestino destino direcciondestino dstip destinationip dst destinationaddress dstaddr destip idresph serverip dstipaddr "
              "destinationipaddress daddr dstendpointip rip ssupplierip destinationipv4 dstipaddress ipdst "
              "dstaddress serveraddress resolvedip destinationip4 dstipv4 sip remoteip destination",
    "host": "dominio hostdestino sitio servidor sni tlssni serversni servername sslsni tlsservername servernameindication cshost host dsthost "
            "desthost destinationhostname dhost destinationhost dsthostname desthostname httphost httphostname "
            "urlhost urldomain urlhostname requesthost hostheader fqdn destinationfqdn dstfqdn targetfqdn "
            "dstdomain destinationdomain requestdomain dstname rhost hostname domain domainname site sitename "
            "destinationdnsdomain destinationname remotehost",
    "query": "query qname queryname dnsquery rrname questionname dnsquestionname dnsrrname querydomain "
             "dnsquestion requestedname question",
    "url": "url requesturl request urlfull urloriginal fullurl httpurl targeturl uri requesturi csuri misc "
           "arg urlname requestedurl httprequesturl destinationurl referrerurl originalurl",
    "path": "urlpath csuristem path uripath csuripath requestpath httppath",
    "user": "usuario nombreusuario correo user srcuser suser username csusername login userid account userprincipalname upn sourceusername "
            "srcusername unauthuser email useremail identity identities clientuser authuser sourceuser "
            "xauthenticateduser authenticateduser loginname usrname principal actoruser samaccountname "
            "userdisplayname useridentity employee mostgranularidentity policyidentity",
    "device": "equipo nombreequipo srcname srchost shost sourcehostname clienthostname devicename computername clientname "
              "machinename endpointname srchostname sourcehost workstation",
    "port": "puertodestino puerto dstport dpt destinationport destport dport idrespp serverport dstendpointport destinationtransportport rport",
    "action": "accion estado resultado action act disposition verdict utmaction policyaction fwaction decision eventaction sfilterresult "
              "filterresult outcome result alertaction access ruleaction finalaction requestaction resultcode "
              "squidaction cacheresult status",
    "sent": "sent bytesenviados enviados bytessubidos sentbyte bytessent out bytesout srcbytes origbytes origipbytes csbytes requestsize txbytes upload "
            "sendbytes bytestoserver clientbytes outbytes bytesuploaded requestbytes sentbytes reqsize "
            "sourcebytes uploadbytes requestbodylen bytesfromclient clienttoserverbytes requestlength "
            "outboundbytes bytessenttoserver totalbytessent uploadsize",
    "rcvd": "rcvd received bytesrecibidos recibidos bytesdescargados rcvdbyte bytesreceived in bytesin dstbytes respbytes respipbytes scbytes responsesize rxbytes "
            "download bytestoclient serverbytes inbytes recvbytes receivedbytes respsize destinationbytes "
            "bytesrecv rcvdbytes bytesdownloaded responsebytes responsebodylen bytesfromserver "
            "servertoclientbytes responselength inboundbytes totalbytesrcvd downloadsize",
    "total": "bytes totalbytes sessionbytes size networkbytes bytestotal totalsize",
    "app": "aplicacion app application appname applicationname networkapplication cloudapplication cloudapp appid "
           "webapplication applicationid saasapp appdetected",
    "category": "categoria category urlcategory catdesc appcat urlcat categories cscategories categoryname urlcategories "
                "webcategory urlclass urlsupercategory contentcategories requestcategory cat appcategory "
                "urlcategorylist scfiltercategory filtercategory appclass contentcategory categorydescription",
    "ua": "useragent csuseragent requestclientapplication httpuseragent agent ua useragentoriginal clientua "
          "browser useragentname",
    "method": "method csmethod requestmethod httpmethod httprequestmethod verb",
}
ALIASES = {k: v.split() for k, v in ALIASES.items()}
_NORM = re.compile(r"[^a-z0-9]")
_VOCAB = {a for v in ALIASES.values() for a in v}

_EMPTY = {"", "-", "--", "n/a", "na", "none", "null", "unknown", "nil", "(empty)", "(null)", "undefined", "0.0.0.0", "::"}
_IP4 = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
_IP_ANY = re.compile(r"(?<![\w.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\w]|\.\d)")
_FQDN = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}$")
_FQDN_ANY = re.compile(r"(?<![\w@.-])((?:[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24})(?![\w-])")
_URL_ANY = re.compile(r"\b(?:https?|wss?)://[^\s\"'<>|,;\]]+", re.I)
_BAD_TLD = {"log", "exe", "dll", "conf", "txt", "html", "htm", "php", "js", "css", "png", "jpg", "gif", "json", "xml",
            "local", "lan", "internal", "corp", "home", "localdomain", "arpa", "gz", "asp", "aspx",
            "jsp", "ico", "svg", "woff", "pdf", "csv", "dat", "tmp", "bak", "cfg", "ini", "yml", "yaml", "jar"}
_BLOCK = re.compile(r"\b(block(ed|[-_ ]?url|[-_ ]?continue)?|den(y|ied)|drop(ped)?|reject(ed)?|refused|prevent(ed)?|"
                    r"reset-(both|client|server)|sinkhole|quarantine|forbidden|disallow(ed)?|filtered|nxdomain-policy)\b|"
                    r"_DENIED|\[UFW BLOCK\]", re.I)
_ALLOW = re.compile(r"\b(allow(ed)?|accept(ed)?|permit(ted)?|pass(ed|through)?|ok|success|observed|alert|continue|"
                    r"detect(ed)?|monitor(ed)?|tunnel|built|close|timeout|client-rst|server-rst|noerror|start|end|"
                    r"forward(ed)?|proxied|cleaned?)\b|TCP_|NONE/2|\[UFW ALLOW\]", re.I)
_FGT_ALLOWED = {"client-rst", "server-rst", "close", "timeout", "accept", "start", "ip-conn", "dns", "passthrough"}

_KV = re.compile(r'([A-Za-z_][\w.\-()]*)=("(?:[^"\\]|\\.)*"|\'[^\']*\'|\[[^\]]*\]|[^\s,;]*)')
_CP_KV = re.compile(r'(\w+):"([^"]*)"')
_COLON_KV = re.compile(r"(\w+): ([^,]*)(?:,|$)")
_CEF_KEY = re.compile(r"(?:^|\s)([A-Za-z][\w.\-]*)=")
_QUOTED_TOK = re.compile(r'"((?:[^"\\]|\\.)*)"|(\S+)')
_SQUID = re.compile(r"^\s*(\d{9,10}\.\d{1,6})\s+(-?\d+)\s+(\S+)\s+([A-Z_]+)/(\d{3})\s+(\d+)\s+([A-Z_]+)\s+(\S+)\s+(\S+)\s*(\S*)\s*(\S*)")
_CLF = re.compile(r'^(\S+) (\S+) (\S+) \[([^\]]+)\] "([A-Z_]+) (\S+)[^"]*" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?')
_DNSMASQ = re.compile(r"query\[(\w+)\]\s+(\S+)\s+from\s+(\S+)")
_DNSMASQ_REPLY = re.compile(r"\b(?:reply|cached)\s+(\S+)\s+is\s+(\d+\.\d+\.\d+\.\d+)")
_BIND = re.compile(r"client\s+(?:@\S+\s+)?([0-9a-fA-F:.]+)#\d+(?:\s+\(([^)]+)\))?:\s+(?:view\s+\S+:\s+)?query:\s+(\S+)\s+IN\s+(\w+)")
_UNBOUND = re.compile(r"\binfo:\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+?)\.?\s+(A|AAAA|HTTPS|CNAME|TXT|MX|SRV|PTR)\s+IN\b")
_WINDNS = re.compile(r"\b(Rcv|Snd)\s+(\d+\.\d+\.\d+\.\d+)\s+.*?\]\s+(\w+)\s+((?:\(\d+\)[\w-]+)+\(0\))")
_ASA = re.compile(r"%(?:ASA|FTD|PIX|FWSM)-\d-(\d{6}):\s*(.*)")
_ASA_EP = re.compile(r"([\w.-]+)[:/](\d+\.\d+\.\d+\.\d+)[/(](\d+)\)?")
_ASA_URL = re.compile(r"(\d+\.\d+\.\d+\.\d+)\s+(Accessed|Access denied)\s+URL\s+(\d+\.\d+\.\d+\.\d+):(\S+)", re.I)
_ASA_USER = re.compile(r"\(([\w.-]+\\[\w.$-]+)\)|user\s+'([^']+)'")
_USER_ANY = re.compile(r"\b(?:user(?:name)?|usr|login|account|suser)\s*[=:]\s*\"?([\w.@\\$-]{2,64})", re.I)
_JSON_WRAPPERS = {"records", "events", "logs", "items", "data", "results", "hits", "value", "entries", "rows", "logevents"}
_PAN_TYPES = {"TRAFFIC", "THREAT", "URL", "DECRYPTION", "WILDFIRE", "DATA"}
_PAN_DATE = re.compile(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d$")
_SYSLOG_PREFIX_JSON = re.compile(r'[{\[]\s*"')


def norm_key(k: str) -> str:
    return _NORM.sub("", k.lower())


def is_private(ip: str) -> bool:
    m = _IP4.match(ip)
    if not m:
        low = ip.lower()
        return low.startswith(("fc", "fd", "fe80")) or low == "::1"
    a, b = int(m.group(1)), int(m.group(2))
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or a == 127 or \
        (a == 169 and b == 254) or (a == 100 and 64 <= b <= 127)


def clean_host(value):
    """Normalise something that should be a hostname; return None if it is not one."""
    if not value:
        return None
    h = str(value).strip().strip("\"'[]()<>").lower().rstrip(".")
    if "://" in h:
        h = h.split("://", 1)[1]
    h = h.split("/", 1)[0].split("?", 1)[0]
    if "@" in h:
        h = h.rsplit("@", 1)[1]
    if h.count(":") == 1:
        h = h.split(":", 1)[0]
    if h.startswith("*."):
        h = h[2:]
    if not _FQDN.match(h) or h.rsplit(".", 1)[1] in _BAD_TLD:
        return None
    return h


_IP4_HEAD = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?:[:/#].*)?$")
_IP6 = re.compile(r"^[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,7}(:\d{1,3}(\.\d{1,3}){3})?$")


def clean_ip(value):
    if not value:
        return None
    v = str(value).strip().strip("\"'[]()")
    m = _IP4_HEAD.match(v)                       # 10.0.0.5, 10.0.0.5:51234, 10.0.0.5:51234:X0, 10.0.0.5/24
    if m:
        ip = m.group(1)
        if ip == "0.0.0.0" or any(int(o) > 255 for o in ip.split(".")):
            return None
        return ip
    v = v.lower().split("%", 1)[0].split("/", 1)[0]
    if v.count(":") >= 2 and _IP6.match(v) and v != "::":
        return v
    return None


def to_int(value) -> int:
    if value is None or value == "":
        return 0
    if isinstance(value, (int, float)):
        return int(value) if value > 0 else 0
    try:
        return max(0, int(float(str(value).strip().strip('"').replace(",", ""))))
    except ValueError:
        return 0


def norm_action(value, default="observed"):
    if value is None:
        return default
    v = str(value).strip().lower()
    if not v or v in _EMPTY:
        return default
    if v in _FGT_ALLOWED:
        return "allowed"
    if _BLOCK.search(v) or v in ("403", "407", "451", "0x0", "false"):
        return "blocked"
    if _ALLOW.search(v) or v in ("true", "1", "200", "tcp_miss", "tcp_hit"):
        return "allowed"
    if v.isdigit():
        code = int(v)
        if 100 <= code < 600:
            return "blocked" if code in (403, 407, 451) else "allowed"
    return default


def split_url(ev: Event, url: str):
    """Fill host/path from a URL-ish string ('https://h/p', 'h/p', 'h:443', '/p')."""
    url = url.strip().strip('"')
    if not url or url in _EMPTY:
        return
    if "://" in url:
        try:
            parts = urlsplit(url)
        except ValueError:
            return
        host = clean_host(parts.hostname or "")
        if host and not ev.host:
            ev.host = host
        if parts.port and not ev.port:
            ev.port = str(parts.port)
        ev.path = ev.path or (parts.path + ("?" + parts.query if parts.query else "")) or "/"
    elif url.startswith("/"):
        ev.path = ev.path or url
    else:
        head, sep, tail = url.partition("/")
        host = clean_host(head)
        if host:
            if not ev.host:
                ev.host = host
            if sep:
                ev.path = ev.path or "/" + tail
        elif not ev.path and sep:
            ev.path = url


class Normalizer:
    """Maps arbitrary key/value records onto Event using the alias tables."""

    def __init__(self):
        self._cache = {}

    def _plan(self, keys):
        normed = {}
        for k in keys:
            nk = norm_key(k)
            normed.setdefault(nk, k)
            if "." in k or "_" in k or "-" in k:          # leaf of dotted / prefixed names
                leaf = norm_key(re.split(r"[.]", k)[-1])
                normed.setdefault(leaf, k)
        plan = {}
        for field, aliases in ALIASES.items():
            found = [normed[a] for a in aliases if a in normed]
            if found:
                plan[field] = found
        if "date" in normed and "time" in normed:
            plan["_datetime"] = [normed["date"], normed["time"]]
        return plan

    def apply(self, rec: dict, fmt: str, raw: str, default_year=None) -> Event:
        sig = tuple(rec)
        plan = self._cache.get(sig)
        if plan is None:
            if len(self._cache) > 5000:
                self._cache.clear()
            plan = self._cache[sig] = self._plan(sig)

        def first(field):
            for k in plan.get(field, ()):
                v = rec.get(k)
                if v is None:
                    continue
                if not isinstance(v, str):
                    return v
                v = v.strip().strip('"')
                if v.lower() not in _EMPTY:
                    return v
            return None

        ev = Event()
        ev.fmt, ev.raw = fmt, raw
        # --- time
        if "_datetime" in plan:
            d, t = (rec.get(k) for k in plan["_datetime"])
            if d and t:
                ev.ts = parse_ts(f"{d} {t}", default_year)
        if ev.ts is None:
            for k in plan.get("ts", ()):
                ev.ts = parse_ts(rec.get(k), default_year)
                if ev.ts:
                    break
        # --- endpoints
        for k in plan.get("src", ()):
            ev.src = clean_ip(rec.get(k))
            if ev.src:
                break
        for k in plan.get("dst_ip", ()):
            v = rec.get(k)
            ip = clean_ip(v)
            if ip:
                ev.dst_ip = ip
                break
            if not ev.host and isinstance(v, str) and clean_host(v):
                ev.host = clean_host(v)
        for k in plan.get("host", ()):
            h = clean_host(rec.get(k))
            if h:
                ev.host = h
                break
        url = first("url")
        if url:
            split_url(ev, str(url))
        path = first("path")
        if path and not ev.path:
            ev.path = str(path)
        if not ev.host:
            for k in plan.get("query", ()):
                h = clean_host(rec.get(k))
                if h:
                    ev.host, ev.kind = h, "dns"
                    break
        v = first("user")
        if v is not None:
            ev.user = str(v)
        v = first("device")
        if v is not None:
            ev.device = str(v)
        v = first("port")
        if v is not None:
            ev.port = str(v).split(".")[0]
        ev.sent, ev.rcvd, ev.total = to_int(first("sent")), to_int(first("rcvd")), to_int(first("total"))
        for name in ("app", "category", "ua", "method"):
            v = first(name)
            if v is not None:
                setattr(ev, name, str(v))
        for k in plan.get("action", ()):
            a = norm_action(rec.get(k), None)
            if a:
                ev.action = a
                break
        if ev.kind != "dns":
            if ev.path or ev.method:
                ev.kind = "http"
            elif ev.port in ("53", "853") and ev.host:
                ev.kind = "dns"
        return ev


def finish(ev: Event, default_year=None):
    """Fill gaps from the raw line (timestamp, host, action) and sanity-check fields."""
    raw = ev.raw
    if ev.ts is None:
        ev.ts = find_ts(raw[:400], default_year)
    if ev.host is None and raw:
        m = _URL_ANY.search(raw)
        if m:
            split_url(ev, m.group(0))
            if ev.host:
                ev.kind = "http"
    if ev.action == "observed" and raw:
        head = raw[:600]
        if _BLOCK.search(head):
            ev.action = "blocked"
    if ev.user:
        u = ev.user.strip()
        if u.lower() in _EMPTY or u in ("-", "anonymous"):
            ev.user = None
        else:
            ev.user = u
    if ev.sent == 0 and ev.rcvd == 0 and ev.total:
        pass
    return ev


# ---------------------------------------------------------------------------------------
# Individual format parsers (each returns an Event, a list of Events, or None)
# ---------------------------------------------------------------------------------------
def flatten(obj, out, prefix="", depth=0):
    for k, v in obj.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict) and depth < 5:
            flatten(v, out, key + ".", depth + 1)
        elif isinstance(v, list):
            if v and isinstance(v[0], dict) and depth < 5:
                flatten(v[0], out, key + ".", depth + 1)
                if k in ("answers", "grouped", "rrset"):
                    out[key] = v
            else:
                out[key] = ",".join(str(x) for x in v[:20])
        else:
            out[key] = v
    return out


def _json_answers(rec, ev):
    """Collect A/AAAA answers for passive-DNS correlation."""
    answers = []
    for key, v in rec.items():
        leaf = key.rsplit(".", 1)[-1].lower()
        if leaf in ("answers", "rdata", "resolvedips", "resolved_ips", "answer", "rrset", "a", "aaaa", "addresses"):
            if isinstance(v, list):
                for item in v:
                    if isinstance(item, dict):
                        item = item.get("rdata") or item.get("data") or item.get("ip") or ""
                    ip = clean_ip(item)
                    if ip:
                        answers.append(ip)
            elif isinstance(v, str):
                answers += [ip for ip in (clean_ip(x) for x in re.split(r"[,\s;]+", v)) if ip]
    if answers:
        ev.answers = answers


def parse_cef(line, idx, norm, year):
    parts = re.split(r"(?<!\\)\|", line[idx:], maxsplit=7)
    if len(parts) < 8:
        return None
    ext = parts[7]
    rec = {"cefVendor": parts[1], "cefProduct": parts[2], "cefName": parts[5]}
    keys = list(_CEF_KEY.finditer(ext))
    for i, m in enumerate(keys):
        end = keys[i + 1].start() if i + 1 < len(keys) else len(ext)
        rec[m.group(1)] = ext[m.end():end].strip()
    # resolve cs1Label=... style custom fields
    for k in [k for k in rec if k.endswith("Label")]:
        base = k[:-5]
        if base in rec and rec[k]:
            rec.setdefault(rec[k], rec[base])
    ev = norm.apply(rec, "CEF", line, year)
    if ev.action == "observed":
        ev.action = norm_action(parts[5], "observed")
    return ev


def parse_leef(line, idx, norm, year):
    body = line[idx:]
    head = body.split("|", 5)
    if len(head) < 5:
        return None
    ext = head[-1]
    delim = "\t"
    if head[0].startswith("LEEF:2") and len(head) == 6 and len(head[5]) and "|" in body:
        cand = head[5].split("|", 1)
        if len(cand) == 2 and len(cand[0]) <= 4:
            delim, ext = (cand[0] or "\t"), cand[1]
            if delim.lower().startswith("0x"):
                delim = chr(int(delim, 16))
    rec = {}
    if delim in ext:
        for pair in ext.split(delim):
            k, sep, v = pair.partition("=")
            if sep:
                rec[k.strip()] = v.strip()
    else:
        keys = list(_CEF_KEY.finditer(ext))
        for i, m in enumerate(keys):
            end = keys[i + 1].start() if i + 1 < len(keys) else len(ext)
            rec[m.group(1)] = ext[m.end():end].strip()
    if not rec:
        return None
    ev = norm.apply(rec, "LEEF", line, year)
    if ev.action == "observed" and len(head) >= 5:
        ev.action = norm_action(head[4], "observed")
    return ev


def parse_pan(line, year):
    try:
        f = next(csv.reader([line]))
    except (csv.Error, StopIteration):
        return None
    if len(f) < 31 or f[3] not in _PAN_TYPES or not _PAN_DATE.match(f[1]):
        return None
    ev = Event()
    ev.fmt, ev.raw = "Palo Alto (PAN-OS)", line
    ev.ts = parse_ts(f[6] or f[1], year)
    ev.src, ev.dst_ip = clean_ip(f[7]), clean_ip(f[8])
    ev.user = f[12] or None
    ev.app = f[14] or None
    ev.port = f[25] or None
    ev.action = norm_action(f[30])
    if f[3] == "TRAFFIC":
        ev.total, ev.sent, ev.rcvd = to_int(f[31]), to_int(f[32]), to_int(f[33])
        if len(f) > 37:
            ev.category = f[37] or None
    else:
        if f[31]:
            split_url(ev, f[31])
        if len(f) > 33:
            ev.category = f[33] or None
        if len(f) > 46 and f[46]:
            ev.ua = f[46]
        for cand in f[47:70]:
            if cand in ("get", "post", "put", "connect", "delete", "head", "patch", "options"):
                ev.method = cand.upper()
                break
        ev.kind = "http" if ev.host else "flow"
    return ev


def parse_asa(line, m, norm, year):
    code, msg = m.group(1), m.group(2)
    if code.startswith("4300"):                       # FTD connection events: "Key: value, ..."
        rec = dict(_COLON_KV.findall(msg))
        if rec:
            ev = norm.apply(rec, "Cisco FTD", line, year)
            ev.action = norm_action(rec.get("AccessControlRuleAction") or rec.get("Action"), ev.action)
            ev.sent = ev.sent or to_int(rec.get("InitiatorBytes"))
            ev.rcvd = ev.rcvd or to_int(rec.get("ResponderBytes"))
            return ev
    ev = Event()
    ev.fmt, ev.raw = "Cisco ASA", line
    um = _ASA_URL.search(msg)
    if um:
        ev.src, ev.dst_ip = um.group(1), um.group(3)
        ev.action = "blocked" if "denied" in um.group(2).lower() else "allowed"
        split_url(ev, um.group(4))
        ev.kind = "http"
    else:
        eps = _ASA_EP.findall(msg)
        if len(eps) < 2:
            return None
        if code in ("302014", "302016", "302021", "305012", "302304"):     # teardowns: avoid double counting
            return None
        priv = [e for e in eps if is_private(e[1])]
        pub = [e for e in eps if not is_private(e[1])]
        if priv and pub:
            ev.src, ev.dst_ip, ev.port = priv[0][1], pub[0][1], pub[0][2]
        else:
            ev.src, ev.dst_ip, ev.port = eps[0][1], eps[1][1], eps[1][2]
            if msg.startswith("Built") and "for" in msg:                    # "for <dst> to <src>"
                ev.src, ev.dst_ip, ev.port = eps[-1][1], eps[0][1], eps[0][2]
        low = msg.lower()
        ev.action = "blocked" if ("deny" in low or "denied" in low or "drop" in low) else "allowed"
    um = _ASA_USER.search(msg)
    if um:
        ev.user = um.group(1) or um.group(2)
    return ev


def parse_filterlog(line, idx, year):
    f = line[idx:].split(",")
    if len(f) < 22 or f[8] != "4":
        if len(f) > 20 and f[8] == "6":
            ev = Event()
            ev.fmt, ev.raw = "pfSense filterlog", line
            ev.action = norm_action(f[6])
            ev.src, ev.dst_ip = clean_ip(f[15]), clean_ip(f[16])
            ev.port = f[18] if len(f) > 18 else None
            return ev
        return None
    ev = Event()
    ev.fmt, ev.raw = "pfSense filterlog", line
    ev.action = norm_action(f[6])
    ev.src, ev.dst_ip = clean_ip(f[18]), clean_ip(f[19])
    ev.port = f[21] if f[21].isdigit() else None
    return ev


def parse_dns_text(line, year):
    m = _DNSMASQ.search(line)
    if m:
        ev = Event()
        ev.fmt, ev.raw, ev.kind = "dnsmasq / Pi-hole", line, "dns"
        ev.host, ev.src = clean_host(m.group(2)), clean_ip(m.group(3))
        return ev
    m = _DNSMASQ_REPLY.search(line)
    if m:
        ev = Event()
        ev.fmt, ev.raw, ev.kind = "dnsmasq / Pi-hole", line, "dnsanswer"
        ev.host, ev.answers = clean_host(m.group(1)), [m.group(2)]
        return ev
    m = _BIND.search(line)
    if m:
        ev = Event()
        ev.fmt, ev.raw, ev.kind = "BIND query log", line, "dns"
        ev.src, ev.host = clean_ip(m.group(1)), clean_host(m.group(3))
        return ev
    m = _UNBOUND.search(line)
    if m:
        ev = Event()
        ev.fmt, ev.raw, ev.kind = "Unbound", line, "dns"
        ev.src, ev.host = m.group(1), clean_host(m.group(2))
        return ev
    m = _WINDNS.search(line)
    if m and m.group(1) == "Rcv":
        ev = Event()
        ev.fmt, ev.raw, ev.kind = "Windows DNS debug log", line, "dns"
        ev.src = m.group(2)
        ev.host = clean_host(".".join(re.findall(r"\(\d+\)([\w-]+)", m.group(4))))
        return ev
    return None


def parse_squid(m, line):
    ev = Event()
    ev.fmt, ev.raw, ev.kind = "Squid access log", line, "http"
    ev.ts = parse_ts(m.group(1))
    ev.src = clean_ip(m.group(3))
    ev.action = "blocked" if ("DENIED" in m.group(4) or m.group(5) in ("403", "407")) else "allowed"
    ev.rcvd = to_int(m.group(6))
    ev.method = m.group(7)
    split_url(ev, m.group(8))
    ev.user = m.group(9) if m.group(9) != "-" else None
    return ev


def parse_clf(m, line, year):
    ev = Event()
    ev.fmt, ev.raw, ev.kind = "Common / Combined log format", line, "http"
    ev.src = clean_ip(m.group(1))
    if not ev.src:
        ev.device = m.group(1)
    ev.user = m.group(3) if m.group(3) != "-" else None
    ev.ts = find_ts(m.group(4), year)
    ev.method = m.group(5)
    split_url(ev, m.group(6))
    ev.action = "blocked" if m.group(7) in ("403", "407", "451") else "allowed"
    ev.rcvd = to_int(m.group(8)) if m.group(8) != "-" else 0
    if m.group(10):
        ev.ua = m.group(10)
    return ev


def parse_generic(line, year, catalog=None):
    """Last resort: pull a timestamp, addresses and hostnames out of free text."""
    ev = Event()
    ev.fmt, ev.raw = "Generic text (heuristic)", line
    ips = _IP_ANY.findall(line)
    for ip in ips:
        if ev.src is None and is_private(ip):
            ev.src = ip
        elif ev.dst_ip is None and not is_private(ip):
            ev.dst_ip = ip
    if ev.src is None and len(ips) >= 2:
        ev.src, ev.dst_ip = ips[0], ips[1]
    m = _URL_ANY.search(line)
    if m:
        split_url(ev, m.group(0))
        ev.kind = "http"
    if not ev.host:
        best = None
        for cand in _FQDN_ANY.findall(line):
            h = clean_host(cand)
            if not h:
                continue
            if catalog is not None and catalog.match_host(h):
                best = h
                break
            best = best or h
        ev.host = best
    m = _USER_ANY.search(line)
    if m:
        ev.user = m.group(1)
    if _BLOCK.search(line):
        ev.action = "blocked"
    elif _ALLOW.search(line):
        ev.action = "allowed"
    if not (ev.host or ev.dst_ip):
        return None
    return ev


# ---------------------------------------------------------------------------------------
# File-level driver
# ---------------------------------------------------------------------------------------
class FileStats:
    def __init__(self, name):
        self.name = name
        self.lines = self.parsed = self.events = self.unparsed = 0
        self.formats = {}
        self.unparsed_samples = []


class LogParser:
    def __init__(self, catalog=None, day_first_default=False):
        self.catalog = catalog
        self.norm = Normalizer()
        self.day_first_default = day_first_default

    # -- helpers ----------------------------------------------------------------------
    def _records_from_json_doc(self, doc):
        if isinstance(doc, list):
            for item in doc:
                if isinstance(item, dict):
                    yield item
                elif isinstance(item, list):
                    yield from self._records_from_json_doc(item)
        elif isinstance(doc, dict):
            lists = [v for v in doc.values() if isinstance(v, list) and v and isinstance(v[0], dict)]
            if lists:
                for lst in lists:
                    yield from self._records_from_json_doc(lst)
            else:
                yield doc

    def _json_event(self, obj, raw, year, fmt="JSON"):
        rec = flatten(obj, {})
        if "event_type" in obj and ("flow_id" in obj or "src_ip" in obj):
            fmt = "Suricata EVE JSON"
        elif "id.orig_h" in obj:
            fmt = "Zeek JSON"
        ev = self.norm.apply(rec, fmt, raw, year)
        _json_answers(rec, ev)
        et = str(obj.get("event_type") or obj.get("_path") or "").lower()
        if et == "dns" or "dns" in obj:
            ev.kind = "dns"
            dns = obj.get("dns") if isinstance(obj.get("dns"), dict) else {}
            if dns.get("type") == "answer" and not ev.answers and dns.get("rdata"):
                ip = clean_ip(dns.get("rdata"))
                ev.answers = [ip] if ip else None
        if isinstance(obj.get("alert"), dict) and obj["alert"].get("action"):
            ev.action = norm_action(obj["alert"]["action"], ev.action)
        return ev

    def _detect_header(self, line):
        """Is this the header row of a delimited export? Return (delimiter, columns) or None."""
        best = None
        for delim in ("\t", ",", ";", "|"):
            if delim not in line:
                continue
            try:
                cols = next(csv.reader([line], delimiter=delim))
            except (csv.Error, StopIteration):
                continue
            if len(cols) < 3:
                continue
            known = sum(1 for c in cols if norm_key(c) in _VOCAB)
            looks_data = sum(1 for c in cols if _IP4.match(c.strip()) or re.match(r"^\d{4}-\d\d-\d\d", c.strip())
                             or c.strip().isdigit())
            if known >= 2 and looks_data == 0 and (best is None or known > best[2]):
                best = (delim, [c.strip() for c in cols], known)
        return best[:2] if best else None

    # -- main -------------------------------------------------------------------------
    def parse(self, source, stats: FileStats):
        """Yield Events for every line of a Source."""
        year = None
        if source.mtime:
            from datetime import datetime
            year = datetime.fromtimestamp(source.mtime).year
        lines = iter(source.lines)
        head = list(itertools.islice(lines, 3000))
        set_day_first(sniff_day_first(head, self.day_first_default))
        lines = itertools.chain(head, lines)
        header = None                 # (kind, delimiter, columns)
        zeek_sep, zeek_path = "\t", ""
        w3c_cols = None
        first_content = True
        norm, catalog = self.norm, self.catalog

        def count(ev):
            stats.parsed += 1
            stats.events += 1
            stats.formats[ev.fmt] = stats.formats.get(ev.fmt, 0) + 1
            return finish(ev, year)

        pending = collections.deque()
        while True:
            if pending:
                line = pending.popleft()
            else:
                line = next(lines, None)
                if line is None:
                    break
                stats.lines += 1
            if not line or line.isspace():
                continue
            # ---- directives -----------------------------------------------------
            if line[0] == "#":
                low = line.lower()
                if low.startswith("#fields:"):
                    w3c_cols = line[8:].split()
                    header = None
                elif low.startswith("#fields"):
                    header = ("zeek", zeek_sep, line.rstrip("\n").split(zeek_sep)[1:])
                    w3c_cols = None
                elif low.startswith("#separator"):
                    sep = line.split(None, 1)[1].strip() if len(line.split(None, 1)) > 1 else "\\x09"
                    zeek_sep = sep.encode().decode("unicode_escape") if "\\x" in sep else sep
                elif low.startswith("#path"):
                    zeek_path = line.split(zeek_sep)[-1].strip()
                continue
            stripped = line.strip()
            if stripped.startswith(BUNDLE_PREFIX):
                first_content = False
                ev = bundle_event(stripped)
                if ev is None:
                    stats.unparsed += 1
                else:
                    stats.parsed += 1
                    stats.events += 1
                    stats.formats[ev.fmt] = stats.formats.get(ev.fmt, 0) + 1
                    yield ev
                continue
            # ---- whole-document JSON --------------------------------------------
            if first_content:
                first_content = False
                doc_mode = False
                if stripped[0] in "{[" and (len(stripped) <= 2 or stripped[-1] in "[{," or stripped.startswith("[{")):
                    try:
                        doc_mode = not isinstance(json.loads(stripped), dict)
                    except ValueError:
                        doc_mode = True
                if doc_mode and stripped[0] == "[":
                    # top-level array: decode object by object without loading the whole file
                    dec, buf, ok, tail = json.JSONDecoder(), stripped[1:], False, [line]
                    more_iter = itertools.chain([""], lines)
                    for more in more_iter:
                        if more:
                            stats.lines += 1
                            buf += more + "\n"
                            if not ok and len(tail) < 20000:
                                tail.append(more)
                        end_char = more.rstrip()[-1:] if more else buf.rstrip()[-1:]
                        if end_char not in ("}", ",", "]"):
                            continue
                        while True:
                            body = buf.lstrip(" \t\r\n,")
                            if not body or body[0] != "{":
                                buf = body
                                break
                            try:
                                obj, end = dec.raw_decode(body)
                            except ValueError:
                                buf = body
                                break
                            buf = body[end:]
                            ok = True
                            tail = []
                            if isinstance(obj, dict):
                                yield count(self._json_event(obj, json.dumps(obj, default=str)[:600], year, "JSON document"))
                        if len(buf) > 50_000_000 or (not ok and len(tail) >= 20000):
                            break
                    if ok:
                        return
                    pending.extend(tail[1:])
                    doc_mode = False
                if doc_mode:
                    chunks, size = [line], len(line)
                    for more in lines:
                        stats.lines += 1
                        chunks.append(more)
                        size += len(more)
                        if size > MAX_JSON_DOC:
                            break
                    text = "\n".join(chunks)
                    try:
                        doc = json.loads(text)
                    except ValueError:
                        doc = None
                        dec, pos, objs = json.JSONDecoder(), 0, []
                        body = text.lstrip("[ \r\n\t")
                        while pos < len(body):          # concatenated / pretty-printed objects
                            try:
                                obj, end = dec.raw_decode(body, pos)
                            except ValueError:
                                break
                            objs.append(obj)
                            pos = end
                            while pos < len(body) and body[pos] in ", \r\n\t]":
                                pos += 1
                        doc = objs or None
                    if doc is not None:
                        for obj in self._records_from_json_doc(doc):
                            yield count(self._json_event(obj, json.dumps(obj, default=str)[:600], year, "JSON document"))
                        return
                    pending.extend(chunks[1:])       # not JSON after all: process the buffered lines normally
                elif stripped[0] not in "{[":
                    hdr = self._detect_header(stripped)
                    if hdr and w3c_cols is None and header is None:
                        header = ("delimited", hdr[0], hdr[1])
                        continue
            # ---- header-driven formats ------------------------------------------
            if header is not None:
                kind, delim, cols = header
                if kind == "zeek":
                    vals = line.split(delim)
                else:
                    try:
                        vals = next(csv.reader([line], delimiter=delim))
                    except (csv.Error, StopIteration):
                        vals = line.split(delim)
                if len(vals) >= max(2, len(cols) - 3):
                    rec = dict(zip(cols, vals))
                    fmt = f"Zeek {zeek_path}.log" if kind == "zeek" else "Delimited export (header)"
                    ev = norm.apply(rec, fmt, line, year)
                    if kind == "zeek":
                        if zeek_path == "dns" or "query" in rec:
                            ev.kind = "dns"
                            ans = rec.get("answers")
                            if ans and ans != "-":
                                ev.answers = [ip for ip in (clean_ip(a) for a in ans.split(",")) if ip]
                        if rec.get("rcode_name") == "NXDOMAIN":
                            ev.action = "observed"
                    yield count(ev)
                    continue
            if w3c_cols is not None:
                vals = [a if a else b for a, b in _QUOTED_TOK.findall(line)]
                if len(vals) >= max(2, len(w3c_cols) - 3):
                    yield count(norm.apply(dict(zip(w3c_cols, vals)), "W3C extended log", line, year))
                    continue
            # ---- self-describing line formats ------------------------------------
            ev = None
            c0 = stripped[0]
            if c0 == "{" or (("{" in line) and _SYSLOG_PREFIX_JSON.search(line)):
                start = line.find("{")
                try:
                    obj = json.loads(line[start:].rstrip().rstrip(","))
                    if isinstance(obj, dict):
                        wrapped = [v for k_, v in obj.items() if k_.lower() in _JSON_WRAPPERS and isinstance(v, list)
                                   and v and isinstance(v[0], dict)]
                        if wrapped:                      # {"records": [...]} on a single line
                            for lst in wrapped:
                                for item in self._records_from_json_doc(lst):
                                    yield count(self._json_event(item, json.dumps(item, default=str)[:600], year))
                            continue
                        ev = self._json_event(obj, line, year)
                except ValueError:
                    ev = None
            if ev is None:
                idx = line.find("CEF:")
                if idx >= 0:
                    ev = parse_cef(line, idx, norm, year)
            if ev is None:
                idx = line.find("LEEF:")
                if idx >= 0:
                    ev = parse_leef(line, idx, norm, year)
            if ev is None and (",TRAFFIC," in line or ",THREAT," in line or ",URL," in line or ",DECRYPTION," in line):
                ev = parse_pan(line, year)
            if ev is None and "%" in line:
                m = _ASA.search(line)
                if m:
                    ev = parse_asa(line, m, norm, year)
            if ev is None:
                idx = line.find("filterlog")
                if idx >= 0 and "]: " in line[idx:idx + 24]:
                    ev = parse_filterlog(line, line.index("]: ", idx) + 3, year)
            if ev is None and ("query" in line or " is " in line or "info: " in line or "PACKET" in line):
                ev = parse_dns_text(line, year)
            if ev is None and line.count("=") >= 4:
                pairs = _KV.findall(line)
                if len(pairs) >= 4:
                    rec = {k: (v[1:-1] if v[:1] in "\"'[" and len(v) >= 2 else v) for k, v in pairs}
                    fmt = "Key=value syslog"
                    if "devname" in rec or "logid" in rec:
                        fmt = "Fortinet FortiGate"
                    elif "fw" in rec and "pri" in rec:
                        fmt = "SonicWall"
                    elif "device_name" in rec or "log_component" in rec:
                        fmt = "Sophos"
                    elif "SRC" in rec and "DST" in rec:
                        fmt = "iptables / UFW"
                    ev = norm.apply(rec, fmt, line, year)
            if ev is None and line.count(':"') >= 4:
                pairs = _CP_KV.findall(line)
                if len(pairs) >= 4:
                    ev = norm.apply(dict(pairs), "Check Point syslog", line, year)
            if ev is None:
                m = _SQUID.match(line)
                if m:
                    ev = parse_squid(m, line)
            if ev is None:
                m = _CLF.match(line)
                if m:
                    ev = parse_clf(m, line, year)
            if ev is None or not (ev.host or ev.dst_ip or ev.app):
                gen = parse_generic(line, year, catalog)
                if gen is not None:
                    if ev is not None:                      # keep what the structured parser found
                        for name in ("ts", "src", "user", "device", "port", "app", "category", "ua", "method"):
                            if getattr(ev, name):
                                setattr(gen, name, getattr(ev, name))
                        gen.sent, gen.rcvd, gen.total = ev.sent, ev.rcvd, ev.total
                        if ev.action != "observed":
                            gen.action = ev.action
                        gen.fmt = ev.fmt
                    ev = gen
            if ev is None:
                stats.unparsed += 1
                if len(stats.unparsed_samples) < 3:
                    stats.unparsed_samples.append(line[:200])
                continue
            yield count(ev)
