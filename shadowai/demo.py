"""Synthetic multi-vendor log set for demos and tests. Everything here is fictional."""
from __future__ import annotations

import gzip
import json
import os
import random
import zlib
from datetime import datetime, timedelta

BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
DEPTS = {   # department: (subnet, log format, headcount)
    "Engineering": ("10.10.1", "fortigate", 12), "Marketing": ("10.10.2", "paloalto", 8), "Sales": ("10.10.3", "cef", 9),
    "Finance": ("10.10.4", "squid", 7), "Legal & HR": ("10.10.5", "w3c", 6), "Operations": ("10.10.6", "suricata", 8),
    "Branch office": ("10.20.1", "gateway_json", 6), "Executive": ("10.10.9", "csv", 4), "R&D Lab": ("10.30.1", "asa", 5),
}
FIRST = "ana luis carla diego elena felipe gabriela hugo isabel jorge karla matias natalia oscar paula rafael sofia tomas valeria andres camila bruno daniela emilio".split()
LAST = "rojas soto munoz diaz perez silva torres vargas castro reyes morales fuentes".split()
NON_AI = ["www.google.com", "outlook.office365.com", "teams.microsoft.com", "login.microsoftonline.com", "www.linkedin.com",
          "slack.com", "app.salesforce.com", "github.com", "docs.google.com", "www.emol.com", "zoom.us", "drive.google.com",
          "cdn.jsdelivr.net", "www.bancoestado.cl", "www.sii.cl", "api.segment.io", "www.youtube.com", "aws.amazon.com"]
# (host, path, method, sent range, rcvd range, user-agent, PAN app-id)
A = {
    "chatgpt": ("chatgpt.com", "/backend-api/conversation", "POST", (900, 9000), (2000, 60000), BROWSER, "openai-chatgpt"),
    "chatgpt_upload": ("chatgpt.com", "/backend-api/files", "POST", (2_000_000, 40_000_000), (500, 2000), BROWSER, "openai-chatgpt"),
    "claude": ("claude.ai", "/api/organizations/7f3a/chat_conversations/1b2c/completion", "POST", (900, 12000), (3000, 80000), BROWSER, "claude"),
    "claude_code": ("api.anthropic.com", "/v1/messages", "POST", (8000, 160000), (2000, 40000), "claude-cli/2.0.14 (external, cli)", "anthropic-api"),
    "openai_api": ("api.openai.com", "/v1/chat/completions", "POST", (1500, 30000), (800, 9000), "OpenAI/Python 1.54.3", "openai-api"),
    "codex": ("chatgpt.com", "/backend-api/codex/responses", "POST", (6000, 120000), (2000, 30000), "codex_cli_rs/0.46.0", "openai-chatgpt"),
    "copilot": ("copilot-proxy.githubusercontent.com", "/v1/engines/copilot-codex/completions", "POST", (2000, 18000), (300, 4000), "GitHubCopilot/1.250.0", "github-copilot"),
    "cursor": ("api2.cursor.sh", "/aiserver.v1.ChatService/StreamChat", "POST", (4000, 90000), (2000, 30000), "Cursor/1.7.3", "ssl"),
    "gemini": ("gemini.google.com", "/_/BardChatUi/data/batchexecute", "POST", (800, 7000), (2000, 50000), BROWSER, "google-gemini"),
    "mscopilot": ("copilot.microsoft.com", "/c/api/chat", "POST", (700, 6000), (2000, 30000), BROWSER, "ms-copilot"),
    "grok": ("grok.com", "/rest/app-chat/conversations/new", "POST", (700, 5000), (2000, 30000), BROWSER, "ssl"),
    "perplexity": ("www.perplexity.ai", "/rest/sse/perplexity_ask", "POST", (600, 3000), (4000, 60000), BROWSER, "perplexity-ai"),
    "deepseek": ("chat.deepseek.com", "/api/v0/chat/completion", "POST", (900, 15000), (2000, 40000), BROWSER, "deepseek"),
    "deepseek_upload": ("chat.deepseek.com", "/api/v0/file/upload_file", "POST", (3_000_000, 25_000_000), (300, 900), BROWSER, "deepseek"),
    "midjourney": ("www.midjourney.com", "/api/app/submit-jobs", "POST", (600, 2500), (200_000, 3_000_000), BROWSER, "midjourney"),
    "heygen": ("app.heygen.com", "/api/v2/video/generate", "POST", (2000, 600_000), (50_000, 9_000_000), BROWSER, "ssl"),
    "elevenlabs": ("api.elevenlabs.io", "/v1/text-to-speech/21m00Tcm", "POST", (800, 6000), (80_000, 900_000), BROWSER, "ssl"),
    "jasper": ("app.jasper.ai", "/api/chat", "POST", (800, 5000), (2000, 20000), BROWSER, "ssl"),
    "grammarly": ("capi.grammarly.com", "/api/check", "POST", (500, 4000), (500, 4000), BROWSER, "grammarly"),
    "otter": ("otter.ai", "/forward/api/v1/speech_upload", "POST", (400_000, 9_000_000), (800, 3000), BROWSER, "ssl"),
    "fireflies": ("app.fireflies.ai", "/graphql", "POST", (900, 5000), (4000, 80000), BROWSER, "ssl"),
    "lovable": ("lovable.dev", "/api/projects/chat", "POST", (1200, 20000), (4000, 90000), BROWSER, "ssl"),
    "n8n": ("acme.app.n8n.cloud", "/rest/workflows", "POST", (2000, 30000), (1000, 8000), BROWSER, "ssl"),
    "v0": ("v0.dev", "/chat/api/send", "POST", (1000, 9000), (4000, 90000), BROWSER, "ssl"),
    "notebooklm": ("notebooklm.google.com", "/_/LabsTailwindUi/data/batchexecute", "POST", (1000, 2_500_000), (2000, 40000), BROWSER, "ssl"),
    "deepl": ("www2.deepl.com", "/jsonrpc", "POST", (800, 9000), (800, 9000), BROWSER, "ssl"),
    "monica": ("api.monica.im", "/api/chat/stream", "POST", (3000, 40000), (2000, 20000), BROWSER, "ssl"),
    "huggingface": ("cdn-lfs.huggingface.co", "/repos/ab/cd/model.safetensors", "GET", (400, 900), (800_000_000, 4_000_000_000), "python-requests/2.32.3", "huggingface"),
    "ollama": ("registry.ollama.ai", "/v2/library/llama3.2/blobs/sha256", "GET", (400, 900), (500_000_000, 2_000_000_000), "ollama/0.5.4", "ssl"),
    "character": ("character.ai", "/chat/streaming/", "POST", (500, 2000), (1000, 9000), BROWSER, "character-ai"),
    "undetectable": ("undetectable.ai", "/api/humanize", "POST", (2000, 12000), (2000, 12000), BROWSER, "ssl"),
    "unknown_ai": ("app.contratobot.ai", "/api/review", "POST", (20000, 900000), (2000, 9000), BROWSER, "ssl"),
}
PERSONAS = {
    "Engineering": {"copilot": 30, "claude_code": 16, "cursor": 10, "chatgpt": 8, "claude": 6, "openai_api": 6, "codex": 5,
                    "huggingface": 0.15, "ollama": 0.1, "perplexity": 2, "character": 0.6},
    "Marketing": {"chatgpt": 14, "midjourney": 6, "heygen": 3, "jasper": 4, "elevenlabs": 2, "gemini": 3, "grammarly": 8,
                  "undetectable": 0.7, "chatgpt_upload": 0.3},
    "Sales": {"chatgpt": 8, "otter": 1.4, "fireflies": 3, "mscopilot": 4, "perplexity": 3, "grammarly": 5, "monica": 1.5},
    "Finance": {"chatgpt": 7, "chatgpt_upload": 0.7, "deepseek": 4, "deepseek_upload": 0.25, "mscopilot": 3, "notebooklm": 1.5},
    "Legal & HR": {"chatgpt": 5, "claude": 4, "deepl": 5, "notebooklm": 1.5, "unknown_ai": 0.8, "grammarly": 4},
    "Operations": {"chatgpt": 5, "lovable": 3, "n8n": 4, "v0": 1.5, "gemini": 3, "grok": 1.5},
    "Branch office": {"chatgpt": 6, "gemini": 4, "grok": 2, "deepseek": 2, "perplexity": 2},
    "Executive": {"chatgpt": 5, "claude": 3, "otter": 0.8, "perplexity": 2, "mscopilot": 3},
    "R&D Lab": {"openai_api": 10, "claude_code": 6, "chatgpt": 4},
}
AI_CATEGORY = "Artificial Intelligence Technology"


def _events(seed=7, days=14, end=None):
    rnd = random.Random(seed)
    end = end or datetime(2026, 11, 20, 23, 59, 59)
    start = (end - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0)
    users, n = [], 0
    for dept, (subnet, fmt, count) in DEPTS.items():
        for i in range(count):
            name = f"{FIRST[n % len(FIRST)]}.{LAST[(n // len(FIRST) + n) % len(LAST)]}"
            n += 1
            users.append({"user": name, "ip": f"{subnet}.{20 + i}", "dept": dept, "fmt": fmt,
                          "host": f"LT-{name.split('.')[0].upper()}{n:02d}", "ai": rnd.random() < 0.74 or dept in ("Engineering", "R&D Lab")})
    server = {"user": None, "ip": "10.10.1.200", "dept": "Engineering", "fmt": "fortigate", "host": "SRV-INTEGRA01", "ai": True}
    out = []

    def emit(u, ts, key=None, host=None, action="allowed"):
        if key:
            h, path, method, s, r, ua, app = A[key]
            out.append({"ts": ts, "u": u, "host": h, "path": path, "method": method, "sent": rnd.randint(*s),
                        "rcvd": rnd.randint(*r), "ua": ua, "app": app, "cat": AI_CATEGORY, "action": action, "ai": True})
        else:
            out.append({"ts": ts, "u": u, "host": host, "path": "/", "method": "GET", "sent": rnd.randint(300, 4000),
                        "rcvd": rnd.randint(1000, 200000), "ua": BROWSER, "app": "ssl", "cat": "Business", "action": "allowed", "ai": False})

    for d in range(days):
        day = start + timedelta(days=d)
        weekend = day.weekday() >= 5
        for u in users:
            if weekend and rnd.random() < 0.85:
                continue
            for _ in range(rnd.randint(8, 16)):
                emit(u, day + timedelta(hours=rnd.uniform(8, 19)), host=rnd.choice(NON_AI))
            if not u["ai"]:
                continue
            intensity = 0.5 + (zlib.crc32(u["user"].encode()) % 100) / 60
            for key, rate in PERSONAS[u["dept"]].items():
                if (zlib.crc32((u["user"] + key).encode()) % 100) < 35 and rate >= 1:      # not everyone uses every tool
                    continue
                count = rnd.random() < rate if rate < 1 else max(0, int(rnd.gauss(rate * intensity, rate * 0.3)))
                for _ in range(int(count)):
                    ts = day + timedelta(hours=min(23.9, max(0, rnd.gauss(13, 3))), seconds=rnd.randint(0, 59))
                    action = "allowed"
                    if key == "character" or (key.startswith("deepseek") and u["dept"] == "Finance" and d >= days // 2):
                        action = "blocked"
                    emit(u, ts, key, action=action)
        for h in range(24):                                              # unattended integration server
            for _ in range(rnd.randint(8, 14)):
                emit(server, day + timedelta(hours=h, minutes=rnd.randint(0, 59), seconds=rnd.randint(0, 59)), "openai_api")
    out.sort(key=lambda e: e["ts"])
    return users, out


# ---- renderers --------------------------------------------------------------------------
def _fortigate(e):
    u, t = e["u"], e["ts"]
    user = f' user="{u["user"]}"' if u["user"] else ""
    return (f'date={t:%Y-%m-%d} time={t:%H:%M:%S} devname="FGT-HQ" devid="FG100F0000000001" logid="0317013312" type="utm" '
            f'subtype="webfilter" eventtype="ftgd_allow" level="notice" vd="root" policyid=12 srcip={u["ip"]} srcport=51{t.second:02d}3 '
            f'srcname="{u["host"]}"{user} dstip=104.18.{t.minute}.{t.second + 1} dstport=443 service="HTTPS" hostname="{e["host"]}" '
            f'action="{"blocked" if e["action"] == "blocked" else "passthrough"}" reqtype="direct" url="{e["path"]}" '
            f'sentbyte={e["sent"]} rcvdbyte={e["rcvd"]} direction="outgoing" catdesc="{e["cat"]}" agent="{e["ua"]}"')


def _paloalto(e):
    u, t = e["u"], e["ts"]
    ts = f"{t:%Y/%m/%d %H:%M:%S}"
    act = "block-url" if e["action"] == "blocked" else "alert"
    cat = "artificial-intelligence" if e["ai"] else "business-and-economy"
    return (f'{t:%b %d %H:%M:%S} PA-850 1,{ts},012345678901,THREAT,url,2562,{ts},{u["ip"]},104.18.3.{t.second + 1},200.29.1.4,'
            f'104.18.3.{t.second + 1},allow-internet,acme\\{u["user"]},,{e["app"]},vsys1,trust,untrust,ethernet1/2,ethernet1/1,'
            f'log-fwd,{ts},{100000 + t.second},1,{51000 + t.second},443,{51000 + t.second},443,0x40b000,tcp,{act},'
            f'"{e["host"]}{e["path"]}",(9999),{cat},informational,client-to-server,{7000000 + t.microsecond},0x0,'
            f'10.0.0.0-10.255.255.255,United States,0,text/html,0,,,1,"{e["ua"]}",,,,,,,0,0,0,0,0,,PA-850,,,,{e["method"].lower()},0')


def _paloalto_traffic(e):
    u, t = e["u"], e["ts"]
    ts = f"{t:%Y/%m/%d %H:%M:%S}"
    cat = "artificial-intelligence" if e["ai"] else "business-and-economy"
    return (f'{t:%b %d %H:%M:%S} PA-850 1,{ts},012345678901,TRAFFIC,end,2562,{ts},{u["ip"]},104.18.3.{t.second + 1},200.29.1.4,'
            f'104.18.3.{t.second + 1},allow-internet,acme\\{u["user"]},,{e["app"]},vsys1,trust,untrust,ethernet1/2,ethernet1/1,'
            f'log-fwd,{ts},{100000 + t.second},1,{51000 + t.second},443,{51000 + t.second},443,0x40b000,tcp,allow,'
            f'{e["sent"] + e["rcvd"]},{e["sent"]},{e["rcvd"]},42,{ts},30,{cat},0,{7000000 + t.microsecond},0x0,'
            f'10.0.0.0-10.255.255.255,United States,0,20,22,tcp-fin')


def _cef(e):
    u, t = e["u"], e["ts"]
    act = "Blocked" if e["action"] == "blocked" else "Allowed"
    cat = "Generative AI and ML Applications" if e["ai"] else "Professional Services"
    return (f'<134>{t:%b %d %H:%M:%S} zscaler-nss CEF:0|Zscaler|NSSWeblog|6.2|{act}|{act}|3|act={act} rt={int(t.timestamp() * 1000)} '
            f'suser={u["user"]}@acme.cl src={u["ip"]} dst=104.18.7.{t.second + 1} dhost={e["host"]} dpt=443 '
            f'request=https://{e["host"]}{e["path"]} requestMethod={e["method"]} out={e["sent"]} in={e["rcvd"]} '
            f'cat={cat} requestClientApplication={e["ua"]}')


def _squid(e):
    u, t = e["u"], e["ts"]
    code = "TCP_DENIED/403" if e["action"] == "blocked" else "TCP_TUNNEL/200"
    return f'{t.timestamp():.3f} {300 + t.second:6d} {u["ip"]} {code} {e["rcvd"]} CONNECT {e["host"]}:443 {u["user"]} HIER_DIRECT/104.18.9.{t.second + 1} -'


def _w3c(e):
    u, t = e["u"], e["ts"]
    res = "DENIED" if e["action"] == "blocked" else "OBSERVED"
    cat = "AI/ML Applications" if e["ai"] else "Business/Economy"
    return (f'{t:%Y-%m-%d} {t:%H:%M:%S} 120 {u["ip"]} {u["user"]} {res} "{cat}" {e["method"]} https {e["host"]} 443 '
            f'{e["path"]} - "{e["ua"]}" {200 if res == "OBSERVED" else 403} {e["sent"]} {e["rcvd"]}')


def _suricata(e):
    u, t = e["u"], e["ts"]
    return json.dumps({"timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.000000+0000"), "flow_id": 1000000 + t.microsecond + t.second,
                       "event_type": "tls", "src_ip": u["ip"], "src_port": 51000 + t.second, "dest_ip": f"104.18.11.{t.second + 1}",
                       "dest_port": 443, "proto": "TCP", "tls": {"sni": e["host"], "version": "TLS 1.3"},
                       "flow": {"bytes_toserver": e["sent"], "bytes_toclient": e["rcvd"]}})


def _gateway(e):
    u, t = e["u"], e["ts"]
    return {"Datetime": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "Email": f'{u["user"]}@acme.cl', "SourceIP": u["ip"], "DeviceName": u["host"],
            "HTTPHost": e["host"], "URL": f'https://{e["host"]}{e["path"]}', "HTTPMethod": e["method"], "UserAgent": e["ua"],
            "Action": "block" if e["action"] == "blocked" else "allow", "RequestBytes": e["sent"], "ResponseBytes": e["rcvd"],
            "Categories": ["Artificial Intelligence"] if e["ai"] else ["Business"]}


def write_demo(outdir, seed=7, days=14):
    """Write the demo log set; returns (list of files, assets csv path)."""
    os.makedirs(outdir, exist_ok=True)
    users, events = _events(seed, days)
    rnd = random.Random(seed + 1)
    buf = {k: [] for k in ("fortigate", "paloalto", "cef", "squid", "w3c", "suricata", "gateway_json", "csv", "asa", "dns", "zeek")}
    ip_of = {}
    for e in events:
        u, fmt, t = e["u"], e["u"]["fmt"], e["ts"]
        if fmt == "fortigate":
            buf[fmt].append(_fortigate(e))
        elif fmt == "paloalto":
            buf[fmt].append(_paloalto(e))
            if rnd.random() < 0.3:
                buf[fmt].append(_paloalto_traffic(e))
        elif fmt == "cef":
            buf[fmt].append(_cef(e))
        elif fmt == "squid":
            buf[fmt].append(_squid(e))
        elif fmt == "w3c":
            buf[fmt].append(_w3c(e))
        elif fmt == "suricata":
            buf[fmt].append(_suricata(e))
        elif fmt == "gateway_json":
            buf[fmt].append(_gateway(e))
        elif fmt == "csv":
            buf[fmt].append(f'{t:%d/%m/%Y %H:%M:%S};{u["user"]};{u["ip"]};{e["host"]};https://{e["host"]}{e["path"]};'
                            f'{"Blocked" if e["action"] == "blocked" else "Allowed"};{e["sent"]};{e["rcvd"]}')
        elif fmt == "asa":                                # IP-only firewall + Zeek DNS with answers
            ip = ip_of.setdefault(e["host"], f"{rnd.choice([52, 54, 18, 34])}.{rnd.randint(1, 250)}.{rnd.randint(1, 250)}.{rnd.randint(1, 250)}")
            buf["asa"].append(f'{t:%b %d %Y %H:%M:%S} asa-lab : %ASA-6-302013: Built outbound TCP connection {t.microsecond + t.second} '
                              f'for outside:{ip}/443 ({ip}/443) to inside:{u["ip"]}/{51000 + t.second} (200.29.1.9/{51000 + t.second})')
            if rnd.random() < 0.5:
                buf["zeek"].append("\t".join([f"{t.timestamp() - 0.4:.6f}", f"C{t.microsecond:06d}x", u["ip"], str(40000 + t.second),
                                              "10.30.1.2", "53", "udp", e["host"], "A", "NOERROR", ip, "60.0"]))
        if fmt != "asa" and rnd.random() < 0.35:
            buf["dns"].append(f'{t - timedelta(seconds=1):%b %d %H:%M:%S} dns01 dnsmasq[811]: query[A] {e["host"]} from {u["ip"]}')
    files = {
        "fortigate_hq.log": "\n".join(buf["fortigate"]),
        "paloalto_marketing.log": "\n".join(buf["paloalto"]),
        "zscaler_sales_cef.log": "\n".join(buf["cef"]),
        "squid_finance_access.log": "\n".join(buf["squid"]),
        "suricata_ops_eve.json": "\n".join(buf["suricata"]),
        "cloudflare_gateway_branch.json": json.dumps(buf["gateway_json"], indent=1),
        "proxy_export_executive.txt": "Fecha;Usuario;IP Origen;Destination Host;URL;Action;Bytes Sent;Bytes Received\n" + "\n".join(buf["csv"]),
        "asa_lab.log": "\n".join(buf["asa"]),
        "dnsmasq_queries.log": "\n".join(buf["dns"]),
        "zeek_lab_dns.log": "#separator \\x09\n#set_separator\t,\n#path\tdns\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery\tqtype_name\trcode_name\tanswers\tTTLs\n"
                            + "\n".join(buf["zeek"]),
    }
    paths = []
    for name, text in files.items():
        path = os.path.join(outdir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        paths.append(path)
    gz = os.path.join(outdir, "bluecoat_legal_hr.log.gz")
    with gzip.open(gz, "wt", encoding="utf-8") as fh:
        fh.write("#Software: SGOS 7.3\n#Version: 1.0\n#Fields: date time time-taken c-ip cs-username s-action cs-categories cs-method "
                 "cs-uri-scheme cs-host cs-uri-port cs-uri-path cs-uri-query cs(User-Agent) sc-status cs-bytes sc-bytes\n")
        fh.write("\n".join(buf["w3c"]) + "\n")
    paths.append(gz)
    assets = os.path.join(outdir, "..", "demo_assets.csv")
    assets = os.path.normpath(assets)
    with open(assets, "w", encoding="utf-8") as fh:
        fh.write("match,label,department\n")
        for dept, (subnet, _, _) in DEPTS.items():
            fh.write(f"{subnet}.0/24,,{dept}\n")
        fh.write("10.10.1.200,Integration server,Engineering\n")
    return paths, assets
