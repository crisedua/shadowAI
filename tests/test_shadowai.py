import gzip
import io
import json
import os
import random
import tempfile
import unittest
import zipfile

from shadowai.analyzer import Analyzer, Assets
from shadowai.catalog import Catalog
from shadowai.demo import write_demo
from shadowai.exports import write_outputs, write_xlsx
from shadowai.parsers import FileStats, LogParser
from shadowai.pipeline import run_audit
from shadowai.reader import Source, iter_sources
from shadowai.timeparse import parse_ts, set_day_first, set_timezone

CAT = Catalog()


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def parse(lines, day_first=False):
    stats = FileStats("t")
    events = list(LogParser(CAT, day_first).parse(Source("t", lines), stats))
    return events, stats


def one(line):
    events, _ = parse([line])
    assert len(events) == 1, f"expected 1 event, got {len(events)} for {line!r}"
    return events[0]


class Formats(unittest.TestCase):
    def check(self, ev, host=None, src=None, user=None, action=None, sent=None, kind=None, path=None):
        if host is not None:
            self.assertEqual(ev.host, host)
        if src is not None:
            self.assertEqual(ev.src, src)
        if user is not None:
            self.assertEqual(ev.user, user)
        if action is not None:
            self.assertEqual(ev.action, action)
        if sent is not None:
            self.assertEqual(ev.sent, sent)
        if kind is not None:
            self.assertEqual(ev.kind, kind)
        if path is not None:
            self.assertEqual(ev.path, path)

    def test_fortigate(self):
        ev = one('date=2026-11-03 time=09:15:02 devname="FGT" logid="0317013312" type="utm" srcip=10.1.2.33 user="ana.rojas" '
                 'dstip=104.18.32.47 dstport=443 hostname="chatgpt.com" url="/backend-api/conversation" action="passthrough" sentbyte=48211 rcvdbyte=99')
        self.check(ev, "chatgpt.com", "10.1.2.33", "ana.rojas", "allowed", 48211, "http", "/backend-api/conversation")
        self.assertEqual(str(ev.ts), "2026-11-03 09:15:02")
        self.assertEqual(ev.fmt, "Fortinet FortiGate")

    def test_fortigate_blocked(self):
        ev = one('date=2026-11-03 time=09:15:02 devname="FGT" logid=1 srcip=10.1.2.33 dstip=1.2.3.4 hostname="chat.deepseek.com" action="blocked" sentbyte=0')
        self.check(ev, "chat.deepseek.com", action="blocked")

    def test_cef(self):
        ev = one('<134>Nov  3 09:15:02 fw CEF:0|Zscaler|NSSWeblog|6.1|Allowed|Allowed|3|act=Allowed suser=bob@corp.com src=10.1.2.34 dst=1.2.3.4 '
                 'dhost=claude.ai request=https://claude.ai/api/x out=1200 in=3400 requestClientApplication=Mozilla/5.0 (Windows NT) cat=Generative AI')
        self.check(ev, "claude.ai", "10.1.2.34", "bob@corp.com", "allowed", 1200, "http")
        self.assertEqual(ev.ua, "Mozilla/5.0 (Windows NT)")

    def test_leef(self):
        ev = one("LEEF:1.0|Check Point|FW|1.0|drop|src=10.1.2.43\tdst=1.1.1.1\tusrName=gina\turl=https://api.x.ai/v1/chat/completions\tsrcBytes=900")
        self.check(ev, "api.x.ai", "10.1.2.43", "gina", "blocked", 900)

    def test_paloalto_threat(self):
        ev = one('1,2026/11/03 09:15:02,0123,THREAT,url,2305,2026/11/03 09:15:02,10.1.2.35,104.18.1.1,200.1.1.1,104.18.1.1,allow-web,corp\\carla,,'
                 'openai-chatgpt,vsys1,trust,untrust,eth1,eth2,log,2026/11/03 09:15:02,123,1,51234,443,51234,443,0x0,tcp,block-url,'
                 '"chatgpt.com/backend-api/files",(9999),artificial-intelligence,informational,client-to-server,1,0x0,10.0.0.0-10.255.255.255,US,0,text/html,0,,,1,Mozilla/5.0,,,,,,,0')
        self.check(ev, "chatgpt.com", "10.1.2.35", "corp\\carla", "blocked", path="/backend-api/files")
        self.assertEqual(ev.app, "openai-chatgpt")

    def test_paloalto_traffic_appid_only(self):
        ev = one('1,2026/11/03 09:15:02,0123,TRAFFIC,end,2305,2026/11/03 09:15:02,10.1.2.35,104.18.1.1,200.1.1.1,104.18.1.1,allow-web,,,'
                 'github-copilot,vsys1,trust,untrust,eth1,eth2,log,2026/11/03 09:15:02,123,1,51234,443,51234,443,0x0,tcp,allow,9000,7000,2000,10,'
                 '2026/11/03 09:15:00,2,computer-and-internet-info,0,1,0x0,10.0.0.0-10.255.255.255,US,0,5,5,tcp-fin')
        self.assertEqual((ev.sent, ev.rcvd), (7000, 2000))
        svc = Analyzer(CAT).classify(ev)[0]
        self.assertEqual(svc.name, "GitHub Copilot")

    def test_squid(self):
        ev = one("1794215702.123    230 10.1.2.36 TCP_DENIED/403 5120 CONNECT api.anthropic.com:443 dave HIER_NONE/- -")
        self.check(ev, "api.anthropic.com", "10.1.2.36", "dave", "blocked")

    def test_combined(self):
        ev = one('10.1.2.40 - eve [03/Nov/2026:09:15:02 -0300] "GET https://www.perplexity.ai/search?q=x HTTP/1.1" 200 1234 "-" "Mozilla/5.0"')
        self.check(ev, "www.perplexity.ai", "10.1.2.40", "eve", "allowed", path="/search?q=x")
        self.assertEqual(str(ev.ts), "2026-11-03 12:15:02")      # converted to UTC

    def test_suricata_tls_and_dns(self):
        ev = one('{"timestamp":"2026-11-03T09:15:02.000+0000","flow_id":1,"event_type":"tls","src_ip":"10.1.2.37","dest_ip":"1.2.3.4","dest_port":443,"tls":{"sni":"gemini.google.com"}}')
        self.check(ev, "gemini.google.com", "10.1.2.37")
        self.assertEqual(ev.fmt, "Suricata EVE JSON")
        ev = one('{"timestamp":"2026-11-03T09:15:02.000+0000","flow_id":2,"event_type":"dns","src_ip":"10.1.2.37","dest_ip":"8.8.8.8","dns":{"type":"answer","rrname":"claude.ai","rdata":"160.79.104.10"}}')
        self.check(ev, "claude.ai", kind="dns")
        self.assertEqual(ev.answers, ["160.79.104.10"])

    def test_json_nested_vendors(self):
        aws = {"firewall_name": "fw", "event_timestamp": "1794215702", "event": {"event_type": "tls", "src_ip": "10.0.0.9", "dest_ip": "3.3.3.3",
               "dest_port": 443, "tls": {"sni": "api.openai.com"}}}
        self.check(one(json.dumps(aws)), "api.openai.com", "10.0.0.9")
        azure = {"time": "2026-11-03T09:15:02Z", "category": "AZFWApplicationRule", "properties": {"SourceIp": "10.0.0.8", "Fqdn": "chat.mistral.ai",
                 "TargetUrl": "", "Action": "Deny", "Protocol": "Https"}}
        self.check(one(json.dumps(azure)), "chat.mistral.ai", "10.0.0.8", action="blocked")
        syslog_json = 'Nov  3 09:15:02 gw app[1]: {"client_ip":"10.0.0.7","sni":"grok.com","action":"allow","bytes_sent":55}'
        self.check(one(syslog_json), "grok.com", "10.0.0.7", action="allowed", sent=55)

    def test_json_document(self):
        doc = json.dumps({"Records": [{"SourceIP": "10.0.0.1", "HTTPHost": "claude.ai", "Action": "allow", "Datetime": "2026-11-03T09:15:02Z"},
                                      {"SourceIP": "10.0.0.2", "HTTPHost": "lovable.dev", "Action": "block", "Datetime": "2026-11-03T09:16:02Z"}]}, indent=2)
        events, _ = parse(doc.split("\n"))
        self.assertEqual([e.host for e in events], ["claude.ai", "lovable.dev"])
        self.assertEqual(events[1].action, "blocked")

    def test_dns_logs(self):
        self.check(one("Nov  3 09:15:02 pihole dnsmasq[12]: query[A] api.deepseek.com from 10.1.2.38"), "api.deepseek.com", "10.1.2.38", kind="dns")
        self.check(one("03-Nov-2026 09:15:02.123 queries: info: client @0x7f 10.1.2.42#5353 (lovable.dev): query: lovable.dev IN A +E(0)K (10.0.0.1)"),
                   "lovable.dev", "10.1.2.42", kind="dns")
        self.check(one("[1794215702] unbound[1:0] info: 10.1.2.50 otter.ai. A IN"), "otter.ai", "10.1.2.50", kind="dns")
        self.check(one("11/3/2026 9:15:02 AM 0A8C PACKET  000001 UDP Rcv 10.1.2.51   8a2b   Q [0001   D   NOERROR] A      (7)chatgpt(3)com(0)"),
                   "chatgpt.com", "10.1.2.51", kind="dns")

    def test_zeek_and_w3c(self):
        zeek = ["#separator \\x09", "#path\tssl", "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tversion\tserver_name",
                "1794215702.5\tCx\t10.2.0.4\t5555\t1.2.3.4\t443\tTLSv13\tcursor.sh"]
        events, _ = parse(zeek)
        self.check(events[0], "cursor.sh", "10.2.0.4")
        self.assertEqual(events[0].fmt, "Zeek ssl.log")
        w3c = ["#Software: SGOS", "#Fields: date time c-ip cs-username s-action cs-host cs-uri-path cs(User-Agent) cs-bytes sc-bytes",
               '2026-11-03 09:15:02 10.3.0.4 maria DENIED www.midjourney.com /imagine "Mozilla/5.0 (X11)" 512 90']
        events, _ = parse(w3c)
        self.check(events[0], "www.midjourney.com", "10.3.0.4", "maria", "blocked", 512)
        self.assertEqual(events[0].ua, "Mozilla/5.0 (X11)")

    def test_delimited_spanish_header_day_first(self):
        rows = ["Fecha;Usuario;IP Origen;Destination Host;URL;Action;Bytes Sent;Bytes Received",
                "07/11/2026 10:00:00;pedro;10.9.0.3;otter.ai;https://otter.ai/x;Allowed;100;200",
                "20/11/2026 10:00:00;pedro;10.9.0.3;otter.ai;https://otter.ai/x;Blocked;100;200"]
        events, _ = parse(rows)
        self.assertEqual(len(events), 2)
        self.check(events[0], "otter.ai", "10.9.0.3", "pedro", "allowed", 100)
        self.assertEqual(events[0].ts.month, 11)         # sniffed dd/mm from the later row
        self.assertEqual(events[1].action, "blocked")
        set_day_first(False)

    def test_cisco(self):
        ev = one("Nov 03 2026 09:15:02 asa : %ASA-6-302013: Built outbound TCP connection 99 for outside:104.18.1.1/443 (104.18.1.1/443) to inside:10.1.2.39/51234 (200.1.1.1/51234)")
        self.assertEqual((ev.src, ev.dst_ip, ev.port), ("10.1.2.39", "104.18.1.1", "443"))
        ev = one("Nov 03 2026 09:15:02 asa : %ASA-5-304001: 10.1.2.39 Accessed URL 104.18.1.1:http://chatgpt.com/c/123")
        self.check(ev, "chatgpt.com", "10.1.2.39", action="allowed")
        ev = one("Nov 03 2026 09:15:02 asa : %ASA-4-106023: Deny tcp src inside:10.1.2.39/51234 dst outside:104.18.1.1/443 by access-group \"x\"")
        self.assertEqual(ev.action, "blocked")
        ev = one("Nov 03 2026 09:15:02 ftd %FTD-1-430003: DeviceUUID: x, SrcIP: 10.1.2.60, DstIP: 1.2.3.4, DstPort: 443, User: lucia, URL: https://poe.com/chat, "
                 "AccessControlRuleAction: Block, InitiatorBytes: 700, ResponderBytes: 60")
        self.check(ev, "poe.com", "10.1.2.60", "lucia", "blocked", 700)

    def test_other_vendors(self):
        self.check(one('id=firewall sn=C0EAE4 time="2026-11-03 09:15:02" fw=200.1.1.1 pri=6 c=1024 m=97 n=1 src=10.1.2.70:51234:X0 dst=104.18.1.1:443:X1 '
                       'proto=tcp/https dstname=www.quillbot.com arg=/paraphrase sent=4000 rcvd=900'), "www.quillbot.com", "10.1.2.70", sent=4000)
        self.check(one('device_name="XGS" timestamp="2026-11-03T09:15:02-0300" log_type="Content Filtering" log_subtype="Denied" user_name="rosa" '
                       'src_ip=10.1.2.71 dst_ip=1.2.3.4 domain="character.ai" url="https://character.ai/chat" category="Generative AI" bytes_sent=300'),
                   "character.ai", "10.1.2.71", action="blocked")
        self.check(one('<134>1 1794215702.123 MX84 urls src=10.1.2.72:51234 dst=104.18.1.1:443 mac=AA:BB request: GET https://elevenlabs.io/app/speech'),
                   "elevenlabs.io", "10.1.2.72", kind="http")
        self.check(one('"2026-11-03 09:15:02","LAPTOP-7","LAPTOP-7","10.1.2.73","200.1.1.1","Blocked","1 (A)","NOERROR","suno.com.","Generative AI"'),
                   "suno.com", "10.1.2.73", action="blocked")
        self.check(one('time:"3Nov2026  9:15:02"; action:"accept"; src:"10.1.2.74"; dst:"1.2.3.4"; resource:"https://www.heygen.com/"; user:"tito"; product:"URL Filtering"'),
                   src="10.1.2.74")
        self.check(one("Nov  3 09:15:02 gw kernel: [UFW BLOCK] IN=eth0 OUT=eth1 SRC=10.1.2.75 DST=104.18.1.1 LEN=60 PROTO=TCP SPT=51234 DPT=443"),
                   src="10.1.2.75", action="blocked")
        ev = one("Nov  3 09:15:02 pf filterlog[81]: 5,,,1000000103,igb1,match,pass,out,4,0x0,,64,1234,0,DF,6,tcp,60,10.1.2.76,104.18.1.1,51234,443,0,S,1,,64240,,mss")
        self.assertEqual((ev.src, ev.dst_ip, ev.port, ev.action), ("10.1.2.76", "104.18.1.1", "443", "allowed"))

    def test_generic_fallback(self):
        ev = one("some random app wrote: user=frank connected to grok.com from 10.1.2.41 BLOCKED by policy")
        self.check(ev, "grok.com", "10.1.2.41", "frank", "blocked")

    def test_garbage_never_crashes(self):
        rnd = random.Random(1)
        junk = ["", " ", "{", "{]", "CEF:", "CEF:0|a|b", "LEEF:2.0|x", "a=b=c=d=e=", ",TRAFFIC,", "%ASA-6-302013: ", '"""', "\x00\x01\x02",
                "=" * 500, "{" * 300, "query[", "filterlog[1]: ,,,", "#Fields:", "1,2026/11/03 09:15:02,1,THREAT,url" + "," * 80,
                "date=9999-99-99 time=99:99:99 srcip=999.999.999.999 hostname=.. sentbyte=abc x=1 y=2"]
        junk += ["".join(chr(rnd.randint(32, 1000)) for _ in range(rnd.randint(1, 300))) for _ in range(500)]
        events, stats = parse(junk)
        self.assertEqual(stats.lines, len(junk))
        analyzer = Analyzer(CAT)
        for ev in events:
            analyzer.add(ev)
        analyzer.finalize()


class Core(unittest.TestCase):
    def test_timestamps(self):
        set_timezone("UTC")
        self.assertEqual(str(parse_ts("2026-11-03T09:15:02.123Z")), "2026-11-03 09:15:02")
        self.assertEqual(str(parse_ts("2026-11-03 09:15:02 -03:00")), "2026-11-03 12:15:02")
        self.assertEqual(str(parse_ts("1794215702")), "2026-11-09 09:15:02")
        self.assertEqual(str(parse_ts("1794215702123")), "2026-11-09 09:15:02.123000")
        self.assertEqual(str(parse_ts("03/Nov/2026:09:15:02 +0000")), "2026-11-03 09:15:02")
        self.assertEqual(str(parse_ts("Nov  3 2026 09:15:02")), "2026-11-03 09:15:02")
        self.assertEqual(str(parse_ts("11/03/2026 9:15:02 PM")), "2026-11-03 21:15:02")
        self.assertIsNone(parse_ts("not a date"))
        self.assertIsNone(parse_ts("9999-99-99 99:99:99"))
        set_timezone("America/Santiago")
        self.assertEqual(str(parse_ts("2026-11-03T12:15:02Z")), "2026-11-03 09:15:02")
        set_timezone("UTC")

    def test_catalog(self):
        self.assertEqual(CAT.match_host("chatgpt.com")[0].name, "ChatGPT")
        self.assertEqual(CAT.match_host("api.anthropic.com")[0].name, "Claude API")
        self.assertEqual(CAT.match_host("claude.ai")[0].name, "Claude")
        self.assertEqual(CAT.match_host("grok.com")[0].name, "Grok")
        self.assertEqual(CAT.match_host("gemini.google.com")[0].name, "Google Gemini")
        self.assertEqual(CAT.match_host("my-proj.lovable.app")[0].category, "nocode")
        self.assertEqual(CAT.match_host("bedrock-runtime.us-east-1.amazonaws.com")[0].name, "Amazon Bedrock")
        self.assertEqual(CAT.match_host("myco.openai.azure.com")[0].name, "Azure OpenAI / Azure AI")
        for host in ("www.google.com", "notopenai.com.evil.org", "mail.example.com", "s3.amazonaws.com", "x.com", "github.com"):
            self.assertIsNone(CAT.match_host(host), host)
        self.assertEqual(CAT.match_path("www.bing.com", "/chat?q=1")[0].name, "Microsoft Copilot")
        self.assertIsNone(CAT.match_path("www.bing.com", "/search?q=1"))
        self.assertEqual(CAT.match_app("openai-chatgpt").name, "ChatGPT")
        self.assertIsNone(CAT.match_app("ssl"))
        self.assertIsNone(CAT.match_app("web-browsing"))

    def test_subproduct_detection(self):
        a = Analyzer(CAT)
        ev = one('date=2026-11-03 time=09:15:02 logid=1 srcip=10.0.0.1 hostname="api.anthropic.com" url="/v1/messages" action=accept agent="claude-cli/2.0.1"')
        svc, act, conf, client, _ = a.classify(ev)
        self.assertEqual((svc.name, act, conf), ("Claude Code", "coding", 3))
        ev = one('date=2026-11-03 time=09:15:02 logid=1 srcip=10.0.0.1 hostname="chatgpt.com" url="/backend-api/codex/responses" action=accept agent="codex_cli_rs/0.4"')
        self.assertEqual(a.classify(ev)[0].name, "OpenAI Codex")
        ev = one('date=2026-11-03 time=09:15:02 logid=1 srcip=10.0.0.1 hostname="api.openai.com" url="/v1/chat/completions" action=accept agent="python-requests/2.3"')
        svc, act, conf, client, _ = a.classify(ev)
        self.assertEqual((svc.name, act, client), ("OpenAI API", "api", "script / HTTP client"))
        ev = one('date=2026-11-03 time=09:15:02 logid=1 srcip=10.0.0.1 hostname="chatgpt.com" url="/backend-api/files" action=accept sentbyte=9000000')
        self.assertEqual(a.classify(ev)[1], "upload")
        ev = one('date=2026-11-03 time=09:15:02 logid=1 srcip=10.0.0.1 hostname="app.nuevaia.cl" action=accept catdesc="Generative AI"')
        self.assertTrue(a.classify(ev)[0].dynamic)

    def test_identity_merge_and_ip_correlation(self):
        lines = ['date=2026-11-03 time=09:00:00 logid=1 srcip=10.0.0.5 user="ana" hostname="claude.ai" action=accept sentbyte=10 rcvdbyte=10',
                 "Nov  3 09:00:01 d dnsmasq[1]: query[A] chatgpt.com from 10.0.0.5",
                 "Nov  3 09:00:02 d dnsmasq[1]: reply chatgpt.com is 9.9.9.9",
                 "Nov  3 09:00:02 d dnsmasq[1]: reply www.example.com is 8.8.4.4",
                 "Nov 03 2026 09:00:03 asa : %ASA-6-302013: Built outbound TCP connection 1 for outside:9.9.9.9/443 (9.9.9.9/443) to inside:10.0.0.5/5 (1.1.1.1/5)",
                 "Nov 03 2026 09:00:04 asa : %ASA-6-302013: Built outbound TCP connection 2 for outside:8.8.4.4/443 (8.8.4.4/443) to inside:10.0.0.5/6 (1.1.1.1/6)"]
        events, _ = parse(lines)
        a = Analyzer(CAT)
        for ev in events:
            a.add(ev)
        res = a.finalize()
        self.assertEqual([i["id"] for i in res["identities"]], ["ana"])
        self.assertEqual(res["correlation"]["ip_flows_attributed"], 1)
        chatgpt = next(s for s in res["services"] if s["name"] == "ChatGPT")
        self.assertEqual(chatgpt["events"], 2)
        self.assertEqual(res["kpis"]["total_identities"], 1)

    def test_anonymize_and_assets(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "assets.csv")
            with open(path, "w") as fh:
                fh.write("match,label,department\n10.0.0.0/24,,Finance\nana,Ana Rojas,Legal\n")
            assets = Assets(path)
            self.assertEqual(assets.lookup("10.0.0.9"), ("", "Finance"))
            self.assertEqual(assets.lookup("ana", ("10.0.0.9",)), ("Ana Rojas", "Legal"))
            events, _ = parse(['date=2026-11-03 time=09:00:00 logid=1 srcip=10.0.0.5 user="ana" hostname="claude.ai" action=accept'])
            a = Analyzer(CAT, anonymize=True, org="x", assets=assets)
            a.add(events[0])
            res = a.finalize()
            text = json.dumps(res)
            self.assertNotIn('"ana"', text)
            self.assertNotIn("Ana Rojas", text)
            self.assertNotIn("10.0.0.5", text)
            self.assertTrue(res["identities"][0]["id"].startswith("User-"))
            self.assertEqual(res["identities"][0]["department"], "Legal")


class Files(unittest.TestCase):
    LINE = 'date=2026-11-03 time=09:00:00 logid=1 srcip=10.0.0.5 user="ana" hostname="claude.ai" action=accept sentbyte=10 rcvdbyte=10\n'

    def test_containers_and_encodings(self):
        with tempfile.TemporaryDirectory() as tmp:
            with gzip.open(os.path.join(tmp, "a.log.gz"), "wt") as fh:
                fh.write(self.LINE)
            with zipfile.ZipFile(os.path.join(tmp, "b.zip"), "w") as z:
                z.writestr("inner/fw.log", self.LINE)
                z.writestr("inner/nested.gz", gzip.compress(self.LINE.encode()))
            with open(os.path.join(tmp, "c_utf16.log"), "w", encoding="utf-16") as fh:
                fh.write(self.LINE)
            with open(os.path.join(tmp, "d_bom.log"), "w", encoding="utf-8-sig") as fh:
                fh.write(self.LINE)
            with open(os.path.join(tmp, "e.bin"), "wb") as fh:
                fh.write(os.urandom(2000) + b"\x00" * 500)
            with open(os.path.join(tmp, "f_crlf.log"), "wb") as fh:
                fh.write(self.LINE.strip().encode() + b"\r\n")
            with open(os.path.join(tmp, "g_broken.gz"), "wb") as fh:
                fh.write(gzip.compress(self.LINE.encode() * 50)[:-20])
            open(os.path.join(tmp, "h_empty.log"), "w").close()
            write_xlsx(os.path.join(tmp, "i.xlsx"), [("Log", [["Timestamp", "Source IP", "User", "Destination Host", "Action"],
                                                             ["2026-11-03 10:00:00", "10.0.0.6", "ben", "grok.com", "Allowed"]])])
            res = run_audit([tmp, os.path.join(tmp, "missing.log")])
            names = {s["name"] for s in res["services"]}
            self.assertEqual(names, {"Claude", "Grok"})
            claude = next(s for s in res["services"] if s["name"] == "Claude")
            self.assertGreaterEqual(claude["events"], 6)
            self.assertEqual(claude["identities"], 1)
            self.assertTrue(any("missing.log" in w for w in res["quality"]["warnings"]))
            self.assertTrue(any("binary" in w for w in res["quality"]["warnings"]))

    def test_empty_input_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "x.log"), "w") as fh:
                fh.write("nothing useful here\n")
            for lang in ("en", "es"):
                res = run_audit([tmp], lang=lang)
                out = write_outputs(res, os.path.join(tmp, "out_" + lang))
                self.assertIn("<html", read(out["html"]))

    def test_demo_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, assets = write_demo(os.path.join(tmp, "logs"), days=5)
            for lang in ("en", "es"):
                res = run_audit([os.path.join(tmp, "logs")], org="Acme", lang=lang, assets_path=assets,
                                sanctioned=["GitHub Copilot"], tz="America/Santiago")
                self.assertEqual(res["quality"]["unparsed"], 0)
                self.assertGreaterEqual(len(res["quality"]["formats"]), 10)
                names = {s["name"] for s in res["services"]}
                for expected in ("ChatGPT", "Claude", "Claude Code", "OpenAI Codex", "Google Gemini", "Grok", "GitHub Copilot", "Lovable", "DeepSeek"):
                    self.assertIn(expected, names)
                self.assertTrue(next(s for s in res["services"] if s["name"] == "GitHub Copilot")["sanctioned"])
                ids = {f["id"] for f in res["findings"]}
                self.assertTrue({"jurisdiction", "meeting_recorders", "api_usage", "unsanctioned", "nocode_builders"} <= ids)
                self.assertGreater(res["correlation"]["ip_flows_attributed"], 0)
                self.assertTrue(res["departments"])
                out = write_outputs(res, os.path.join(tmp, "out_" + lang))
                html = read(out["html"])
                self.assertIn("ChatGPT", html)
                self.assertNotIn("{pct}", html)
                with zipfile.ZipFile(out["xlsx"]) as z:
                    self.assertIn("xl/worksheets/sheet11.xml", z.namelist())
                self.assertNotIn("{'", read(out["json"]))          # no stringified python objects
                json.loads(read(out["json"]))
            set_timezone("UTC")


if __name__ == "__main__":
    unittest.main()
