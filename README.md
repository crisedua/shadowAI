# Shadow AI Audit

Finds AI tool usage in firewall, proxy and DNS logs of **any format** and produces a managerial audit report:
which AI services are in use (ChatGPT, Claude, Codex, Gemini, Grok, Copilot, DeepSeek, no-code builders and 200+ more),
who uses them, **what they are likely being used for**, how much data leaves the organisation, and what to do about it.

- No dependencies: Python 3.10+ standard library only.
- Runs locally. Logs never leave the machine.
- Reports in English or Spanish (`--lang es`).

## Quick start

```bash
python3 -m shadowai demo -o demo_report
```

That writes fictional logs from 11 different vendors and analyses them. Open `demo_report/shadow_ai_report.html`.

Analyse real logs (files, folders or archives, mixed formats are fine):

```bash
python3 -m shadowai analyze /path/to/logs -o audit_acme --org "Acme S.A." --lang es --tz America/Santiago --sanctioned "Microsoft Copilot,GitHub Copilot" --assets directory.csv
```

Or use the web interface (drag and drop files, get the report in the browser):

```bash
python3 -m shadowai serve
```

Then open http://127.0.0.1:8765.

## Web portal with a local agent

The web portal (`shadowai/webapp.py`, entry point `app.py`) runs on a serverless web host with a Postgres database
(`DATABASE_URL`). It is built for Vercel plus Neon: no server to manage.

- You sign in as admin and create one account per client. Each client sees only its own reports.
- The client downloads the local agent from the portal and runs it where the logs are:
  `python3 shadowai-agent.pyz https://your-portal.example /path/to/logs --user client-user --lang es`
- The agent reads the logs on the client's computer, replaces every user, IP address and device with a token, and sends
  only that, in small parts. The portal analyses the tokens and shows the report on screen, marked "tokens only".
- The agent then downloads the result and rebuilds the report with real names on the client's computer. The token table
  (`identity_key.csv`) and the secret that makes the tokens (`~/.shadowai/agent.key`) never leave that computer.

What reaches the portal: time, token, bytes and allowed/blocked for every record; site, URL path without query string and
client software only for AI services. Other sites are sent as `other.invalid`. With `--assets`, only departments are sent.

Limits: 100 MB per upload (`SHADOWAI_MAX_UPLOAD_MB`), the analysis must finish within the host's request time limit
(300 s configured), reports are deleted after 30 days (`SHADOWAI_RETENTION_DAYS`), no two-factor sign-in. The agent's
report has no raw sample log lines, and a tenant host name such as `company.app.n8n.cloud` is sent as is. The browser
upload of original log files is meant for small samples only.

The portal's only dependency is the Postgres driver `pg8000` (installed by the web host from `pyproject.toml`);
the analyser and the agent use the standard library only.

The public home page is at `/` (Spanish, written for managers; text and country facts in `shadowai/homepage.py`). `/evaluacion` is the self-evaluation for managers (questions, scoring texts and fines in `EVAL`; answers stay in the browser), `/ficha-ti` is the technical sheet, `/demostracion` the sample dashboard and `/app` the sign-in.
Audit requests come in through `/solicitar` and are listed in the portal for the administrator (kept 12 months, no e-mail is sent).
The privacy policy is at `/privacidad`. Set these to show who runs the service in the footer and the policy; unset values are left out:
`SHADOWAI_OPERATOR` (legal name), `SHADOWAI_OPERATOR_INFO` (tax ID, address, phone), `SHADOWAI_CONTACT_EMAIL`.

The layers and scroll effects use [Scroll Craft](https://github.com/nateherkai/scroll-craft) by Nate Herk (MIT), unmodified, in `shadowai/static/`.

To keep everything on the client's computer, run the agent without a portal: `python3 shadowai-agent.pyz --local /path/to/logs --lang es`.

Try it on your own computer: `python3 -m shadowai account add "Me" --admin` then `python3 -m shadowai web --dev`.
Tests run on SQLite; set `SHADOWAI_TEST_DB=postgres://…` to run them on Postgres.

## What you get

| File | For | Content |
|---|---|---|
| `shadow_ai_report.html` | Management | Executive summary, exposure rating, charts, purpose of use, findings, recommended actions, inventory, methodology. Prints to PDF from the browser. |
| `shadow_ai_data.xlsx` | Auditor | 11 sheets: findings, services, users, user × service, purposes, departments, daily trend, uploads, candidates, sources. Opens in Excel and Google Sheets. |
| `shadow_ai_summary.md` | Email / ticket | Key points, findings and inventory as text. |
| `shadow_ai_data.json` | Integration | The complete audit model. |

## Supported inputs

Format is detected per line, so one file can mix vendors. Anything unrecognised goes through a generic extractor,
so a line that mentions an AI hostname is not lost.

Covered by automated tests: FortiGate, SonicWall, Sophos, Check Point, Meraki, iptables / UFW, CEF, LEEF, PAN-OS, pfSense,
Cisco ASA / FTD, Squid, combined log format, W3C / Blue Coat, Suricata EVE, AWS Network Firewall, Azure Firewall,
Cloudflare Gateway, Umbrella-style CSV, dnsmasq, BIND, Unbound, Windows DNS, Zeek, delimited exports and `.xlsx`.
Other products in the same families go through the same parsers but have not been tested against real samples.
Check the "Data sources" table at the end of every report: it shows, per file, how many lines were understood.

| Family | Examples |
|---|---|
| Key=value syslog | Fortinet FortiGate, SonicWall, Sophos, WatchGuard, iptables / UFW, Meraki |
| Structured syslog | CEF (Zscaler, Check Point, Palo Alto, Trend…), LEEF (QRadar), Check Point `key:"value"` |
| Positional | Palo Alto PAN-OS TRAFFIC / THREAT / URL, pfSense / OPNsense filterlog, Cisco ASA and FTD |
| Proxy | Squid native, Apache / NCSA combined, W3C extended (Blue Coat / Symantec ProxySG, IIS, McAfee Web Gateway) |
| JSON | NDJSON, JSON arrays, wrapped documents (`{"records": [...]}`), JSON inside syslog: Suricata EVE, Zeek, Cloudflare Gateway, AWS Network Firewall, Azure Firewall, Netskope, Umbrella |
| DNS | dnsmasq / Pi-hole, BIND query log, Unbound, Windows DNS debug log, Zeek dns.log |
| Zeek TSV | conn, dns, ssl, http |
| Tables | Any delimited export with a header row (comma, semicolon, tab, pipe; English or Spanish column names), `.xlsx` |
| Containers | `.gz`, `.bz2`, `.xz`, `.zip`, `.tar`, nested archives, whole folders; UTF-8 / UTF-16 |

Not supported: binary captures (`.pcap`) and Windows `.evtx`. Export them to text first.

## How AI usage is detected

1. **Hostname** (DNS query, TLS SNI, HTTP host, URL) matched against the catalog (`python3 -m shadowai catalog`).
2. **URL path** for AI features inside shared sites (for example `bing.com/chat`, `chatgpt.com/codex`).
3. **Firewall application ID** (for example PAN-OS `openai-chatgpt`) when no hostname is logged.
4. **Vendor URL category** ("Generative AI", "Artificial Intelligence"…) for services not in the catalog.
5. **Passive DNS correlation**: IP-only firewall flows are attributed when a DNS answer in the same data set ties the address to exactly one AI service.

Domains that look AI-related by name but match none of the above are listed separately as candidates and are not counted.

## How purpose is inferred

Firewall logs do not contain prompts. Purpose comes from metadata, and every inference carries a confidence level:

| Signal | Example | Reads as |
|---|---|---|
| Type of service | Midjourney, Otter.ai, Lovable | image generation, meeting recording, no-code app building |
| Endpoint | `api.openai.com` vs `chatgpt.com` | programmatic integration vs interactive chat |
| URL path | `/v1/chat/completions`, `/backend-api/files` | API call, file upload |
| Client software | `claude-cli`, `codex_cli_rs`, `GitHubCopilot`, `python-requests` | coding assistant, script |
| Transfer size | 30 MB sent in one request | document or data upload |
| Time pattern | active 24 hours a day | unattended automation |

## Options

| Option | Purpose |
|---|---|
| `--sanctioned "A,B"` | Approved tools or vendors. Everything else is reported as not approved. |
| `--assets file.csv` | Maps users, IPs or subnets to a name and department (`match,label,department`). Enables the department view. |
| `--anonymize` | Replaces users and IPs with stable pseudonyms in every output. |
| `--tz America/Santiago` | Timezone for working-hours analysis. Default UTC. |
| `--date-order dmy` | How to read ambiguous dates such as `03/04/2026`. `auto` inspects each file. |
| `--catalog-extra file.json` | Add or override services: `[{"name": "...", "vendor": "...", "category": "chat", "risk": "high", "domains": ["example.ai"]}]` |
| `--lang es` | Report language. |

Example `--assets` file:

```csv
match,label,department
10.10.4.0/24,,Finance
10.10.1.200,Integration server,Engineering
ana.rojas,Ana Rojas,Legal
```

## Limits to state in the audit

- A log shows that a service was contacted, not what was typed.
- AI built into general products (office suites, CRM) shares hostnames with the product and is not counted.
- Record counts depend on logging detail. Compare people, active days and data volume instead.
- Usage on personal devices or mobile data is not in the logs.
- Risk tiers are default heuristics. Confirm them against contracts and data-processing terms.

## Performance

About 30,000 lines per second on one core with flat memory (a 1 million line, 213 MB mixed set runs in about 30 seconds using about 100 MB).

## Tests

```bash
python3 -m unittest discover -s tests
```
