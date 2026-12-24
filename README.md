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

## Hosted portal (clients upload, you process on your server)

`python3 -m shadowai portal --data /var/lib/shadowai --behind-proxy` runs a multi-client version for a VPS: one private
account per client, HTTPS only, analysis on the server, reports visible only to that client and to the admin account.
Raw logs are deleted when the analysis ends. Step-by-step server setup is in [deploy/README.md](deploy/README.md).

Clients who must not send names or internal addresses use the local agent, which they download from the portal:
`python3 shadowai-agent.pyz https://portal.example.com /path/to/logs`. It replaces users, IP addresses and devices with
tokens before anything is sent, and rebuilds the report with real names on the client's computer. The server only ever
holds tokens. Limits: the agent's report has no raw sample log lines, a tenant host name such as `company.app.n8n.cloud`
is sent as is, and URL paths of AI services are sent without their query string.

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
