"""Excel workbook, JSON and Markdown outputs (stdlib only)."""
from __future__ import annotations

import json
import os
import zipfile
from xml.sax.saxutils import escape

from .i18n import T
from .report_html import _purposes, render_html


def _col(n):
    s = ""
    while n:
        n, r = divmod(n - 1, 26)
        s = chr(65 + r) + s
    return s


def _sheet_xml(rows):
    out = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
           '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
           '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'
           '<cols>']
    widths = [10] * (max((len(r) for r in rows), default=1))
    for r in rows[:200]:
        for i, v in enumerate(r):
            widths[i] = min(60, max(widths[i], len(str(v)) + 2))
    out += [f'<col min="{i + 1}" max="{i + 1}" width="{w}" customWidth="1"/>' for i, w in enumerate(widths)]
    out.append("</cols><sheetData>")
    for ri, row in enumerate(rows, 1):
        out.append(f'<row r="{ri}">')
        for ci, v in enumerate(row, 1):
            ref = f"{_col(ci)}{ri}"
            style = ' s="1"' if ri == 1 else ""
            if isinstance(v, bool):
                v = "yes" if v else "no"
            if isinstance(v, (int, float)):
                out.append(f'<c r="{ref}"{style}><v>{v}</v></c>')
            elif v not in (None, ""):
                text = escape("".join(ch for ch in str(v) if ch >= " " or ch in "\t\n"))[:32000]
                out.append(f'<c r="{ref}"{style} t="inlineStr"><is><t xml:space="preserve">{text}</t></is></c>')
        out.append("</row>")
    out.append("</sheetData></worksheet>")
    return "".join(out)


def write_xlsx(path, sheets):
    """sheets: [(name, rows)] where rows[0] is the header."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml",
                   '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                   '<Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                   '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
                   + "".join(f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                             for i in range(1, len(sheets) + 1)) + "</Types>")
        z.writestr("_rels/.rels",
                   '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        z.writestr("xl/workbook.xml",
                   '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                   'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'
                   + "".join(f'<sheet name="{escape(name[:31])}" sheetId="{i}" r:id="rId{i}"/>' for i, (name, _) in enumerate(sheets, 1))
                   + "</sheets></workbook>")
        z.writestr("xl/_rels/workbook.xml.rels",
                   '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   + "".join(f'<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{i}.xml"/>'
                             for i in range(1, len(sheets) + 1))
                   + f'<Relationship Id="rId{len(sheets) + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>')
        z.writestr("xl/styles.xml",
                   '<?xml version="1.0" encoding="UTF-8"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                   '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
                   '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>'
                   '<fill><patternFill patternType="solid"><fgColor rgb="FFDCE9F9"/></patternFill></fill></fills>'
                   '<borders count="1"><border/></borders><cellStyleXfs count="1"><xf/></cellStyleXfs>'
                   '<cellXfs count="2"><xf/><xf fontId="1" fillId="2" applyFont="1" applyFill="1"/></cellXfs></styleSheet>')
        for i, (_, rows) in enumerate(sheets, 1):
            z.writestr(f"xl/worksheets/sheet{i}.xml", _sheet_xml(rows))


def workbook_sheets(res):
    t = T(res["meta"].get("lang", "en"))
    k, meta = res["kpis"], res["meta"]
    mb = lambda b: round(b / 1e6, 2)
    acts = lambda d: "; ".join(f"{t.sub('activity', a).split(' (')[0]} ({n})" for a, n in list(d.items())[:4])
    summary = [["Metric", "Value"], [t("prepared_for"), meta.get("org", "")], [t("period"), f"{meta.get('period_start')} → {meta.get('period_end')}"],
               [t("generated"), meta["generated"]], [t("exposure"), t.sub("exposure_levels", res["exposure"]["level"])],
               ["Exposure score (0-100)", res["exposure"]["score"]]] + [[key, v] for key, v in k.items()]
    services = [["Service", "Vendor", "Type", "Risk", "Risk rationale", "Jurisdiction", "Approved", "Users", "Records", "Allowed", "Blocked",
                 "Sent MB", "Received MB", "Active days", "Est. person-hours", "First seen", "Last seen", "Evidence", "Purposes", "Hosts"]]
    for s in res["services"]:
        services.append([s["name"], s["vendor"], t.sub("category", s["category"]), s["risk"], t.sub("reason", s["reason"]), s["origin"], s["sanctioned"],
                         s["identities"], s["events"], s["allowed"], s["blocked"], mb(s["bytes_out"]), mb(s["bytes_in"]), s["active_days"],
                         s["est_hours"], s["first"], s["last"], t.sub("strength", s["strength"]), acts(s["activities"]), ", ".join(s["top_hosts"])])
    users = [["User / device", "Name", "Department", "Kind", "Services", "Service list", "Likely use", "Records", "Allowed", "Blocked", "Sent MB",
              "Received MB", "Active days", "Sessions", "Est. hours", "Off-hours %", "Highest risk", "Risk score", "Client software", "First seen", "Last seen"]]
    for i in res["identities"]:
        users.append([i["id"], i["name"], i["department"], i["kind"], i["n_services"], ", ".join(i["services"]), _purposes(i["activities"], t, 3),
                      i["events"], i["allowed"], i["blocked"], mb(i["bytes_out"]), mb(i["bytes_in"]), i["active_days"], i["sessions"], i["est_hours"],
                      i["offhours_pct"], i["highest_risk"], i["risk_score"], ", ".join(i["clients"]), i["first"], i["last"]])
    pairs = [["User / device", "Department", "Service", "Type", "Risk", "Main purpose", "Confidence (1-3)", "Records", "Allowed", "Blocked", "Sent MB",
              "Received MB", "Max MB sent in a day", "Day", "Active days", "Sessions", "Est. minutes", "Hours of day active", "First seen", "Last seen"]]
    for p in res["pairs"]:
        pairs.append([p["identity"], p["department"], p["service"], t.sub("category", p["category"]), p["risk"],
                      t.sub("activity", p["top_activity"]), p["confidence"], p["events"], p["allowed"], p["blocked"], mb(p["bytes_out"]), mb(p["bytes_in"]),
                      mb(p["max_day_bytes_out"]), p["max_day"], p["active_days"], p["sessions"], p["est_minutes"], p["hours_active"], p["first"], p["last"]])
    findings = [["Severity", "Finding", "Detail", "Evidence", "Recommended action"]] + \
               [[t.sub("severity", f["severity"]), f["title"], f["detail"], " | ".join(f["evidence"]), f["action"]] for f in res["findings"]]
    purposes = [["Purpose", "Users", "Records", "Main services", "Confidence"]] + \
               [[t.sub("activity", a["key"]), a["identities"], a["events"], ", ".join(a["top_services"]), a["confidence"]] for a in res["activities"]]
    depts = [["Department", "Users", "Services", "Records", "Sent MB", "Blocked", "High-risk uses"]] + \
            [[d["department"], d["identities"], d["services"], d["events"], mb(d["bytes_out"]), d["blocked"], d["high_risk_uses"]] for d in res["departments"]]
    daily = [["Day", "AI records", "Users"] + list(res["timeline"]["series"])]
    for n, day in enumerate(res["timeline"]["days"]):
        daily.append([day, res["timeline"]["total"][n], res["timeline"]["users"][n]] + [v[n] for v in res["timeline"]["series"].values()])
    uploads = [["User / device", "Service", "Time", "Sent MB", "Host"]] + \
              [[u["identity"], u["service"], u["time"], mb(u["bytes_out"]), u["host"]] for u in res["uploads"]]
    cands = [["Domain", "Example host", "Users", "Records"]] + [[c["domain"], c["example_host"], c["identities"], c["events"]] for c in res["candidates"]]
    sources = [["Source", "Lines", "Parsed", "Unparsed", "AI records", "Formats"]] + \
              [[f["name"], f["lines"], f["parsed"], f["unparsed"], f["ai_events"], ", ".join(f"{a} ({b})" for a, b in f["formats"].items())] for f in res["quality"]["files"]]
    return [("Summary", summary), ("Findings", findings), ("Services", services), ("Users", users), ("User x Service", pairs),
            ("Purposes", purposes), ("Departments", depts), ("Daily", daily), ("Uploads", uploads), ("Candidates", cands), ("Sources", sources)]


def render_markdown(res):
    t = T(res["meta"].get("lang", "en"))
    k, meta = res["kpis"], res["meta"]
    L = [f"# {t('title')}" + (f" — {meta['org']}" if meta.get("org") else ""), "",
         f"**{t('period')}:** {meta.get('period_start') or t('no_period')} → {meta.get('period_end') or ''}  ",
         f"**{t('exposure')}:** {t.sub('exposure_levels', res['exposure']['level'])} ({res['exposure']['score']}/100)", "",
         f"## {t('key_points')}", ""] + [f"- {p}" for p in res["key_points"]]
    if res["services"]:
        L += ["", f"## {t('sec_findings')}", ""]
        for f in res["findings"]:
            L += [f"### [{t.sub('severity', f['severity'])}] {f['title']}", "", f["detail"], ""] + [f"- {e}" for e in f["evidence"]] + \
                 ["", f"**{t('th_action')}:** {f['action']}", ""]
        L += [f"## {t('sec_inventory')}", "", f"| {t('th_service')} | {t('th_category')} | {t('th_risk')} | {t('th_users')} | {t('th_events')} | {t('th_sent')} |",
              "|---|---|---|---:|---:|---:|"]
        L += [f"| {s['name']} | {t.sub('category', s['category'])} | {t.sub('risk', s['risk'])} | {s['identities']} | {s['events']} | {t.bytes(s['bytes_out'])} |"
              for s in res["services"]]
    return "\n".join(L) + "\n"


def write_outputs(res, outdir):
    """Write every deliverable; returns {kind: path}."""
    os.makedirs(outdir, exist_ok=True)
    paths = {"html": os.path.join(outdir, "shadow_ai_report.html"), "xlsx": os.path.join(outdir, "shadow_ai_data.xlsx"),
             "json": os.path.join(outdir, "shadow_ai_data.json"), "md": os.path.join(outdir, "shadow_ai_summary.md")}
    with open(paths["html"], "w", encoding="utf-8") as fh:
        fh.write(render_html(res))
    write_xlsx(paths["xlsx"], workbook_sheets(res))
    with open(paths["json"], "w", encoding="utf-8") as fh:
        json.dump(res, fh, ensure_ascii=False, indent=1)
    with open(paths["md"], "w", encoding="utf-8") as fh:
        fh.write(render_markdown(res))
    return paths
