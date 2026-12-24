"""Self-contained HTML managerial report (no external assets; prints cleanly to PDF)."""
from __future__ import annotations

from html import escape as h

from . import __version__
from .i18n import T

BLUE, ORANGE = "#257de0", "#f47230"
SEQ = ["#f1f4f8", "#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"]
SEV_COLOR = {"critical": "#dc3c3d", "high": "#f18a59", "medium": "#fbb315", "low": "#8a96a3", "info": "#b8c0c9"}
SEV_ICON = {"critical": "▲", "high": "▲", "medium": "●", "low": "○", "info": "i"}
RISK_SEV = {"high": "high", "medium": "medium", "low": "low"}
QUIET = ("background", "auth", "browse", "unknown")

CSS = """
:root{--ink:#191919;--ink2:#5b6570;--line:#e3e7ec;--bg:#f6f7f9;--card:#fff;--accent:#257de0}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:1120px;margin:0 auto;padding:0 28px 60px}
header.cover{background:#10233f;color:#fff;padding:44px 0 36px;margin-bottom:28px}
header.cover .wrap{padding-bottom:0}
header.cover h1{font-size:30px;margin:0 0 6px;letter-spacing:-.3px}
header.cover p{margin:0;color:#c5d2e4}
.meta{display:flex;flex-wrap:wrap;gap:28px;margin-top:22px;font-size:13px}
.meta b{display:block;color:#8fa6c4;font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.6px}
.conf{margin-top:18px;font-size:12px;color:#f3c9a4}
section{margin:0 0 30px}
h2{font-size:20px;margin:34px 0 14px;padding-bottom:8px;border-bottom:2px solid var(--ink);letter-spacing:-.2px}
h3{font-size:14px;margin:0 0 10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin-bottom:16px;break-inside:avoid}
.grid{display:grid;gap:16px}.g2{grid-template-columns:1fr 1fr}.g4{grid-template-columns:repeat(4,1fr)}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;break-inside:avoid}
.kpi .l{font-size:12px;color:var(--ink2)}.kpi .v{font-size:27px;font-weight:700;letter-spacing:-.5px;margin:2px 0}.kpi .s{font-size:12px;color:var(--ink2)}
.expo{display:flex;gap:22px;align-items:center}
.expo .lvl{min-width:170px;text-align:center;border-radius:10px;padding:14px 12px;color:#191919;font-weight:700}
.expo .lvl small{display:block;font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.6px;opacity:.8}
.expo .lvl span{font-size:24px}
.meter{height:8px;border-radius:4px;background:#e9edf1;margin-top:8px;overflow:hidden}.meter i{display:block;height:100%}
ul.pts{margin:0;padding-left:18px}ul.pts li{margin:0 0 7px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:var(--ink2);border-bottom:1px solid var(--line);padding:7px 8px;white-space:nowrap}
td{padding:7px 8px;border-bottom:1px solid #eef1f4;vertical-align:top}
tr{break-inside:avoid}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.small{font-size:12px;color:var(--ink2)}
.badge{display:inline-flex;align-items:center;gap:5px;border-radius:20px;padding:1px 9px 1px 7px;font-size:12px;font-weight:600;white-space:nowrap;color:#191919;border:1px solid rgba(0,0,0,.08)}
.tag{display:inline-block;border:1px solid var(--line);border-radius:4px;padding:0 6px;font-size:12px;color:var(--ink2);margin:0 3px 3px 0;white-space:nowrap}
.finding{border-left:5px solid;padding:12px 16px;background:var(--card);border-radius:0 10px 10px 0;margin-bottom:12px;border-top:1px solid var(--line);border-right:1px solid var(--line);border-bottom:1px solid var(--line);break-inside:avoid}
.finding h3{margin:6px 0 4px;font-size:15px}.finding p{margin:4px 0}
.finding .act{margin-top:8px;padding-top:8px;border-top:1px dashed var(--line)}
.finding ul{margin:4px 0;padding-left:18px;color:var(--ink2);font-size:13px}
.note{font-size:12px;color:var(--ink2);margin:8px 0 0}
svg{display:block;max-width:100%;height:auto}svg text{font-family:inherit}
.legend{display:flex;gap:16px;font-size:12px;color:var(--ink2);margin:0 0 8px}.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px}
footer{color:var(--ink2);font-size:12px;border-top:1px solid var(--line);padding-top:14px;margin-top:30px}
code{font-size:12px;background:#f1f3f6;padding:1px 4px;border-radius:3px;word-break:break-all}
@media(max-width:820px){.g2,.g4{grid-template-columns:1fr 1fr}.g2{grid-template-columns:1fr}.expo{flex-direction:column;align-items:stretch}}
@media print{body{background:#fff;font-size:12px}.wrap{max-width:none;padding:0 6mm}header.cover{-webkit-print-color-adjust:exact;print-color-adjust:exact}
 .card,.kpi,.finding{-webkit-print-color-adjust:exact;print-color-adjust:exact}h2{break-after:avoid}@page{size:A4;margin:12mm 8mm}}
"""


def _badge(label, sev):
    return f'<span class="badge" style="background:{SEV_COLOR[sev]}33"><span style="color:{SEV_COLOR[sev]}">{SEV_ICON[sev]}</span>{h(label)}</span>'


def _trunc(s, n):
    return s if len(s) <= n else s[: n - 1] + "…"


def hbar(rows, fmt, width=520, label_w=190, color=BLUE):
    """rows: [(label, value, tooltip)] -> horizontal bar chart."""
    if not rows:
        return ""
    row_h, top = 24, 4
    vmax = max(v for _, v, _ in rows) or 1
    plot = width - label_w - 86
    out = [f'<svg viewBox="0 0 {width} {top * 2 + row_h * len(rows)}" role="img">']
    for i, (label, v, tip) in enumerate(rows):
        y = top + i * row_h
        w = max(2, plot * v / vmax)
        out.append(f'<g><title>{h(tip)}</title>'
                   f'<text x="{label_w - 8}" y="{y + 15}" text-anchor="end" font-size="12" fill="#191919">{h(_trunc(label, int(label_w / 6.2)))}</text>'
                   f'<path d="M{label_w},{y + 4} h{max(0, w - 4):.1f} a4,4 0 0 1 4,4 v6 a4,4 0 0 1 -4,4 h-{max(0, w - 4):.1f} z" fill="{color}"/>'
                   f'<text x="{label_w + w + 6:.1f}" y="{y + 15}" font-size="12" fill="#5b6570">{h(fmt(v))}</text></g>')
    out.append("</svg>")
    return "".join(out)


def stacked(rows, t, width=520, label_w=190):
    """rows: [(label, allowed, blocked)]"""
    if not rows:
        return ""
    row_h, top = 24, 4
    vmax = max(a + b for _, a, b in rows) or 1
    plot = width - label_w - 86
    out = [f'<div class="legend"><span><i style="background:{BLUE}"></i>{h(t("allowed"))}</span>'
           f'<span><i style="background:{ORANGE}"></i>{h(t("blocked"))}</span></div>',
           f'<svg viewBox="0 0 {width} {top * 2 + row_h * len(rows)}" role="img">']
    for i, (label, a, b) in enumerate(rows):
        y = top + i * row_h
        wa, wb = plot * a / vmax, plot * b / vmax
        tip = f'{label}: {t("allowed")} {t.num(a)} · {t("blocked")} {t.num(b)}'
        out.append(f'<g><title>{h(tip)}</title><text x="{label_w - 8}" y="{y + 15}" text-anchor="end" font-size="12" fill="#191919">{h(_trunc(label, int(label_w / 6.2)))}</text>')
        if a:
            out.append(f'<rect x="{label_w}" y="{y + 4}" width="{max(1.5, wa):.1f}" height="14" fill="{BLUE}"/>')
        if b:
            out.append(f'<rect x="{label_w + wa + (2 if a else 0):.1f}" y="{y + 4}" width="{max(1.5, wb):.1f}" height="14" rx="2" fill="{ORANGE}"/>')
        pct = round(100 * b / (a + b)) if a + b else 0
        out.append(f'<text x="{label_w + wa + wb + 10:.1f}" y="{y + 15}" font-size="12" fill="#5b6570">{pct}% {h(t("blocked").lower())}</text></g>')
    out.append("</svg>")
    return "".join(out)


def _ticks(vmax):
    if vmax <= 0:
        return [0, 1]
    import math
    step = 10 ** math.floor(math.log10(vmax))
    for m in (1, 2, 5, 10):
        if vmax / (step * m) <= 4:
            step *= m
            break
    top = math.ceil(vmax / step) * step
    return [step * i for i in range(int(round(top / step)) + 1)]


def trend(days, values, t, width=1040, height=220, bars=False, unit=""):
    if not days:
        return ""
    ml, mr, mt, mb = 52, 14, 10, 28
    pw, ph = width - ml - mr, height - mt - mb
    ticks = _ticks(max(values))
    top = ticks[-1] or 1
    n = len(days)
    X = lambda i: ml + (pw * (i + 0.5) / n)
    Y = lambda v: mt + ph - ph * v / top
    out = [f'<svg viewBox="0 0 {width} {height}" role="img">']
    for tk in ticks:
        out.append(f'<line x1="{ml}" x2="{width - mr}" y1="{Y(tk):.1f}" y2="{Y(tk):.1f}" stroke="#e9edf1"/>'
                   f'<text x="{ml - 8}" y="{Y(tk) + 4:.1f}" text-anchor="end" font-size="11" fill="#5b6570">{h(t.num(tk))}</text>')
    every = max(1, n // 12)
    for i, d in enumerate(days):
        if i % every == 0:
            out.append(f'<text x="{X(i):.1f}" y="{height - 8}" text-anchor="middle" font-size="11" fill="#5b6570">{h(d[8:10] + "/" + d[5:7])}</text>')
    if bars or n == 1:
        bw = max(3, min(34, pw / n - 2))
        for i, v in enumerate(values):
            out.append(f'<rect x="{X(i) - bw / 2:.1f}" y="{Y(v):.1f}" width="{bw:.1f}" height="{max(0, mt + ph - Y(v)):.1f}" rx="3" fill="{BLUE}">'
                       f'<title>{h(days[i])}: {h(t.num(v))} {h(unit)}</title></rect>')
    else:
        pts = " ".join(f"{X(i):.1f},{Y(v):.1f}" for i, v in enumerate(values))
        out.append(f'<polygon points="{X(0):.1f},{mt + ph} {pts} {X(n - 1):.1f},{mt + ph}" fill="{BLUE}" opacity=".12"/>'
                   f'<polyline points="{pts}" fill="none" stroke="{BLUE}" stroke-width="2" stroke-linejoin="round"/>')
        for i, v in enumerate(values):
            out.append(f'<circle cx="{X(i):.1f}" cy="{Y(v):.1f}" r="{4 if n <= 45 else 2}" fill="{BLUE}" stroke="#fff" stroke-width="2">'
                       f'<title>{h(days[i])}: {h(t.num(v))} {h(unit)}</title></circle>')
    out.append("</svg>")
    return "".join(out)


def heatmap(grid, t, width=1040):
    vmax = max(max(r) for r in grid) or 1
    ml, mt, cw, ch = 44, 18, (width - 44 - 8) / 24, 24
    out = [f'<svg viewBox="0 0 {width} {mt + ch * 7 + 30}" role="img">']
    for hr in range(24):
        out.append(f'<text x="{ml + cw * (hr + .5):.1f}" y="12" text-anchor="middle" font-size="11" fill="#5b6570">{hr:02d}</text>')
    for wd in range(7):
        out.append(f'<text x="{ml - 8}" y="{mt + ch * wd + 16}" text-anchor="end" font-size="11" fill="#5b6570">{h(t("weekdays")[wd])}</text>')
        for hr in range(24):
            v = grid[wd][hr]
            idx = 0 if v == 0 else min(7, 1 + int(6.999 * (v / vmax) ** 0.5))
            out.append(f'<rect x="{ml + cw * hr + 1:.1f}" y="{mt + ch * wd + 1}" width="{cw - 2:.1f}" height="{ch - 2}" rx="3" fill="{SEQ[idx]}">'
                       f'<title>{h(t("weekdays")[wd])} {hr:02d}:00 — {h(t.num(v))} {h(t("records"))}</title></rect>')
    ly = mt + ch * 7 + 10
    out.append(f'<text x="{ml}" y="{ly + 11}" font-size="11" fill="#5b6570">{h(t("less"))}</text>')
    for i, c in enumerate(SEQ):
        out.append(f'<rect x="{ml + 42 + i * 20}" y="{ly}" width="18" height="14" rx="3" fill="{c}"/>')
    out.append(f'<text x="{ml + 42 + 8 * 20 + 6}" y="{ly + 11}" font-size="11" fill="#5b6570">{h(t("more"))}</text></svg>')
    return "".join(out)


def _purposes(acts, t, n=2):
    keys = [k for k in acts if k not in QUIET][:n] or list(acts)[:1]
    return ", ".join(t.sub("activity", k).split(" (")[0] for k in keys)


def render_html(res: dict) -> str:
    meta, k = res["meta"], res["kpis"]
    t = T(meta.get("lang", "en"))
    svcs, ids = res["services"], res["identities"]
    P = []
    a = P.append
    period = f'{meta["period_start"][:10]} → {meta["period_end"][:10]} ({meta["period_days"]} {t("days")})' if meta.get("period_start") else t("no_period")
    a(f'<!DOCTYPE html><html lang="{t.lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
      f'<title>{h(t("title"))}{" — " + h(meta["org"]) if meta.get("org") else ""}</title><style>{CSS}</style></head><body>')
    a(f'<header class="cover"><div class="wrap"><h1>{h(t("title"))}</h1><p>{h(t("subtitle"))}</p><div class="meta">')
    if meta.get("org"):
        a(f'<div><b>{h(t("prepared_for"))}</b>{h(meta["org"])}</div>')
    a(f'<div><b>{h(t("period"))}</b>{h(period)}</div><div><b>{h(t("generated"))}</b>{h(meta["generated"][:16].replace("T", " "))}</div></div>'
      f'<div class="conf">{h(t("confidential"))}</div></div></header><div class="wrap">')

    # ---- executive summary --------------------------------------------------------------
    a(f'<section><h2>{h(t("sec_exec"))}</h2>')
    if not svcs:
        a(f'<div class="card"><h3>{h(t("no_ai"))}</h3><p>{h(t("no_ai_hint"))}</p></div>')
    else:
        exp = res["exposure"]
        lvl = exp["level"]
        color = SEV_COLOR[{"critical": "critical", "high": "high", "moderate": "medium", "low": "low"}[lvl]]
        c = exp["counts"]
        a(f'<div class="card expo"><div class="lvl" style="background:{color}44;border:2px solid {color}"><small>{h(t("exposure"))}</small>'
          f'<span>{h(t.sub("exposure_levels", lvl))}</span><div class="meter"><i style="width:{exp["score"]}%;background:{color}"></i></div></div>'
          f'<div><h3>{h(t("key_points"))}</h3><ul class="pts">' + "".join(f"<li>{h(p)}</li>" for p in res["key_points"]) +
          f'</ul><p class="note">{h(t("exposure_why", n=len(res["findings"]), c=c["critical"], h=c["high"], m=c["medium"]))}</p></div></div>')
        sanc_sub = t("kpi_of_ai", pct=t.num(k["unsanctioned_event_pct"])) if k["sanctioned_defined"] else t("kpi_no_sanction")
        tiles = [
            (t("kpi_users"), t.num(k["ai_identities"]), t("kpi_of_active", pct=t.num(k["adoption_pct"]), n=t.num(k["total_identities"]))),
            (t("kpi_services"), t.num(k["services"]), t("kpi_vendors", n=k["vendors"])),
            (t("kpi_upload"), t.bytes(k["bytes_out"]) if k["bytes_out"] else t("none"),
             t("kpi_received", v=t.bytes(k["bytes_in"])) if k["bytes_out"] else t("kpi_no_bytes")),
            (t("kpi_highrisk"), t.num(k["high_risk_services"]), t("kpi_users_high", n=t.num(k["high_risk_identities"]))),
            (t("kpi_unsanctioned"), t.num(k["unsanctioned_services"]), sanc_sub),
            (t("kpi_blocked"), t.num(k["blocked_events"]), t("kpi_blocked_sub", pct=t.num(k["blocked_pct"]))),
            (t("kpi_hours"), t.num(k["est_active_hours"]), t("kpi_est")),
            (t("kpi_events"), t.num(k["ai_events"]), t("kpi_of_traffic", pct=t.num(k["ai_share_pct"]), n=t.num(k["total_events"]))),
        ]
        a('<div class="grid g4">' + "".join(f'<div class="kpi"><div class="l">{h(l)}</div><div class="v">{h(v)}</div><div class="s">{h(s)}</div></div>'
                                           for l, v, s in tiles) + "</div>")
        top = [r for r in res["recommendations"] if r["priority"] in ("critical", "high")][:5] or res["recommendations"][:3]
        a(f'<div class="card" style="margin-top:16px"><h3>{h(t("top_reco"))}</h3><ol class="pts" style="padding-left:20px;margin:0">' +
          "".join(f"<li>{h(r['action'])}</li>" for r in top) + "</ol></div>")
    a("</section>")

    if svcs:
        # ---- usage overview -------------------------------------------------------------
        a(f'<section><h2>{h(t("sec_usage"))}</h2><div class="grid g2">')
        rows = [(s["name"], s["events"], f'{s["name"]}: {t.num(s["events"])} {t("records")}, {s["identities"]} {t("users")}') for s in svcs[:12]]
        a(f'<div class="card"><h3>{h(t("chart_services"))}</h3>{hbar(rows, t.num)}</div>')
        rows = [(t.sub("category", c["key"]), c["events"],
                 f'{t.sub("category", c["key"])}: {t.num(c["events"])} {t("records")}, {c["identities"]} {t("users")}, {c["services"]} {t("th_services").lower()}')
                for c in res["categories"][:12]]
        a(f'<div class="card"><h3>{h(t("chart_categories"))}</h3>{hbar(rows, t.num)}</div></div>')
        tl = res["timeline"]
        if tl["days"]:
            a(f'<div class="card"><h3>{h(t("chart_trend"))}</h3>{trend(tl["days"], tl["total"], t, unit=t("records"))}</div>')
            a(f'<div class="card"><h3>{h(t("chart_users_trend"))}</h3>{trend(tl["days"], tl["users"], t, height=170, bars=True, unit=t("users"))}</div>')
            a(f'<div class="card"><h3>{h(t("chart_heat"))}</h3>{heatmap(res["heatmap"], t)}</div>')
        a("</section>")

        # ---- purpose ---------------------------------------------------------------------
        acts = res["activities"]
        a(f'<section><h2>{h(t("sec_purpose"))}</h2><div class="card"><p style="margin-top:0">{h(t("purpose_note"))}</p>')
        rows = [(t.sub("activity", x["key"]), x["events"], f'{t.sub("activity", x["key"])}: {t.num(x["events"])} {t("records")}, {x["identities"]} {t("users")}')
                for x in acts if x["key"] not in ("background",)][:14]
        a(hbar(rows, t.num, width=1040, label_w=330) + "</div>")
        a(f'<div class="card"><table><tr><th>{h(t("th_activity"))}</th><th class="n">{h(t("th_users"))}</th><th class="n">{h(t("th_events"))}</th>'
          f'<th>{h(t("th_main_services"))}</th><th>{h(t("th_conf"))}</th></tr>')
        for x in acts:
            a(f'<tr><td>{h(t.sub("activity", x["key"]))}</td><td class="n">{t.num(x["identities"])}</td><td class="n">{t.num(x["events"])}</td>'
              f'<td>{"".join(f"<span class=tag>{h(n)}</span>" for n in x["top_services"])}</td><td>{h(t.sub("confidence", x["confidence"]))}</td></tr>')
        a(f'</table><p class="note">{h(t("purpose_conf_note"))}</p></div></section>')

        # ---- who -------------------------------------------------------------------------
        a(f'<section><h2>{h(t("sec_who"))}</h2>')
        if res["departments"]:
            a(f'<div class="card"><h3>{h(t("sec_dept"))}</h3><table><tr><th>{h(t("th_dept"))}</th><th class="n">{h(t("th_users"))}</th>'
              f'<th class="n">{h(t("th_services"))}</th><th class="n">{h(t("th_events"))}</th><th class="n">{h(t("th_sent"))}</th>'
              f'<th class="n">{h(t("th_blocked"))}</th><th class="n">{h(t("th_highrisk"))}</th></tr>')
            for d in res["departments"]:
                name = t("unmapped") if d["department"] == "(unmapped)" else d["department"]
                a(f'<tr><td>{h(name)}</td><td class="n">{t.num(d["identities"])}</td><td class="n">{t.num(d["services"])}</td>'
                  f'<td class="n">{t.num(d["events"])}</td><td class="n">{h(t.bytes(d["bytes_out"]))}</td><td class="n">{t.num(d["blocked"])}</td>'
                  f'<td class="n">{t.num(d["high_risk_uses"])}</td></tr>')
            a("</table></div>")
        topn = ids[:20]
        a(f'<div class="card"><h3>{h(t("chart_users"))}</h3><table><tr><th>{h(t("th_identity"))}</th><th>{h(t("th_dept"))}</th><th>{h(t("th_services"))}</th>'
          f'<th>{h(t("th_purpose"))}</th><th class="n">{h(t("th_events"))}</th><th class="n">{h(t("th_sent"))}</th><th class="n">{h(t("th_hours"))}</th>'
          f'<th>{h(t("th_risk"))}</th></tr>')
        for i in topn:
            label = h(i["id"]) + (f'<div class="small">{h(i["name"])}</div>' if i["name"] else "")
            more = f' <span class="small">+{i["n_services"] - 3}</span>' if i["n_services"] > 3 else ""
            a(f'<tr><td>{label}</td><td>{h(i["department"] or t("none"))}</td><td>{"".join(f"<span class=tag>{h(n)}</span>" for n in i["services"][:3])}{more}</td>'
              f'<td>{h(_purposes(i["activities"], t))}</td><td class="n">{t.num(i["events"])}</td><td class="n">{h(t.bytes(i["bytes_out"]) if i["bytes_out"] else t("none"))}</td>'
              f'<td class="n">{t.num(i["est_hours"])}</td><td>{_badge(t.sub("risk", i["highest_risk"]), RISK_SEV[i["highest_risk"]])}</td></tr>')
        a(f'</table><p class="note">{h(t("who_note", n=len(topn), total=len(ids)))}{" " + h(t("who_anon")) if meta.get("anonymized") else ""}</p></div></section>')

        # ---- data ------------------------------------------------------------------------
        a(f'<section><h2>{h(t("sec_data"))}</h2>')
        if not k["bytes_out"]:
            a(f'<div class="card"><p style="margin:0">{h(t("data_none"))}</p></div>')
        else:
            by_out = sorted((s for s in svcs if s["bytes_out"]), key=lambda s: -s["bytes_out"])[:12]
            rows = [(s["name"], s["bytes_out"], f'{s["name"]}: {t.bytes(s["bytes_out"])}') for s in by_out]
            a(f'<div class="card"><h3>{h(t("chart_upload"))}</h3>{hbar(rows, t.bytes, width=1040, label_w=260)}<p class="note">{h(t("data_note"))}</p></div>')
            a('<div class="grid g2">')
            if res["day_uploads"]:
                a(f'<div class="card"><h3>{h(t("day_uploads_title"))}</h3><table><tr><th>{h(t("th_identity"))}</th><th>{h(t("th_service"))}</th>'
                  f'<th>{h(t("th_day"))}</th><th class="n">{h(t("th_sent"))}</th></tr>' +
                  "".join(f'<tr><td>{h(u["identity"])}</td><td>{h(u["service"])}</td><td>{h(u["day"] or "")}</td><td class="n">{h(t.bytes(u["bytes_out"]))}</td></tr>'
                          for u in res["day_uploads"][:10]) + "</table></div>")
            if res["uploads"]:
                a(f'<div class="card"><h3>{h(t("uploads_title"))}</h3><table><tr><th>{h(t("th_identity"))}</th><th>{h(t("th_service"))}</th>'
                  f'<th>{h(t("th_when"))}</th><th class="n">{h(t("th_sent"))}</th></tr>' +
                  "".join(f'<tr><td>{h(u["identity"])}</td><td>{h(u["service"])}</td><td>{h((u["time"] or "")[:16])}</td><td class="n">{h(t.bytes(u["bytes_out"]))}</td></tr>'
                          for u in res["uploads"][:10]) + "</table></div>")
            a("</div>")
        a("</section>")

        # ---- policy ----------------------------------------------------------------------
        blocked = sorted((s for s in svcs if s["blocked"]), key=lambda s: -s["blocked"])[:10]
        if blocked:
            a(f'<section><h2>{h(t("sec_policy"))}</h2><div class="card"><h3>{h(t("chart_policy"))}</h3>'
              f'{stacked([(s["name"], s["allowed"], s["blocked"]) for s in blocked], t, width=1040, label_w=260)}</div></section>')

        # ---- findings --------------------------------------------------------------------
        a(f'<section><h2>{h(t("sec_findings"))}</h2>')
        for f in res["findings"]:
            a(f'<div class="finding" style="border-left-color:{SEV_COLOR[f["severity"]]}">{_badge(t.sub("severity", f["severity"]), f["severity"])}'
              f'<h3>{h(f["title"])}</h3><p>{h(f["detail"])}</p>')
            if f["evidence"]:
                a("<ul>" + "".join(f"<li>{h(e)}</li>" for e in f["evidence"]) + "</ul>")
            a(f'<p class="act"><b>{h(t("th_action"))}:</b> {h(f["action"])}</p></div>')
        a("</section>")

        # ---- recommendations ---------------------------------------------------------------
        a(f'<section><h2>{h(t("sec_reco"))}</h2><div class="card"><table><tr><th>#</th><th>{h(t("th_severity"))}</th><th>{h(t("th_finding"))}</th><th>{h(t("th_action"))}</th></tr>')
        for n, r in enumerate(res["recommendations"], 1):
            a(f'<tr><td>{n}</td><td>{_badge(t.sub("severity", r["priority"]), r["priority"])}</td><td>{h(r["title"])}</td><td>{h(r["action"])}</td></tr>')
        a("</table></div></section>")

        # ---- inventory -------------------------------------------------------------------
        a(f'<section><h2>{h(t("sec_inventory"))}</h2><div class="card" style="overflow-x:auto"><table><tr><th>{h(t("th_service"))}</th><th>{h(t("th_category"))}</th>'
          f'<th>{h(t("th_risk"))}</th><th>{h(t("th_status"))}</th><th class="n">{h(t("th_users"))}</th><th class="n">{h(t("th_events"))}</th>'
          f'<th class="n">{h(t("th_sent"))}</th><th class="n">{h(t("th_blocked"))}</th><th>{h(t("th_last"))}</th><th>{h(t("th_evidence"))}</th></tr>')
        for s in svcs:
            status = t("status_sanctioned") if s["sanctioned"] else (t("status_unsanctioned") if k["sanctioned_defined"] else t("status_unreviewed"))
            a(f'<tr><td style="min-width:300px"><b>{h(s["name"])}</b> <span class="small">· {h(s["vendor"])} · {h(s["origin"])}</span>'
              f'<div class="small">{h(t.sub("reason", s["reason"]))}</div></td><td>{h(t.sub("category", s["category"]))}</td>'
              f'<td>{_badge(t.sub("risk", s["risk"]), RISK_SEV[s["risk"]])}</td>'
              f'<td style="white-space:nowrap">{h(status)}</td><td class="n">{t.num(s["identities"])}</td><td class="n">{t.num(s["events"])}</td>'
              f'<td class="n">{h(t.bytes(s["bytes_out"]) if s["bytes_out"] else t("none"))}</td><td class="n">{t.num(s["blocked"])}</td>'
              f'<td class="small" style="white-space:nowrap">{h((s["last"] or "")[:10])}</td><td class="small">{h(t.sub("strength", s["strength"]))}</td></tr>')
        a(f'</table><p class="note">{h(t("inventory_note", n=len(svcs)))}</p></div></section>')

    # ---- candidates ----------------------------------------------------------------------
    if res["candidates"]:
        a(f'<section><h2>{h(t("sec_candidates"))}</h2><div class="card"><table><tr><th>{h(t("th_domain"))}</th><th>{h(t("th_example"))}</th>'
          f'<th class="n">{h(t("th_users"))}</th><th class="n">{h(t("th_events"))}</th></tr>' +
          "".join(f'<tr><td>{h(c["domain"])}</td><td class="small">{h(c["example_host"])}</td><td class="n">{t.num(c["identities"])}</td><td class="n">{t.num(c["events"])}</td></tr>'
                  for c in res["candidates"][:25]) + f'</table><p class="note">{h(t("cand_note"))}</p></div></section>')

    # ---- methodology ---------------------------------------------------------------------
    q = res["quality"]
    a(f'<section><h2>{h(t("sec_method"))}</h2><div class="card"><p style="margin-top:0">{h(t("method_p1", n=meta["catalog_size"]))}</p><p>{h(t("method_p2"))}</p>'
      f'<h3>{h(t("method_limits"))}</h3><ul class="pts">' + "".join(f"<li>{h(x)}</li>" for x in t("limits")) + "</ul></div>")
    a(f'<div class="card" style="overflow-x:auto"><h3>{h(t("quality_title"))}</h3><table><tr><th>{h(t("th_file"))}</th><th class="n">{h(t("th_lines"))}</th>'
      f'<th class="n">{h(t("th_parsed"))}</th><th class="n">{h(t("kpi_events"))}</th><th>{h(t("th_formats"))}</th></tr>')
    for f in q["files"][:60]:
        fm = ", ".join(f"{n} ({t.num(c)})" for n, c in list(f["formats"].items())[:3]) or t("none")
        a(f'<tr><td><code>{h(f["name"].replace(chr(92), "/").split("/")[-1])}</code></td><td class="n">{t.num(f["lines"])}</td><td class="n">{t.num(f["parsed"])}</td>'
          f'<td class="n">{t.num(f["ai_events"])}</td><td class="small">{h(fm)}</td></tr>')
    a("</table></div>")
    a(f'<div class="grid g2"><div class="card"><h3>{h(t("coverage_title"))}</h3><table>' +
      "".join(f'<tr><td>{h(t.sub("cov", key))}</td><td class="n">{t.num(res["coverage"][key])}%</td>'
              f'<td style="width:45%"><div class="meter" style="margin-top:6px"><i style="width:{min(100, res["coverage"][key])}%;background:{BLUE}"></i></div></td></tr>'
              for key in ("ts", "host", "user", "bytes", "path", "ua")) + "</table></div>")
    a(f'<div class="card"><h3>{h(t("corr_title"))}</h3><table>' +
      "".join(f'<tr><td>{h(t.sub("corr", key))}</td><td class="n">{t.num(v)}</td></tr>' for key, v in res["correlation"].items()) + "</table>")
    if q["warnings"]:
        a(f'<h3 style="margin-top:14px">{h(t("warnings"))}</h3><ul class="pts small">' + "".join(f"<li>{h(w)}</li>" for w in q["warnings"][:15]) + "</ul>")
    a("</div></div></section>")
    a(f'<footer>{h(t("footer", v=__version__))}</footer></div></body></html>')
    return "".join(P)
