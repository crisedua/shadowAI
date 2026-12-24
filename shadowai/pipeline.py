"""End-to-end run: files -> parsed events -> audit model."""
from __future__ import annotations

import time

from .analyzer import Analyzer, Assets
from .catalog import Catalog
from .findings import build_findings, exposure, key_points, recommendations
from .parsers import FileStats, LogParser
from .reader import iter_sources
from .timeparse import set_timezone


def run_audit(paths, org="", lang="en", sanctioned=(), anonymize=False, tz=None, assets_path=None,
              catalog_extra=None, progress=None, date_order="auto", pseudonymized=False):
    set_timezone(tz)
    catalog = Catalog(catalog_extra)
    analyzer = Analyzer(catalog, sanctioned=sanctioned, anonymize=anonymize, org=org, assets=Assets(assets_path))
    parser = LogParser(catalog, day_first_default=(date_order == "dmy" or (date_order == "auto" and lang == "es")))
    warnings, files = [], []
    started = time.time()
    for source in iter_sources(paths, warnings.append):
        stats = FileStats(source.name)
        before = analyzer.ai_events
        try:
            for ev in parser.parse(source, stats):
                analyzer.add(ev)
                if progress and stats.lines % 200_000 == 0:
                    progress(source.name, stats.lines)
        except Exception as exc:            # one corrupt file must not abort the audit
            warnings.append(f"{source.name}: stopped after {stats.lines:,} lines ({exc.__class__.__name__}: {exc})")
        files.append({"name": source.name, "lines": stats.lines, "parsed": stats.parsed, "unparsed": stats.unparsed,
                      "formats": dict(sorted(stats.formats.items(), key=lambda kv: -kv[1])),
                      "ai_events": analyzer.ai_events - before, "unparsed_samples": stats.unparsed_samples})
        if stats.lines and not stats.parsed:
            warnings.append(f"{source.name}: no line could be interpreted as a network log record")
    if analyzer.deferred_dropped:
        warnings.append(f"{analyzer.deferred_dropped:,} IP-only flows exceeded the correlation buffer and were not attributed")
    res = analyzer.finalize({"lang": lang, "tz": tz or "UTC", "elapsed_s": round(time.time() - started, 1)})
    if pseudonymized:                       # identities were replaced by tokens before the logs reached this machine
        res["meta"]["anonymized"] = True
    formats = {}
    for f in files:
        for name, n in f["formats"].items():
            formats[name] = formats.get(name, 0) + n
    res["quality"] = {"files": files, "warnings": warnings,
                      "lines": sum(f["lines"] for f in files), "parsed": sum(f["parsed"] for f in files),
                      "unparsed": sum(f["unparsed"] for f in files),
                      "formats": dict(sorted(formats.items(), key=lambda kv: -kv[1]))}
    res["findings"] = build_findings(res, lang)
    res["exposure"] = exposure(res["findings"])
    res["key_points"] = key_points(res, lang)
    res["recommendations"] = recommendations(res["findings"], res, lang)
    return res
