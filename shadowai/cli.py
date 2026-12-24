"""Command line entry point: analyze | serve | demo | catalog."""
from __future__ import annotations

import argparse
import os
import sys

from . import __version__


def _common(p):
    p.add_argument("--org", default="", help="organisation name shown on the report")
    p.add_argument("--lang", choices=["en", "es"], default="en", help="report language")
    p.add_argument("--sanctioned", default="", help='comma-separated approved AI tools or vendors, e.g. "Microsoft Copilot,GitHub Copilot"')
    p.add_argument("--assets", help="CSV mapping user / IP / CIDR to label and department (columns: match,label,department)")
    p.add_argument("--anonymize", action="store_true", help="pseudonymise users and IP addresses in every output")
    p.add_argument("--tz", help="report timezone (IANA name such as America/Santiago, or offset such as -03:00). Default UTC")
    p.add_argument("--date-order", choices=["auto", "dmy", "mdy"], default="auto", help="how to read ambiguous 03/04/2026 dates")
    p.add_argument("--catalog-extra", help="JSON file with additional or overridden AI services")
    p.add_argument("-o", "--out", default="shadowai_report", help="output folder")


def _run(paths, args):
    from .exports import write_outputs
    from .pipeline import run_audit

    def progress(name, lines):
        print(f"  … {os.path.basename(name)}: {lines:,} lines", file=sys.stderr)

    res = run_audit(paths, org=args.org, lang=args.lang, sanctioned=[s for s in args.sanctioned.split(",") if s.strip()],
                    anonymize=args.anonymize, tz=args.tz, assets_path=args.assets, catalog_extra=args.catalog_extra,
                    progress=progress, date_order=args.date_order)
    out = write_outputs(res, args.out)
    k, q = res["kpis"], res["quality"]
    print(f"\nShadow AI Audit {__version__}")
    print(f"  Lines read        : {q['lines']:,} ({q['parsed']:,} parsed, {q['unparsed']:,} not recognised) in {res['meta']['elapsed_s']} s")
    print(f"  Formats detected  : {', '.join(list(q['formats'])[:8]) or 'none'}")
    print(f"  AI services found : {k['services']} used by {k['ai_identities']} of {k['total_identities']} identities")
    print(f"  Exposure          : {res['exposure']['level'].upper()} ({res['exposure']['score']}/100), {len(res['findings'])} findings")
    for w in q["warnings"][:10]:
        print(f"  ! {w}")
    print("\nOutputs:")
    for kind, path in out.items():
        print(f"  {kind:5} {path}")
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(prog="shadowai", description="Shadow AI audit: find AI tool usage in firewall, proxy and DNS logs.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="analyse log files or folders and write the report")
    a.add_argument("paths", nargs="+", help="log files, archives or folders (any format)")
    _common(a)
    d = sub.add_parser("demo", help="generate fictional multi-vendor logs and analyse them")
    _common(d)
    s = sub.add_parser("serve", help="start the local web interface")
    s.add_argument("--port", type=int, default=8765)
    s.add_argument("--host", default="127.0.0.1")
    c = sub.add_parser("catalog", help="list the AI services the tool recognises")
    c.add_argument("--catalog-extra")
    args = ap.parse_args(argv)

    if args.cmd == "analyze":
        _run(args.paths, args)
    elif args.cmd == "demo":
        from .demo import write_demo
        logdir = os.path.join(args.out, "demo_logs")
        _, assets = write_demo(logdir)
        args.assets = args.assets or assets
        args.org = args.org or "Acme S.A. (demo)"
        args.sanctioned = args.sanctioned or "Microsoft Copilot,GitHub Copilot"
        _run([logdir], args)
    elif args.cmd == "serve":
        from .server import serve
        serve(args.host, args.port)
    elif args.cmd == "catalog":
        from .catalog import Catalog
        cat = Catalog(args.catalog_extra)
        for svc in sorted(cat.services.values(), key=lambda s: (s.category, s.name)):
            print(f"{svc.category:14} {svc.risk:7} {svc.name:38} {', '.join(svc.domains[:4])}")
        print(f"\n{len(cat.services)} services, {len(cat.suffix)} domains")
    return 0


if __name__ == "__main__":
    sys.exit(main())
