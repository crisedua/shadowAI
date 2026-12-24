"""Command line entry point: analyze | serve | portal | account | agent | demo | catalog."""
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
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ["agent"]:               # local agent has its own arguments
        from .agent import main as agent_main
        return agent_main(argv[1:])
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
    po = sub.add_parser("portal", help="start the hosted portal: private sign-in per client, uploads analysed on the server")
    po.add_argument("--data", required=True, help="folder for accounts and reports (created if missing, mode 700)")
    po.add_argument("--host", default="127.0.0.1")
    po.add_argument("--port", type=int, default=8770)
    po.add_argument("--behind-proxy", action="store_true", help="trust X-Forwarded-For from the HTTPS reverse proxy in front")
    po.add_argument("--cert", help="TLS certificate (PEM) to serve HTTPS directly instead of using a reverse proxy")
    po.add_argument("--key", help="TLS private key (PEM)")
    po.add_argument("--retention-days", type=int, default=30, help="delete reports after this many days (default 30)")
    po.add_argument("--max-upload-gb", type=float, default=10.0, help="upload limit per audit (default 10)")
    po.add_argument("--dev", action="store_true", help="local testing only: session cookie without the Secure flag")
    ac = sub.add_parser("account", help="manage portal accounts")
    ac.add_argument("action", choices=["add", "list", "reset", "remove"])
    ac.add_argument("name", nargs="?", help="organisation name (add) or user name (reset, remove)")
    ac.add_argument("--data", required=True)
    ac.add_argument("--admin", action="store_true", help="add: this account sees every client and can upload for them")
    ac.add_argument("--lang", choices=["en", "es"], default="en")
    ac.add_argument("--user", help="add: choose the user name instead of deriving it from the name")
    ac.add_argument("--purge", action="store_true", help="remove: also delete the client's reports")
    sub.add_parser("agent", help="local agent: pseudonymise logs here, analyse on a portal, rebuild the report with real names here "
                                 "(run: shadowai agent --help)")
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
    elif args.cmd == "portal":
        from .portal import serve as portal_serve
        portal_serve(args.data, args.host, args.port, args.cert, args.key, dev=args.dev, behind_proxy=args.behind_proxy,
                     retention_days=args.retention_days, max_upload_gb=args.max_upload_gb)
    elif args.cmd == "account":
        from .portal import Store
        store = Store(args.data)
        try:
            if args.action == "list":
                for user, a in sorted(store.accounts().items()):
                    print(f"{user:26} {'admin ' if a['admin'] else 'client'} {a.get('lang', 'en')}  {a['name']}  ({len(store.jobs(a['cid']))} audits)")
            elif not args.name:
                ap.error("a name is required")
            elif args.action == "add":
                user, password = store.add(args.name, admin=args.admin, lang=args.lang, user=args.user)
                print(f"Account created for {args.name}\n  user    : {user}\n  password: {password}\nThe password is shown only now. Send it through a different channel than the portal address.")
            elif args.action == "reset":
                print(f"New password for {args.name}: {store.reset(args.name)}")
            else:
                store.remove(args.name, purge=args.purge)
                print(f"Removed {args.name}" + (" and its reports" if args.purge else " (reports kept on disk; use --purge to delete them)"))
        except ValueError as exc:
            raise SystemExit(str(exc))
    elif args.cmd == "catalog":
        from .catalog import Catalog
        cat = Catalog(args.catalog_extra)
        for svc in sorted(cat.services.values(), key=lambda s: (s.category, s.name)):
            print(f"{svc.category:14} {svc.risk:7} {svc.name:38} {', '.join(svc.domains[:4])}")
        print(f"\n{len(cat.services)} services, {len(cat.suffix)} domains")
    return 0


if __name__ == "__main__":
    sys.exit(main())
