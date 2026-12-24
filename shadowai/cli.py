"""Command line entry point: analyze | serve | web | account | agent | demo | catalog."""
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
    w = sub.add_parser("web", help="run the web portal on this computer for a trial (production runs on the web host)")
    w.add_argument("--db", default="sqlite:///shadowai_portal.db", help="database URL: sqlite:///file.db or postgres://…")
    w.add_argument("--port", type=int, default=8770)
    w.add_argument("--dev", action="store_true", help="session cookie without the Secure flag, for plain http://127.0.0.1")
    ac = sub.add_parser("account", help="manage portal accounts in a database")
    ac.add_argument("action", choices=["add", "list", "reset", "remove"])
    ac.add_argument("name", nargs="?", help="organisation name (add) or user name (reset, remove)")
    ac.add_argument("--db", default=None, help="database URL (default: the DATABASE_URL environment variable, else sqlite:///shadowai_portal.db)")
    ac.add_argument("--admin", action="store_true", help="add: this account manages clients and sees every report")
    ac.add_argument("--lang", choices=["en", "es"], default="en")
    ac.add_argument("--user", help="add: choose the user name instead of deriving it from the name")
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
    elif args.cmd == "web":
        from .webapp import serve as web_serve
        web_serve(args.db, port=args.port, dev=args.dev)
    elif args.cmd == "account":
        from . import webapp
        db = webapp.DB(args.db or os.environ.get("DATABASE_URL") or "sqlite:///shadowai_portal.db")
        ok = False
        try:
            if args.action == "list":
                for user, name, admin, lang in db.all("SELECT usr, name, admin, lang FROM sa_accounts ORDER BY usr"):
                    print(f"{user:26} {'admin ' if admin else 'client'} {lang}  {name}")
            elif not args.name:
                ap.error("a name is required")
            elif args.action == "add":
                user, password = webapp.add_account(db, args.name, admin=args.admin, lang=args.lang, user=args.user)
                print(f"Account created for {args.name}\n  user    : {user}\n  password: {password}\nThe password is shown only now.")
            elif args.action == "reset":
                print(f"New password for {args.name}: {webapp.set_password(db, args.name)}")
            else:
                row = db.one("SELECT cid FROM sa_accounts WHERE usr = ?", (args.name,))
                if not row:
                    raise ValueError(f"no such user: {args.name}")
                for (job,) in db.all("SELECT id FROM sa_jobs WHERE cid = ?", (row[0],)):
                    webapp.delete_job(db, job)
                db.run("DELETE FROM sa_sessions WHERE usr = ?", (args.name,))
                db.run("DELETE FROM sa_accounts WHERE usr = ?", (args.name,))
                print(f"Removed {args.name} and its reports")
            ok = True
        except ValueError as exc:
            raise SystemExit(str(exc))
        finally:
            db.close(ok)
    elif args.cmd == "catalog":
        from .catalog import Catalog
        cat = Catalog(args.catalog_extra)
        for svc in sorted(cat.services.values(), key=lambda s: (s.category, s.name)):
            print(f"{svc.category:14} {svc.risk:7} {svc.name:38} {', '.join(svc.domains[:4])}")
        print(f"\n{len(cat.services)} services, {len(cat.suffix)} domains")
    return 0


if __name__ == "__main__":
    sys.exit(main())
