"""Command line.

python -m findings collect --gcp-project my-proj --digitalocean -o snapshot.json
python -m findings scan snapshot.json --db findings.db --summary summary.md
python -m findings report --db findings.db [--format md|csv|json] [--all]
python -m findings serve --db findings.db --roles roles.yaml
python -m findings checks
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from findings import report
from findings.checks import CHECKS, run_all
from findings.collect import collect
from findings.store import connect, record_scan


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="findings")
    sub = parser.add_subparsers(dest="command", required=True)

    c = sub.add_parser("collect", help="read-only snapshot with gcloud / doctl")
    c.add_argument("--gcp-project", action="append", default=[])
    c.add_argument("--digitalocean", action="store_true")
    c.add_argument("-o", "--output", type=Path, required=True)

    s = sub.add_parser("scan", help="run checks on a snapshot and update the store")
    s.add_argument("snapshot", type=Path)
    s.add_argument("--db", type=Path, default=Path("findings.db"))
    s.add_argument("--summary", type=Path, help="write the Markdown summary here")
    s.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], help="exit 1 if open findings at or above this severity")

    r = sub.add_parser("report", help="print the current state")
    r.add_argument("--db", type=Path, default=Path("findings.db"))
    r.add_argument("--format", choices=["md", "csv", "json"], default="md")
    r.add_argument("--all", action="store_true", help="include resolved findings in exports")

    v = sub.add_parser("serve", help="read-only dashboard (run behind IAP)")
    v.add_argument("--db", type=Path, default=Path("findings.db"))
    v.add_argument("--roles", type=Path, default=Path("roles.yaml"))
    v.add_argument("--host", default="127.0.0.1")
    v.add_argument("--port", type=int, default=8080)
    v.add_argument("--dev-user", help="local only: act as this email when no proxy header is present")

    sub.add_parser("checks", help="list checks")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    if args.command == "collect":
        snapshot = collect(args.gcp_project, args.digitalocean)
        args.output.write_text(json.dumps(snapshot, indent=2))
        return 0

    if args.command == "scan":
        snapshot = json.loads(args.snapshot.read_text())
        conn = connect(args.db)
        summary = record_scan(conn, run_all(snapshot), snapshot["collected_at"])
        text = report.markdown(conn, summary)
        if args.summary:
            args.summary.write_text(text)
        print(text)
        if args.fail_on:
            order = report.SEVERITIES[: report.SEVERITIES.index(args.fail_on) + 1]
            open_count = conn.execute(f"SELECT count(*) FROM findings WHERE state='open' AND severity IN ({','.join('?' * len(order))})", order).fetchone()[0]
            return 1 if open_count else 0
        return 0

    if args.command == "report":
        conn = connect(args.db)
        out = {"md": lambda: report.markdown(conn), "csv": lambda: report.as_csv(conn, args.all), "json": lambda: report.as_json(conn, args.all)}
        sys.stdout.write(out[args.format]())
        return 0

    if args.command == "serve":
        from findings.web import load_roles, make_server

        server = make_server(args.db, load_roles(args.roles), args.port, args.host, args.dev_user)
        logging.info("serving on http://%s:%d", args.host, args.port)
        server.serve_forever()
        return 0

    for check in CHECKS:
        print(f"{check.id:28} {check.severity:9} {check.title}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
