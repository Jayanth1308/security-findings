"""Read-only dashboard.

Run it behind Identity-Aware Proxy (or oauth2-proxy). The proxy authenticates
the person; this app reads their email from the proxy header, maps it to a role
in roles.yaml, and logs every request to `access_log`.

    viewer   - summary and open findings
    reviewer - everything a viewer sees, plus history and CSV / JSON export

Nothing on this server can change a finding or a cloud account.
"""

from __future__ import annotations

import html
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import yaml

from findings import report
from findings.checks import BY_ID
from findings.store import connect, coverage_gaps, history, log_access, open_findings

IDENTITY_HEADERS = ("X-Goog-Authenticated-User-Email", "X-Forwarded-Email")
ROUTES = {"/": "viewer", "/history": "reviewer", "/export.csv": "reviewer", "/export.json": "reviewer"}
RANK = {"none": 0, "viewer": 1, "reviewer": 2}

STYLE = """
body{font:15px/1.5 ui-sans-serif,system-ui,sans-serif;background:#04060d;color:#e2e8f0;margin:2rem auto;max-width:1100px;padding:0 1rem}
h1{font-weight:600}table{border-collapse:collapse;width:100%;margin:1rem 0 2rem}
td,th{border-bottom:1px solid #1e2d3d;padding:.45rem .6rem;text-align:left;vertical-align:top}
th{color:#8892a4;font-weight:500;font-size:12px;text-transform:uppercase;letter-spacing:.08em}
.critical{color:#ff6b6b}.high{color:#ffa94d}.medium{color:#ffd43b}.low{color:#8892a4}
.tiles{display:flex;gap:1rem}.tile{border:1px solid #1e2d3d;border-radius:8px;padding:.8rem 1.2rem}
.tile b{display:block;font-size:28px}code{color:#00e5ff}a{color:#00e5ff}
"""


def load_roles(path: str | Path) -> dict[str, str]:
    data = yaml.safe_load(Path(path).read_text()) or {}
    roles: dict[str, str] = {}
    for role in ("viewer", "reviewer"):
        for email in data.get(f"{role}s", []) or []:
            roles[email.lower()] = role
    return roles


def identity(headers, dev_user: str | None) -> str | None:
    for name in IDENTITY_HEADERS:
        value = headers.get(name)
        if value:
            return value.split(":", 1)[-1].lower()  # IAP sends "accounts.google.com:user@example.com"
    return dev_user


def _page(title: str, body: str) -> bytes:
    return f"<!doctype html><meta charset=utf-8><title>{html.escape(title)}</title><style>{STYLE}</style>{body}".encode()


def render_home(conn: sqlite3.Connection, role: str) -> bytes:
    rows = open_findings(conn)
    gaps = coverage_gaps(conn)
    scan = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    counts = {s: sum(1 for r in rows if r["severity"] == s) for s in report.SEVERITIES}
    tiles = "".join(f'<div class="tile {s}"><b>{n}</b>{s}</div>' for s, n in counts.items())
    tiles += f'<div class="tile"><b>{len(gaps)}</b>not checked</div>'
    body = [f"<h1>Cloud security findings</h1><p>Last scan: {html.escape(scan['collected_at']) if scan else 'never'}</p>"]
    body.append(f'<div class="tiles">{tiles}</div>')
    if RANK[role] >= RANK["reviewer"]:
        body.append('<p><a href="/export.csv">Export CSV</a> · <a href="/export.json">Export JSON</a></p>')
    body.append("<h2>Open</h2><table><tr><th>Severity</th><th>Check</th><th>Resource</th><th>Detail</th><th>Open since</th><th>Reopened</th></tr>")
    for r in rows:
        resource = html.escape(r["resource"])
        if RANK[role] >= RANK["reviewer"]:
            resource = f'<a href="/history?key={html.escape(r["key"])}">{resource}</a>'
        body.append(
            f'<tr><td class="{r["severity"]}">{r["severity"]}</td><td>{html.escape(BY_ID[r["check_id"]].title)}</td>'
            f"<td><code>{resource}</code></td><td>{html.escape(r['detail'])}</td><td>{r['first_seen'][:10]}</td><td>{r['reopen_count']}</td></tr>"
        )
    body.append("</table>")
    if gaps:
        body.append("<h2>Not checked</h2><table><tr><th>Check</th><th>Scope</th><th>Why</th></tr>")
        body += [f"<tr><td>{g['check_id']}</td><td><code>{html.escape(g['resource'])}</code></td><td>{html.escape(g['reason'])}</td></tr>" for g in gaps]
        body.append("</table>")
    return _page("Cloud security findings", "".join(body))


def render_history(conn: sqlite3.Connection, key: str) -> bytes:
    row = conn.execute("SELECT * FROM findings WHERE key = ?", (key,)).fetchone()
    if row is None:
        return _page("Not found", "<h1>No such finding</h1>")
    check = BY_ID[row["check_id"]]
    events = "".join(f"<tr><td>{e['at']}</td><td>{html.escape(e['change'])}</td></tr>" for e in history(conn, key))
    return _page(
        check.title,
        f'<p><a href="/">← All findings</a></p><h1>{html.escape(check.title)}</h1><p><code>{html.escape(row["resource"])}</code> · '
        f'<span class="{row["severity"]}">{row["severity"]}</span> · {row["state"]}</p><h2>How to fix</h2><p>{html.escape(check.guidance)}</p>'
        f"<h2>History</h2><table><tr><th>When</th><th>Change</th></tr>{events}</table>",
    )


def make_server(db: str | Path, roles: dict[str, str], port: int, host: str = "127.0.0.1", dev_user: str | None = None) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: bytes, content_type: str = "text/html; charset=utf-8", extra: dict | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for name, value in (extra or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            url = urlparse(self.path)
            conn = connect(db)
            try:
                user = identity(self.headers, dev_user)
                role = roles.get(user or "", "none")
                needed = ROUTES.get(url.path)
                allowed = needed is not None and RANK[role] >= RANK[needed]
                log_access(conn, user or "anonymous", role, url.path, allowed)
                if user is None:
                    self._send(401, b"No identity header. Run behind IAP or oauth2-proxy.\n", "text/plain")
                elif needed is None:
                    self._send(404, b"not found\n", "text/plain")
                elif not allowed:
                    self._send(403, b"Your account does not have access to this page.\n", "text/plain")
                elif url.path == "/":
                    self._send(200, render_home(conn, role))
                elif url.path == "/history":
                    self._send(200, render_history(conn, parse_qs(url.query).get("key", [""])[0]))
                elif url.path == "/export.csv":
                    self._send(200, report.as_csv(conn).encode(), "text/csv", {"Content-Disposition": 'attachment; filename="findings.csv"'})
                else:
                    self._send(200, report.as_json(conn).encode(), "application/json")
            finally:
                conn.close()

        def log_message(self, fmt: str, *args: object) -> None:
            return

    return ThreadingHTTPServer((host, port), Handler)
