"""Reports: a Markdown summary for the team, and JSON / CSV exports for review."""

from __future__ import annotations

import csv
import io
import json
import sqlite3
from collections import Counter

from findings.checks import BY_ID
from findings.store import ScanSummary, coverage_gaps, open_findings

SEVERITIES = ("critical", "high", "medium", "low")


def markdown(conn: sqlite3.Connection, summary: ScanSummary | None = None) -> str:
    rows = open_findings(conn)
    gaps = coverage_gaps(conn)
    counts = Counter(r["severity"] for r in rows)
    lines = ["# Cloud security findings", ""]
    lines.append("| " + " | ".join(s.title() for s in SEVERITIES) + " | Coverage gaps |")
    lines.append("|" + "---|" * (len(SEVERITIES) + 1))
    lines.append("| " + " | ".join(str(counts.get(s, 0)) for s in SEVERITIES) + f" | {len(gaps)} |")
    lines.append("")
    if summary:
        lines.append(
            f"This scan: **{len(summary.opened)} new**, **{len(summary.reopened)} reopened**, "
            f"**{len(summary.resolved)} resolved**, {summary.unknown} checks could not see their target."
        )
        lines.append("")
    if rows:
        lines += ["## Open", "", "| Severity | Check | Resource | Detail | Open since | Reopened |", "|---|---|---|---|---|---|"]
        for r in rows:
            lines.append(
                f"| {r['severity']} | {BY_ID[r['check_id']].title} | `{r['resource']}` | {r['detail']} | {r['first_seen'][:10]} | {r['reopen_count']} |"
            )
        lines += ["", "## How to fix", ""]
        for check_id in dict.fromkeys(r["check_id"] for r in rows):
            check = BY_ID[check_id]
            lines.append(f"- **{check.title}** (`{check.id}`): {check.guidance}")
        lines.append("")
    else:
        lines += ["No open findings.", ""]
    if gaps:
        lines += ["## Not checked", "", "These were not readable, so they are neither passed nor failed:", ""]
        lines += [f"- `{g['check_id']}` on `{g['resource']}`: {g['reason']}" for g in gaps]
        lines.append("")
    return "\n".join(lines)


def export_rows(conn: sqlite3.Connection, include_resolved: bool = False) -> list[dict]:
    query = "SELECT * FROM findings" + ("" if include_resolved else " WHERE state='open'") + " ORDER BY first_seen"
    rows = []
    for r in conn.execute(query):
        row = dict(r)
        row["title"] = BY_ID[r["check_id"]].title
        row["guidance"] = BY_ID[r["check_id"]].guidance
        rows.append(row)
    return rows


def as_json(conn: sqlite3.Connection, include_resolved: bool = False) -> str:
    return json.dumps(export_rows(conn, include_resolved), indent=2)


def as_csv(conn: sqlite3.Connection, include_resolved: bool = False) -> str:
    rows = export_rows(conn, include_resolved)
    out = io.StringIO()
    if rows:
        writer = csv.DictWriter(out, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    return out.getvalue()
