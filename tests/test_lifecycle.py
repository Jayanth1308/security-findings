import json
import unittest
from pathlib import Path

from findings.checks import run_all
from findings.model import Result
from findings.store import connect, history, record_scan

ROOT = Path(__file__).resolve().parents[1]


def snapshot(day):
    return json.loads((ROOT / f"sample/snapshot-{day}.json").read_text())


def scan(conn, snap):
    return record_scan(conn, run_all(snap), snap["collected_at"])


def state(conn, key):
    row = conn.execute("SELECT state, reopen_count FROM findings WHERE key = ?", (key,)).fetchone()
    return (row["state"], row["reopen_count"]) if row else None


BUCKET = "GCP-STORAGE-PUBLIC::gcp/demo-prod/buckets/demo-prod-static-assets"
OLD_KEY_PREFIX = "GCP-SA-KEY-OLD::gcp/demo-prod/serviceAccounts/legacy-exporter"
SCRATCH = "DO-DROPLET-NO-FIREWALL::digitalocean/droplets/scratch-box"
SQL = "GCP-SQL-PUBLIC::gcp/demo-prod/sql/orders-db"


class LifecycleTest(unittest.TestCase):
    def setUp(self):
        self.conn = connect(":memory:")

    def test_three_days(self):
        first = scan(self.conn, snapshot("day1"))
        self.assertEqual((len(first.opened), first.unknown), (9, 1))

        second = scan(self.conn, snapshot("day2"))
        self.assertEqual(state(self.conn, BUCKET), ("resolved", 0))  # fixed
        self.assertEqual(state(self.conn, SCRATCH), ("resolved", 0))  # droplet deleted
        old_key = next(k for k in second.resolved if k.startswith(OLD_KEY_PREFIX))
        self.assertEqual(history(self.conn, old_key)[-1]["change"], "resolved (resource gone)")

        third = scan(self.conn, snapshot("day3"))
        self.assertEqual(third.reopened, [BUCKET])
        self.assertEqual(state(self.conn, BUCKET), ("open", 1))
        self.assertEqual([e["change"] for e in history(self.conn, BUCKET)], ["opened", "resolved", "reopened"])

    def test_unknown_does_not_close_an_open_finding(self):
        record_scan(self.conn, [Result("GCP-SQL-PUBLIC", "gcp/demo-prod/sql/orders-db", "fail", "x")], "2026-11-30T00:00:00Z")
        record_scan(self.conn, [Result("GCP-SQL-PUBLIC", "gcp/demo-prod/sql_instances/*", "unknown", "no access")], "2026-12-01T00:00:00Z")
        self.assertEqual(state(self.conn, SQL), ("open", 0))

    def test_unknown_alone_never_creates_a_finding(self):
        record_scan(self.conn, [Result("GCP-SQL-PUBLIC", "gcp/p/sql_instances/*", "unknown", "no access")], "2026-12-01T00:00:00Z")
        self.assertEqual(self.conn.execute("SELECT count(*) FROM findings").fetchone()[0], 0)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM coverage").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
