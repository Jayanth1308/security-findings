import json
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from tempfile import TemporaryDirectory

from findings.checks import run_all
from findings.store import connect, record_scan
from findings.web import make_server

ROOT = Path(__file__).resolve().parents[1]


class WebTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = TemporaryDirectory()
        cls.db = Path(cls.tmp.name) / "f.db"
        conn = connect(cls.db)
        snap = json.loads((ROOT / "sample/snapshot-day1.json").read_text())
        record_scan(conn, run_all(snap), snap["collected_at"])
        conn.close()
        roles = {"viewer@example.com": "viewer", "sre@example.com": "reviewer"}
        cls.server = make_server(cls.db, roles, 0)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.tmp.cleanup()

    def get(self, path, email=None):
        headers = {"X-Goog-Authenticated-User-Email": f"accounts.google.com:{email}"} if email else {}
        try:
            with urllib.request.urlopen(urllib.request.Request(self.base + path, headers=headers)) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, ""

    def test_no_identity_is_401(self):
        self.assertEqual(self.get("/")[0], 401)

    def test_unknown_user_is_403(self):
        self.assertEqual(self.get("/", "stranger@example.com")[0], 403)

    def test_viewer_sees_summary_but_cannot_export(self):
        status, body = self.get("/", "viewer@example.com")
        self.assertEqual(status, 200)
        self.assertIn("demo-prod-static-assets", body)
        self.assertNotIn("Export CSV", body)
        self.assertEqual(self.get("/export.csv", "viewer@example.com")[0], 403)

    def test_reviewer_can_export(self):
        status, body = self.get("/export.csv", "sre@example.com")
        self.assertEqual(status, 200)
        self.assertTrue(body.startswith("key,check_id,resource"))

    def test_every_request_is_logged(self):
        self.get("/", "stranger@example.com")
        conn = connect(self.db)
        row = conn.execute("SELECT user, allowed FROM access_log WHERE user = 'stranger@example.com' ORDER BY id DESC").fetchone()
        self.assertEqual((row["user"], row["allowed"]), ("stranger@example.com", 0))


if __name__ == "__main__":
    unittest.main()
