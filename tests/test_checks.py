import copy
import json
import unittest
from pathlib import Path

from findings.checks import digitalocean, gcp, run_all

ROOT = Path(__file__).resolve().parents[1]
DAY1 = json.loads((ROOT / "sample/snapshot-day1.json").read_text())


def statuses(results):
    return {r.resource: r.status for r in results}


class GcpChecksTest(unittest.TestCase):
    def test_public_bucket(self):
        got = statuses(gcp.public_buckets(DAY1))
        self.assertEqual(got["gcp/demo-prod/buckets/demo-prod-static-assets"], "fail")
        self.assertEqual(got["gcp/demo-prod/buckets/demo-prod-backups"], "pass")

    def test_bucket_policy_unreadable_is_unknown(self):
        snap = copy.deepcopy(DAY1)
        snap["gcp"]["projects"]["demo-prod"]["buckets"][1]["iam_policy"] = None
        self.assertEqual(statuses(gcp.public_buckets(snap))["gcp/demo-prod/buckets/demo-prod-backups"], "unknown")

    def test_firewall_only_flags_admin_ports_open_to_world(self):
        got = statuses(gcp.open_admin_firewalls(DAY1))
        self.assertEqual(got["gcp/demo-prod/firewalls/allow-ssh-anywhere"], "fail")
        self.assertEqual(got["gcp/demo-prod/firewalls/allow-iap-ssh"], "pass")
        self.assertEqual(got["gcp/demo-prod/firewalls/allow-https"], "pass")

    def test_firewall_port_ranges_and_all_protocols(self):
        snap = {
            "gcp": {
                "projects": {
                    "p": {
                        "firewalls": [
                            {"name": "range", "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["20-30"]}]},
                            {"name": "all", "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "all"}]},
                            {"name": "disabled", "disabled": True, "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
                            {"name": "egress", "direction": "EGRESS", "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
                        ]
                    }
                }
            }
        }
        got = statuses(gcp.open_admin_firewalls(snap))
        self.assertEqual(
            got, {"gcp/p/firewalls/range": "fail", "gcp/p/firewalls/all": "fail", "gcp/p/firewalls/disabled": "pass", "gcp/p/firewalls/egress": "pass"}
        )

    def test_old_key(self):
        results = gcp.old_service_account_keys(DAY1)
        failing = [r for r in results if r.status == "fail"]
        self.assertEqual(len(failing), 1)
        self.assertIn("legacy-exporter", failing[0].resource)
        self.assertIn("272 days", failing[0].detail)

    def test_primitive_roles_ignore_groups_and_service_accounts(self):
        result = gcp.primitive_roles_for_users(DAY1)[0]
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.detail, "roles/editor → user:dev@example.com")

    def test_unreadable_section_is_unknown_not_pass(self):
        results = [r for r in gcp.public_sql(DAY1) if r.resource.startswith("gcp/demo-staging")]
        self.assertEqual([r.status for r in results], ["unknown"])

    def test_default_service_account(self):
        got = statuses(gcp.default_service_account(DAY1))
        self.assertEqual(got["gcp/demo-prod/instances/rpc-node-1"], "fail")
        self.assertEqual(got["gcp/demo-prod/instances/rpc-node-2"], "pass")


class DigitalOceanChecksTest(unittest.TestCase):
    def test_open_ssh(self):
        self.assertEqual(statuses(digitalocean.open_ssh(DAY1)), {"digitalocean/firewalls/rpc-edge": "fail"})

    def test_droplet_covered_by_tag_or_id(self):
        got = statuses(digitalocean.droplets_without_firewall(DAY1))
        self.assertEqual(got["digitalocean/droplets/rpc-do-1"], "pass")
        self.assertEqual(got["digitalocean/droplets/rpc-do-2"], "pass")  # by tag
        self.assertEqual(got["digitalocean/droplets/scratch-box"], "fail")

    def test_database_trusted_sources(self):
        got = statuses(digitalocean.databases_without_trusted_sources(DAY1))
        self.assertEqual(got, {"digitalocean/databases/indexer-pg": "fail", "digitalocean/databases/metrics-pg": "pass"})

    def test_missing_provider_is_unknown(self):
        snap = {"collected_at": DAY1["collected_at"], "digitalocean": {"firewalls": None, "droplets": [], "databases": None}}
        self.assertTrue(all(r.status == "unknown" for r in digitalocean.CHECKS[0].run(snap)))


class RegistryTest(unittest.TestCase):
    def test_every_result_has_a_known_status(self):
        self.assertTrue({r.status for r in run_all(DAY1)} <= {"pass", "fail", "unknown"})


if __name__ == "__main__":
    unittest.main()
