import subprocess
import unittest

from findings.collect import collect


class CollectTest(unittest.TestCase):
    def test_failed_command_becomes_null_section(self):
        calls = []

        def runner(cmd):
            calls.append(cmd)
            if cmd[:3] == ["gcloud", "sql", "instances"]:
                raise subprocess.CalledProcessError(1, cmd, stderr="PERMISSION_DENIED")
            if cmd[:4] == ["gcloud", "storage", "buckets", "list"]:
                return [{"name": "b1"}]
            if cmd[:3] == ["gcloud", "iam", "service-accounts"] and cmd[3] == "list":
                return [{"email": "a@p.iam.gserviceaccount.com"}]
            return []

        snap = collect(["p"], digitalocean=False, runner=runner)
        project = snap["gcp"]["projects"]["p"]
        self.assertIsNone(project["sql_instances"])
        self.assertEqual(project["buckets"][0]["iam_policy"], [])
        self.assertEqual(project["firewalls"], [])

    def test_only_read_commands_are_run(self):
        seen = []
        collect(["p"], digitalocean=True, runner=lambda cmd: seen.append(cmd) or [])
        verbs = {word for cmd in seen for word in cmd if word in {"list", "get-iam-policy", "describe"}}
        self.assertTrue(seen)
        self.assertTrue(all(any(v in cmd for v in verbs) for cmd in seen))
        for cmd in seen:
            self.assertFalse({"create", "delete", "update", "set-iam-policy", "add-iam-policy-binding"} & set(cmd), cmd)


if __name__ == "__main__":
    unittest.main()
