"""Collect a read-only snapshot with gcloud and doctl.

Only list / describe / get-iam-policy commands are run. Nothing here can change
a cloud account. When a command fails (usually a missing permission), its
section is written as `null`, and the checks report `unknown` for it instead of
guessing.

Required roles are in docs/permissions.md.
"""

from __future__ import annotations

import json
import logging
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime

LOG = logging.getLogger("findings.collect")
Runner = Callable[[list[str]], object]


def run_json(cmd: list[str]) -> object:
    out = subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=300)
    return json.loads(out.stdout or "null")


def _try(runner: Runner, cmd: list[str]):
    try:
        return runner(cmd)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError) as exc:
        LOG.warning("could not run %s: %s", " ".join(cmd[:4]), exc)
        return None


def collect_gcp_project(project: str, runner: Runner = run_json) -> dict:
    p = ["--project", project, "--format=json"]
    buckets = _try(runner, ["gcloud", "storage", "buckets", "list", *p])
    if buckets is not None:
        for bucket in buckets:
            bucket["iam_policy"] = _try(runner, ["gcloud", "storage", "buckets", "get-iam-policy", f"gs://{bucket['name']}", *p])
    accounts = _try(runner, ["gcloud", "iam", "service-accounts", "list", *p])
    keys = None
    if accounts is not None:
        keys = []
        for account in accounts:
            found = _try(runner, ["gcloud", "iam", "service-accounts", "keys", "list", "--iam-account", account["email"], "--managed-by=user", *p])
            if found is None:
                keys = None
                break
            keys.extend(found)
    return {
        "iam_policy": _try(runner, ["gcloud", "projects", "get-iam-policy", project, "--format=json"]),
        "buckets": buckets,
        "firewalls": _try(runner, ["gcloud", "compute", "firewall-rules", "list", *p]),
        "service_account_keys": keys,
        "sql_instances": _try(runner, ["gcloud", "sql", "instances", "list", *p]),
        "instances": _try(runner, ["gcloud", "compute", "instances", "list", *p]),
    }


def collect_digitalocean(runner: Runner = run_json) -> dict:
    databases = _try(runner, ["doctl", "databases", "list", "-o", "json"])
    if databases is not None:
        for db in databases:
            db["firewall_rules"] = _try(runner, ["doctl", "databases", "firewalls", "list", db["id"], "-o", "json"])
    return {
        "firewalls": _try(runner, ["doctl", "compute", "firewall", "list", "-o", "json"]),
        "droplets": _try(runner, ["doctl", "compute", "droplet", "list", "-o", "json"]),
        "databases": databases,
    }


def collect(gcp_projects: list[str], digitalocean: bool, runner: Runner = run_json) -> dict:
    snapshot: dict = {"collected_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")}
    if gcp_projects:
        snapshot["gcp"] = {"projects": {project: collect_gcp_project(project, runner) for project in gcp_projects}}
    if digitalocean:
        snapshot["digitalocean"] = collect_digitalocean(runner)
    return snapshot
