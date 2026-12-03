"""GCP checks. Each reads one section of the snapshot written by `findings collect`.

Section shapes are the JSON that the matching read-only gcloud command prints.
A section that is `null` could not be read; the check reports `unknown` for it.
"""

from __future__ import annotations

from datetime import UTC, datetime

from findings.model import FAIL, PASS, Check, Result, unknown

PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
PRIMITIVE_ROLES = {"roles/owner", "roles/editor"}
KEY_MAX_AGE_DAYS = 90


def _projects(snapshot: dict) -> dict:
    return (snapshot.get("gcp") or {}).get("projects") or {}


def _sections(snapshot: dict, section: str, check_id: str):
    """Yield (project, items) for readable sections; collect unknowns for the rest."""
    unknowns: list[Result] = []
    readable: list[tuple[str, object]] = []
    for project, data in _projects(snapshot).items():
        items = (data or {}).get(section)
        if items is None:
            unknowns += unknown(check_id, f"gcp/{project}/{section}", f"could not read {section}")
        else:
            readable.append((project, items))
    return readable, unknowns


def public_buckets(snapshot: dict) -> list[Result]:
    check = "GCP-STORAGE-PUBLIC"
    readable, results = _sections(snapshot, "buckets", check)
    for project, buckets in readable:
        for bucket in buckets:
            resource = f"gcp/{project}/buckets/{bucket['name']}"
            policy = bucket.get("iam_policy")
            if policy is None:
                results.append(Result(check, resource, "unknown", "could not read the bucket IAM policy"))
                continue
            public = sorted(f"{b['role']} → {m}" for b in policy.get("bindings", []) for m in b.get("members", []) if m in PUBLIC_MEMBERS)
            results.append(Result(check, resource, FAIL if public else PASS, "; ".join(public)))
    return results


def _ports(rule_entry: dict) -> set[int] | None:
    """Ports in one `allowed` entry; None means every port."""
    if rule_entry.get("IPProtocol") not in ("tcp", "all"):
        return set()
    if rule_entry.get("IPProtocol") == "all" or not rule_entry.get("ports"):
        return None
    ports: set[int] = set()
    for spec in rule_entry["ports"]:
        low, _, high = str(spec).partition("-")
        ports.update(range(int(low), int(high or low) + 1))
    return ports


def open_admin_firewalls(snapshot: dict) -> list[Result]:
    check = "GCP-FIREWALL-OPEN-ADMIN"
    readable, results = _sections(snapshot, "firewalls", check)
    for project, rules in readable:
        for rule in rules:
            resource = f"gcp/{project}/firewalls/{rule['name']}"
            open_world = rule.get("direction", "INGRESS") == "INGRESS" and not rule.get("disabled") and "0.0.0.0/0" in rule.get("sourceRanges", [])
            exposed: list[str] = []
            if open_world:
                for entry in rule.get("allowed", []):
                    ports = _ports(entry)
                    exposed += [name for port, name in ADMIN_PORTS.items() if ports is None or port in ports]
            detail = f"{', '.join(sorted(set(exposed)))} open to 0.0.0.0/0" if exposed else ""
            results.append(Result(check, resource, FAIL if exposed else PASS, detail))
    return results


def old_service_account_keys(snapshot: dict, now: datetime | None = None) -> list[Result]:
    check = "GCP-SA-KEY-OLD"
    now = now or datetime.fromisoformat(snapshot["collected_at"].replace("Z", "+00:00"))
    readable, results = _sections(snapshot, "service_account_keys", check)
    for project, keys in readable:
        for key in keys:
            if key.get("keyType", "USER_MANAGED") != "USER_MANAGED" or key.get("disabled"):
                continue
            key_id = key["name"].rsplit("/", 1)[-1]
            account = key["name"].split("/serviceAccounts/")[-1].split("/")[0]
            resource = f"gcp/{project}/serviceAccounts/{account}/keys/{key_id[:12]}"
            created = datetime.fromisoformat(key["validAfterTime"].replace("Z", "+00:00"))
            age = (now - created.astimezone(UTC)).days
            failing = age > KEY_MAX_AGE_DAYS
            results.append(Result(check, resource, FAIL if failing else PASS, f"user-managed key is {age} days old" if failing else ""))
    return results


def primitive_roles_for_users(snapshot: dict) -> list[Result]:
    check = "GCP-PRIMITIVE-ROLE-USER"
    readable, results = _sections(snapshot, "iam_policy", check)
    for project, policy in readable:
        grants = sorted(
            f"{b['role']} → {m}" for b in policy.get("bindings", []) if b.get("role") in PRIMITIVE_ROLES for m in b.get("members", []) if m.startswith("user:")
        )
        results.append(Result(check, f"gcp/{project}/iam", FAIL if grants else PASS, "; ".join(grants)))
    return results


def public_sql(snapshot: dict) -> list[Result]:
    check = "GCP-SQL-PUBLIC"
    readable, results = _sections(snapshot, "sql_instances", check)
    for project, instances in readable:
        for instance in instances:
            ip = (instance.get("settings") or {}).get("ipConfiguration") or {}
            nets = [n.get("value") for n in ip.get("authorizedNetworks", [])]
            failing = bool(ip.get("ipv4Enabled")) and "0.0.0.0/0" in nets
            results.append(
                Result(check, f"gcp/{project}/sql/{instance['name']}", FAIL if failing else PASS, "public IP with 0.0.0.0/0 authorized" if failing else "")
            )
    return results


def default_service_account(snapshot: dict) -> list[Result]:
    check = "GCP-DEFAULT-SA-FULL-SCOPE"
    readable, results = _sections(snapshot, "instances", check)
    for project, instances in readable:
        for vm in instances:
            bad = [
                sa["email"]
                for sa in vm.get("serviceAccounts", [])
                if sa.get("email", "").endswith("-compute@developer.gserviceaccount.com")
                and "https://www.googleapis.com/auth/cloud-platform" in sa.get("scopes", [])
            ]
            results.append(
                Result(check, f"gcp/{project}/instances/{vm['name']}", FAIL if bad else PASS, "default compute SA with cloud-platform scope" if bad else "")
            )
    return results


CHECKS = [
    Check(
        "GCP-STORAGE-PUBLIC",
        "gcp",
        "Bucket readable by allUsers or allAuthenticatedUsers",
        "critical",
        "Remove the public members from the bucket IAM policy and turn on public access prevention. "
        "If the content must be public, serve it through a CDN with a dedicated bucket.",
        public_buckets,
    ),
    Check(
        "GCP-FIREWALL-OPEN-ADMIN",
        "gcp",
        "SSH or RDP open to the internet",
        "high",
        "Restrict the source range to known ranges, or remove the rule and use IAP TCP forwarding (35.235.240.0/20) for admin access.",
        open_admin_firewalls,
    ),
    Check(
        "GCP-SA-KEY-OLD",
        "gcp",
        "User-managed service account key older than 90 days",
        "high",
        "Rotate or delete the key. Prefer Workload Identity Federation or attached service accounts so no key file exists.",
        old_service_account_keys,
    ),
    Check(
        "GCP-PRIMITIVE-ROLE-USER",
        "gcp",
        "Owner or Editor granted directly to a user",
        "medium",
        "Replace the primitive role with the predefined roles the person needs, granted through a group. Keep Owner to a break-glass group.",
        primitive_roles_for_users,
    ),
    Check(
        "GCP-SQL-PUBLIC",
        "gcp",
        "Cloud SQL public IP authorized for 0.0.0.0/0",
        "critical",
        "Remove 0.0.0.0/0 from authorized networks. Use private IP or the Cloud SQL Auth Proxy.",
        public_sql,
    ),
    Check(
        "GCP-DEFAULT-SA-FULL-SCOPE",
        "gcp",
        "VM runs as the default compute service account with full API scope",
        "medium",
        "Attach a dedicated service account with only the roles the workload needs.",
        default_service_account,
    ),
]
