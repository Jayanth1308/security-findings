# Security findings

[![ci](https://github.com/Jayanth1308/security-findings/actions/workflows/ci.yml/badge.svg)](https://github.com/Jayanth1308/security-findings/actions/workflows/ci.yml) ![python](https://img.shields.io/badge/python-3.12-blue) ![license](https://img.shields.io/badge/license-MIT-green)

A read-only scanner for GCP and DigitalOcean that keeps every finding open until it is fixed, reopens it if the problem comes back, and says so when it cannot see something instead of guessing.

> **About this repo.** This is a public, runnable example of the approach behind a security dashboard I built at work. It is not that system, which stays private. The snapshots in `sample/` are synthetic: the projects, buckets and accounts in them do not exist.

## The problem it solves

Cloud security findings tend to live in several consoles at once. A finding gets noticed, maybe fixed, and nothing records whether it stayed fixed. Two things make it worse:

- **Silence reads as safe.** When a scanner lacks permission for a resource, many tools skip it, and the dashboard shows green.
- **Nobody owns the list.** A list of findings without state ("new", "still open for 40 days", "came back") is read once and then ignored.

## How it works

```
gcloud / doctl (read-only) ──▶ snapshot.json ──▶ checks ──▶ results (pass / fail / unknown)
                                                               │
                                                               ▼
                                     findings.db: findings, events, coverage, access_log
                                         │                    │
                                         ▼                    ▼
                         summary.md / CSV / JSON      dashboard behind IAP (viewer / reviewer)
```

| Piece | What it does |
|---|---|
| [`findings/collect.py`](findings/collect.py) | Runs only `list`, `describe` and `get-iam-policy` commands. A command that fails (usually a missing permission) leaves its section `null`. A test checks that no write verb is ever run. |
| [`findings/checks/`](findings/checks/) | Pure functions over the snapshot. Each result is `pass`, `fail` or `unknown`, with a reason. |
| [`findings/store.py`](findings/store.py) | The lifecycle in SQLite. Every transition is written to `events`. |
| [`findings/report.py`](findings/report.py) | Markdown summary for the team (counts, new, reopened, resolved, not checked, how to fix), plus CSV and JSON export. |
| [`findings/web.py`](findings/web.py) | Read-only dashboard. Identity comes from IAP; roles come from `roles.yaml`; every request is logged. |
| [`.github/workflows/scan.yml`](.github/workflows/scan.yml) | Daily scan with Workload Identity Federation (no key file), the database carried between runs, and the summary posted to the run. |

### Lifecycle

| Result this scan | Finding was | Becomes |
|---|---|---|
| fail | new | **open** |
| fail | resolved | **open** again, `reopen_count + 1` |
| pass | open | **resolved** |
| resource no longer exists | open | **resolved (resource gone)**, only if the check could see the whole scope |
| unknown | open | **stays open**; the gap is listed under *Not checked* |
| unknown | new | no finding; the gap is listed under *Not checked* |

### Checks

| ID | Severity | What it looks for |
|---|---|---|
| `GCP-STORAGE-PUBLIC` | critical | bucket IAM grants `allUsers` / `allAuthenticatedUsers` |
| `GCP-SQL-PUBLIC` | critical | Cloud SQL public IP with `0.0.0.0/0` authorized |
| `GCP-FIREWALL-OPEN-ADMIN` | high | ingress SSH/RDP from `0.0.0.0/0` (handles port ranges and `all`) |
| `GCP-SA-KEY-OLD` | high | user-managed service account key older than 90 days |
| `GCP-PRIMITIVE-ROLE-USER` | medium | Owner/Editor granted directly to a user |
| `GCP-DEFAULT-SA-FULL-SCOPE` | medium | VM on the default compute SA with `cloud-platform` scope |
| `DO-DB-NO-TRUSTED-SOURCES` | high | managed database with no trusted sources |
| `DO-FIREWALL-OPEN-SSH` | high | cloud firewall allows port 22 from anywhere |
| `DO-DROPLET-NO-FIREWALL` | medium | droplet not covered by any firewall (by ID or tag) |

Every check carries fix guidance written for a person. The scanner never changes anything.

## Try it on the sample data

```bash
pip install -r requirements.txt

python -m findings scan sample/snapshot-day1.json --db demo.db   # 9 opened, 1 scope not checked
python -m findings scan sample/snapshot-day2.json --db demo.db   # 4 resolved: one fixed bucket, one fixed firewall, two deleted resources
python -m findings scan sample/snapshot-day3.json --db demo.db   # the bucket is public again: reopened
python -m findings report --db demo.db --format csv > findings.csv

cp roles.example.yaml roles.yaml
python -m findings serve --db demo.db --dev-user sre@example.com  # http://127.0.0.1:8080
```

`--dev-user` stands in for the IAP header on a laptop. Without it, and without a proxy, every request gets 401.

## Run it for real

1. Grant the read-only roles in [docs/permissions.md](docs/permissions.md) to a scanner service account, and set up Workload Identity Federation for this repository.
2. Set `GCP_WORKLOAD_IDENTITY_PROVIDER`, `GCP_SCANNER_SERVICE_ACCOUNT` and `GCP_PROJECTS` as repository variables. Optionally add a read-scoped `DIGITALOCEAN_TOKEN` secret.
3. The `scan` workflow runs daily at 03:00 UTC, or on demand.
4. Deploy the dashboard image (`Dockerfile`) to Cloud Run with IAP in front.

Locally, with your own read access:

```bash
python -m findings collect --gcp-project my-project --digitalocean -o snapshot.json
python -m findings scan snapshot.json --db findings.db --summary summary.md --fail-on critical
```

## Tests

`python -m unittest discover -s tests -t .`

- every check, including port ranges, disabled and egress rules, tag-based firewall coverage, and unreadable sections;
- the three-day lifecycle: open, resolve, resolve-because-gone, reopen, with the event history;
- "unknown" never closes an open finding and never creates one;
- dashboard access: no identity gives 401, an unknown user 403, a viewer cannot export, and every request is logged;
- the collector turns a failed command into `null` and only runs read commands.
