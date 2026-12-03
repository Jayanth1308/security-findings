# Permissions

The scanner only reads. Grant it the smallest read-only roles that cover the checks, and nothing that can write.

## GCP

Grant to the scanner's service account on each project (or once on the folder / organization):

| Role | Why |
|---|---|
| `roles/iam.securityReviewer` | project IAM policy, service accounts and their keys |
| `roles/storage.bucketViewer` (or a custom role with `storage.buckets.list` and `storage.buckets.getIamPolicy`) | bucket list and bucket IAM policies |
| `roles/compute.viewer` | firewall rules and instances |
| `roles/cloudsql.viewer` | Cloud SQL instance settings |

In GitHub Actions, authenticate with **Workload Identity Federation**, so no service account key exists (see `.github/workflows/scan.yml`). A key file for a security scanner is the kind of finding the scanner reports.

If a role is missing, the matching section is collected as `null` and reported under **Not checked**. It is never counted as a pass.

## DigitalOcean

Create a token with **read** scope only. Store it as the `DIGITALOCEAN_TOKEN` secret; `doctl` reads it from the environment.

## Dashboard

Put the dashboard behind Identity-Aware Proxy (Cloud Run or a load balancer with IAP) so only signed-in members of your domain reach it. The app then maps each email to `viewer` or `reviewer` from `roles.yaml` and logs every request, allowed or denied, to `access_log`.
