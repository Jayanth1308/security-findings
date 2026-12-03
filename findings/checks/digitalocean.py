"""DigitalOcean checks over the JSON that read-only `doctl ... -o json` commands print."""

from __future__ import annotations

from findings.model import FAIL, PASS, Check, Result, unknown

WORLD = {"0.0.0.0/0", "::/0"}


def _section(snapshot: dict, name: str):
    return (snapshot.get("digitalocean") or {}).get(name)


def _covers_port(ports: str, port: int) -> bool:
    if ports in ("0", "all", ""):
        return True
    low, _, high = ports.partition("-")
    return int(low) <= port <= int(high or low)


def open_ssh(snapshot: dict) -> list[Result]:
    check = "DO-FIREWALL-OPEN-SSH"
    firewalls = _section(snapshot, "firewalls")
    if firewalls is None:
        return unknown(check, "digitalocean/firewalls", "could not read firewalls")
    results = []
    for fw in firewalls:
        exposed = any(
            rule.get("protocol") == "tcp" and _covers_port(str(rule.get("ports", "")), 22) and WORLD & set((rule.get("sources") or {}).get("addresses", []))
            for rule in fw.get("inbound_rules", [])
        )
        results.append(Result(check, f"digitalocean/firewalls/{fw['name']}", FAIL if exposed else PASS, "SSH open to the internet" if exposed else ""))
    return results


def droplets_without_firewall(snapshot: dict) -> list[Result]:
    check = "DO-DROPLET-NO-FIREWALL"
    droplets = _section(snapshot, "droplets")
    firewalls = _section(snapshot, "firewalls")
    if droplets is None or firewalls is None:
        return unknown(check, "digitalocean/droplets", "could not read droplets and firewalls")
    covered_ids = {i for fw in firewalls for i in fw.get("droplet_ids", [])}
    covered_tags = {t for fw in firewalls for t in fw.get("tags", [])}
    results = []
    for droplet in droplets:
        covered = droplet["id"] in covered_ids or covered_tags & set(droplet.get("tags", []))
        results.append(Result(check, f"digitalocean/droplets/{droplet['name']}", PASS if covered else FAIL, "" if covered else "no cloud firewall applies"))
    return results


def databases_without_trusted_sources(snapshot: dict) -> list[Result]:
    check = "DO-DB-NO-TRUSTED-SOURCES"
    databases = _section(snapshot, "databases")
    if databases is None:
        return unknown(check, "digitalocean/databases", "could not read databases")
    results = []
    for db in databases:
        rules = db.get("firewall_rules")
        resource = f"digitalocean/databases/{db['name']}"
        if rules is None:
            results.append(Result(check, resource, "unknown", "could not read trusted sources"))
        else:
            results.append(Result(check, resource, PASS if rules else FAIL, "" if rules else "accepts connections from any source"))
    return results


CHECKS = [
    Check(
        "DO-FIREWALL-OPEN-SSH",
        "digitalocean",
        "Cloud firewall allows SSH from anywhere",
        "high",
        "Limit port 22 to a bastion or VPN range, or close it and use the DigitalOcean console for break-glass access.",
        open_ssh,
    ),
    Check(
        "DO-DROPLET-NO-FIREWALL",
        "digitalocean",
        "Droplet has no cloud firewall",
        "medium",
        "Attach a firewall by droplet ID or, better, by tag so new droplets in the same role are covered automatically.",
        droplets_without_firewall,
    ),
    Check(
        "DO-DB-NO-TRUSTED-SOURCES",
        "digitalocean",
        "Managed database accepts connections from any source",
        "high",
        "Add trusted sources (droplets, tags, Kubernetes clusters or specific IPs) to the database cluster.",
        databases_without_trusted_sources,
    ),
]
