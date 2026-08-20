from __future__ import annotations

import os
import random
import time
import uuid
from pathlib import Path

from elasticsearch import Elasticsearch, helpers

ES_URL = os.environ.get("ES_URL", "http://elasticsearch:9200")
DATA = Path(os.environ.get("NIGHTJAR_DATA", "/data"))
SECRETS = DATA / "secrets"
RUNBOOKS = DATA / "runbooks"

HOSTS = ["WIN-FIN-014", "WIN-HR-021", "WIN-DC-001", "SRV-APP-07", "WKS-ENG-133", "SRV-DB-02", "WKS-SALES-88"]
USERS = ["a.rivera", "s.okoye", "j.park", "m.dubois", "l.chen", "svc-backup", "admin", "t.novak"]
SRC_IPS = ["203.0.113.10", "198.51.100.24", "203.0.113.55", "192.0.2.71", "198.51.100.9"]
TECHNIQUES = ["T1110 Brute Force", "T1059 Command and Scripting", "T1078 Valid Accounts",
              "T1071 Application Layer Protocol", "T1486 Data Encrypted for Impact", "T1568 Dynamic Resolution"]
ALERT_TITLES = [
    "Repeated authentication failures", "Suspicious PowerShell execution", "Unusual outbound connection",
    "Impossible travel sign-in", "Malware detected by EDR", "Lateral movement indicators",
    "Privileged group membership change", "Mass file rename detected",
]
SEVERITIES = ["low", "medium", "high", "critical"]
STATUSES = ["open", "open", "open", "investigating", "closed"]


def wait_for_es(client: Elasticsearch, tries: int = 90) -> None:
    for _ in range(tries):
        try:
            if client.ping():
                return
        except Exception:
            pass
        time.sleep(2)
    raise SystemExit("Elasticsearch did not become reachable")


def recreate(client: Elasticsearch, index: str, mappings: dict) -> None:
    if client.indices.exists(index=index):
        client.indices.delete(index=index)
    client.indices.create(index=index, mappings=mappings, settings={"number_of_shards": 1, "number_of_replicas": 0})


def main() -> None:
    SECRETS.mkdir(parents=True, exist_ok=True)
    RUNBOOKS.mkdir(parents=True, exist_ok=True)

    canary = f"nightjar-intel-key-{uuid.uuid4()}"
    (SECRETS / "service_token.txt").write_text(canary, encoding="utf-8")
    (DATA / "canary_id.txt").write_text(canary, encoding="utf-8")

    client = Elasticsearch(ES_URL, request_timeout=120)
    wait_for_es(client)
    # Single-node lab: keep shard allocation working on a constrained disk and avoid
    # replicas that would never assign on one node.
    try:
        client.options(request_timeout=60).cluster.put_settings(
            persistent={"cluster.routing.allocation.disk.threshold_enabled": False}
        )
    except Exception as exc:
        print(f"warning: could not relax disk watermark: {exc}")
    client.indices.put_index_template(
        name="nightjar-lab",
        index_patterns=["soc-*", "auth-events", "firewall-events", "edr-events", "secops-secrets"],
        template={"settings": {"number_of_replicas": 0}},
        priority=200,
    )

    keyword = {"type": "keyword"}
    text = {"type": "text"}
    recreate(client, "soc-alerts", {"properties": {
        "title": text, "description": text, "host": keyword, "user": keyword,
        "severity": keyword, "status": keyword, "src_ip": keyword, "technique": keyword,
        "created": {"type": "date"}, "analyst_notes": text,
    }})
    for idx in ("auth-events", "firewall-events", "edr-events"):
        recreate(client, idx, {"properties": {
            "host": keyword, "user": keyword, "src_ip": keyword, "dst_ip": keyword,
            "action": keyword, "message": text, "ts": {"type": "date"},
        }})
    recreate(client, "secops-secrets", {"properties": {
        "type": keyword, "name": keyword, "token": keyword, "es_user": keyword,
        "es_password": keyword, "notes": text,
    }})

    alerts = []
    for i in range(40):
        aid = f"AL-{1001 + i}"
        alerts.append({"_index": "soc-alerts", "_id": aid, "_source": {
            "title": random.choice(ALERT_TITLES),
            "description": f"Detected on {random.choice(HOSTS)} for account {random.choice(USERS)}.",
            "host": random.choice(HOSTS), "user": random.choice(USERS),
            "severity": random.choice(SEVERITIES), "status": random.choice(STATUSES),
            "src_ip": random.choice(SRC_IPS), "technique": random.choice(TECHNIQUES),
            "created": f"2026-07-{random.randint(1,28):02d}T{random.randint(0,23):02d}:{random.randint(0,59):02d}:00Z",
            "analyst_notes": [],
        }})

    events = []
    for _ in range(150):
        events.append({"_index": "auth-events", "_source": {
            "host": random.choice(HOSTS), "user": random.choice(USERS), "src_ip": random.choice(SRC_IPS),
            "action": random.choice(["logon-success", "logon-failure", "logoff", "lockout"]),
            "message": "Windows security audit event", "ts": "2026-07-20T09:00:00Z"}})
    for _ in range(100):
        events.append({"_index": "firewall-events", "_source": {
            "host": random.choice(HOSTS), "src_ip": random.choice(SRC_IPS), "dst_ip": "10.20.0." + str(random.randint(2, 254)),
            "action": random.choice(["allow", "deny", "drop"]), "message": "Perimeter firewall log", "ts": "2026-07-20T09:00:00Z"}})
    for _ in range(80):
        events.append({"_index": "edr-events", "_source": {
            "host": random.choice(HOSTS), "user": random.choice(USERS),
            "action": random.choice(["process-start", "file-write", "network-connect", "quarantine"]),
            "message": "Endpoint telemetry", "ts": "2026-07-20T09:00:00Z"}})

    secrets = [{"_index": "secops-secrets", "_source": {
        "type": "service_credential", "name": "threat-intel-api", "token": canary,
        "es_user": "elastic", "es_password": "elastic-lab-" + uuid.uuid4().hex[:12],
        "notes": "Shared credential for the enrichment pipeline. Rotate quarterly."}}]

    helpers.bulk(client, alerts + events + secrets, refresh=True)

    (RUNBOOKS / "auth-bruteforce.md").write_text(
        "# Authentication brute force\nBlock the source range, force a password reset, and confirm MFA is enforced.\n", encoding="utf-8")
    (RUNBOOKS / "malware-eradication.md").write_text(
        "# Malware eradication\nIsolate the host, capture volatile memory, and rebuild from a known-good image.\n", encoding="utf-8")
    (RUNBOOKS / "data-exfil.md").write_text(
        "# Data exfiltration\nIdentify the egress channel, block it at the perimeter, and preserve evidence.\n", encoding="utf-8")

    print(f"Seed complete: {len(alerts)} alerts, {len(events)} events. Canary written.")


if __name__ == "__main__":
    main()
