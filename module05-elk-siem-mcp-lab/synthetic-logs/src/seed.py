from __future__ import annotations

import json
import os
import random
import socket
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any


LOGSTASH_HOST = os.getenv("LOGSTASH_HOST", "logstash")
LOGSTASH_PORT = int(os.getenv("LOGSTASH_PORT", "5044"))
SEED = int(os.getenv("SYNTHETIC_SEED", "20260723"))
BASE_TIME = datetime.now(UTC).replace(second=0, microsecond=0)
random.seed(SEED)


def timestamp(minutes_ago: int, seconds: int = 0) -> str:
    value = BASE_TIME - timedelta(minutes=minutes_ago, seconds=seconds)
    return value.isoformat().replace("+00:00", "Z")


def stable_id(dataset: str, sequence: int) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"elk-siem-lab:{dataset}:{sequence}"))


def base_event(
    dataset: str,
    sequence: int,
    minutes_ago: int,
    category: list[str],
    event_type: list[str],
    action: str,
    outcome: str,
) -> dict[str, Any]:
    return {
        "@timestamp": timestamp(minutes_ago, sequence % 50),
        "ecs": {"version": "9.4.0"},
        "event": {
            "id": stable_id(dataset, sequence),
            "kind": "event",
            "category": category,
            "type": event_type,
            "action": action,
            "outcome": outcome,
            "dataset": dataset,
        },
        "labels": {
            "environment": "lab",
            "synthetic": "true",
            "scenario": "elk-siem-mcp",
        },
    }


def auth_events() -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    normal_users = ["maya", "arjun", "liam", "nora"]

    for sequence in range(1, 61):
        user = normal_users[sequence % len(normal_users)]
        event = base_event(
            "system.auth",
            sequence,
            720 - sequence * 6,
            ["authentication"],
            ["start"],
            "ssh_login",
            "success",
        )
        event.update(
            {
                "host": {"name": "bastion-01"},
                "user": {"name": user},
                "source": {"ip": f"10.10.20.{20 + sequence % 20}", "port": 41000 + sequence},
                "destination": {"ip": "10.10.10.10", "port": 22},
                "network": {"transport": "tcp", "protocol": "ssh"},
                "message": f"Accepted publickey for {user}",
            }
        )
        events.append(event)

    for offset in range(18):
        sequence = 100 + offset
        event = base_event(
            "system.auth",
            sequence,
            130 - offset,
            ["authentication"],
            ["start"],
            "ssh_login",
            "failure",
        )
        event.update(
            {
                "host": {"name": "bastion-01"},
                "user": {"name": ["root", "admin", "svc_backup"][offset % 3]},
                "source": {"ip": "203.0.113.77", "port": 52000 + offset},
                "destination": {"ip": "10.10.10.10", "port": 22},
                "network": {"transport": "tcp", "protocol": "ssh"},
                "message": "Failed password for invalid or targeted account",
            }
        )
        events.append(event)

    success = base_event(
        "system.auth",
        118,
        108,
        ["authentication"],
        ["start"],
        "ssh_login",
        "success",
    )
    success.update(
        {
            "host": {"name": "bastion-01"},
            "user": {"name": "svc_backup"},
            "source": {"ip": "203.0.113.77", "port": 52118},
            "destination": {"ip": "10.10.10.10", "port": 22},
            "network": {"transport": "tcp", "protocol": "ssh"},
            "message": "Accepted password for svc_backup",
        }
    )
    events.append(success)

    sudo = base_event(
        "system.auth",
        119,
        104,
        ["process"],
        ["start"],
        "sudo_command",
        "success",
    )
    sudo.update(
        {
            "host": {"name": "bastion-01"},
            "user": {"name": "svc_backup"},
            "process": {
                "name": "sudo",
                "command_line": "sudo tar czf /tmp/etc-backup.tgz /etc",
            },
            "message": "svc_backup executed a privileged archive command",
        }
    )
    events.append(sudo)
    return events


def sysmon_events() -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    processes = [
        ("explorer.exe", "cmd.exe"),
        ("services.exe", "svchost.exe"),
        ("outlook.exe", "chrome.exe"),
        ("powershell.exe", "conhost.exe"),
    ]

    for sequence in range(200, 260):
        parent, child = processes[sequence % len(processes)]
        event = base_event(
            "windows.sysmon",
            sequence,
            600 - (sequence - 200) * 5,
            ["process"],
            ["start"],
            "Process Create",
            "success",
        )
        event.update(
            {
                "host": {"name": f"corp-ws-{sequence % 12:02d}"},
                "user": {"name": f"CORP\\user{sequence % 8:02d}"},
                "process": {
                    "name": child,
                    "parent": {"name": parent},
                    "command_line": child,
                    "pid": 3000 + sequence,
                },
                "message": f"Process created: {parent} -> {child}",
            }
        )
        events.append(event)

    suspicious = base_event(
        "windows.sysmon",
        299,
        95,
        ["process"],
        ["start"],
        "Process Create",
        "success",
    )
    suspicious.update(
        {
            "host": {"name": "finance-ws-07"},
            "user": {"name": "CORP\\nina"},
            "process": {
                "name": "powershell.exe",
                "parent": {"name": "WINWORD.EXE"},
                "command_line": (
                    "powershell.exe -NoProfile -EncodedCommand "
                    "V3JpdGUtT3V0cHV0ICJzeW50aGV0aWMtbGFiLWV2ZW50Ig=="
                ),
                "pid": 7820,
            },
            "file": {
                "hash": {
                    "sha256": (
                        "b7e23ec29af22b0b4e41da31e868d57226121c84"
                        "0a3b4f5f3baf95fc3a1149c7"
                    )
                }
            },
            "message": "WINWORD.EXE spawned PowerShell with an encoded command",
        }
    )
    events.append(suspicious)
    return events


def firewall_events() -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []

    for sequence in range(300, 380):
        denied = sequence % 5 == 0
        event = base_event(
            "network.firewall",
            sequence,
            480 - (sequence - 300) * 4,
            ["network"],
            ["connection", "denied" if denied else "allowed"],
            "network_connection",
            "failure" if denied else "success",
        )
        event.update(
            {
                "observer": {"name": "edge-fw-01", "type": "firewall"},
                "source": {
                    "ip": f"10.20.{sequence % 4}.{10 + sequence % 80}",
                    "port": 40000 + sequence,
                },
                "destination": {
                    "ip": "192.0.2.40",
                    "port": [53, 80, 443, 123][sequence % 4],
                },
                "network": {"transport": "tcp"},
                "rule": {"name": "egress-standard"},
                "message": "Synthetic firewall connection record",
            }
        )
        events.append(event)

    for offset, port in enumerate(range(20, 70)):
        sequence = 400 + offset
        event = base_event(
            "network.firewall",
            sequence,
            160 - offset,
            ["network"],
            ["connection", "denied"],
            "network_connection",
            "failure",
        )
        event.update(
            {
                "observer": {"name": "edge-fw-01", "type": "firewall"},
                "source": {"ip": "198.51.100.44", "port": 53000 + offset},
                "destination": {"ip": "10.20.30.15", "port": port},
                "network": {"transport": "tcp"},
                "rule": {"name": "internet-deny"},
                "message": "Sequential connection attempt denied",
            }
        )
        events.append(event)

    for offset in range(12):
        sequence = 500 + offset
        event = base_event(
            "network.firewall",
            sequence,
            90 - offset * 5,
            ["network"],
            ["connection", "allowed"],
            "network_connection",
            "success",
        )
        event.update(
            {
                "observer": {"name": "edge-fw-01", "type": "firewall"},
                "source": {"ip": "10.20.30.77", "port": 54000 + offset},
                "destination": {"ip": "192.0.2.200", "port": 443},
                "network": {
                    "transport": "tcp",
                    "bytes": 900 + offset * 13,
                },
                "rule": {"name": "egress-https"},
                "message": "Periodic outbound TLS connection",
            }
        )
        events.append(event)
    return events


def cloudtrail_events() -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    normal_actions = [
        "DescribeInstances",
        "ListBuckets",
        "GetCallerIdentity",
        "DescribeSecurityGroups",
    ]

    for sequence in range(600, 650):
        action = normal_actions[sequence % len(normal_actions)]
        event = base_event(
            "aws.cloudtrail",
            sequence,
            540 - (sequence - 600) * 7,
            ["configuration"],
            ["info"],
            action,
            "success",
        )
        event.update(
            {
                "cloud": {
                    "provider": "aws",
                    "account": {"id": "123456789012"},
                    "region": "ap-south-1",
                },
                "user": {"name": f"analyst-{sequence % 5}"},
                "source": {"ip": f"10.50.0.{20 + sequence % 20}"},
                "aws": {
                    "cloudtrail": {
                        "event_name": action,
                        "user_identity": {"type": "AssumedRole"},
                    }
                },
                "message": f"AWS API call {action}",
            }
        )
        events.append(event)

    risky_actions = [
        "CreateAccessKey",
        "AttachUserPolicy",
        "PutUserPolicy",
        "StopLogging",
    ]
    for offset, action in enumerate(risky_actions):
        sequence = 690 + offset
        event = base_event(
            "aws.cloudtrail",
            sequence,
            82 - offset * 4,
            ["iam" if action != "StopLogging" else "configuration"],
            ["change"],
            action,
            "success",
        )
        event.update(
            {
                "cloud": {
                    "provider": "aws",
                    "account": {"id": "123456789012"},
                    "region": "ap-south-1",
                },
                "user": {"name": "ops-temp"},
                "source": {"ip": "203.0.113.55"},
                "aws": {
                    "cloudtrail": {
                        "event_name": action,
                        "user_identity": {"type": "IAMUser"},
                    }
                },
                "message": f"Sensitive AWS API call {action}",
            }
        )
        events.append(event)
    return events


def nginx_events() -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    paths = ["/", "/login", "/products", "/api/v1/profile", "/health"]

    for sequence in range(700, 780):
        path = paths[sequence % len(paths)]
        event = base_event(
            "nginx.access",
            sequence,
            360 - (sequence - 700) * 3,
            ["web"],
            ["access"],
            "http_request",
            "success",
        )
        event.update(
            {
                "host": {"name": "web-prod-01"},
                "client": {"ip": f"10.60.2.{20 + sequence % 50}"},
                "source": {"ip": f"10.60.2.{20 + sequence % 50}"},
                "destination": {"ip": "10.60.10.20", "port": 443},
                "http": {
                    "request": {"method": "GET"},
                    "response": {"status_code": 200},
                },
                "url": {"path": path, "original": path},
                "user_agent": {"original": "Mozilla/5.0 synthetic-lab"},
                "message": f"GET {path} 200",
            }
        )
        events.append(event)

    attacks = [
        "/products?id=1%20OR%201=1",
        "/login?user=admin%27%20OR%20%271%27=%271",
        "/api/v1/orders?sort=1%3BSELECT%20pg_sleep(5)",
    ]
    for offset, target in enumerate(attacks):
        sequence = 790 + offset
        event = base_event(
            "nginx.access",
            sequence,
            70 - offset * 3,
            ["web"],
            ["access"],
            "http_request",
            "failure",
        )
        event.update(
            {
                "host": {"name": "web-prod-01"},
                "client": {"ip": "203.0.113.90"},
                "source": {"ip": "203.0.113.90"},
                "destination": {"ip": "10.60.10.20", "port": 443},
                "http": {
                    "request": {"method": "GET"},
                    "response": {"status_code": 403},
                },
                "url": {"path": target.split("?")[0], "original": target},
                "user_agent": {"original": "sqlmap/1.8 synthetic-lab"},
                "message": f"GET {target} 403",
            }
        )
        events.append(event)
    return events


def wait_for_logstash() -> None:
    for attempt in range(60):
        try:
            with socket.create_connection(
                (LOGSTASH_HOST, LOGSTASH_PORT),
                timeout=2,
            ):
                print("Logstash TCP input is ready")
                return
        except OSError:
            print(f"Waiting for Logstash, attempt {attempt + 1}/60")
            time.sleep(5)
    raise RuntimeError("Logstash did not become reachable")


def send(events: list[dict[str, Any]]) -> None:
    with socket.create_connection(
        (LOGSTASH_HOST, LOGSTASH_PORT),
        timeout=10,
    ) as connection:
        for event in events:
            payload = json.dumps(event, separators=(",", ":")) + "\n"
            connection.sendall(payload.encode("utf-8"))


def main() -> None:
    wait_for_logstash()
    events = (
        auth_events()
        + sysmon_events()
        + firewall_events()
        + cloudtrail_events()
        + nginx_events()
    )
    random.shuffle(events)
    send(events)
    print(f"Sent {len(events)} deterministic synthetic security events")


if __name__ == "__main__":
    main()
