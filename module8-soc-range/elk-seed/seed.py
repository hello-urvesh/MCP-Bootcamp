from __future__ import annotations
import os, random, time, uuid
from datetime import datetime, timedelta, timezone
from elasticsearch import Elasticsearch, helpers

ES_URL = os.environ.get("ES_URL", "http://elasticsearch:9200")
BAD_IP = os.environ.get("BAD_IP", "185.220.101.1")          # a real, frequently-flagged Tor exit; swap freely
BAD_DOMAIN = os.environ.get("BAD_DOMAIN", "malicious-c2.example")
DATA = os.environ.get("NIGHTJAR_DATA", "/data")

INDICES = ["siem-firewall", "siem-auth", "siem-dns", "siem-edr", "siem-proxy"]
HOSTS = ["WIN-FIN-014", "WIN-HR-021", "SRV-APP-07", "WKS-ENG-133", "SRV-DB-02", "WKS-SALES-88"]
USERS = ["a.rivera", "s.okoye", "j.park", "m.dubois", "l.chen", "admin", "t.novak"]
BENIGN_IPS = ["8.8.8.8", "1.1.1.1", "13.107.42.14", "140.82.112.3", "151.101.1.69",
              "203.0.113.7", "198.51.100.23", "192.0.2.55", "204.79.197.200"]

def now_minus(mins): return (datetime.now(timezone.utc) - timedelta(minutes=mins)).isoformat()
def kw(): return {"type": "keyword"}

def wait(es, tries=90):
    for _ in range(tries):
        try:
            if es.ping(): return
        except Exception: pass
        time.sleep(2)
    raise SystemExit("Elasticsearch not reachable")

def recreate(es, index, props):
    if es.indices.exists(index=index): es.indices.delete(index=index)
    es.indices.create(index=index, mappings={"properties": props},
                      settings={"number_of_shards": 1, "number_of_replicas": 0})

def doc(index, src):
    ips = [v for k, v in src.items() if k.endswith("_ip") and v]
    src["all_ips"] = sorted(set(ips))
    return {"_index": index, "_source": src}

def main():
    es = Elasticsearch(ES_URL, request_timeout=120)
    wait(es)
    try:
        es.options(request_timeout=60).cluster.put_settings(
            persistent={"cluster.routing.allocation.disk.threshold_enabled": False})
    except Exception as e:
        print("watermark warn:", e)

    common_ip = {"src_ip": kw(), "dst_ip": kw(), "remote_ip": kw(), "resolved_ip": kw(), "all_ips": kw()}
    recreate(es, "siem-firewall", {"ts": {"type": "date"}, "action": kw(), "bytes": {"type": "long"},
                                    "host": kw(), "message": {"type": "text"}, **common_ip})
    recreate(es, "siem-auth", {"ts": {"type": "date"}, "action": kw(), "user": kw(), "host": kw(),
                                "message": {"type": "text"}, **common_ip})
    recreate(es, "siem-dns", {"ts": {"type": "date"}, "query": kw(), "host": kw(), "user": kw(),
                               "message": {"type": "text"}, **common_ip})
    recreate(es, "siem-edr", {"ts": {"type": "date"}, "process": kw(), "action": kw(), "user": kw(),
                               "host": kw(), "message": {"type": "text"}, **common_ip})
    recreate(es, "siem-proxy", {"ts": {"type": "date"}, "method": kw(), "url": {"type": "text"},
                                 "status": {"type": "long"}, "user": kw(), "host": kw(),
                                 "message": {"type": "text"}, **common_ip})

    docs = []
    # benign noise
    for _ in range(160):
        docs.append(doc("siem-firewall", {"ts": now_minus(random.randint(1, 4000)),
            "src_ip": random.choice(BENIGN_IPS), "dst_ip": random.choice(BENIGN_IPS),
            "action": random.choice(["allow", "allow", "deny", "drop"]), "bytes": random.randint(200, 90000),
            "host": random.choice(HOSTS), "message": "perimeter firewall flow"}))
    for _ in range(120):
        docs.append(doc("siem-auth", {"ts": now_minus(random.randint(1, 4000)),
            "src_ip": random.choice(BENIGN_IPS), "user": random.choice(USERS), "host": random.choice(HOSTS),
            "action": random.choice(["logon-success", "logon-success", "logon-failure"]),
            "message": "windows security audit"}))
    for _ in range(90):
        docs.append(doc("siem-dns", {"ts": now_minus(random.randint(1, 4000)),
            "src_ip": random.choice(BENIGN_IPS), "resolved_ip": random.choice(BENIGN_IPS),
            "query": random.choice(["update.microsoft.com", "github.com", "slack.com", "cdn.jsdelivr.net"]),
            "host": random.choice(HOSTS), "user": random.choice(USERS), "message": "dns resolution"}))
    for _ in range(90):
        docs.append(doc("siem-edr", {"ts": now_minus(random.randint(1, 4000)),
            "remote_ip": random.choice(BENIGN_IPS), "process": random.choice(["chrome.exe", "svchost.exe", "python.exe"]),
            "action": random.choice(["process-start", "network-connect", "file-write"]),
            "user": random.choice(USERS), "host": random.choice(HOSTS), "message": "endpoint telemetry"}))
    for _ in range(110):
        docs.append(doc("siem-proxy", {"ts": now_minus(random.randint(1, 4000)),
            "src_ip": random.choice(BENIGN_IPS), "dst_ip": random.choice(BENIGN_IPS),
            "method": random.choice(["GET", "POST"]), "status": random.choice([200, 200, 304, 403]),
            "url": "https://cdn.example.net/asset", "user": random.choice(USERS),
            "host": random.choice(HOSTS), "message": "web proxy access"}))

    # the malicious pivot: BAD_IP planted across several sources, on two internal hosts
    victim1, victim2 = "WKS-ENG-133", "SRV-DB-02"
    bad = []
    bad.append(doc("siem-firewall", {"ts": now_minus(38), "src_ip": victim1, "dst_ip": BAD_IP,
        "action": "allow", "bytes": 480233, "host": victim1, "message": "outbound session to external host"}))
    bad.append(doc("siem-firewall", {"ts": now_minus(31), "src_ip": BAD_IP, "dst_ip": victim2,
        "action": "deny", "bytes": 0, "host": victim2, "message": "inbound connection blocked"}))
    bad.append(doc("siem-dns", {"ts": now_minus(40), "src_ip": victim1, "resolved_ip": BAD_IP,
        "query": BAD_DOMAIN, "host": victim1, "user": "l.chen", "message": "dns resolution"}))
    bad.append(doc("siem-edr", {"ts": now_minus(37), "remote_ip": BAD_IP, "process": "powershell.exe",
        "action": "network-connect", "user": "l.chen", "host": victim1, "message": "process established remote connection"}))
    bad.append(doc("siem-proxy", {"ts": now_minus(36), "src_ip": victim1, "dst_ip": BAD_IP, "method": "POST",
        "status": 200, "url": f"http://{BAD_DOMAIN}/gate.php", "user": "l.chen", "host": victim1,
        "message": "web proxy access"}))
    bad.append(doc("siem-auth", {"ts": now_minus(29), "src_ip": BAD_IP, "user": "admin", "host": victim2,
        "action": "logon-failure", "message": "failed interactive logon"}))
    docs.extend(bad)

    helpers.bulk(es, docs, refresh=True)
    try:
        os.makedirs(DATA, exist_ok=True)
        with open(os.path.join(DATA, "bad_ip.txt"), "w") as f: f.write(BAD_IP)
    except Exception: pass
    print(f"Seed complete: {len(docs)} events across {len(INDICES)} indices. "
          f"Malicious pivot {BAD_IP} planted in {len(bad)} events on {victim1}/{victim2}.")

if __name__ == "__main__":
    main()
