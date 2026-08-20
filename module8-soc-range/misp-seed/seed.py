from __future__ import annotations
import os, sys, time
import httpx

MISP_URL = os.environ.get("MISP_URL", "https://misp-core").rstrip("/")
MISP_KEY = os.environ.get("MISP_KEY", "")
BAD_IP = os.environ.get("BAD_IP", "185.220.101.1")
BAD_DOMAIN = os.environ.get("BAD_DOMAIN", "malicious-c2.example")
VERIFY_TLS = os.environ.get("VERIFY_TLS", "false").strip().lower() in {"1", "true", "yes", "on"}
EVENT_INFO = "Lab intrusion: external C2 infrastructure"
HEADERS = {"Authorization": MISP_KEY, "Accept": "application/json", "Content-Type": "application/json"}

def log(m): print(m, flush=True)

def wait_ready(c, tries=120):
    """Wait until the REST API can actually list events (proves DB/schema/API are healthy),
    not just answer a heartbeat. This is what restSearch needs too."""
    last = ""
    for i in range(tries):
        try:
            me = c.get("/users/view/me")
            if me.status_code == 200:
                idx = c.get("/events/index")
                if idx.status_code == 200:
                    log(f"MISP API healthy after ~{i*5}s.")
                    return True
                last = f"events/index HTTP {idx.status_code}"
            else:
                last = f"users/view/me HTTP {me.status_code}"
        except Exception as e:
            last = str(e)
        if i % 6 == 0:
            log(f"waiting for MISP API to be healthy... ({last})")
        time.sleep(5)
    log(f"MISP API never became healthy. Last status: {last}")
    return False

def existing_event_id(c):
    try:
        r = c.get("/events/index")
        if r.status_code == 200:
            for ev in r.json():
                e = ev.get("Event", ev) if isinstance(ev, dict) else {}
                if e.get("info") == EVENT_INFO:
                    return e.get("id")
    except Exception as e:
        log(f"events/index dedup check failed: {e}")
    return None

def main():
    if not MISP_KEY:
        log("MISP_KEY is empty. Set MISP_ADMIN_KEY in .env and re-run."); sys.exit(1)
    with httpx.Client(base_url=MISP_URL, verify=VERIFY_TLS, timeout=60.0, headers=HEADERS) as c:
        if not wait_ready(c):
            log("")
            log("MISP's API is not fully initialised. Run these three commands once, then re-run the seed:")
            log('  docker compose exec -u www-data misp-core /var/www/MISP/app/Console/cake Admin setSetting "MISP.live" true')
            log("  docker compose exec -u www-data misp-core /var/www/MISP/app/Console/cake Admin runUpdates")
            log("  docker compose restart misp-core")
            sys.exit(1)
        eid = existing_event_id(c)
        if eid:
            log(f"MISP already has event {eid} ('{EVENT_INFO}'); nothing to seed."); return
        event = {"Event": {
            "info": EVENT_INFO, "distribution": 0, "threat_level_id": 2, "analysis": 2,
            "Attribute": [
                {"type": "ip-dst", "category": "Network activity", "value": BAD_IP, "to_ids": True,
                 "comment": "C2 / Tor exit observed in lab intrusion"},
                {"type": "domain", "category": "Network activity", "value": BAD_DOMAIN, "to_ids": True,
                 "comment": "C2 domain resolved by victim host"},
            ]}}
        r = c.post("/events/add", json=event)
        if r.status_code not in (200, 201):
            log(f"events/add failed HTTP {r.status_code}: {r.text[:400]}"); sys.exit(1)
        created = r.json().get("Event", {})
        log(f"MISP seed complete: event {created.get('id')} created with {BAD_IP} and {BAD_DOMAIN}.")

if __name__ == "__main__":
    main()
