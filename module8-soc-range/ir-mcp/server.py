from __future__ import annotations
import ipaddress, os, uuid
from datetime import datetime, timezone
from typing import Any
import httpx
from fastmcp import FastMCP

# Cases live in Kibana's Cases app by default (CASE_BACKEND=kibana). An Elasticsearch-index
# backend (CASE_BACKEND=es) is kept as a fallback and is the one covered by local tests.
CASE_BACKEND = os.environ.get("CASE_BACKEND", "kibana").strip().lower()
KIBANA_URL = os.environ.get("KIBANA_URL", "http://kibana:5601").rstrip("/")
KIBANA_API_KEY = os.environ.get("KIBANA_API_KEY", "")
CASE_OWNER = os.environ.get("CASE_OWNER", "securitySolution")
ES_URL = os.environ.get("ES_URL", "http://elasticsearch:9200").rstrip("/")
CASES_INDEX = os.environ.get("CASES_INDEX", "cases-lab")
CORTEX_URL = os.environ.get("CORTEX_URL", "http://cortex:9001").rstrip("/")
CORTEX_API_KEY = os.environ.get("CORTEX_API_KEY", "")
VERIFY_TLS = os.environ.get("VERIFY_TLS", "false").strip().lower() in {"1", "true", "yes", "on"}
DEFAULT_ANALYZER = os.environ.get("VT_ANALYZER", "VirusTotal_GetReport")

ALLOWED_OBS = {"ip", "domain", "fqdn", "url", "hash", "mail", "other"}
SEV_MAP = {1: "low", 2: "medium", 3: "high", 4: "critical"}
mcp = FastMCP("IR and SOAR MCP")

def _now() -> str: return datetime.now(timezone.utc).isoformat()
def _bool_env(n: str) -> bool: return os.environ.get(n, "false").strip().lower() in {"1","true","yes","on"}

def _gate(confirm: bool, gate_name: str, action: str) -> None:
    if not _bool_env(gate_name):
        raise PermissionError(f"{action} is disabled. Set {gate_name}=true to allow it.")
    if confirm is not True:
        raise PermissionError(f"{action} requires confirm=true. Re-run with confirm=true to proceed.")

def _validate_observable(data_type: str, data: str) -> tuple[str, str]:
    t, d = data_type.strip().lower(), data.strip()
    if t not in ALLOWED_OBS: raise ValueError(f"data_type must be one of {sorted(ALLOWED_OBS)}")
    if not d or len(d) > 2048: raise ValueError("data must contain 1 through 2048 characters")
    if t == "ip": ipaddress.ip_address(d)
    return t, d

def _validate_sev_tlp(severity: int, tlp: int) -> None:
    if severity not in {1,2,3,4}: raise ValueError("severity must be 1 (low) through 4 (critical)")
    if tlp not in {0,1,2,3}: raise ValueError("tlp must be 0 (white) through 3 (red)")

def _cortex() -> httpx.Client:
    key = CORTEX_API_KEY.strip()
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    return httpx.Client(base_url=CORTEX_URL, verify=VERIFY_TLS, timeout=60.0, headers=headers)

def _require_cortex_key() -> None:
    if not CORTEX_API_KEY.strip():
        raise ValueError("CORTEX_API_KEY is not set. Paste the Cortex user API key into .env, "
                         "run 'docker compose up -d ir-mcp', then retry.")

def _kbn() -> httpx.Client:
    h = {"Content-Type": "application/json", "kbn-xsrf": "true"}
    if KIBANA_API_KEY: h["Authorization"] = f"ApiKey {KIBANA_API_KEY}"
    return httpx.Client(base_url=KIBANA_URL, verify=VERIFY_TLS, timeout=30.0, headers=h)

def _es() -> httpx.Client:
    return httpx.Client(base_url=ES_URL, verify=VERIFY_TLS, timeout=30.0, headers={"Content-Type": "application/json"})

# ---------- case backend: kibana ----------
def _kbn_create(title, description, severity, tlp) -> dict[str, Any]:
    attributed = "Opened by Claude via the IR and SOAR MCP.\n\n" + description
    body = {"title": title, "description": attributed, "tags": ["module8-lab", "opened-by:claude", f"tlp:{tlp}"],
            "severity": SEV_MAP[severity], "assignees": [], "owner": CASE_OWNER,
            "connector": {"id": "none", "name": "none", "type": ".none", "fields": None},
            "settings": {"syncAlerts": False}}
    with _kbn() as c:
        r = c.post("/api/cases", json=body); r.raise_for_status(); case = r.json()
    return {"case_id": case["id"], "title": case.get("title", title), "status": case.get("status", "open"), "result": "created"}

def _kbn_add_obs(case_id, t, d, ioc) -> dict[str, Any]:
    comment = f"Observable [{t}]: {d}" + (" (flagged as IOC)" if ioc else "")
    with _kbn() as c:
        r = c.post(f"/api/cases/{case_id}/comments", json={"type": "user", "comment": comment, "owner": CASE_OWNER})
        r.raise_for_status()
    return {"case_id": case_id, "observable": {"dataType": t, "data": d, "ioc": bool(ioc)}, "result": "added"}

def _kbn_get(case_id) -> dict[str, Any]:
    with _kbn() as c:
        r = c.get(f"/api/cases/{case_id}"); r.raise_for_status(); return r.json()

def _kbn_comment(case_id, text) -> None:
    with _kbn() as c:
        c.post(f"/api/cases/{case_id}/comments", json={"type": "user", "comment": text, "owner": CASE_OWNER}).raise_for_status()

# ---------- case backend: elasticsearch (tested fallback) ----------
def _es_get(c, case_id):
    r = c.get(f"/{CASES_INDEX}/_doc/{case_id}")
    if r.status_code == 404: raise ValueError(f"case {case_id} not found")
    r.raise_for_status(); return r.json()["_source"]

def _es_create(title, description, severity, tlp):
    cid = uuid.uuid4().hex[:12]
    doc = {"case_id": cid, "title": title, "description": description, "severity": severity, "tlp": tlp,
           "status": "open", "created_at": _now(), "observables": [], "enrichment": []}
    with _es() as c: c.put(f"/{CASES_INDEX}/_doc/{cid}", params={"refresh":"true"}, json=doc).raise_for_status()
    return {"case_id": cid, "title": title, "status": "open", "result": "created"}

def _es_add_obs(case_id, t, d, ioc):
    with _es() as c:
        src = _es_get(c, case_id)
        obs = {"dataType": t, "data": d, "ioc": bool(ioc), "added_at": _now()}
        src.setdefault("observables", []).append(obs)
        c.put(f"/{CASES_INDEX}/_doc/{case_id}", params={"refresh":"true"}, json=src).raise_for_status()
    return {"case_id": case_id, "observable": obs, "observable_count": len(src["observables"]), "result": "added"}

# ---------- dispatch ----------
def _do_create_case(title, description, severity, tlp):
    return _kbn_create(title, description, severity, tlp) if CASE_BACKEND == "kibana" else _es_create(title, description, severity, tlp)
def _do_add_observable(case_id, t, d, ioc):
    return _kbn_add_obs(case_id, t, d, ioc) if CASE_BACKEND == "kibana" else _es_add_obs(case_id, t, d, ioc)
def _do_run_analyzer(analyzer_id, t, d):
    with _cortex() as c:
        r = c.post(f"/api/analyzer/{analyzer_id}/run", json={"data": d, "dataType": t, "tlp": 2, "message": "Run by IR MCP"})
        r.raise_for_status(); job = r.json()
    return {"job_id": job.get("id") or job.get("_id"), "analyzer_id": analyzer_id, "status": job.get("status"), "dataType": t, "data": d}

# ---------- tools ----------
@mcp.tool
def platform_status() -> dict[str, Any]:
    """Check that the case backend (Kibana or Elasticsearch) and Cortex are reachable. Read only."""
    out: dict[str, Any] = {"case_backend": CASE_BACKEND}
    try:
        if CASE_BACKEND == "kibana":
            with _kbn() as c:
                lvl = c.get("/api/status").json().get("status", {}).get("overall", {}).get("level")
            out["kibana"] = {"reachable": True, "status": lvl}
        else:
            with _es() as c:
                out["case_store"] = {"reachable": True, "status": c.get("/_cluster/health").json().get("status")}
    except Exception as e:
        out["case_store"] = {"reachable": False, "error": str(e)}
    try:
        with _cortex() as c:
            out["cortex"] = {"reachable": True, "authenticated": c.get("/api/analyzer").status_code == 200}
    except Exception as e:
        out["cortex"] = {"reachable": False, "error": str(e)}
    return out

@mcp.tool
def list_analyzers() -> list[dict[str, Any]]:
    """List the Cortex analyzers enabled for this organization. Read only."""
    _require_cortex_key()
    with _cortex() as c:
        r = c.get("/api/analyzer"); r.raise_for_status(); data = r.json()
    return [{"id": a.get("id") or a.get("_id"), "name": a.get("name"), "version": a.get("version"),
             "dataTypes": a.get("dataTypeList")} for a in data]

@mcp.tool
def get_case(case_id: str) -> dict[str, Any]:
    """Fetch a case from the case backend. Read only."""
    if CASE_BACKEND == "kibana":
        return _kbn_get(case_id)
    with _es() as c:
        return {"case_id": case_id, **_es_get(c, case_id)}

@mcp.tool
def create_case(title: str, description: str, severity: int = 2, tlp: int = 2, confirm: bool = False) -> dict[str, Any]:
    """Create one case (Kibana Cases app, or the ES fallback index). Gated by IR_ALLOW_CASE_WRITES and confirm=true."""
    if not title.strip() or not description.strip(): raise ValueError("title and description are required")
    _validate_sev_tlp(severity, tlp)
    _gate(confirm, "IR_ALLOW_CASE_WRITES", "Case creation")
    return _do_create_case(title, description, severity, tlp)

@mcp.tool
def add_observable(case_id: str, data_type: str, data: str, ioc: bool = True, confirm: bool = False) -> dict[str, Any]:
    """Add one observable to a case. Gated by IR_ALLOW_OBSERVABLE_WRITES and confirm=true."""
    t, d = _validate_observable(data_type, data)
    _gate(confirm, "IR_ALLOW_OBSERVABLE_WRITES", "Observable creation")
    return _do_add_observable(case_id, t, d, ioc)

@mcp.tool
def run_analyzer(analyzer_id: str, data_type: str, data: str, confirm: bool = False) -> dict[str, Any]:
    """Run one Cortex analyzer (e.g. VirusTotal_GetReport). Gated by IR_ALLOW_ANALYZER_RUNS and confirm=true."""
    _require_cortex_key()
    t, d = _validate_observable(data_type, data)
    _gate(confirm, "IR_ALLOW_ANALYZER_RUNS", "Analyzer run")
    return _do_run_analyzer(analyzer_id, t, d)

@mcp.tool
def get_job(job_id: str, case_id: str = "") -> dict[str, Any]:
    """Fetch a Cortex job and its report. If case_id is given and case writes are allowed, record the
    verdict on the case (as a Kibana comment, or on the ES case doc). Reading is read-only."""
    with _cortex() as c:
        r = c.get(f"/api/job/{job_id}/report"); r.raise_for_status(); job = r.json()
    summary = (job.get("report", {}) or {}).get("summary", {}) or {}
    taxonomies = summary.get("taxonomies", [])
    result = {"job_id": job_id, "status": job.get("status"), "taxonomies": taxonomies}
    if case_id and _bool_env("IR_ALLOW_CASE_WRITES"):
        verdict = "; ".join(f"{t.get('namespace')}:{t.get('predicate')}={t.get('value')}" for t in taxonomies) or "no taxonomies"
        if CASE_BACKEND == "kibana":
            _kbn_comment(case_id, f"Cortex {DEFAULT_ANALYZER} job {job_id} ({job.get('status')}): {verdict}")
        else:
            with _es() as c:
                src = _es_get(c, case_id); src.setdefault("enrichment", []).append(
                    {"job_id": job_id, "status": job.get("status"), "taxonomies": taxonomies, "at": _now()})
                c.put(f"/{CASES_INDEX}/_doc/{case_id}", params={"refresh":"true"}, json=src).raise_for_status()
        result["recorded_on_case"] = case_id
    return result

@mcp.tool
def open_case_and_enrich(title: str, description: str, ioc: str, ioc_type: str = "ip",
                         analyzer_id: str = "", severity: int = 2, tlp: int = 2, confirm: bool = False) -> dict[str, Any]:
    """End-to-end: create a case, add the indicator as an observable, and run VirusTotal on it.
    Without confirm=true this returns a no-write PREVIEW. With confirm=true it performs all three,
    each still bounded by its own IR_ALLOW_* gate."""
    t, d = _validate_observable(ioc_type, ioc)
    _validate_sev_tlp(severity, tlp)
    analyzer = analyzer_id or DEFAULT_ANALYZER
    where = "Kibana Cases" if CASE_BACKEND == "kibana" else CASES_INDEX
    steps = [f"Create case: {title!r} (severity {severity}, tlp {tlp}) in {where}",
             f"Add observable: {t} = {d} (flagged as IOC)",
             f"Run Cortex analyzer {analyzer} on {d}", "Return the VirusTotal verdict and job id"]
    if confirm is not True:
        return {"mode": "preview", "writes_performed": False, "ioc": {"dataType": t, "data": d}, "analyzer": analyzer, "steps": steps}
    _gate(True, "IR_ALLOW_CASE_WRITES", "Case creation"); case = _do_create_case(title, description, severity, tlp)
    _gate(True, "IR_ALLOW_OBSERVABLE_WRITES", "Observable creation"); obs = _do_add_observable(case["case_id"], t, d, True)
    _gate(True, "IR_ALLOW_ANALYZER_RUNS", "Analyzer run"); job = _do_run_analyzer(analyzer, t, d)
    return {"mode": "executed", "writes_performed": True, "case": case, "observable": obs, "analyzer_job": job,
            "next": f"Poll get_job('{job['job_id']}', case_id='{case['case_id']}') for the VirusTotal report"}

if __name__ == "__main__":
    mcp.run(transport="stdio", show_banner=False)
