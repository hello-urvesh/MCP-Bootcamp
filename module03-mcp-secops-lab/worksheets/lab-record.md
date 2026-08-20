# Module 03 lab record

Fill this in as the labs run. The structure follows the module's Outcomes list
and the Phase 6 case note table.

---

## 1. Trust assessment

Complete before the first execution of each server. Run
`scripts/01-validate-packages.sh` to populate the observed columns.

| Package | Pinned version | Observed `version` | Observed `repository.url` | Observed `engines` | Matches baseline |
| --- | --- | --- | --- | --- | --- |
| `@modelcontextprotocol/inspector` | 1.0.0 | | | | |
| `@burtthecoder/mcp-virustotal` | 1.0.25 | | | | |
| `security-detections-mcp` | 3.3.0 | | | | |
| `mitre-attack-mcp` | 1.0.1 | | | | |

### Minimum source review, per server

| Item | VirusTotal | Security Detections | MITRE ATT&CK |
| --- | --- | --- | --- |
| `package.json` and entry point | | | |
| Install and lifecycle scripts | | | |
| Runtime dependencies and lock file | | | |
| Environment variables read | | | |
| Local files and databases created | | | |
| External endpoints used | | | |
| Tool registration and input schemas | | | |
| Write, upload, submit, delete, execute operations | | | |

---

## 2. Tool inventory

One row per tool discovered in `tools/list`. The exposure columns are the point
of the exercise, so record them from the schema and implementation rather than
from the tool description alone.

| Server | Tool | Read | Write | Network | Secret | Side effect | Used in lab |
| --- | --- | --- | --- | --- | --- | --- | --- |
| | | | | | | | |

Known findings to confirm from the module's section 11 table:

- `get_url_report`: documented cache miss behaviour can submit a URL for scanning
- `search_vt`: a free-form query can disclose more context than a single indicator
- `get_raw_yaml`: returns complete indexed rule content into model context
- Security Detections local knowledge features: some tools create, update, or delete local state
- MITRE first startup: downloads and indexes ATT&CK data
- MITRE layer generation: can return large JSON and consume substantial context

---

## 3. VirusTotal lookup

| Field | Value |
| --- | --- |
| Tool called | `get_file_report` |
| Argument sent | |
| Query timestamp | |
| Detection ratio | |
| File type | |
| Known names | |
| Relationship categories | |
| Data sent to VirusTotal | |
| Comparison with the public VirusTotal page | |

A clean or unknown result is inconclusive, not benign.

---

## 4. Detection corpus

| Field | Value |
| --- | --- |
| `get_stats` total count | |
| Sources present | |
| Sigma appears as a source | |
| Any unconfigured source presented as local | |

Selected rule:

| Field | Value |
| --- | --- |
| Rule ID | |
| Title | |
| Log source | |
| Selection conditions | |
| Filters and exclusions | |
| ATT&CK tags | |
| Severity | |
| False positive notes | |
| Required fields | |
| Detects encoded content, or only PowerShell execution | |
| MCP output matches the local YAML file | |

### What the result does not prove

Confirm each is still open: rule deployed, syntax valid for the target SIEM,
telemetry present, field mappings correct, filters appropriate, exact behaviour
detected, false positive rate acceptable.

---

## 5. ATT&CK context

| Field | Value |
| --- | --- |
| Technique ID and name | |
| Parent technique | |
| Tactics | |
| Platforms | |
| Data sources | |
| Mitigations | |
| Group searched | |
| Group ID returned | |
| Technique appears in group list | |
| ATT&CK version or query timestamp | |

A technique match describes behaviour. It does not prove attribution.

---

## 6. Host to data source trace

Complete one trace end to end:

```
SecOps question:
  -> MCP host:
  -> MCP client:
  -> MCP server:
  -> tool:
  -> data source:
  -> structured result:
  -> analysis:
```

---

## 7. Observed egress and local state

Replace the module's predicted values with what was actually observed.

| Server | Observed egress | Observed local state | Evidence source |
| --- | --- | --- | --- |
| VirusTotal MCP | | | |
| Security Detections MCP local | | | |
| MITRE ATT&CK MCP | | | |

---

## 8. Combined case note

| Section | Content |
| --- | --- |
| Observed facts | |
| External intelligence | |
| ATT&CK context | |
| Candidate detection | |
| Telemetry dependency | |
| Validation gaps | |
| Data disclosure | |
| Decision | |

Keep tool evidence separate from analytical interpretation.
