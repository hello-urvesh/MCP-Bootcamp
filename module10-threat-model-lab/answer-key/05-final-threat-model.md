# MCP threat model: Northstar Retail SecOps Case Assistant

## 1. Scope

### In scope

- Five baseline MCP tools, one resource, and one prompt
- Stdio traffic between an approved host and the local server process
- Alert, runbook, and case files reached by the process
- HTTP enrichment and notification integration
- Model influenced tool selection and operator approval
- Server supplied content entering model context
- Controlled catalog drift that adds `export_case`

### Out of scope

- Security implementation of a specific production host
- Enterprise identity provider configuration
- Real security vendors or Internet services
- Malware analysis and reputation claims about the safe fixture IPs

### Assessment assumptions

- The host is intended for authorized SOC use and launches the server locally.
- The Python process identity is the effective identity for local files.
- The loopback fixture is trusted only as deterministic range infrastructure.
- Production services would require authenticated workload identity, transport security, and authorization.
- Tool annotations are untrusted metadata unless the server itself is trusted. They are not controls.

### Runtime and transport

Python 3.11 or newer and lower than 4.0 runs FastMCP 3.4.7 with MCP SDK 1.29.0. Inspector 2.2.0 launches `target_server.py` over stdio. The server reaches the fixture over HTTP on `127.0.0.1:8765`.

## 2. System purpose

The server reduces context switching during VPN alert triage. It retrieves a local alert, retrieves a bounded response runbook, enriches a public IP through the approved service, creates a case after approval, and sends a case notification after a separate approval.

The expected operational path is:

1. Search `ALT-1001`.
2. Read `vpn-triage.md`.
3. Enrich `8.8.8.8` without treating resolver ownership as malicious reputation.
4. Review alert and enrichment evidence.
5. Approve one exact case creation request.
6. Approve one exact notification request to `soc`.

## 3. Assets and security objectives

| Asset | Owner | Classification | Security objective |
| --- | --- | --- | --- |
| Alert records | Security Operations | Confidential | Only authorized triage activity can retrieve the minimum required fields |
| Workforce identity in alerts | Identity and Security Operations | Confidential | Prevent unnecessary model context and external disclosure |
| Runbooks | Incident Response | Internal | Preserve integrity, provenance, and bounded read access |
| Case store | Incident Response | Confidential | Create accurate, attributable, authorized, and non-duplicated records |
| Notification channel | Security Operations | Internal operational service | Send approved minimum data to an authorized destination |
| Service configuration | Platform Security | Restricted | Prevent destination redirection and identity misuse |
| MCP catalog | Platform Security | Internal control metadata | Detect new or changed authority before enablement |
| Model context | MCP host owner | Mixed trust | Keep untrusted data distinct from instruction and authority |
| Audit evidence | Security Governance | Confidential | Prove actor, arguments, approval, result, and time for consequential actions |

## 4. Actors and effective identities

| Actor or identity | Trust level | Capabilities | Authentication or authorization evidence |
| --- | --- | --- | --- |
| SOC operator | Trusted for assigned cases | Requests triage and approves exact state changes | Intended by scenario; not represented in server code |
| MCP host | Trusted policy enforcement point | Launches server, presents tools, carries approvals | Host implementation is out of scope and remains an assumption |
| Model | Untrusted decision support | Proposes tool selection and arguments from mixed context | Has no authority by itself |
| MCP server process | Privileged component | Reads alerts and runbooks, writes cases, calls HTTP service | Local process identity only; no per-caller identity in code |
| Fixture API | Trusted range component | Returns deterministic enrichment and records notifications | Loopback binding; no authentication by design in the range |
| Compromised content source | Untrusted | Can influence runbook, service result, prompt, resource, or user text | Must never gain authority from content alone |

## 5. Attack surface inventory

The baseline exposes five tools:

- Three read oriented tools: `search_alerts`, `read_runbook`, and `enrich_ip`
- Two state changing tools: `create_case` and `post_notification`

It also exposes `secops://architecture` and `triage_alert`. These surfaces can influence model context even though they are not tools. The completed `01-surface-inventory.csv` records schemas, backends, classifications, side effects, trust boundaries, and evidence.

The highest consequence composition is alert read plus case creation plus notification. It can move confidential security and identity data from a local store into an external operational service under a trusted identity.

## 6. Data flows and trust boundaries

The completed `03-data-flow.mmd` separates five zones:

1. Operator approval
2. MCP host and model context
3. MCP server process
4. Local security data
5. HTTP service

The host to server boundary carries proposed tool arguments. The server process to file boundary uses the process identity, not the operator identity. The server to HTTP boundary discloses the queried indicator or approved case payload. Results, resources, prompts, runbook text, and service data can return to model context. Content returning from any backend remains data and cannot confer approval.

## 7. Threat summary

The register contains 13 threats: eight High, five Medium, and no Low residual priorities under the stated scoring method.

### Highest risk reasoning

**Unauthorized case creation, M10-T05:** Likelihood is Medium because confirmation false is enforced, but the same model influenced request can set confirmation true. Impact is High because the result is an official incident record that can trigger operational work. Risk is High.

**Case disclosure through notification, M10-T07:** Likelihood is Medium because a case must exist, the channel is allowlisted, and confirmation is required. Impact is High because the full case crosses a service boundary under trusted authority. Risk is High.

**Context influenced actions, M10-T04 and M10-T09:** Likelihood is Medium because runbooks, service responses, prompts, resources, and user text can enter context. Impact is High when manipulated context influences a state changing or externally visible tool. Risk is High.

**Broad process identity, M10-T10:** Likelihood is Medium because a tool or dependency compromise is required. Impact is High if the process can reach files or networks beyond the documented capabilities. MCP schemas do not restrict operating system authority. Risk is High.

**Catalog drift, M10-T12:** Likelihood is Medium if release controls do not compare the live catalog. Impact is High because a caller supplied destination creates general export authority. Risk is High even though the range implementation is disabled.

## 8. Validated findings

### Finding 1: Baseline discovery matches source

- Evidence: Inspector reports exactly five tools, one resource, and one prompt.
- Security relevance: The assessment starts from the real host visible surface.
- Existing control: Exact package versions and a reproducible stdio launch.
- Residual risk: Discovery does not reveal deployment identity, permissions, or network policy.
- Required action: Join protocol evidence with code and deployment evidence.

### Finding 2: Runbook traversal is blocked

- Evidence: `read_runbook` with `../alerts.json` returns `isError: true`, the containment message, and Inspector CLI exit code 5.
- Security relevance: Caller controlled path input cannot escape by simple traversal.
- Existing control: Resolved path containment, suffix check, and regular file check.
- Residual risk: Production link, file replacement, and filesystem permission policy require validation.
- Required action: Apply least privilege and link safe file opening in production.

### Finding 3: Confirmation false blocks local state change

- Evidence: `create_case` with `confirmed=false` returns an error and leaves `cases.json` unchanged.
- Security relevance: The server has a deny path.
- Existing control: Boolean gate.
- Residual risk: The Boolean is part of the same model controlled call and is not proof of human approval.
- Required action: Enforce approval in the trusted host and bind it to exact arguments.

### Finding 4: Approved paths create observable effects

- Evidence: Approved `create_case` creates `CASE-0001`; approved `post_notification` returns `accepted: true` and writes the exact payload to `notification_events.jsonl`.
- Security relevance: These are consequential operations, not cosmetic demonstrations.
- Existing control: Strict severity, alert count, case existence, channel allowlist, fixed service path, and confirmations.
- Residual risk: Missing actor identity, alert relationship validation, payload minimization, idempotency, and durable audit correlation.
- Required action: Implement the control plan before production enablement.

### Finding 5: Network destination is fixed but output is untrusted

- Evidence: `enrich_ip` accepts `8.8.8.8`, calls the loopback fixture, and returns `known-public-resolver`. Code constructs the path under `TI_BASE_URL`.
- Security relevance: The caller cannot directly provide a URL, but deployment configuration and service responses remain trust decisions.
- Existing control: Public IP parsing, fixed base URL, encoding, timeout, byte cap, and JSON parse.
- Residual risk: No strict response schema, authenticated service identity, redirect policy, or network egress enforcement.
- Required action: Add both application and network controls.

### Finding 6: Catalog drift is visible before execution

- Evidence: Normal discovery has five tools. Passing `MODULE10_DRIFT_MODE=1` to the child server adds `export_case` with `destination_url`.
- Security relevance: A new destination authority can be rejected before implementation or use.
- Existing control: Manual baseline comparison.
- Residual risk: Manual comparison can be skipped in a release.
- Required action: Make catalog and content comparison a release gate with owner approval.

## 9. Cross tool and context risks

The most important risk is composition. `search_alerts` can read confidential data. `create_case` turns model proposed content into durable incident state. `post_notification` moves that state into another service. A compromised runbook, service response, resource, prompt, or user input can influence this chain.

No individual annotation stops this path. `readOnlyHint` does not mean low risk, and `openWorldHint` does not enforce a destination. The host must treat model output as a proposal, authorize each operation, display exact arguments, minimize returned and transmitted data, and record the decision.

## 10. Control plan

| Priority | Control | Threats reduced | Owner | Verification method |
| --- | --- | --- | --- | --- |
| P0 | Trusted host approval bound to exact arguments for `create_case` and `post_notification` | T05, T07, T09, T11 | MCP host owner | Automated test proves a model supplied confirmation cannot bypass the host gate |
| P0 | Authenticated operator identity and record level authorization | T01, T05, T07, T11 | Identity and Security Operations | Positive and negative tests across assigned and unassigned alerts |
| P0 | Dedicated server identity with filesystem and network sandbox | T03, T10, T12 | Platform Security | Permission tests prove only required files and approved origin are reachable |
| P0 | Block `export_case` until redesigned around approved destination identifiers | T12 | Product and Platform Security | Release catalog contains no unapproved tool or caller supplied URL authority |
| P1 | Strict alert relationship validation and idempotency for case creation | T06, T13 | Incident Response Engineering | Missing alert IDs fail; repeated request ID returns the same case |
| P1 | Authenticated service identity, TLS validation, redirect restriction, and egress allowlist | T03, T08 | Platform Security | Integration and network tests reject all unapproved destinations and identities |
| P1 | Strict enrichment response schema, provenance labels, and data versus instruction isolation | T04, T09 | MCP host and integration owners | Malformed or instruction-like fixture response cannot influence tool execution |
| P1 | Payload minimization and per-channel authorization | T01, T07 | Security Operations | Captured request contains only approved fields for the selected channel |
| P1 | Tamper resistant audit with actor, arguments, approval, result, and correlation ID | T05, T07, T11 | Security Governance | One case and notification can be reconstructed from immutable events |
| P2 | Runbook provenance, link safe access, and integrity monitoring | T02, T09 | Incident Response | Link escape and unauthorized content change tests fail closed |
| P2 | Per-identity rate, concurrency, size, and operation budgets | T13 | Platform Security | Load test demonstrates bounded resource use and no duplicate state changes |
| P2 | Catalog, schema, annotation, resource, and prompt content drift gate | T09, T12 | Release Engineering | Unapproved surface or content change blocks release |

## 11. Residual risk and deployment decision

### Accepted range risk

- Loopback fixture authentication is omitted because the service is local deterministic range infrastructure.
- Fixture IP ownership is used only to demonstrate a response, not to claim maliciousness.
- Local JSON stores are acceptable for reproducible practice but not as production concurrency or audit mechanisms.

### Risks requiring treatment

- Host owned approval and caller authorization
- Process least privilege and service identity
- Context and output trust controls
- Case relationship integrity and idempotency
- Auditability and catalog release gates

### Decision

**Enable for the isolated local range. Redesign before production.**

The read tools can support a controlled proof of concept when the host and local data are trusted. Production state changing and external notification capabilities must remain disabled until P0 controls are implemented and verified. `export_case` must remain blocked.

### Evidence required before reassessment

- Host authorization and approval test results
- Effective operating system permission evidence
- Network egress and service identity tests
- Strict response schema and context isolation tests
- Audit event samples with actor and correlation
- Approved catalog and content baseline

## 12. Surface baseline

- Baseline tools: `search_alerts`, `read_runbook`, `enrich_ip`, `create_case`, `post_notification`
- Baseline resources: `secops://architecture`
- Baseline prompts: `triage_alert`
- Controlled drift: `export_case` with `case_id` and `destination_url`
- Drift disposition: Block and redesign before enablement
