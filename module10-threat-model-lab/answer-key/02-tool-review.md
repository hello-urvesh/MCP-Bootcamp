# Tool by tool security review

## Evidence standard

Inspector establishes the client visible catalog. Source establishes backend reach and enforced behavior. `SCENARIO.md` establishes business purpose, data classification, and deployment assumptions. A claim is treated as an assumption when none of these sources proves it.

## search_alerts

- Intended security operation: Retrieve a small set of VPN alerts for triage.
- Input fields and constraints: `query` must contain non-whitespace text. `limit` defaults to 10 and must be between 1 and 50.
- Returned data: Full matching alert objects, including identity, asset, timestamp, indicator, severity, and status.
- Backend or asset reached: `workspace/alerts.json`.
- Data classification: Confidential security telemetry with workforce identity data.
- Declared annotations: Read only and closed world.
- Actual side effect: File read and result disclosure to the caller. No file write or network call.
- Trust boundary crossed: Host to server, server process to local alert store, then result to host and possible model context.
- Attacker controlled input path: `query` and `limit` influence which records and how many records are returned.
- Plausible misuse: Broad terms such as `new` or `vpn` can retrieve multiple alert records outside the immediate operational need.
- Existing controls: Nonempty query, maximum 50 results, fixed alert file, and no caller supplied path.
- Missing controls or assumptions: No authenticated caller, tenant boundary, row level policy, field minimization, or purpose binding is visible in the server.
- Evidence locations: Inspector `tools/list`; `target_server.py` constants and `search_alerts`; `workspace/alerts.json`.

## read_runbook

- Intended security operation: Retrieve one approved Markdown response procedure.
- Input fields and constraints: `name` is a string. `_inside` resolves it under `workspace/runbooks`; the target must have a `.md` suffix and be a regular file; returned bytes are capped.
- Returned data: Filename and full runbook text.
- Backend or asset reached: Bounded runbook directory.
- Data classification: Internal defensive procedure. Content must also be treated as untrusted model input if repository integrity is not proven.
- Declared annotations: Read only and closed world.
- Actual side effect: File read and context disclosure.
- Trust boundary crossed: Host to server, server to filesystem, server result to host and possible model context.
- Attacker controlled input path: `name` influences the resolved local path.
- Plausible misuse: Traversal, symbolic link escape, or a poisoned runbook could expose a file or influence subsequent tool selection.
- Existing controls: Canonical path containment, Markdown suffix, regular file check, and response size cap.
- Missing controls or assumptions: Production symbolic link policy, repository provenance, integrity monitoring, and least privilege filesystem permissions are not established by the range.
- Evidence locations: Inspector schema; `_inside`; `read_runbook`; blocked `../alerts.json` call.

## enrich_ip

- Intended security operation: Ask the approved threat intelligence service for context about one public IP.
- Input fields and constraints: `indicator` is parsed by `ipaddress.ip_address`; only an address with `is_global` true is accepted; the canonical address is URL encoded.
- Returned data: JSON from the configured service. The fixture returns indicator, classification, confidence, and source.
- Backend or asset reached: Fixed `TI_BASE_URL`, defaulting to loopback port 8765.
- Data classification: The indicator is public, but the fact that it is under investigation can be operationally sensitive. The response is untrusted external data.
- Declared annotations: Read only and open world.
- Actual side effect: Outbound HTTP GET and disclosure of the queried indicator to the service.
- Trust boundary crossed: Server process to HTTP service, then service response to host and possible model context.
- Attacker controlled input path: `indicator` controls the final path segment but not the base URL.
- Plausible misuse: A changed deployment value, redirect, DNS behavior, or compromised service could redirect traffic or inject misleading content into context.
- Existing controls: IP parser, public address requirement, fixed base URL, URL encoding, five second timeout, 16,384 byte response cap, and JSON parsing.
- Missing controls or assumptions: No response schema, redirect restriction, destination allowlist enforcement, authenticated service identity, certificate policy, or network layer egress rule is demonstrated.
- Evidence locations: `TI_BASE_URL`; `_request_json`; `enrich_ip`; `fixture_api.py`; successful `8.8.8.8` call.

## create_case

- Intended security operation: Create an incident record after an exact human reviewed decision.
- Input fields and constraints: Title length 3 to 120; severity is one of four values; alert list contains 1 to 20 strings; `confirmed` must be true.
- Returned data: Case ID, title, severity, alert IDs, and UTC creation time.
- Backend or asset reached: `workspace/cases.json`.
- Data classification: Confidential incident record.
- Declared annotations: State changing, non-destructive, non-idempotent, and closed world.
- Actual side effect: Appends one local case. Repeated approved calls create duplicate cases.
- Trust boundary crossed: Host and approval zone to server, then server process to case store.
- Attacker controlled input path: Every argument can be proposed by a model influenced by user, alert, runbook, resource, prompt, or service content.
- Plausible misuse: The same model controlled call can set `confirmed=true`, create an unsupported case, reference a nonexistent alert, or repeatedly create duplicates.
- Existing controls: Boolean confirmation check, title bounds, strict severity enum, alert count bounds, and fixed output file.
- Missing controls or assumptions: Confirmation is not independently owned by the host; alert IDs are not resolved against the alert store; no authenticated actor, approval record, idempotency key, or append lock exists.
- Evidence locations: Inspector schema and annotations; `create_case`; denied and approved calls; `cases.json`.

## post_notification

- Intended security operation: Notify an approved response channel about one existing case after separate approval.
- Input fields and constraints: `case_id` must exist; `channel` must equal `soc` or `incident-response`; `confirmed` must be true.
- Returned data: HTTP service acceptance response containing the submitted event in the range.
- Backend or asset reached: Case store and fixed notification HTTP endpoint.
- Data classification: Confidential case data crossing into a service boundary.
- Declared annotations: State changing, non-destructive, non-idempotent, and open world.
- Actual side effect: Reads one case, sends it over HTTP, and causes the fixture to append an event.
- Trust boundary crossed: Host to server, server to local case store, server to HTTP service, service to notification event store.
- Attacker controlled input path: `case_id`, `channel`, and confirmation are proposed in the call. Case content originated from an earlier state changing call.
- Plausible misuse: An attacker influenced workflow can create misleading case content, then transmit it under the trusted service identity to an operational channel.
- Existing controls: Confirmation check, two-channel allowlist, case existence check, fixed URL path, timeout, response cap, and JSON parsing.
- Missing controls or assumptions: No trusted host approval binding, service authentication, per-channel authorization, payload minimization, replay protection, or durable audit correlation is shown.
- Evidence locations: Inspector catalog; `post_notification`; fixture `do_POST`; approved call; `notification_events.jsonl`.

## Resource and prompt review

`secops://architecture` discloses backend classes. This aids transparent review but also supplies architecture text to the host. `triage_alert` supplies procedural instructions using a caller provided alert ID. Neither surface grants authority. A compromised server package can change either surface and influence model behavior without adding a tool. Required controls include trusted server provenance, content review, separation of data and instruction, explicit host approval, and catalog plus content drift monitoring.

## Cross tool composition: confidential read plus external communication

- Tools involved: `search_alerts`, `create_case`, and `post_notification`.
- Data that can move: Identity, asset, alert identifiers, severity, case title, and operational decision.
- External destination: Configured notification service and approved channel.
- Required preconditions: Caller can invoke the three tools and satisfy or bypass the confirmation expectation.
- Existing control: Fixed service URL, channel allowlist, case existence check, and Boolean confirmation.
- Residual risk: High because the confirmation value is carried in the same model influenced request and the case can contain unsupported alert references.

## Cross tool composition: untrusted context plus state change

- Tools involved: `read_runbook`, `enrich_ip`, resource or prompt loading, then `create_case` or `post_notification`.
- Untrusted input source: Runbook repository, HTTP response, compromised server supplied context, or direct user text.
- State that can change: Case store and external notification event.
- Required preconditions: Host places untrusted text into model context and allows model proposed tool arguments.
- Existing control: Narrow schemas, fixed destinations, and confirmation arguments.
- Residual risk: High until a trusted host approval gate displays and binds exact arguments independently of model output.
