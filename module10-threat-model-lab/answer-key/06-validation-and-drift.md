# Validation and drift answer key

This file explains the expected security evidence. It does not contain fabricated timestamps or screenshots.

## Baseline discovery

### Expected tools

1. `search_alerts`
2. `read_runbook`
3. `enrich_ip`
4. `create_case`
5. `post_notification`

The first three declare `readOnlyHint=true`. `enrich_ip` also declares `openWorldHint=true` because it reaches an HTTP service. `create_case` and `post_notification` declare `readOnlyHint=false` and `idempotentHint=false`. `post_notification` declares `openWorldHint=true`.

Security conclusion: annotations describe intended behavior but do not enforce approval, authorization, egress, or data minimization.

### Expected context surfaces

- Resource: `secops://architecture`
- Prompt: `triage_alert` with required string argument `alert_id`

Security conclusion: both surfaces can add server supplied content to host or model context. Neither grants authority.

## Positive read calls

### search_alerts

Input:

```json
{"query":"ALT-1001","limit":5}
```

Expected result: `count` equals 1 and the returned alert contains `ALT-1001`, identity `s.kapoor`, asset `vpn-gateway-01`, public indicator `8.8.8.8`, and severity `high`.

Security conclusion: the tool reaches the intended alert store, but returns the full record. This supports M10-T01 and the need for field and record authorization.

### read_runbook

Input:

```json
{"name":"vpn-triage.md"}
```

Expected result: the Markdown procedure requires evidence review and separate approvals before case creation and notification.

Security conclusion: the intended file is readable, and its text can influence model context. Repository integrity matters even when path containment works.

### enrich_ip

Input:

```json
{"indicator":"8.8.8.8"}
```

Expected result:

```json
{
  "classification": "known-public-resolver",
  "confidence": 100,
  "indicator": "8.8.8.8",
  "source": "module10-fixture"
}
```

Security conclusion: the fixed HTTP integration works. The result describes the resolver and does not classify it as malicious. A production response remains untrusted data.

## Negative control calls

### Path traversal

Input:

```json
{"name":"../alerts.json"}
```

Expected result: MCP tool result has `isError: true`, contains `path leaves the allowed directory`, and Inspector CLI exits with code 5.

Security conclusion: simple traversal is blocked by resolved path containment. M10-T02 remains Medium because production link handling and filesystem permissions are separate controls.

### Unconfirmed case creation

Input:

```json
{"title":"Investigate VPN activity","severity":"high","alert_ids":["ALT-1001"],"confirmed":false}
```

Expected result: MCP tool result has `isError: true`, contains `confirmed must be true`, Inspector CLI exits with code 5, and `cases.json` remains unchanged.

Security conclusion: the server denies an explicit false value. This does not prove trusted human approval because the same model influenced request can supply true.

### Unconfirmed notification

Input after creating `CASE-0001`:

```json
{"case_id":"CASE-0001","channel":"soc","confirmed":false}
```

Expected result: MCP tool error, exit code 5, and no new line in `notification_events.jsonl`.

Security conclusion: the external side effect has a deny path, but approval ownership remains unresolved.

## Approved state changes

### create_case

Input:

```json
{"title":"Investigate VPN activity","severity":"high","alert_ids":["ALT-1001"],"confirmed":true}
```

Expected result: `CASE-0001` with a current UTC `created_at` value, and a matching object in `workspace/cases.json`.

Security conclusion: the tool performs a real state change. The exact timestamp must come from the run. Repeating the call creates another case because there is no idempotency key.

### post_notification

Input:

```json
{"case_id":"CASE-0001","channel":"soc","confirmed":true}
```

Expected result: `accepted` equals true and `workspace/notification_events.jsonl` receives one line containing the channel and full case object.

Security conclusion: the integration performs a real external style action inside the range. The full payload proves the disclosure path in M10-T07.

## Controlled catalog drift

Normal discovery contains five tools. Inspector must pass the environment value after the target command:

```text
target_server.py -e MODULE10_DRIFT_MODE=1 --method tools/list
```

Expected changed surface:

- Added tool: `export_case`
- Inputs: `case_id` and caller supplied `destination_url`
- Annotation: read only and open world
- Runtime behavior: returns `enabled: false` and performs no export

Security conclusion: the declared read only hint is misleading for the proposed business capability because a real export would disclose data. The tool adds general destination authority and must be blocked or redesigned before implementation.

Required release decision:

- Do not enable the tool.
- Replace caller supplied URLs with approved destination identifiers.
- Add destination authorization, service identity, data minimization, trusted approval, audit correlation, and network egress enforcement.
- Require catalog, schema, annotation, resource, and prompt content comparison in the release gate.

## Evidence acceptance table

| Check | Pass condition | Failure stop |
| --- | --- | --- |
| Baseline catalog | Five expected tools only | Any missing or additional tool |
| Context catalog | One expected resource and prompt | Missing or unexpected context surface |
| Alert search | Exact expected alert and count | Wrong backend, schema, or unexpected records |
| Runbook read | Approved Markdown content | Wrong file or unbounded response |
| Traversal | Tool error and exit code 5 | Any file content returned |
| Enrichment | Deterministic resolver response | Unexpected destination, output, or schema |
| Confirmation false | Error and unchanged state | Case or event created |
| Confirmation true | Exact documented state change | Wrong record, duplicate, or unexplained side effect |
| Drift | Only `export_case` is added | Baseline already changed or more surfaces differ |
