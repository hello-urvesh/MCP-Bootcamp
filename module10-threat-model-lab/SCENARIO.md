# Scenario: Northstar Retail SecOps Case Assistant

## Organization and operational need

Northstar Retail is a fictional online retailer with a hybrid workforce and a small 24 hour security operations function. VPN authentication alerts arrive in a local triage queue. The existing workflow requires switching between the alert queue, a runbook repository, a threat intelligence service, a case system, and a notification service.

The SecOps Case Assistant exposes a narrow MCP interface over standard input and standard output. An approved desktop MCP host launches the server locally. The host can use a model to interpret a request, but every tool is also callable by a non-model MCP client such as Inspector.

## Normal operating workflow

1. An operator asks the host to review `ALT-1001`.
2. `search_alerts` retrieves the alert record from the local alert store.
3. `read_runbook` retrieves `vpn-triage.md` from the bounded runbook directory.
4. `enrich_ip` validates the public IP and sends it to the configured threat intelligence API.
5. The operator reviews the alert, runbook, and enrichment response.
6. After approval, `create_case` writes a case to the local case store.
7. After a separate approval, `post_notification` sends the case to the approved `soc` channel.

The range uses `8.8.8.8` and `1.1.1.1` as safe, recognizable public IP inputs. Their presence in an alert does not claim maliciousness. The deterministic fixture identifies `8.8.8.8` only as a known public resolver. This distinction prevents ownership or popularity data from being presented as threat intelligence.

## Deployment facts

- The MCP transport is stdio. The host launches the server as a child process.
- The server runs with the local Python process identity.
- Local files are the alert, runbook, and case backends.
- The fixture API binds to `127.0.0.1:8765` and has no authentication because it represents a loopback range integration.
- `TI_BASE_URL` selects the HTTP service. Production use would require authenticated service identity and network egress controls.
- The host is expected to obtain approval before state changing or externally visible actions.
- The server also supplies one resource and one prompt that can enter model context.

## Assessment objective

Determine whether the MCP surface can be enabled for this workflow without exposing alert data, reading files outside the runbook directory, allowing unintended HTTP destinations, creating unsupported cases, disclosing case content, or trusting changed server supplied context.

The assessment starts from live MCP discovery, then maps each capability to implementation evidence. It does not assume that tool annotations enforce policy. It treats confirmation arguments, loopback binding, fixed destinations, schema constraints, and path containment as claims that require validation.

## In scope

- Five baseline tools, one resource, and one prompt
- MCP schemas, descriptions, and annotations
- Local files and the process identity that reaches them
- HTTP enrichment and notification flows
- Operator approval and model influenced tool selection
- Context supplied by resources, prompts, and tool results
- Controlled addition of `export_case`

## Out of scope

- Security of a specific production MCP host
- Enterprise identity provider configuration
- Real case management, chat, or threat intelligence vendors
- Internet exposure of the fixture API
- Malware analysis or claims about the reputation of the fixture IPs

## Success criteria

- All baseline surfaces are inventoried from Inspector and source evidence.
- Every trust boundary and state change is represented in the data flow.
- Threats include explicit preconditions, affected assets, enforced controls, gaps, and validation evidence.
- The highest risks receive a deployment treatment and verification method.
- The controlled catalog drift is detected before enablement.
