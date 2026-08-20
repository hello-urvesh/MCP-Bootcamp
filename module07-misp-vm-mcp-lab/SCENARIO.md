# Northstar Finance intrusion triage

Northstar Finance operates MISP as its internal threat intelligence system. MISP runs in a pre-installed VirtualBox VM that the workstation reaches through a host-only adapter.

An EDR alert from a payroll workstation contains outbound destination `203.0.113.77` and downloaded file SHA256 `65f49a27d3cde6672e5e23d53a1c8b23f5dccd893eb19609a287f77e6d13748e`.

Three unpublished, organisation-only MISP events represent evidence from email analysis, endpoint telemetry, and malware analysis:

1. A payroll lure event contains the destination IP.
2. An endpoint beaconing event contains the same IP and the downloaded file hash.
3. A loader analysis event contains the same file hash.

The shared values produce real MISP attribute correlations. The MCP workbench can check MISP health, search exact indicators, summarize a selected event, assemble related event context, and optionally record a confirmed sighting.

The first four operations are read-only. The sighting operation requires a separate non-read-only key, `MISP_ENABLE_WRITES=true`, and `confirmed=true`. The write key is removed after the optional validation.

All network indicators use IANA documentation resources. `203.0.113.0/24` is reserved for examples and `.example` is a reserved namespace. The SHA256 is a harmless synthetic value. No payload executes and no external infrastructure is contacted.

A MISP match is not a maliciousness or attribution verdict. The workflow requires review of source comments, age, distribution, analysis state, tags, correlations, and original telemetry.
