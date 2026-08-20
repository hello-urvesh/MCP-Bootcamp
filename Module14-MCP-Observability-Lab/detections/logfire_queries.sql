-- 1. Security signals emitted by the normalized MCP audit event.
SELECT
  start_timestamp,
  attributes->>'principal' AS principal,
  attributes->>'mcp_server_name' AS server_name,
  attributes->>'mcp_tool_name' AS tool_name,
  attributes->>'mcp_captured_arguments' AS captured_arguments,
  attributes->>'security_signals' AS security_signals
FROM records
WHERE attributes->>'event_dataset' = 'mcp.audit'
  AND attributes->>'security_signals' NOT IN ('[]', 'null')
ORDER BY start_timestamp DESC;

-- 2. Tool failures that may indicate probing, permission abuse, or instability.
SELECT
  attributes->>'principal' AS principal,
  attributes->>'mcp_server_name' AS server_name,
  attributes->>'mcp_tool_name' AS tool_name,
  attributes->>'error_type' AS error_type,
  COUNT(*) AS failure_count
FROM records
WHERE attributes->>'event_dataset' = 'mcp.audit'
  AND attributes->>'outcome' = 'error'
GROUP BY principal, server_name, tool_name, error_type
HAVING COUNT(*) >= 3
ORDER BY failure_count DESC;

-- 3. Every write-capable action observed in the selected time window.
SELECT
  start_timestamp,
  attributes->>'principal' AS principal,
  attributes->>'mcp_server_name' AS server_name,
  attributes->>'mcp_tool_name' AS tool_name,
  attributes->>'mcp_captured_arguments' AS captured_arguments
FROM records
WHERE attributes->>'event_dataset' = 'mcp.audit'
  AND attributes->>'security_signals' LIKE '%write_capability_used%'
ORDER BY start_timestamp DESC;

-- 4. Slow MCP tool calls for reliability monitoring.
SELECT
  attributes->>'mcp_server_name' AS server_name,
  attributes->>'mcp_tool_name' AS tool_name,
  COUNT(*) AS call_count,
  AVG(CAST(attributes->>'duration_ms' AS DOUBLE)) AS average_duration_ms,
  MAX(CAST(attributes->>'duration_ms' AS DOUBLE)) AS maximum_duration_ms
FROM records
WHERE attributes->>'event_dataset' = 'mcp.audit'
GROUP BY server_name, tool_name
ORDER BY maximum_duration_ms DESC;
