# MCP tool policy

This guide controls which tools of your MCP server an AI client can see and call through the gateway. Signing in decides *who* may use the server; the tool policy decides *what* they may do with it. Use it to hide destructive or administrative tools from AI clients without changing the MCP server.

## Why every MCP route needs a policy

An MCP server often exposes tools you never meant to hand to an AI assistant, such as deleting records or changing settings. A model can call any tool it sees, sometimes in ways the user did not expect. The gateway therefore refuses to forward traffic until you have decided which tools to expose:

- A route with `mcp_denied_tools` blocks and hides the listed tools.
- A route with `"mcp_tool_policy": "allow_all"` exposes every tool, as a recorded, deliberate choice.
- A route with neither answers every MCP request with `503 mcp_tool_policy_pending`. Nothing reaches the upstream.

This makes "forgot to think about it" fail closed instead of silently exposing everything. The two settings are mutually exclusive; the gateway refuses to start if a route sets both.

## Before you start

- A working [MCP OAuth route](MCP_OAUTH.md) and an authorized client.
- The current tool list of your MCP server, to decide what to deny.

## 1. Choose a policy

**Denylist (recommended).** List the tools the AI client must not use:

```json
{
  "host": "mcp.example.com",
  "path_prefix": "/mcp/",
  "upstream": "http://mcp-server:8080",
  "mode": "mcp",
  "allowed_emails": ["alice@example.com"],
  "mcp_denied_tools": ["delete_all_records", "purge_data", "update_settings"]
}
```

- Names match case-insensitively.
- An entry also matches namespaced forms ending in `__name`, `/name` or `.name`: `delete_all_records` blocks `admin__delete_all_records`, `admin/delete_all_records` and `admin.delete_all_records`.
- Entries must be unique, nonempty, at most 128 characters, without leading or trailing spaces.

**Allow everything.** For a server whose tools are all safe to expose:

```json
{
  "host": "mcp.example.com",
  "path_prefix": "/mcp/",
  "upstream": "http://mcp-server:8080",
  "mode": "mcp",
  "allowed_emails": ["alice@example.com"],
  "mcp_tool_policy": "allow_all"
}
```

With `allow_all` the gateway still validates every MCP message; it just does not block any tool name.

Restart the gateway to apply route changes.

## 2. Verify

1. Reconnect or refresh the client and list tools. Denied tools are missing; the others are still there.
2. Run an allowed, harmless tool to confirm forwarding works.
3. Optionally, send a call for a denied tool on the same authorized MCP session (keep any session headers your upstream requires):

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_all_records","arguments":{}}}
```

Expect `403` with `{"status":"mcp_method_or_tool_denied"}`. The upstream never receives the request.

## Limits of a denylist

- A denylist only blocks names you know. When the MCP server adds a new tool, it is allowed until you add it to the list. Review the list whenever you upgrade the server.
- A dangerous action reachable through a different tool name, or through a tool with broad arguments (for example "run SQL"), is not blocked. Deny the tool itself.
- The gateway filters tool lists and tool calls. It does not inspect what tools return, so it is not a data-loss prevention system.

## Troubleshooting

| Result | Check |
| --- | --- |
| `503 mcp_tool_policy_pending` | Add `mcp_denied_tools` or `"mcp_tool_policy": "allow_all"` to the route, then restart. |
| Gateway does not start after editing routes | Do not combine `allow_all` with `mcp_denied_tools`; check for duplicate or empty tool names. |
| `403 mcp_method_or_tool_denied` | The tool or JSON-RPC method is blocked. `403 forbidden` instead means the email is not allowed on the route. |
| `415 unsupported_mcp_content_type` | Send uncompressed `application/json` (optionally `charset=utf-8`). |
| `413 mcp_request_too_large` | Raise `mcp_max_request_bytes` on the route (default 1 MiB, maximum 16 MiB). |
| `400 invalid_mcp_json_rpc` | The request is not valid JSON-RPC 2.0, has duplicate keys, or a `tools/list` without a unique ID. |
| A denied tool is still visible | Refresh the client's tool catalog. Calls to it are still blocked. |
| A tool-list stream closes early | The upstream sent an invalid, compressed or mismatched `tools/list` response. |

Each denial is logged with `mcp_method`, `mcp_tool`, `email`, `oauth_client` and a `reason`, never with tool arguments.

## Reference

### Request checks

Applied to every MCP request after the token and email checks, before forwarding:

- Methods: `POST` carries JSON-RPC. `GET` and `DELETE` (session stream and session end in Streamable HTTP) are forwarded without a body; others get `405`.
- `POST` body: uncompressed `application/json`, valid UTF-8, no duplicate keys, nesting depth up to 32, batches of 1-32 messages, size up to `mcp_max_request_bytes`.
- Only JSON-RPC `2.0` with known MCP methods is accepted: lifecycle and `ping`, notifications, `tools/*`, `resources/*`, `prompts/*`, `completion/complete`, `logging/setLevel`, `tasks/*`, `subscriptions/listen` and [`server/discover`](https://modelcontextprotocol.io/specification/2026-07-28/server/discover). Unknown methods are denied.
- Replies from the client to requests initiated by the server are accepted.
- `tools/call` with a denied name rejects the request. In a batch, one denied or malformed message rejects the whole batch.
- Each `tools/list` request needs a unique string or integer ID, so its reply can be matched and filtered.
- The bearer token and gateway cookies are removed before forwarding.

### Response filtering

Only replies to `tools/list` requests made in the same HTTP request are changed:

- JSON replies (up to 4 MiB): denied entries are removed from `result.tools`; `nextCursor` and other fields are kept.
- Server-Sent Events: each event (up to 4 MiB) is checked before it is sent on. Tool-list replies are filtered; progress, heartbeats and server requests pass through unchanged.
- Filtered responses get `Cache-Control: no-store`, and stale `ETag`/`Content-MD5` headers are removed.
- Upstream HTTP errors (`4xx`/`5xx`, including `404` for an expired MCP session) pass through unchanged.
- Compressed, malformed or mismatched tool-list replies are rejected. In a stream, events already sent cannot be withdrawn if a later one is invalid.
- Tool lists on resumed `GET` streams and content returned by tools are not filtered. The call-time block stays authoritative even if a client cached an old list.

### Logging

- Allowed and denied MCP requests log `mcp_method` and `mcp_tool` (control characters removed, 128 bytes per name, 1024 bytes per batch), plus `email`, `subject` and `oauth_client`.
- Parameters, arguments and request bodies are never logged.
