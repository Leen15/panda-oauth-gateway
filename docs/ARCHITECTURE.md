# Architecture

This guide explains how Panda OAuth Gateway is put together and what happens to a request on its way to your application. Read it before deploying the gateway, when you need to locate a failure, or before changing the code.

## Components

```text
Browser or MCP client
        |
  HTTPS ingress (TLS termination, preserves Host)
        |
  Panda OAuth Gateway (one or more replicas) ---- Valkey (direct or Sentinel)
        |                                    \--- Google (OpenID Connect sign-in)
  Private upstreams (web apps, MCP servers)
```

| Component | Role |
| --- | --- |
| HTTPS ingress | Terminates TLS and sends the authentication hostname and every protected hostname to the gateway, keeping the original `Host` header. |
| The gateway | One Go process that authenticates users, applies route policy, filters Model Context Protocol (MCP) calls and proxies to upstreams. It keeps no user state in memory. |
| Valkey | Shared store for sessions, OAuth state and rate limits, so any replica can serve any request. |
| Google | The identity provider. The gateway uses Google OpenID Connect (OIDC) for both browser sign-in and MCP authorization. |
| Upstreams | Your applications. Keep them reachable only from the gateway, so its checks cannot be bypassed. |

Every replica must use the same route file, Google credentials, Valkey and identity signing secret. To run several replicas, see [High availability](HIGH_AVAILABILITY.md).

## Follow a request through the local demo

You need the running [local demo](QUICKSTART.md#1-start-the-disposable-demo) and `curl`. The three requests below hit the same listener but take different paths.

```sh
curl -i -H 'Host: panda-probe.invalid' http://127.0.0.1:8080/readyz
curl -i -H 'Host: unknown.example.com' http://127.0.0.1:8080/
curl -i -H 'Host: demo.localhost:8080' http://127.0.0.1:8080/
```

1. The probe skips the route table and asks Valkey for a PING. Expect 200 with `{"status":"ready"}`.
2. The unknown hostname has no route. Expect 404 with `{"status":"unknown_route"}`.
3. The demo hostname matches a browser route. Without a session and without an HTML `Accept` header, expect 401. The same URL opened in a browser, with Google sign-in configured, starts the login flow instead.

Every response carries an `X-Request-ID` header that you can look up in the logs.

## Request flow

Before any route logic, the gateway assigns a fresh request ID (replacing any client-supplied one) and rejects ambiguous paths, such as encoded slashes, with 400. It then matches the route by exact hostname and longest path prefix.

### Browser request

1. The user opens `https://app.example.com/` and the route has `mode: "browser"`.
2. With a valid session cookie for that hostname, the gateway loads the session from Valkey and renews it. Skip to step 6.
3. Without a session, an HTML `GET` is redirected to the central sign-in at `https://auth.example.com/auth/login`, which sends the user to Google. Other requests get 401.
4. Google returns to the single callback `https://auth.example.com/auth/callback`. The gateway verifies the ID token and checks the route's email allowlist.
5. The browser comes back to `https://app.example.com/.panda/consume` with a single-use ticket valid for 45 seconds. The gateway consumes it and sets a session cookie bound to that hostname. This is how one sign-in serves applications on different parent domains.
6. The gateway checks the email allowlist again, strips its own cookies and any caller-supplied identity headers, optionally adds a signed identity JWT (JSON Web Token), and forwards the request.

Details: [Browser sign-in](BROWSER_OIDC.md).

### MCP request

1. An MCP client calls `https://mcp.example.com/mcp/default/` without a token. The gateway answers 401 with a `WWW-Authenticate` header pointing to the resource metadata.
2. The client discovers the authorization server, identifies itself (Client ID Metadata Document or Dynamic Client Registration), and sends the user through Google sign-in and an explicit consent page.
3. The client exchanges the authorization code, using PKCE (Proof Key for Code Exchange), for an access token and a refresh token bound to that one MCP resource.
4. On each call the gateway looks up the bearer token in Valkey, checks that it was issued for this resource and that its refresh-token family is still active. Otherwise it answers 401 with a new challenge.
5. It checks the route's email allowlist (403 if denied) and the route's MCP tool policy (blocked tool calls never reach the upstream).
6. It removes the `Authorization` header, so the upstream never sees the gateway's token, optionally adds an identity JWT, and forwards the request. In `tools/list` responses, denied tools are removed before the client sees them.

Details: [MCP OAuth](MCP_OAUTH.md), [tool policy](MCP_TOOL_POLICY.md), [refresh-token families](REFRESH_TOKEN_FAMILIES.md).

## What lives in Valkey

| Data | Lifetime |
| --- | --- |
| Browser sign-in state and single-use tickets | Minutes (tickets: 45 seconds) |
| Browser sessions and a per-user index used for logout | Idle timeout, `GATEWAY_BROWSER_SESSION_TTL` (default 8h) |
| MCP sign-in and consent state | 10 minutes |
| MCP authorization codes (single use) | 2 minutes |
| Dynamically registered MCP clients | 90 days without a successful token exchange or refresh |
| MCP access tokens | Up to 15 minutes |
| MCP refresh-token families | Idle timeout, `MCP_REFRESH_IDLE_TTL` (default 30 days), renewed at refresh publication |
| Rate-limit counters | Short windows |

Access tokens, refresh tokens, authorization codes and browser session IDs are stored only as hashes. Losing Valkey signs everyone out and forces MCP clients to reauthorize. Restoring an old backup can bring back revoked credentials, so prefer starting empty.

The only per-replica data is a short-lived in-memory cache of fetched MCP client metadata documents.

## Health checks and logs

| Endpoint | Checks | Notes |
| --- | --- | --- |
| `GET /livez` | The process is running | Always 200 while the gateway is up. |
| `GET /readyz` | Valkey answers a PING within 3 seconds | 503 otherwise. Does not cover Sentinel quorum, replica acknowledgments, Google or upstreams. |

Send probes with a `Host` that is not one of your routes, such as `panda-probe.invalid`; on a protected hostname these paths belong to the application. The container's `healthcheck` subcommand already does this against `/readyz`.

The gateway logs JSON to standard output:

- `http_access`: one line per request with request ID, host, method, path, status, duration and client IP. Probe requests are not logged.
- `gateway access`: the authorization decision (allowed, denied, unauthenticated, tool policy denied) with the reason, and for MCP the method and tool name.
- OAuth events such as `oauth_token_issued`, `oauth_token_refreshed`, `oauth_refresh_replay_tolerated` and `oauth_refresh_replay_revoked`.

Query strings, cookies, tokens and tool arguments are never logged. The same request ID is sent to the upstream in `X-Request-ID`, so you can correlate both sides.

## Troubleshooting

| What you see | Where to look |
| --- | --- |
| `/livez` works, `/readyz` returns 503 | Valkey connectivity or Sentinel discovery from the gateway. |
| Readiness works, the app returns 502 | The upstream address in the route file and whether the gateway can reach it. |
| An MCP token request returns 503 while readiness works | Valkey logs, replica acknowledgments and Sentinel quorum. See [refresh-token families](REFRESH_TOKEN_FAMILIES.md). |
| Unexpected 401 or 403 | The `gateway access` log line with the same request ID shows the decision and reason. |

In the demo, read logs with `docker compose -f compose.yaml -f compose.demo.yaml logs --tail=50 gateway`. For the code layout, see [Development](DEVELOPMENT.md#project-layout).
