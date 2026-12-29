# Routes and policies

This is the reference for the route file: how to write it, every field it accepts, how requests are matched to routes, and what the gateway changes on the requests it forwards. Read it when you put a new app or MCP server behind the gateway, or when a request does not reach the upstream you expect.

## What a route is

A route ties a public **hostname + path prefix** to one private **upstream** service, and says how requests on that URL are authenticated:

| Mode | Who it is for | Credential checked |
| --- | --- | --- |
| `browser` | People using a web app | Gateway session cookie, created by Google sign-in ([Browser OIDC](BROWSER_OIDC.md)) |
| `mcp` | AI clients calling an MCP server | OAuth bearer token issued by the gateway for this exact resource ([MCP OAuth](MCP_OAUTH.md)) |
| `public` | Webhooks, or APIs with their own authentication | None. Every method and subpath reaches the upstream |
| `public_health` | Monitoring | None. One exact path, `GET`/`HEAD` only |

Authenticated routes also carry an **email allowlist**: only those Google accounts get through. A browser session never works on an MCP route and a bearer token never works on a browser route, so a browser app and an MCP endpoint on the same host need two separate routes.

The gateway only forwards a request after authentication and the allowlist check have both passed. Keep upstreams reachable only from the gateway, otherwise clients can bypass it.

## 1. Write the route file

The file holds one JSON object with a `routes` array. This example protects a web app, exposes its health endpoint publicly, publishes an MCP server and sends a signed identity token to the app:

```json
{
  "routes": [
    {
      "host": "app.example.com",
      "path_prefix": "/healthz",
      "upstream": "http://app:8080",
      "mode": "public_health"
    },
    {
      "host": "app.example.com",
      "path_prefix": "/",
      "upstream": "http://app:8080",
      "mode": "browser",
      "allowed_emails": ["alice@example.com", "bob@example.com"],
      "preserve_host": true,
      "identity_audience": "app.example.com"
    },
    {
      "host": "mcp.example.com",
      "path_prefix": "/mcp/default/",
      "upstream": "http://mcp-server:8080",
      "mode": "mcp",
      "allowed_emails": ["alice@example.com"],
      "mcp_denied_tools": ["delete_all_records", "purge_data"]
    }
  ]
}
```

Change the hostnames, emails and upstreams to your own. Upstream names must resolve from the gateway, for example a Compose service name or a Kubernetes service. In this example the app itself serves `/healthz`; the gateway forwards it, it does not answer it. `identity_audience` requires a signing key, see [Identity JWT and JWKS](IDENTITY_JWT.md); drop that line if you have not configured one.

## 2. Load the routes and check them

The gateway reads the file named by `GATEWAY_ROUTES_FILE` (an absolute path inside the container or host). With the provided Compose file, the file on your machine is mounted at `/etc/panda/routes.json`; point Compose at it in your private `.env`:

```dotenv
GATEWAY_ROUTES_HOST_FILE=./config/routes.local.json
```

Routes are read only at startup. Apply a change by restarting the gateway:

```sh
docker compose up -d --force-recreate --wait gateway
```

With the native binary, set `GATEWAY_ROUTES_FILE` and restart the process. An invalid file stops startup with an `invalid routes` log line that names the route index and the problem.

Once DNS and HTTPS ingress are in place, check the example:

```sh
curl -i https://app.example.com/healthz   # forwarded to the app without credentials
curl -i https://app.example.com/          # 401: no session
curl -i https://mcp.example.com/mcp/default/   # 401 with a WWW-Authenticate challenge
```

Opening `https://app.example.com/` in a browser starts Google sign-in instead of returning 401. `https://app.example.com/healthz/details` is **not** public: the health route matches its exact path only, so that request falls through to the protected browser route.

## Route fields

The gateway rejects unknown fields, so a typo in a field name fails startup instead of being silently ignored.

### Core fields

| Field | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `host` | string | yes | | Public hostname. Lowercase DNS name, up to 253 characters, no wildcard, no port. |
| `path_prefix` | string | yes | | Absolute, canonical path, such as `/`, `/api` or `/mcp/default/`. No `..`, `//`, `?` or `#`. See [matching rules](#how-requests-are-matched). |
| `upstream` | string | yes | | Origin of the private service: `http://` or `https://`, host and optional port only. No path (not even a trailing `/`), query, fragment or `user:password@`. The request path and query are forwarded unchanged. |
| `mode` | string | yes | | `browser`, `mcp`, `public` or `public_health`. |
| `allowed_emails` | array of strings | yes for `browser` and `mcp`; forbidden for `public` and `public_health` | | Google accounts allowed on this route. Non-empty, plain lowercase addresses (`alice@example.com`, not `Alice <alice@example.com>`). Only verified Google emails are compared. |
| `preserve_host` | boolean | no | `false` | `false` sends the upstream's own host in the `Host` header. `true` sends the public hostname, which apps that build absolute URLs or check the host usually need. |

### Public routes

A `public` route forwards every request under its prefix without authentication. Use it only for endpoints that check callers themselves, such as webhooks or an app's own OAuth and API endpoints. The client's `Authorization` header reaches the upstream unchanged; client-sent identity headers and gateway cookies are still removed.

Keep the prefix as narrow as possible and protect the rest of the host with a `browser` route:

```json
{
  "host": "app.example.com",
  "path_prefix": "/webhook",
  "upstream": "http://app:3000",
  "mode": "public"
}
```

### MCP fields (only valid with `"mode": "mcp"`)

| Field | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `mcp_denied_tools` | array of strings | one of the two | | Tools hidden from `tools/list` and refused on `tools/call`. Each name non-empty, up to 128 characters, no surrounding spaces, no case-insensitive duplicates. |
| `mcp_tool_policy` | string | one of the two | | Only value: `"allow_all"`. Explicitly allows every tool. Cannot be combined with `mcp_denied_tools`. |
| `mcp_max_request_bytes` | integer | no | `1048576` (1 MiB) | Maximum JSON-RPC request body, from 1 to 16777216 (16 MiB). |

An MCP route needs exactly one of `mcp_denied_tools` or `mcp_tool_policy`. Without either, the gateway still starts but answers every request on that route with `503 mcp_tool_policy_pending`. The reason: the tool policy is a denylist, so new tools on your MCP server are exposed automatically. The gateway makes you decide that consciously instead of exposing everything by default. See [MCP tool policy](MCP_TOOL_POLICY.md).

### Identity fields (only valid with `browser` or `mcp`)

| Field | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `identity_audience` | string | to enable the token | | Turns on a short-lived signed JWT (JSON Web Token) with the user's identity on every forwarded request. Becomes the token's `aud` claim. Up to 255 characters, no whitespace. |
| `identity_header` | string | no | `X-Gateway-Identity` | Header carrying the token. Must start with `X-`, contain only letters, digits and `-`, and not be `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto` or `X-Auth-Request-Email`. |
| `identity_algorithm` | string | no | `EdDSA` | `EdDSA` or `ES256`. |
| `identity_issuer` | string | no | the gateway's public URL | Overrides the `iss` claim for an app that expects a specific issuer. Up to 255 characters, no whitespace or `/ ? # @`. |

The three optional identity fields require `identity_audience`. If a route asks for an algorithm whose signing key is not configured, startup fails. Details and verification examples are in [Identity JWT and JWKS](IDENTITY_JWT.md).

### File-level rules

- One JSON document, at most 1 MiB.
- Each `host` + `path_prefix` pair may appear only once. `/api` and `/api/` count as different prefixes.
- `public` and `public_health` routes cannot use `/` as the path and cannot carry emails, MCP or identity fields.
- The hostname `panda-probe.invalid` is reserved for the gateway's own health probes.
- If no routes are configured (empty array or no `GATEWAY_ROUTES_FILE`), application requests return `503`.

## How requests are matched

1. **Path check.** Paths with dot segments, double slashes, or encoded `/`, `\` or `%` (`%2F`, `%5C`, `%25`) get `400 invalid_path`. This stops a path from meaning one thing to the gateway and another to the upstream.
2. **Gateway endpoints first.** A few paths are handled by the gateway itself and never reach a route (see [reserved paths](#reserved-paths)).
3. **Host.** The `Host` header is compared, without port, to the configured `host` values. `X-Forwarded-Host` is never used for matching. Mixed-case hostnames return `404`.
4. **Longest prefix wins.** Among the routes for that host, the longest matching `path_prefix` is chosen. A `public_health` route matches only its exact path.
5. **Authentication.** Session cookie for `browser`, bearer token for `mcp`, nothing for `public` and `public_health`.
6. **Allowlist**, then the MCP tool policy on `mcp` routes.
7. **Forward** to the route's upstream.

Prefixes match on whole path segments:

| `path_prefix` | Matches | Does not match |
| --- | --- | --- |
| `/` | every path | |
| `/api` | `/api`, `/api/`, `/api/users` | `/apiv2` |
| `/api/` | `/api`, `/api/`, `/api/users` | `/apiv2` |
| `/healthz` (`public_health`) | `/healthz` only (a query string is then rejected with `400`) | `/healthz/`, `/healthz/details` |

On a host that also has an MCP route, a non-MCP route never serves a case variant of the MCP prefix. For example, `/MCP/default/x` returns `404` instead of falling back to a browser route on `/`. This prevents reaching the MCP server around its tool policy.

### Responses when a request is not forwarded

| Status | When |
| --- | --- |
| `400` | Malformed path, or a query string on a `public_health` route. |
| `401` | Missing or invalid session or bearer token. Browser page loads (`GET` with `Accept: text/html`) are redirected to sign-in instead. |
| `403` | Authenticated, but the email is not in `allowed_emails`, or an MCP tool is denied. |
| `404` | Unknown host or path. |
| `405` | Method other than `GET`/`HEAD` on a `public_health` route. |
| `502` | The upstream could not be reached. |
| `503` | No routes configured, or an MCP route without a tool policy. |

### Reserved paths

These are answered by the gateway before route matching:

| Path | Host |
| --- | --- |
| `/auth/login`, `/auth/callback`, `/logout`, `/oauth/*`, `/.well-known/oauth-authorization-server` | The `GATEWAY_PUBLIC_URL` host only |
| `/.well-known/jwks.json` | The `GATEWAY_PUBLIC_URL` host, when an identity signing key is configured |
| `/.well-known/oauth-protected-resource/...` | MCP route hosts, for configured MCP resources |
| `/.panda/...` | Every host (browser sign-in handoff) |
| `/livez`, `/readyz` | Hosts that have no route |

## Proxy behavior

This is what your upstream receives, compared with what the client sent.

### Headers the gateway sets

| Header | Value |
| --- | --- |
| `Host` | The upstream's host, or the public hostname with `preserve_host: true`. |
| `X-Forwarded-Host` | The public hostname the client used. |
| `X-Forwarded-Proto` | The scheme of `GATEWAY_PUBLIC_URL` (`https` in production), even if TLS ended at your ingress. |
| `X-Forwarded-For` | One single address: the client IP chosen as described in [trusted proxies](#client-ip-and-trusted-proxies). Any chain sent by the client is replaced. |
| Identity header | The signed JWT, when the route has `identity_audience`. |
| `Accept-Encoding: identity` | MCP routes only, so the gateway can read and filter `tools/list` responses. |

### What the gateway removes

| Removed | Why |
| --- | --- |
| Client-sent `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto` | Replaced with the trusted values above. |
| `X-Forwarded-Email`, `X-Forwarded-User`, `X-Auth-Request-Email`, `X-Auth-Request-User`, `X-Gateway-Identity`, `X-Remote-User`, `Remote-User` | Common "who is this user" headers. A client must not be able to impersonate someone by sending them. |
| Every route's `identity_header`, on all routes | Same reason, for custom identity headers. |
| Headers listed in `GATEWAY_STRIP_IDENTITY_HEADERS` | Comma-separated list for any other identity header your apps trust. |
| `Authorization` on MCP routes | The bearer token belongs to the gateway. The MCP server never sees it and cannot replay it. |
| Gateway cookies (`__Host-panda-*`, and `panda-dev-*` in local HTTP mode) | Session handles stay inside the gateway. Your app's own cookies are forwarded unchanged. |

Request bodies, paths and query strings are forwarded as they are. Other client headers pass through too, including ones such as `X-Real-IP` or `X-Forwarded-Port`: do not treat them as trusted in your app. Plain HTTP, WebSocket upgrades and Server-Sent Events (SSE) streams all work; responses are streamed without buffering.

If your app trusts an identity header from a previous proxy, either make that the route's `identity_header` or add it to `GATEWAY_STRIP_IDENTITY_HEADERS`. Otherwise a client could set it directly.

### Client IP and trusted proxies

The client IP is used for the forwarded `X-Forwarded-For`, access logs and rate limits on sign-in and OAuth endpoints. Behind an ingress or load balancer, the TCP peer is the proxy, not the user, so tell the gateway which proxies to trust:

```dotenv
GATEWAY_TRUSTED_PROXY_CIDRS=10.42.0.0/16,192.168.1.10/32
```

- If the TCP peer is inside one of these ranges, the gateway reads `X-Forwarded-For` from right to left and picks the first address that is **not** trusted. That is the real client.
- If the peer is not trusted, the list is empty, the header contains an unparseable entry, or every hop is trusted, the TCP peer address is used.
- Startup fails on invalid ranges and on `0.0.0.0/0` or `::/0`.

List only addresses of proxies you control, and make sure they **append** the address they received the connection from. Anything else in those ranges could forge client IPs and dodge rate limits. Leave the variable empty when clients connect to the gateway directly.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Startup fails with `invalid routes` | The error names the route index. Check field spelling, lowercase hosts and emails, and an upstream without a trailing `/` (`http://app:8080`, not `http://app:8080/`). |
| A known host returns `404` | The `Host` header that actually reaches the gateway (some ingresses rewrite it), the path prefix, and overlap with an MCP prefix on the same host. |
| Everything returns `503` | `GATEWAY_ROUTES_FILE` is unset or the file has no routes. |
| An MCP route returns `503 mcp_tool_policy_pending` | Add `mcp_denied_tools` or `"mcp_tool_policy": "allow_all"`. |
| A health route returns `400` or `405` | Remove the query string; use `GET` or `HEAD`. |
| Authorized requests return `502` | Resolve and reach the upstream from where the gateway runs. Compose service names differ from host names. |
| The app builds links with the wrong host | Set `"preserve_host": true`, or have the app read `X-Forwarded-Host`. |
| Logs or rate limits show the ingress IP | Set `GATEWAY_TRUSTED_PROXY_CIDRS` to the ingress addresses. |
