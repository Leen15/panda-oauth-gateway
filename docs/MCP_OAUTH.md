# MCP OAuth

This guide connects an AI client such as ChatGPT, Claude.ai or Claude Code to a private MCP (Model Context Protocol) server through the gateway. The gateway acts as the OAuth authorization server the client talks to, and as the reverse proxy that checks every MCP request before forwarding it. You do not write any OAuth code: users sign in with Google, approve the client once, and the client receives short-lived tokens bound to that one MCP server.

## Before you start

- A running gateway with Valkey and [Google sign-in configured](BROWSER_OIDC.md#set-up-google-sign-in). MCP OAuth is enabled automatically when both Google variables are set.
- A private MCP server reachable only from the gateway, using the Streamable HTTP transport.
- Two public HTTPS hostnames pointing at the gateway: one for authentication (for example `auth.example.com`) and one for the MCP server (for example `mcp.example.com`). Remote clients such as ChatGPT and Claude.ai need valid certificates.
- An MCP client with OAuth support.

To check discovery locally before you have HTTPS or a real MCP server, use the [local demo](QUICKSTART.md#3-check-mcp-discovery).

## 1. Add an MCP route

Set the gateway's public origin, which becomes the OAuth issuer:

```dotenv
GATEWAY_PUBLIC_URL=https://auth.example.com
```

Add an MCP route to the `routes` array of your route file. Use your lowercase Google address and point `upstream` at your private MCP server.

```json
{
  "host": "mcp.example.com",
  "path_prefix": "/mcp/",
  "upstream": "http://mcp-server:8080",
  "mode": "mcp",
  "allowed_emails": ["alice@example.com"],
  "mcp_denied_tools": ["delete_all_records"]
}
```

- The gateway keeps the request path, so the upstream must serve the MCP endpoint at `/mcp/`.
- Every MCP route needs a tool policy: either `mcp_denied_tools` (tools to hide and block) or `"mcp_tool_policy": "allow_all"`. Without one, the route answers `503 mcp_tool_policy_pending`. See [MCP tool policy](MCP_TOOL_POLICY.md) for why.
- The MCP server URL your users enter is the route host and path with the issuer's scheme and port: here `https://mcp.example.com/mcp/`.

Restart the gateway to load the route.

## 2. Check discovery with curl

```sh
curl -i https://mcp.example.com/mcp/
curl -fsS https://mcp.example.com/.well-known/oauth-protected-resource/mcp/
curl -fsS https://auth.example.com/.well-known/oauth-authorization-server
```

| Request | Expected result |
| --- | --- |
| MCP URL without a token | `401` with `WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp/", scope="mcp:tools"` |
| Protected resource metadata | `"resource": "https://mcp.example.com/mcp/"` and `"authorization_servers": ["https://auth.example.com"]` |
| Authorization server metadata | `authorization_endpoint` and `token_endpoint` under `https://auth.example.com/oauth/`, `code_challenge_methods_supported: ["S256"]`, `client_id_metadata_document_supported: true`, and a `registration_endpoint` only if Dynamic Client Registration is enabled |

The AI client performs these same requests on its own to find where to sign in.

## 3. Connect the client

1. In the client, add a remote MCP server (often called a "connector" or "custom integration") with the URL `https://mcp.example.com/mcp/`. In Claude Code, for example: `claude mcp add --transport http my-server https://mcp.example.com/mcp/`, then run `/mcp` to authenticate.
2. The client opens a browser window. Sign in with an allowed Google account.
3. The gateway shows a consent page with the client name, your email, the MCP resource, the redirect URL and the scope. Check that the client and redirect are the ones you expect, then approve.
4. Back in the client, list the tools. Tools in `mcp_denied_tools` are missing from the list, even though the upstream offers them.
5. Run one harmless tool to confirm requests are forwarded.

The client refreshes its tokens on its own. Users sign in again 30 days after the approval, if Valkey loses its data, or after a token-reuse incident (see [refresh-token families](REFRESH_TOKEN_FAMILIES.md)).

## 4. Choose how clients identify themselves

Before a user can approve a client, the gateway needs to know the client's name and which callback URLs it may redirect to. MCP clients provide this in one of two ways:

- **Client ID Metadata Document (CIMD).** The client publishes a small JSON file at a public HTTPS URL and uses that URL as its `client_id`. The gateway fetches the file to read the name and callbacks. Nothing is stored on your side. Hosted clients such as ChatGPT and Claude.ai work this way. Details in [Client ID Metadata Documents](MCP_CIMD.md).
- **Dynamic Client Registration (DCR).** The client first calls the gateway's `/oauth/register` endpoint with its name and callbacks, and receives a generated `client_id` stored in Valkey. Older clients and some local tools only support this.

Two environment variables control which clients may start a sign-in:

| `MCP_ALLOWED_CLIENT_ID_DOMAINS` | `MCP_DCR_ENABLED` | Who can connect |
| --- | --- | --- |
| empty (default) | empty or `true` | Any CIMD client on a public domain, plus any client through DCR. Most compatible. |
| `chatgpt.com,chat.openai.com,claude.ai` | empty or `false` | Only CIMD clients whose metadata URL is on those hosts. DCR is off. |
| `chatgpt.com,chat.openai.com,claude.ai` | `true` | Those CIMD clients, plus any client through DCR. |
| empty | `false` | Any CIMD client on a public domain; DCR is off. |

Which to choose:

- **Start with the defaults** if you are unsure which mechanism your client uses. Access is still limited: only emails on the route's `allowed_emails` can sign in, and each user must approve the client on the consent page.
- **Set a domain allowlist** when you know which hosted clients you use and want to stop unknown applications from even reaching the consent page. Domains match exactly; write `*.example.com` to allow subdomains (it does not include `example.com` itself).
- **Add `MCP_DCR_ENABLED=true`** only if a client you need fails with `invalid_client` after you set an allowlist and it does not publish a metadata document. The domain allowlist does not apply to DCR clients, so enabling DCR lets any client register again.

The client's metadata URL host appears as `client_id` in the gateway's `oauth_cimd_client_rejected` warning, which helps you build the allowlist. Restart the gateway after changing these variables and check whether `registration_endpoint` appears in the authorization server metadata.

## Troubleshooting

| Result | Check |
| --- | --- |
| `401` without a `WWW-Authenticate: Bearer` header | MCP OAuth is disabled: set both Google variables. Also confirm the request host and path match an MCP route. |
| Client cannot find the authorization server | Fetch the two `.well-known` documents above from outside your network. The resource URL in the client must match the route host and path exactly (one trailing slash is tolerated). |
| `invalid_client` at sign-in | The client's metadata URL is not in `MCP_ALLOWED_CLIENT_ID_DOMAINS`, its metadata document is invalid, or the client needs DCR and DCR is disabled. See [CIMD troubleshooting](MCP_CIMD.md#troubleshooting). |
| `invalid_request` before Google sign-in | The client sent a `redirect_uri` not listed for it, or omitted PKCE or the `resource` parameter. |
| `403 access_denied` after Google sign-in | The Google account is not in `allowed_emails` of this MCP route. |
| `503 mcp_tool_policy_pending` | Add `mcp_denied_tools` or `"mcp_tool_policy": "allow_all"` to the route and restart. |
| `429` with `Retry-After` | Too many OAuth requests from one address; see rate limits below. Check `GATEWAY_TRUSTED_PROXY_CIDRS` if every user appears to come from your ingress IP. |
| `invalid_grant` on refresh, or `temporarily_unavailable` | Reconnect the client to start a new authorization. See [refresh-token recovery](REFRESH_TOKEN_FAMILIES.md#2-verify-rotation-and-recover-from-errors). |

Include the `X-Request-ID` response header when you look up the matching gateway log line.

## Reference

### Endpoints

| Host | Endpoint | Purpose |
| --- | --- | --- |
| MCP host | MCP route path | Proxied MCP traffic; `401` Bearer challenge without a valid token |
| MCP host | `GET /.well-known/oauth-protected-resource/<route path>` | Protected resource metadata |
| Auth host | `GET /.well-known/oauth-authorization-server` | Authorization server metadata |
| Auth host | `POST /oauth/register` | DCR, only when enabled (otherwise `404`) |
| Auth host | `GET /oauth/authorize` | Validates the client and request, then starts Google sign-in |
| Auth host | `GET /auth/callback` | Google callback, shared with browser sign-in |
| Auth host | `GET`/`POST /oauth/consent` | Consent page and approval |
| Auth host | `POST /oauth/token` | Code exchange and refresh |

Google needs a single redirect URI for everything: `GATEWAY_PUBLIC_URL/auth/callback`.

### Sign-in sequence

1. The client calls the MCP URL without a token and gets `401` with `resource_metadata` and scope `mcp:tools`.
2. The client reads the protected resource metadata, then the authorization server metadata.
3. The client uses its CIMD URL as `client_id`, or registers through DCR.
4. The client sends the user to `/oauth/authorize` with `client_id`, a listed `redirect_uri`, `state`, an S256 `code_challenge`, exactly one `resource` and optional `scope=mcp:tools`.
5. The gateway starts Google sign-in with its own state, nonce and PKCE (Proof Key for Code Exchange) verifier, bound to a short-lived host-only cookie.
6. The gateway verifies the Google ID token, including nonce and verified email.
7. The gateway applies the `allowed_emails` of the requested MCP route and shows the consent page. The client metadata is resolved again at this point.
8. On approval it redirects back with a single-use authorization code (valid 2 minutes). On consent denial it redirects back with `error=access_denied`. Both redirects include the issuer in `iss`, and discovery advertises `authorization_response_iss_parameter_supported: true` (RFC 9207). Invalid authorization requests detected before sign-in receive a local OAuth error.
9. The client exchanges the code with the same `redirect_uri`, `client_id`, `resource` and its PKCE verifier.
10. The gateway returns an opaque access token valid for up to 15 minutes and a refresh token. Each consent creates a family with an idle window of `MCP_REFRESH_IDLE_TTL` (default `720h`). Publishing a refresh renews that window without an absolute time limit. See the [upgrade note](REFRESH_TOKEN_FAMILIES.md#upgrade-and-configure-idle-expiry).
11. Refreshing rotates the refresh token. If `resource` is omitted, the original binding is used. Reusing a spent refresh token revokes the whole family, except for the immediately previous token within `MCP_REFRESH_REPLAY_GRACE` (default `15m`), which still gets `invalid_grant` but revokes nothing. See [refresh-token families](REFRESH_TOKEN_FAMILIES.md).

### Client authentication

- Only public clients are supported: `token_endpoint_auth_method=none`, PKCE S256 always required.
- Requests to `/oauth/token` with an `Authorization` header or `client_secret` are rejected with `invalid_client`. `client_assertion` is ignored and never replaces the code, PKCE verifier or refresh token.
- Supported grants: `authorization_code` and `refresh_token`; anything else returns `unsupported_grant_type`.
- Redirect URIs must be HTTPS or HTTP on `localhost`, `127.0.0.1` or `::1`.
- DCR redirects match exactly. For CIMD clients only the port of an HTTP loopback redirect may vary.
- DCR: needs `client_name` and 1-10 unique redirect URIs; unknown optional fields are ignored. A registration expires after 90 days without a successful token exchange or refresh.
- CIMD validation rules are in [Client ID Metadata Documents](MCP_CIMD.md#reference).

### Tokens and security properties

- Clients treat access and refresh tokens as opaque strings. Refresh tokens carry a MAC-authenticated family ID, generation and random nonce. MCP OAuth requires `GATEWAY_SHARED_SECRET` on all replicas. Valkey stores token fingerprints only.
- Each token is bound to one client and one MCP resource; it is rejected on any other MCP route.
- Emails are checked again on every MCP request, so removing an address from `allowed_emails` (and restarting) cuts off existing tokens. A verified refresh with the current token after removal revokes the family and returns HTTP 400 `invalid_grant` without issuing tokens.
- Client rules are also checked on every request: tokens of a CIMD client outside a newly set domain allowlist, or of a DCR client after DCR is disabled, stop working.
- The gateway strips the bearer token and its own cookies before forwarding. It can optionally forward a separate [identity JWT](IDENTITY_JWT.md) to the upstream.
- Cookies are host-only, and `Secure` when the issuer uses HTTPS.
- Tokens, codes, Google ID tokens, state and consent values are never logged.
- Authorization codes and refresh rotations are atomic in Valkey. A Sentinel failover is not strongly consistent and may occasionally force a client to reauthorize; see [High availability](HIGH_AVAILABILITY.md).

### Rate limits

Counters are per minute, stored in Valkey and shared by all replicas.

| Endpoint | Limit |
| --- | --- |
| `/oauth/authorize`, `/oauth/token` | 600 per client IP, and 100 per client IP and `client_id` (each endpoint counted separately) |
| `/oauth/register` | 20 per client IP |

`MCP_DCR_MAX_REGISTRATIONS` sets the number of active dynamic registrations the gateway can admit across replicas sharing a Valkey store. It accepts a positive 32-bit integer and defaults to `10000`. Expiration frees a slot, and a successful token exchange renews the registration and its slot. Registrations created before the cap was introduced keep their normal lifetime and renewal behavior and are exempt from the cap. A full cap returns HTTP 429 with `temporarily_unavailable` for new registrations.

Refresh tokens with an unsupported format or invalid MAC are rejected before Valkey access. Over the limit: `429` with `Retry-After`. If Valkey is unavailable the limiter fails closed with `503`. Set `GATEWAY_TRUSTED_PROXY_CIDRS` to your ingress addresses so the real client IP is used.

### Standards

[OAuth 2.1 draft](https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/), [RFC 8414 authorization server metadata](https://www.rfc-editor.org/rfc/rfc8414.html), [RFC 9728 protected resource metadata](https://www.rfc-editor.org/rfc/rfc9728.html), [RFC 8707 resource indicators](https://www.rfc-editor.org/rfc/rfc8707.html), [RFC 7636 PKCE](https://www.rfc-editor.org/rfc/rfc7636.html), [RFC 7591 DCR](https://www.rfc-editor.org/rfc/rfc7591.html), [RFC 9207 issuer identification](https://www.rfc-editor.org/rfc/rfc9207.html), [MCP authorization](https://modelcontextprotocol.io/specification/latest/basic/authorization).
