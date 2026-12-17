# Security model

This guide is for the operator deploying Panda OAuth Gateway. It explains what the gateway protects, what it relies on you to set up around it, and what it does not do. Read it before exposing a route to the internet, and use the checklist to review an existing deployment.

## What the gateway protects

The gateway decides who may reach your private apps and MCP (Model Context Protocol) servers. For every request that passes through it:

1. It authenticates the user: a Google sign-in session cookie for browser routes, an OAuth bearer token for MCP routes.
2. It checks the route's email allowlist, and for MCP routes the tool denylist.
3. It strips client-supplied identity headers and its own cookies and tokens, then forwards to the upstream, optionally with a signed [identity JWT](IDENTITY_JWT.md).

Everything that matters to the gateway's decisions is in its configuration and in Valkey. **Everything that does not pass through the gateway is out of its control.**

## Trust boundaries

```text
 internet ── HTTPS ingress ── gateway ──┬── upstream apps / MCP servers  (private network)
   (untrusted)  (trusted hop)           ├── Valkey + Sentinel            (private network)
                                        └── Google, client metadata URLs (outbound)
```

| Component | Trusted for | Why it matters |
| --- | --- | --- |
| Clients and the internet | Nothing | Headers, cookies, tokens and paths are all validated by the gateway. |
| Ingress / load balancer | TLS termination, preserving `Host`, appending the real client IP to `X-Forwarded-For` | The gateway uses the forwarded IP for rate limits only if the ingress address is listed in `GATEWAY_TRUSTED_PROXY_CIDRS`. |
| Gateway replicas | All authentication and policy decisions | They hold the Google client secret and the identity signing secret. |
| Valkey and Sentinel | Storing sessions, grants and rate limits | Anyone who can write to Valkey can create sessions or revive revoked tokens. |
| Upstream apps | Their own business logic | They receive the user's identity; they must not be reachable around the gateway. |
| Google | Identity of the user | The gateway accepts only Google accounts with a verified email. |

## Deployment checklist

### 1. Keep upstreams private

- [ ] Every upstream app and MCP server is reachable only from the gateway (private network, Kubernetes `NetworkPolicy`, firewall).
- [ ] From outside, a direct request to the upstream's port times out or is refused.

**Why:** the gateway can only protect traffic that goes through it. An upstream with a public address bypasses sign-in, allowlists and tool policy, and anyone can send it a forged identity header.

### 2. Configure the trusted proxy addresses

```dotenv
GATEWAY_TRUSTED_PROXY_CIDRS=10.0.0.10/32
```

- [ ] List only the addresses of your own ingress hops, as seen by the gateway.
- [ ] Leave it empty when clients connect directly.

**Why:** login and OAuth endpoints are rate-limited per client IP. With no trusted proxy, every request appears to come from the ingress, so all users share one bucket and one noisy client can block the rest. Trusting too much (`0.0.0.0/0` is refused) would let clients spoof their IP via `X-Forwarded-For` and evade limits.

### 3. Serve everything over HTTPS

- [ ] `GATEWAY_PUBLIC_URL` is an `https://` origin.
- [ ] The ingress terminates TLS for the authentication host and every protected host, and passes the original `Host` header.
- [ ] Each upstream uses a different hostname from the OAuth issuer. The gateway rejects upstream routes on the issuer hostname at startup.

**Why:** session cookies, OAuth codes and bearer tokens would otherwise travel in clear text. The gateway refuses plain HTTP for Google sign-in except on `localhost`, and only marks cookies `Secure` on HTTPS.

### 4. Protect the secrets

| Secret | Used for |
| --- | --- |
| `GOOGLE_OIDC_CLIENT_SECRET` | Exchanging Google sign-in codes |
| `GATEWAY_SHARED_SECRET` | Deriving identity JWT signing keys and the dedicated MCP refresh-token MAC key |
| `VALKEY_PASSWORD`, `VALKEY_SENTINEL_PASSWORD` | Access to the state store |
| Optional signing key files | Identity JWT signing |

- [ ] Inject them from a secret manager or Kubernetes Secret; never bake them into images, route files or Git.
- [ ] Configure `GATEWAY_SHARED_SECRET` when MCP OAuth is enabled. Generate it once and use the same value on every replica.

**Why:** the shared secret lets anyone mint identity JWTs your apps will trust and authenticate the structure of sliding refresh tokens. Keep it stable across replicas. Replacing it breaks refresh for active sliding families and requires fresh consent. See [identity key rotation](IDENTITY_JWT.md#keys-replicas-and-rotation) and [refresh key rotation](REFRESH_TOKEN_FAMILIES.md#upgrade-and-configure-idle-expiry).

### 5. Isolate Valkey

- [ ] Valkey and Sentinel listen only on a private network reachable by the gateway (and by each other).
- [ ] A password is set on Valkey and, if supported by your setup, on Sentinel.

**Why:** Valkey holds every session, grant and refresh-token family. The gateway has no built-in TLS for Valkey connections, so the network itself must keep traffic private. Write access to Valkey is equivalent to signing in as anyone.

### 6. Restrict logs

- [ ] Only operators can read gateway logs.
- [ ] Your ingress does not log full query strings, or its logs are equally restricted.

**Why:** gateway access logs never contain query strings, cookies, tokens or MCP tool arguments, but decision logs include the user's email, Google subject, OAuth client ID and MCP tool names. Ingress logs may capture OAuth authorization codes, which travel in query strings.

### 7. Verify the boundaries

```sh
curl -i https://app.example.com/
curl -i https://mcp.example.com/mcp/default/
```

Expected: `401` for both without credentials; the MCP response includes a `WWW-Authenticate: Bearer` header pointing to the resource metadata. Then:

- [ ] Sign in with an allowed account: access works.
- [ ] Sign in with an account that is not on the allowlist (separate browser profile): `403`.
- [ ] After logout, the next request asks for sign-in again.
- [ ] A denied MCP tool is missing from `tools/list` and a direct call to it returns `403`. See [tool policy](MCP_TOOL_POLICY.md).

Every response carries an `X-Request-ID` generated by the gateway; use it to find the matching log lines.

## Known limitations

| Limitation | Why it matters | What to do |
| --- | --- | --- |
| No independent security audit yet | Bugs may exist that tests did not catch. | Review it yourself before protecting sensitive data. |
| Google is the only identity provider; access is an email allowlist | No groups, roles, MFA policy or device checks at the gateway. | Enforce finer permissions in the app using the [identity JWT](IDENTITY_JWT.md). |
| Browser sessions have an idle timeout but no absolute lifetime | An active session can last indefinitely. | Keep `GATEWAY_BROWSER_SESSION_TTL` short; use logout to revoke. |
| MCP tool policy is a denylist | A new or renamed dangerous tool is allowed until you list it. | Review the denylist whenever the upstream tool catalog changes. |
| Tool filtering covers responses to `tools/list` requests only | Resumed or server-initiated streams can still mention denied tool names (calls are still blocked). | Do not rely on the filter to hide that a tool exists. |
| Valkey replication is asynchronous | A Sentinel failover can lose recent writes, including a logout or revocation. | See [high availability](HIGH_AVAILABILITY.md) and [refresh-token families](REFRESH_TOKEN_FAMILIES.md). |
| Restoring an old Valkey backup | Can revive logged-out sessions and revoked or rotated grants. | After a Valkey loss, start empty: users sign in again and MCP clients reauthorize. |
| Sliding MCP refresh families have an idle timeout with no absolute lifetime | A stolen refresh token can sustain rotation indefinitely if its holder refreshes before each idle expiry. | Reuse detection, family revocation and route allowlist checks mitigate this risk. |
| Refresh-token replay grace window (`MCP_REFRESH_REPLAY_GRACE`, default 15 min) | If an attacker uses a stolen refresh token first, the legitimate client's reuse within the window is not treated as theft. | Lower the window, or set `0`, if you prefer stricter detection over fewer forced reauthorizations. |
| One active identity signing key per algorithm | Key rotation has no overlap; apps reject tokens briefly during a change. | Rotate quickly at a quiet time. |
| The gateway cannot check that apps verify the identity JWT | An app that trusts the header blindly is only as safe as its network isolation. | Verify signature, issuer, audience and expiry in every app. |
| Settings are read at startup | A removed user stays allowed until the gateway restarts. | Roll out allowlist changes promptly; revoke sessions with logout if urgent. |

## Reference: built-in protections

- **Browser sign-in:** Google OpenID Connect (OIDC) with PKCE (Proof Key for Code Exchange) and a nonce; state and cross-host login tickets are single-use. Each session cookie is bound to the hostname that issued it. Login starts are rate-limited per client IP. [Browser OIDC](BROWSER_OIDC.md)
- **Logout:** a `POST` to `/logout` must come from the gateway's own origin (checked via `Origin`), so another site cannot log users out. It revokes all of the user's browser sessions.
- **MCP OAuth:** PKCE with `S256` only, explicit consent, tokens bound to one MCP resource and rejected on any other route, allowlist rechecked on every request, rotating refresh tokens with replay detection. The token endpoint checks refresh-token format and MAC before accessing Valkey or its rate limiter. OAuth endpoints apply shared rate limits to requests that pass local token validation. Valkey also caps new dynamic registrations across replicas. A refresh with a verified current token revokes its family when the route policy denies the grant. Authorization requests rejected before sign-in receive a local error. [MCP OAuth](MCP_OAUTH.md)
- **Request bodies:** OAuth token, registration and consent POSTs, along with browser logout POSTs, have a 10-second body read deadline. Proxied MCP and upstream requests use the regular proxy handling for uploads, SSE and WebSockets.
- **Client metadata fetching:** client metadata URLs are fetched only from public IP addresses, without following redirects, with TLS hostname checks and a 64 KiB size limit. Restrict the gateway's outbound network access anyway. [Client metadata](MCP_CIMD.md)
- **Forwarding:** before contacting an upstream, the gateway removes identity hint headers (see [identity JWT reference](IDENTITY_JWT.md#reference)), its own cookies (`__Host-panda-*`, `panda-dev-*`) and, on MCP routes, the `Authorization` header. It rewrites `X-Forwarded-For` with the single client IP it resolved.
- **Paths:** ambiguous or non-canonical paths (for example encoded slashes or dot segments) are rejected before routing, so a path cannot slip past a route boundary.
- **Fail closed:** if Valkey or the rate limiter is unavailable, authentication and OAuth requests fail instead of being allowed, and `/readyz` reports not ready.
