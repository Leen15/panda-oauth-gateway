![Panda OAuth Gateway. A browser and an MCP client connect through the gateway to a private web app and a private MCP server.](docs/assets/panda-oauth-gateway-banner.png)

**Put Google sign-in in front of your self-hosted apps, and let AI assistants reach your private MCP servers through OAuth, all from one tiny Go binary.**

[Run with Docker](#run-with-docker) · [Routes and policies](docs/PROXY_POLICIES.md) · [MCP OAuth](docs/MCP_OAUTH.md) · [Security model](docs/SECURITY.md)

## Why it exists

You run a handful of private services: an internal dashboard, a task manager, an MCP server you want to use from ChatGPT or Claude. You want three things:

1. **Only specific people get in**, by signing in with their Google account.
2. **AI clients can connect to your MCP servers** with a proper OAuth flow, without you writing an authorization server.
3. **Your apps know who the user is** without implementing login themselves.

Panda OAuth Gateway does exactly this and nothing more. It is small enough to run as a sidecar-sized workload on a single-node cluster or a cheap VPS.

## Lightweight by design

Measured on a production deployment serving several hosts:

| | |
| --- | --- |
| Memory per replica | ~15 MiB resident |
| CPU per replica | ~1 millicore when idle |
| Container image | ~26 MB (static Go binary on Alpine) |
| Code | ~5,400 lines of Go, 3 direct dependencies |
| State | Valkey (single instance, or Sentinel for HA) |

Configuration is a single environment file plus a JSON route file: no control plane, no database, no admin UI.

## Highly available out of the box

An authentication proxy sits in front of everything, so when it goes down every app behind it goes down too. Panda OAuth Gateway is designed so that this never has to happen:

- **Stateless replicas.** The gateway keeps no user state in memory. Run two, three or ten identical replicas behind a load balancer; any of them can serve any request.
- **Shared state in Valkey with Sentinel.** Browser sessions, OAuth grants, refresh-token families and rate limits live in a replicated Valkey. The gateway follows Sentinel to the new primary after a failover.
- **Same keys everywhere.** Identity-JWT signing keys are derived from one shared secret, so every replica signs with the same key and publishes the same JWKS.
- **Zero-downtime operations.** Rolling updates, config changes and node drains do not log anyone out or break connected AI clients.
- **Failure-tested.** The repository ships scripts that crash the Valkey primary, drop replicas and break the Sentinel majority while tokens are being refreshed, then verify recovery.

A typical production setup is 2 gateway replicas plus 3 Valkey nodes and 3 Sentinels, and the whole stack still fits in about 150 MiB of memory. See [High availability](docs/HIGH_AVAILABILITY.md).

## Features

**Browser sign-in for any web app**
- Google OpenID Connect sign-in with a per-route allowlist of email addresses.
- One Google callback URL serves every protected hostname; each host gets its own session cookie.
- Sliding sessions, central logout that ends all of the user's gateway sessions.
- Proxies plain HTTP, WebSockets and Server-Sent Events.

**OAuth for remote MCP servers**
- Built-in OAuth 2.1 authorization server for MCP clients: discovery metadata, authorization code with PKCE, client ID metadata documents (CIMD) or Dynamic Client Registration.
- The user approves access to one specific MCP resource; tokens are short-lived and bound to it, refresh tokens rotate with replay detection.
- Per-route tool denylist, enforced both when the client lists tools and when it calls them.
- Tested with ChatGPT, Claude.ai and Claude Code.

**Identity for your upstream apps**
- Optionally forward a short-lived signed JWT with the user's email to the backend.
- Public keys are published as JWKS, so the app verifies the token without sharing secrets with the gateway.
- Header name, algorithm (EdDSA or ES256), issuer and audience are configurable per route, so existing apps that already verify a proxy JWT can be pointed at the gateway without code changes.
- Example consumer: [Panda Tasker](https://github.com/Leen15/panda-tasker) creates and links its users from this token.

## How it works

```text
  Browser                      AI client (ChatGPT, Claude, ...)
     |                                   |
     |  session cookie                   |  OAuth bearer token
     v                                   v
 +------------------------------------------------+        +---------+
 |              Panda OAuth Gateway               | <----> | Google  |
 |  route by host + path -> check allowlist       |        |  OIDC   |
 |  -> strip credentials -> add identity JWT      |        +---------+
 +------------------------------------------------+
     |                 |                   |
     v                 v                   v
  web app          MCP server            Valkey
 (private)         (private)    (sessions, grants, limits)
```

Each request is matched to a route by hostname and longest path prefix. Browser requests are authenticated with the gateway session cookie, MCP requests with a bearer token issued for that route's resource. The gateway removes its own cookies and tokens before forwarding, so upstream services never see them. Keep upstreams reachable only from the gateway.

## Run with Docker

Save this as `compose.yaml` in an empty directory with Docker Compose available.

```yaml
services:
  valkey:
    image: valkey/valkey:8.1-alpine
    command: ["valkey-server", "--appendonly", "yes"]
    volumes:
      - valkey-data:/data
    healthcheck:
      test: ["CMD", "valkey-cli", "ping"]
      interval: 5s
      timeout: 2s
      retries: 10

  gateway:
    image: ghcr.io/leen15/panda-oauth-gateway:0.1
    environment:
      GATEWAY_PUBLIC_URL: "${GATEWAY_PUBLIC_URL:-http://localhost:8080}"
      GATEWAY_ROUTES_FILE: /etc/panda/routes.json
      GOOGLE_OIDC_CLIENT_ID: "${GOOGLE_OIDC_CLIENT_ID:-}"
      GOOGLE_OIDC_CLIENT_SECRET: "${GOOGLE_OIDC_CLIENT_SECRET:-}"
      VALKEY_MODE: direct
      VALKEY_ADDR: valkey:6379
    ports:
      - "127.0.0.1:8080:8080"
    volumes:
      - ./routes.json:/etc/panda/routes.json:ro
    depends_on:
      valkey:
        condition: service_healthy
    healthcheck:
      test: ["CMD", "/usr/local/bin/panda-oauth-gateway", "healthcheck"]
      interval: 5s
      timeout: 6s
      retries: 10

  demo-app:
    image: python:3.13-alpine
    command: ["python", "-m", "http.server", "8080", "--bind", "0.0.0.0"]
    working_dir: /tmp

volumes:
  valkey-data:
```

Save the following as `routes.json` next to it.

```json
{
  "routes": [
    {
      "host": "demo.localhost",
      "path_prefix": "/",
      "mode": "browser",
      "upstream": "http://demo-app:8080",
      "allowed_emails": ["you@example.com"]
    }
  ]
}
```

```sh
docker compose up -d --wait
curl -fsS http://127.0.0.1:8080/livez
curl -fsS http://127.0.0.1:8080/readyz
curl -i --resolve demo.localhost:8080:127.0.0.1 http://demo.localhost:8080/
```

Expect HTTP 200 on both probes and 401 on the demo route. Valkey stores sessions
and OAuth grants on a named volume. The `main` tags are development builds.

The [full quickstart](docs/QUICKSTART.md) shows how to configure Google sign-in,
verify MCP discovery, and deploy behind HTTPS. Run `docker compose down` to stop
the demo and keep the Valkey volume.

## Run on Kubernetes

The [Helm chart](deploy/helm/panda-oauth-gateway/README.md) runs two gateway replicas and Valkey with Sentinel by default. Release tags `vX.Y.Z` publish chart `X.Y.Z` to `oci://ghcr.io/leen15/charts/panda-oauth-gateway`. The chart selects gateway image `X.Y.Z` by default.

The [minimal profile](deploy/helm/panda-oauth-gateway/examples/values-minimal.yaml) runs one gateway and one standalone Valkey pod. The chart also supports external Valkey and TLS ingress for the auth hostname and protected hosts.

## Configuration

The gateway reads environment variables at startup and loads routes from a JSON file. A minimal browser route that also sends a signed identity JWT (header `X-Gateway-Identity` by default) looks like this:

```json
{
  "routes": [
    {
      "host": "app.example.com",
      "path_prefix": "/",
      "mode": "browser",
      "upstream": "http://app.internal:3000",
      "allowed_emails": ["alice@example.com"],
      "identity_audience": "app.example.com"
    }
  ]
}
```

The variables you will always set:

| Variable | Purpose |
| --- | --- |
| `GATEWAY_PUBLIC_URL` | Public origin of the gateway; Google redirects to `<url>/auth/callback` |
| `GATEWAY_ROUTES_FILE` | Path to the JSON routes file |
| `GOOGLE_OIDC_CLIENT_ID`, `GOOGLE_OIDC_CLIENT_SECRET` | Google OAuth web client |
| `GATEWAY_SHARED_SECRET` | Base64 32-byte secret shared by all replicas |
| `VALKEY_MODE`, `VALKEY_ADDR` | Valkey connection (`direct` or `sentinel`) |
| `GATEWAY_TRUSTED_PROXY_CIDRS` | Your ingress addresses, so client IPs are read correctly |

Every other variable (session lifetime, signing keys, MCP client policy, Sentinel and replication settings) has a sensible default and is documented in [`.env.example`](.env.example) and in the [route guide](docs/PROXY_POLICIES.md).

## Documentation

The [documentation index](docs/README.md) groups every guide by task. The most common entry points:

| I want to… | Read |
| --- | --- |
| Run the demo or deploy behind HTTPS | [Quickstart](docs/QUICKSTART.md) |
| Understand request flow, state and readiness | [Architecture](docs/ARCHITECTURE.md) |
| Run several replicas with Valkey Sentinel | [High availability](docs/HIGH_AVAILABILITY.md) |
| Map hostnames and paths to private services | [Routes and policies](docs/PROXY_POLICIES.md) |
| Configure Google sign-in, cookies and logout | [Browser OIDC](docs/BROWSER_OIDC.md) |
| Connect ChatGPT, Claude or another MCP client | [MCP OAuth](docs/MCP_OAUTH.md), [client metadata](docs/MCP_CIMD.md) |
| Hide MCP tools, understand token rotation | [Tool policy](docs/MCP_TOOL_POLICY.md), [refresh tokens](docs/REFRESH_TOKEN_FAMILIES.md) |
| Let my app verify who the user is | [Identity JWT and JWKS](docs/IDENTITY_JWT.md) |
| Review trust boundaries, build and test | [Security](docs/SECURITY.md), [Development](docs/DEVELOPMENT.md) |

## Scope and limitations

Panda OAuth Gateway is deliberately narrow. Know what it does not do before you depend on it:

- **Google is the only identity provider**, and access rules are email allowlists. There are no groups, roles or device checks.
- **No independent security audit yet.** Run your own review before protecting sensitive data.
- **Routes and settings are read at startup**; changes need a restart (a rolling restart with two or more replicas).
- **MCP tool policy is a denylist**: new tools are allowed unless you list them.
- **Valkey holds all sessions and grants.** Losing it signs everyone out; Valkey traffic has no built-in TLS, so keep it on a private network. Sentinel replication is asynchronous, so a failover can occasionally require an MCP client to reauthorize.
- **One active signing key per algorithm**; key rotation has no overlap window.

## Contributing

Read the [contribution terms](CONTRIBUTING.md) and see [Development](docs/DEVELOPMENT.md) to build and test. Pull requests should include a focused regression test and an update to the relevant guide. When reporting a bug, include the HTTP status, the `X-Request-ID` response header and a redacted log excerpt.

## License

Panda OAuth Gateway is [fair source](https://fair.io) under the [Functional Source License 1.1, Apache 2.0 Future License](LICENSE) ([FSL](https://fsl.software)). Use, modify, and self-host it for free, including for internal business use and paid installation or consulting. Offering a competing commercial product or service requires a commercial license. Request one through the [maintainer's GitHub profile](https://github.com/Leen15). Each version becomes available under Apache 2.0 two years after its release.
