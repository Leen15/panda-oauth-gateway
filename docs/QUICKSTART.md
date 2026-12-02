# Run the gateway locally and prepare an HTTPS deployment

Start with the included HTTP demo to see where Panda OAuth Gateway sends requests and when it denies access. Then add Google sign-in and check Model Context Protocol (MCP) discovery. Use the HTTPS steps when a remote client needs to reach the gateway from outside your machine.

## 1. Start the disposable demo

### Run with Docker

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

### Optional forwarding check without Google

To check the whole proxy path before setting up Google, add this object to the existing `routes` array in `routes.json`. This opens just one loopback demo endpoint. Leave the existing protected route in place.

```json
{
  "host": "demo.localhost",
  "path_prefix": "/healthz",
  "upstream": "http://demo-app:8080",
  "mode": "public_health"
}
```

```sh
docker compose exec -T demo-app \
  sh -c 'printf "demo upstream ready\n" > /tmp/healthz'
docker compose up -d --force-recreate --wait gateway
curl -fsS --resolve demo.localhost:8080:127.0.0.1 http://demo.localhost:8080/healthz
```

Expect `demo upstream ready`, the file contents served by the private demo container through the gateway. The HTTP probe `/readyz` checks Valkey, whereas this request checks forwarding to the upstream. Remove the added route and recreate the gateway to close the exception.

## 2. Sign in to the demo app

1. Configure your Google Cloud consent screen and create a **Web application** OAuth client. Add your Google account to the test users if required. Register exactly `http://localhost:8080/auth/callback` as an authorized redirect URI. [Google's OAuth setup guide](https://developers.google.com/identity/protocols/oauth2/web-server#creatingcred)
2. Create a private `.env` next to `compose.yaml` and set `GOOGLE_OIDC_CLIENT_ID` and `GOOGLE_OIDC_CLIENT_SECRET`. In `routes.json`, replace the sample `allowed_emails` entry with your lowercase Google account address.
3. Recreate the gateway to apply the environment and route file.

```sh
docker compose up -d --force-recreate --wait gateway
```

Open **http://demo.localhost:8080/** in a browser. The browser goes through `http://localhost:8080/auth/login`, Google, the central callback, and the demo hostname's session endpoint. Expect a directory listing. Try an unlisted test account in a separate browser profile to check the route's denial. To end gateway browser sessions, visit `http://localhost:8080/logout` and submit the form. See [Browser sign-in](BROWSER_OIDC.md).

If your browser needs explicit local DNS mappings, add the following line to your machine's hosts file. Keep `localhost` available for the central callback.

```text
127.0.0.1 demo.localhost mcp.localhost
```

## 3. Check MCP discovery

Add this second object to the `routes` array in `routes.json` and set its
allowlist. With Google configured, the gateway can advertise this resource and
its authorization server before you deploy the MCP backend.

```json
{
  "host": "mcp.localhost",
  "path_prefix": "/mcp/default/",
  "mode": "mcp",
  "upstream": "http://mcp-server:8080",
  "allowed_emails": ["you@example.com"],
  "mcp_tool_policy": "allow_all"
}
```

Recreate the gateway with `docker compose up -d --force-recreate --wait gateway`.

```sh
curl -fsS http://localhost:8080/.well-known/oauth-authorization-server
curl -fsS --resolve mcp.localhost:8080:127.0.0.1 \
  http://mcp.localhost:8080/.well-known/oauth-protected-resource/mcp/default/
curl -i --resolve mcp.localhost:8080:127.0.0.1 \
  http://mcp.localhost:8080/mcp/default/
```

Expect 200 for both documents and 401 for the resource request, with a `WWW-Authenticate: Bearer` challenge pointing at the second document. The issuer is `http://localhost:8080`. The placeholder service `mcp-server:8080` must be replaced with or provided by a reachable MCP upstream for authenticated tool requests. The gateway preserves the request path, so the upstream must serve the configured path.

## 4. Put the gateway behind HTTPS

For a self-hosted setup, you need DNS and TLS for the authentication hostname and each application hostname, an ingress that preserves the inbound Host, and a private network for the upstreams and Valkey. The names below are placeholders for names you control.

| Role | Example URL | Where it goes |
| --- | --- | --- |
| Central authentication | `https://auth.example.com` | HTTPS ingress → gateway |
| Browser app | `https://app.example.com/` | HTTPS ingress → gateway → app |
| MCP resource | `https://mcp.example.com/mcp/default/` | HTTPS ingress → gateway → MCP server |

1. In your HTTPS ingress, send all three hosts to the gateway. For ingress on the same host as Compose, use `127.0.0.1:8080`. For an ingress container attached to the gateway's private network, use the gateway service's HTTP port. Preserve Host and configure `GATEWAY_TRUSTED_PROXY_CIDRS` for the actual controlled peer addresses.
2. Set `GATEWAY_PUBLIC_URL=https://auth.example.com` and register `https://auth.example.com/auth/callback` on your Google web client. Fill in the client ID and secret in the deployment environment.
3. Copy the local route template to your private route file. Change `demo.localhost` and `mcp.localhost` to the public hostnames above, set each `upstream` to a reachable private origin, and set each allowlist. On your MCP route, set a denylist or explicitly select `mcp_tool_policy: "allow_all"`. Use the [route guide](PROXY_POLICIES.md) for all fields.
4. Recreate the gateway with the new settings. Confirm the upstream ports have no alternate public entry point and run discovery through ingress.

```sh
curl -fsS https://auth.example.com/.well-known/oauth-authorization-server
curl -i https://mcp.example.com/mcp/default/
```

The first response should report the HTTPS issuer. The second should return 401 with an HTTPS metadata URL for the MCP host. In a compatible MCP client, add `https://mcp.example.com/mcp/default/`, complete Google sign-in and consent, then list tools and call a harmless one. The loopback demo can test discovery locally. Use an isolated, remotely reachable HTTPS deployment for remote clients. [MCP OAuth](MCP_OAUTH.md)

## 5. Diagnose and stop the demo

```sh
docker compose logs --tail=50 gateway
docker compose down
```

| What you see | What to check |
| --- | --- |
| `/livez` works, `/readyz` returns 503 | Check the `valkey` service and its network connection from the gateway. |
| Google reports `redirect_uri_mismatch` | Compare the registered URI to `GATEWAY_PUBLIC_URL` plus `/auth/callback`, including the scheme and port. |
| 401 from a browser API call | Open the app in a browser to establish a session. Automatic sign-in starts on an HTML GET. |
| 403 after sign-in | Verify the selected Google account, provider consent settings, and route allowlist. |
| 404 on discovery | Check Google enablement, the hostname, and the configured MCP path. |
| 502 after authorization | Check the upstream service name, port, and network. |

`down` preserves the Valkey volume. Use `down -v` only when you want to delete that project's persisted session and OAuth state. See [Development](DEVELOPMENT.md) for disposable Valkey outage and Sentinel tests and [Security](SECURITY.md) before exposing protected services.
