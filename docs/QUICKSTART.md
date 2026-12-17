# Run the gateway locally and prepare an HTTPS deployment

Use Google sign-in to open a private demo app through Panda OAuth Gateway.
You'll need Docker Compose and access to a Google Cloud project where you can
create an OAuth client. For Kubernetes, use the [Helm chart](../deploy/helm/panda-oauth-gateway/README.md).

## 1. Sign in to the demo app

1. Configure your Google Cloud consent screen and create a **Web application**
   OAuth client. Add your Google account to the test users if required.
   Register exactly `http://localhost:8080/auth/callback` as an authorized
   redirect URI. [Google's OAuth setup guide](https://developers.google.com/identity/protocols/oauth2/web-server#creatingcred)
2. From the repository root, copy the demo settings and routes:

   ```sh
   cd examples/quickstart
   cp .env.example .env
   cp routes.example.json routes.local.json
   ```

3. Set `GOOGLE_OIDC_CLIENT_ID` and `GOOGLE_OIDC_CLIENT_SECRET` in `.env`. Generate `GATEWAY_SHARED_SECRET` once with `openssl rand -base64 32` and save it there. The gateway uses it for MCP OAuth when Google credentials are configured.
   In `routes.local.json`, replace `you@example.com` with your lowercase
   Google account address. Git ignores both local files.
4. Start the demo from the same directory:

   ```sh
   docker compose up -d --wait --wait-timeout 60
   ```

5. Open **http://demo.localhost:8080/** in a browser. Sign in with the allowed
   account. After the Google callback, the app opens and shows a directory
   listing served by the private upstream. To see the access check, sign in
   from a separate browser profile with a test account that can use the Google
   OAuth client but isn't in the gateway's allowlist.

Only the gateway port is published on loopback. If your browser needs explicit
local DNS mappings, add the following to your machine's hosts file. Keep
`localhost` available for the Google callback.

```text
127.0.0.1 demo.localhost mcp.localhost
```

To end gateway browser sessions, visit `http://localhost:8080/logout` and
submit the form. See [Browser sign-in](BROWSER_OIDC.md) for details.

## Compare protected and public requests

With the demo running, make two requests without a browser session:

```sh
curl -i --resolve demo.localhost:8080:127.0.0.1 \
  -H 'Accept: application/json' http://demo.localhost:8080/
curl -i --resolve demo.localhost:8080:127.0.0.1 \
  http://demo.localhost:8080/healthz
```

The protected `/` returns `401`. The public `/healthz` returns `200` with
`demo upstream ready`, served by the private demo app through the gateway.
Unlike the gateway's own `/readyz`, this checks that it can reach the app.
Only the exact `/healthz` path is public; the rest still requires sign-in.
The demo is reachable only from your machine.

## 2. Check MCP discovery

Add this second object to the `routes` array in `routes.local.json` and set its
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

## 3. Put the gateway behind HTTPS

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

## 4. Diagnose and stop the demo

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
