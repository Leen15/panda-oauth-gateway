# Browser sign-in with Google

This guide puts Google sign-in in front of a private web app. Users open the app's normal URL, sign in with Google, and the gateway lets them through only if their verified Google email is on the route's allowlist. You need it for every `browser` route. The same Google client also powers the Google step of [MCP OAuth](MCP_OAUTH.md).

The gateway uses OpenID Connect (OIDC), the identity layer on top of OAuth 2.0 that Google offers for "Sign in with Google". Your app does not implement any login: it only receives requests from signed-in, allowed users.

## Before you start

- A running gateway with Valkey (see the [Quickstart](QUICKSTART.md)).
- A private web app the gateway can reach.
- A Google account with access to the [Google Cloud console](https://console.cloud.google.com/).
- For a deployment: HTTPS and DNS for the gateway's own hostname (for example `auth.example.com`) and for each app hostname (for example `app.example.com`), all pointing at the gateway. Without public DNS, use the [local demo](QUICKSTART.md#2-sign-in-to-the-demo-app).

## Set up Google sign-in

### 1. Create the Google OAuth client

1. In the Google Cloud console, open **APIs & Services → OAuth consent screen** and configure it. While the app is in **Testing** status, add every user who should sign in as a test user.
2. Open **APIs & Services → Credentials → Create credentials → OAuth client ID** and choose **Web application**.
3. Under **Authorized redirect URIs**, add exactly `https://auth.example.com/auth/callback`: your `GATEWAY_PUBLIC_URL` followed by `/auth/callback`. You do not need authorized JavaScript origins; the gateway talks to Google server-side.
4. Copy the client ID and client secret.

The gateway requests the `openid`, `email` and `profile` scopes. Google's own guide: [Creating authorization credentials](https://developers.google.com/identity/protocols/oauth2/web-server#creatingcred).

### 2. Configure the gateway

Add these to the gateway's private environment (`.env` with Compose, a Secret on Kubernetes):

```dotenv
GATEWAY_PUBLIC_URL=https://auth.example.com
GOOGLE_OIDC_CLIENT_ID=1234567890-abc.apps.googleusercontent.com
GOOGLE_OIDC_CLIENT_SECRET=replace-with-your-client-secret
GATEWAY_SHARED_SECRET=<value generated once with openssl rand -base64 32>
GATEWAY_BROWSER_SESSION_TTL=8h
```

- Set both Google variables or neither. Setting only one fails startup. With neither, browser sign-in and MCP OAuth are off and protected routes always return `401`. With both configured, supply `GATEWAY_SHARED_SECRET` for MCP OAuth.
- `GATEWAY_PUBLIC_URL` is the origin only: scheme, host and optional port, no path, no trailing slash.
- Every replica needs the same values, the same route file and the same Valkey.

### 3. Add a browser route

```json
{
  "routes": [
    {
      "host": "app.example.com",
      "path_prefix": "/",
      "upstream": "http://app:8080",
      "mode": "browser",
      "allowed_emails": ["alice@example.com"],
      "preserve_host": true
    }
  ]
}
```

Emails must be lowercase. All route fields are described in [Routes and policies](PROXY_POLICIES.md#route-fields). Make sure your ingress sends both `app.example.com` and `auth.example.com` to the gateway with the original `Host` header.

### 4. Restart and test

Restart the gateway, then check:

```sh
curl -i https://app.example.com/
```

Expect `401`: scripts and API calls are never redirected. Now open `https://app.example.com/` in a browser. Expect a redirect to Google, then back to the app. A Google account that is not on the allowlist gets `403` after signing in.

### Local HTTP mode

For a local test without TLS, use `GATEWAY_PUBLIC_URL=http://localhost:8080` and register `http://localhost:8080/auth/callback` in Google. In HTTP mode:

- every route host must be `localhost`, a `*.localhost` name, `127.0.0.1` or `::1`, otherwise startup fails;
- app URLs must use the same port as `GATEWAY_PUBLIC_URL` (for example `http://demo.localhost:8080`).

Deployed routes must use HTTPS. In HTTPS mode, app URLs must not contain an explicit port, not even `:443`.

## Sessions

After sign-in, the browser holds a session cookie for that app's hostname. The cookie is only an opaque random ID; the session itself lives in Valkey, so any replica can validate it and you can revoke it centrally.

### Lifetime and renewal

`GATEWAY_BROWSER_SESSION_TTL` is an **idle timeout**: a session ends when it has not been used for about that long. Active sessions are extended automatically ("sliding" renewal) and have no absolute maximum age.

- Format: a Go duration such as `30m`, `8h` or `720h`. Default `8h`.
- Allowed range: `5m` to `2160h` (90 days). Values outside it fail startup.
- To limit write traffic, the gateway does not extend the session on every request. It extends it only once a renewal interval has passed, where the interval is half the TTL, capped at 24 hours.

Because of that interval, an idle session can end somewhat earlier than the full TTL:

| `GATEWAY_BROWSER_SESSION_TTL` | Renewal interval | Session ends after this much inactivity |
| --- | --- | --- |
| `8h` (default) | 4h | between 4h and 8h |
| `24h` | 12h | between 12h and 24h |
| `720h` (30 days) | 24h | between 29 and 30 days |

The allowlist is checked again on every request, not only at sign-in. Route changes take effect after a restart, so removing an email from `allowed_emails` locks that user out on the next request, even with a valid session.

### Multiple hostnames, one callback

You can protect any number of app hostnames, even on different parent domains (`app.example.com`, `dashboard.example.org`), with the single Google redirect URI on the gateway's own host:

1. A user opens `app.example.com`. The gateway sends the browser to `auth.example.com`, which runs the Google sign-in.
2. Google returns to `auth.example.com/auth/callback`. The gateway checks the email against the `app.example.com` route and sends the browser back to `app.example.com` with a one-time ticket.
3. `app.example.com` exchanges the ticket for its own session cookie.

Each hostname has its own session. Signing in on `app.example.com` does not sign the user in on `dashboard.example.org`. The first visit there goes through Google again, which is usually a quick redirect because the user is already signed in to Google. A session cookie copied to another hostname is rejected, even when that host allows the same email.

### Log out

Users log out at the gateway's own host:

```text
https://auth.example.com/logout
```

The page shows a **Log out everywhere** button. Submitting it ends **all** of that user's browser sessions on every protected hostname. You can link to this URL from your apps.

- If the gateway does not recognize the user on its own host (for example after a long absence), it first asks them to sign in with Google, then shows the logout page.
- Logout does not sign the user out of Google itself.
- Logout does not revoke MCP OAuth grants. AI clients connected through [MCP OAuth](MCP_OAUTH.md) keep working.
- There is no per-app logout endpoint.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `401` from `curl` or an API call | Expected without a session. Only browser page loads (`GET` with `Accept: text/html`) are redirected to sign-in. |
| `redirect_uri_mismatch` at Google | The redirect URI in Google must equal `GATEWAY_PUBLIC_URL` + `/auth/callback`, including scheme and port. |
| `400 unknown login target` | The app hostname is not a `browser` route, or an HTTPS URL contains a port. |
| `401` after returning from Google | The sign-in flow expired or was used twice, or a cookie was blocked. Start again from the app URL in a single tab. |
| `403` after returning from Google | The account's email is not in that route's `allowed_emails`, or it is not lowercase there. |
| `429 too many login requests` | More than 60 sign-in starts per minute from one client IP. Behind a proxy, check `GATEWAY_TRUSTED_PROXY_CIDRS` so users are not all counted as the ingress IP. |
| Signed in on one app, asked again on another | Expected: each hostname has its own session. |
| Logout page asks for Google sign-in | The gateway's logout cookie on its own host expired. Sign in, then press **Log out everywhere**. |
| Startup fails with `insecure OIDC` | HTTP mode with a non-local hostname. Use HTTPS, or `localhost` / `*.localhost` names for local tests. |

## How it works in detail

### Sign-in sequence

```text
1. Browser   GET https://app.example.com/private
   Gateway   sets a short-lived flow cookie on app.example.com,
             redirects to https://auth.example.com/auth/login
2. Gateway   stores state, nonce and PKCE verifier in Valkey,
             redirects to Google
3. Google    redirects to https://auth.example.com/auth/callback
4. Gateway   consumes the state, verifies the Google ID token,
             checks the route allowlist, issues a 45-second one-time ticket,
             redirects to https://app.example.com/.panda/consume?ticket=...
5. Gateway   checks the flow cookie, consumes the ticket, rechecks the allowlist,
             sets the session cookie, redirects to /private
```

### Security properties

- **Google response.** PKCE (Proof Key for Code Exchange) with `S256`, a `state` value bound to a cookie, and a `nonce`. The ID token's signature, issuer, audience and expiry are verified, and `email_verified` must be true. Identity never comes from request headers or parameters.
- **One-time values.** State and tickets are deleted atomically when read, so they cannot be replayed. Lifetimes: flow cookie 10 minutes, state 5 minutes, ticket 45 seconds.
- **Ticket binding.** A ticket is only accepted on the hostname it was issued for, together with that browser's flow cookie. A stolen ticket URL alone is useless.
- **Random IDs.** Session IDs, state and tickets carry 256 bits of randomness. Session IDs are stored in Valkey only as SHA-256 hashes, so a Valkey dump does not reveal usable cookies.
- **Caching.** Sign-in responses use `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. The ticket travels in a query string, so keep query strings out of your ingress access logs.
- **Rate limit.** 60 sign-in starts per minute per client IP.
- **One sign-in at a time.** There is one state cookie per browser, so parallel sign-ins in several tabs can make one of them fail. It fails safely; retry it.
- **Failover.** Valkey Sentinel replication is asynchronous, so a failover at the wrong moment can lose a just-issued session or let a just-consumed ticket reappear. See [High availability](HIGH_AVAILABILITY.md).

### Cookies

| Cookie (HTTPS) | Local HTTP name | Host | Lifetime | Purpose |
| --- | --- | --- | --- | --- |
| `__Host-panda-session` | `panda-dev-session` | Each app host | `GATEWAY_BROWSER_SESSION_TTL`, sliding | The session |
| `__Host-panda-flow` | `panda-dev-flow` | Each app host | 10 minutes | Binds a sign-in to this browser |
| `__Host-panda-state` | `panda-dev-state` | Gateway host | 5 minutes | Google `state` check |
| `__Host-panda-logout` | `panda-dev-logout` | Gateway host | `max(8h, TTL)`, sliding | Identifies the user for logout only |

All cookies are `HttpOnly`, `SameSite=Lax`, `Path=/`, with no `Domain`, so they never leak to sibling subdomains. On HTTPS they are also `Secure`. The gateway removes all of them before forwarding a request; your app's own cookies are untouched.

The logout cookie cannot open any protected route, not even on the gateway host. It only spares users a Google round trip when they log out.

### Logout and revocation

- `GET /logout` shows the form. `POST /logout` performs it and only accepts requests whose `Origin` header is exactly `GATEWAY_PUBLIC_URL`, which blocks cross-site logout.
- The pages are sent with `no-store`, a Content Security Policy (CSP) that allows forms only to the same origin, and framing disabled.
- Valkey keeps an index of each user's browser credentials (sessions and logout cookies). Logout deletes every entry in it in one atomic step.
- A sign-in that was still in progress when the user logged out cannot complete: its ticket is tied to the logout credential that was just deleted. Signing in with Google again after logout is a new sign-in and works normally.
- Cookies on other hostnames stay in the browser after logout but no longer match a session.
- Each user can hold at most 1024 live browser credentials. Expired ones are pruned automatically. At the limit, new sign-ins fail with `503` until some expire or the user logs out everywhere.

### Gateway endpoints

| Method | Path | Host | Purpose |
| --- | --- | --- | --- |
| GET | `/auth/login` | Gateway host | Start the Google sign-in |
| GET | `/auth/callback` | Gateway host | Google redirect URI, shared with MCP OAuth |
| GET | `/.panda/consume` | App host | Exchange the one-time ticket for a session |
| GET | `/logout` | Gateway host | Logout form |
| POST | `/logout` | Gateway host | End all of the user's browser sessions |
