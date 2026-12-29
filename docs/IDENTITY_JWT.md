# Identity JWT and JWKS

When the gateway forwards a request to your app, it can attach a short-lived signed token that says who the user is. Your app verifies the token with the gateway's public keys and then knows the user's stable ID, email and name, without implementing any login of its own. Use this guide when your app needs to create accounts, show "signed in as…", or apply its own permissions.

The token is a JSON Web Token (JWT). The public keys are published as a JSON Web Key Set (JWKS), a standard JSON document most JWT libraries can download and cache on their own.

## How it works

```text
 user --(session cookie or MCP bearer token)--> gateway --(X-Gateway-Identity: <JWT>)--> your app
                                                    |                                        |
                                                    +-- GET /.well-known/jwks.json <---------+
                                                        (public keys, fetched by your app)
```

1. The gateway authenticates the request (browser session or MCP OAuth token) and checks the route's email allowlist.
2. Only then does it sign a fresh JWT for that request, valid for 120 seconds, and put it in a request header.
3. Your app verifies the signature against the JWKS, checks issuer, audience and expiry, and reads the claims.

Before adding the header, the gateway removes any copy of it sent by the client, so a caller cannot forge one. That only helps if your app is reachable **exclusively through the gateway**.

## Prerequisites

- A working browser or MCP route (see the [Quickstart](QUICKSTART.md)).
- A signing secret shared by every gateway replica. Generate it once and store it as a secret, never in Git:

  ```sh
  openssl rand -base64 32
  ```

  ```dotenv
  GATEWAY_SHARED_SECRET=<the generated value>
  ```

  The gateway derives two separate signing keys from it in memory: Ed25519 (algorithm `EdDSA`) and P-256 (algorithm `ES256`).
- `GATEWAY_PUBLIC_URL` set to the gateway's public HTTPS origin, for example `https://auth.example.com`. Plain HTTP is accepted only for `localhost`.
- A JWT library in your app that supports `EdDSA` (or `ES256`, see [below](#apps-that-expect-a-specific-header-or-algorithm)).

## 1. Enable the identity JWT on a route

Add `identity_audience` to the route. It is opt-in: routes without it send no token.

```json
{
  "host": "app.example.com",
  "path_prefix": "/",
  "mode": "browser",
  "upstream": "http://app.internal:3000",
  "allowed_emails": ["alice@example.com"],
  "identity_audience": "urn:example:app"
}
```

Restart the gateway (a rolling restart with several replicas). If the route needs a signing key that is not configured, the gateway refuses to start and names the route.

| Route field | Required | Default | Meaning |
| --- | --- | --- | --- |
| `identity_audience` | yes | none | Value of the `aud` claim. Any identifier without whitespace, up to 255 characters. Unique per app (see [why](#why-each-app-needs-its-own-audience)). |
| `identity_header` | no | `X-Gateway-Identity` | Request header that carries the JWT. Must start with `X-`. |
| `identity_algorithm` | no | `EdDSA` | `EdDSA` or `ES256`. |
| `identity_issuer` | no | `GATEWAY_PUBLIC_URL` | Overrides the `iss` claim with a bare identifier such as `issuer.example.com` (no scheme, path or `/`). |

Works on `browser` and `mcp` routes. `public` and `public_health` routes cannot send identity because they have no user.

## 2. Check the published keys

```sh
curl -fsS https://auth.example.com/.well-known/jwks.json
```

Expected result (values shortened):

```json
{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"3q7Q…","x":"m1Zr…"}]}
```

The JWKS is served only on the host of `GATEWAY_PUBLIC_URL`, including its port. On any other hostname the same path goes to the route as usual. It contains only public key material.

To try it locally, add `GATEWAY_SHARED_SECRET` to `.env` and `"identity_audience": "urn:example:demo"` to the demo route in `config/routes.local.json` from the [Quickstart](QUICKSTART.md), then:

```sh
docker compose -f compose.yaml -f compose.demo.yaml up -d --force-recreate --wait gateway
curl -fsS http://localhost:8080/.well-known/jwks.json
```

This works without Google credentials.

## 3. What your app receives

One request header per proxied request:

```http
X-Gateway-Identity: eyJhbGciOiJFZERTQSIsImtpZCI6IjNxN1Ei…
```

Decoded JWT header:

```json
{ "alg": "EdDSA", "typ": "JWT", "kid": "3q7Q…" }
```

Decoded payload:

```json
{
  "iss": "https://auth.example.com",
  "sub": "109876543210987654321",
  "aud": "urn:example:app",
  "iat": 1800000000,
  "nbf": 1800000000,
  "exp": 1800000120,
  "email": "alice@example.com",
  "email_verified": true,
  "name": "Alice Example"
}
```

| Claim | Meaning |
| --- | --- |
| `iss` | `GATEWAY_PUBLIC_URL`, or the route's `identity_issuer`. |
| `sub` | Google's stable account ID. **Use this as the user key**: it survives email changes. |
| `aud` | The route's `identity_audience`, as a single string. |
| `iat`, `nbf` | Time of signing (Unix seconds). |
| `exp` | `iat` + 120 seconds. |
| `email` | The Google account email that passed the allowlist. |
| `email_verified` | Always `true`; the gateway refuses Google accounts without a verified email. |
| `name` | Google profile name. Omitted when Google did not provide one. |

The same claims are sent for browser and MCP requests, so an MCP server can identify the human behind an AI client. A new token is signed for every request; for WebSockets and streams that means once, at connection time.

## 4. Verify the token in your app

Your app must check all of the following, or the header proves nothing:

- the signature, with a key from the gateway's JWKS URL configured in your app (never a URL taken from the token);
- the algorithm, pinned to the one the route uses;
- `iss` and `aud`, exact match;
- `exp` and `nbf`, with a small clock tolerance (the gateway sets `nbf` to the signing time, so a clock running behind would reject fresh tokens);
- a nonempty `sub`.

### Node.js with `jose`

```sh
npm install jose
```

```js
import { createRemoteJWKSet, jwtVerify } from 'jose';

const JWKS = createRemoteJWKSet(new URL('https://auth.example.com/.well-known/jwks.json'));

export async function gatewayUser(req) {
  const token = req.headers['x-gateway-identity'];
  if (typeof token !== 'string') throw new Error('missing identity token');

  const { payload } = await jwtVerify(token, JWKS, {
    issuer: 'https://auth.example.com',
    audience: 'urn:example:app',
    algorithms: ['EdDSA'],
    requiredClaims: ['sub', 'email', 'exp', 'nbf'],
    clockTolerance: '30s',
  });
  if (payload.email_verified !== true) throw new Error('unverified email');

  return { id: payload.sub, email: payload.email, name: payload.name };
}
```

Call `gatewayUser(req)` in a middleware and answer `401` when it throws. `createRemoteJWKSet` caches the keys and refetches them when it sees an unknown `kid`.

### Go

A common combination is [`github.com/golang-jwt/jwt/v5`](https://github.com/golang-jwt/jwt) with [`github.com/MicahParks/keyfunc/v3`](https://github.com/MicahParks/keyfunc) for the JWKS:

```go
import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
)

type GatewayClaims struct {
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name"`
	jwt.RegisteredClaims
}

// Create once at startup; it caches and refreshes the JWKS in the background.
func NewVerifier(ctx context.Context) (keyfunc.Keyfunc, error) {
	return keyfunc.NewDefaultCtx(ctx, []string{"https://auth.example.com/.well-known/jwks.json"})
}

func GatewayUser(r *http.Request, jwks keyfunc.Keyfunc) (*GatewayClaims, error) {
	claims := &GatewayClaims{}
	_, err := jwt.ParseWithClaims(r.Header.Get("X-Gateway-Identity"), claims, jwks.Keyfunc,
		jwt.WithValidMethods([]string{"EdDSA"}),
		jwt.WithIssuer("https://auth.example.com"),
		jwt.WithAudience("urn:example:app"),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(30*time.Second),
	)
	if err != nil {
		return nil, err
	}
	if claims.Subject == "" || !claims.EmailVerified {
		return nil, errors.New("incomplete gateway identity")
	}
	return claims, nil
}
```

Any other JWT library works the same way: load keys from the JWKS URL, pin the algorithm, require issuer and audience.

## Apps that expect a specific header or algorithm

Some apps already verify a JWT from a reverse proxy and expect a fixed header name, `ES256`, a particular issuer string or a JWKS at a specific path. The route options let the gateway match them without changing the app. In the example below, the app reads `X-Legacy-Jwt-Assertion` and verifies `ES256`; an app built for Pomerium, for instance, would use `X-Pomerium-Jwt-Assertion` as `identity_header`.

```json
{
  "host": "legacy.example.com",
  "path_prefix": "/",
  "mode": "browser",
  "upstream": "http://legacy.internal:8080",
  "allowed_emails": ["alice@example.com"],
  "identity_audience": "legacy.example.com",
  "identity_header": "X-Legacy-Jwt-Assertion",
  "identity_algorithm": "ES256",
  "identity_issuer": "auth.example.com"
}
```

For `ES256`, publish the P-256 key on its own path:

```dotenv
GATEWAY_IDENTITY_ES256_JWKS_PATH=/.well-known/legacy/jwks.json
```

- **Why the extra path:** each JWKS URL serves exactly one key. When `GATEWAY_SHARED_SECRET` is set, the default path serves the `EdDSA` key, so the `ES256` key is published only on this extra path. Without it, `ES256` tokens cannot be verified.
- The path must have the form `/.well-known/<name>/jwks.json` and is served on the `GATEWAY_PUBLIC_URL` host, even when `identity_issuer` says otherwise.
- Then configure the app with the gateway's JWKS URL, the route's issuer and audience.
- Every route's `identity_header` is stripped from incoming requests on **all** routes. To also strip other headers your apps trust (for example a header set by a previous proxy), list them in `GATEWAY_STRIP_IDENTITY_HEADERS` (comma-separated).

## Why each app needs its own audience

All routes share the same signing key, so a token for one app has a valid signature for every app. The audience is the only claim that says which app it was meant for.

- If two apps share an audience, a token captured by one (a compromised app, a debug log, a leaked request) is accepted by the other for its 120-second lifetime, even if the user is not on that app's allowlist.
- The gateway does not enforce uniqueness. Choose a distinct value per application, for example its hostname or `urn:example:<app>`.
- Several routes that point to the same app with the same allowlist may share an audience.

## Keys, replicas and rotation

- **Every replica needs the same `GATEWAY_SHARED_SECRET`.** Keys are derived deterministically, so replicas sign with the same key, publish the same JWKS and the same `kid`. A replica with a different secret would issue tokens your app rejects whenever the load balancer picks it.
- Do not generate the secret at container start. Generate it once, store it in a secret manager or a Kubernetes Secret, and inject it as an environment variable.
- **Rotation has no overlap window.** Only one key per algorithm is active and the JWKS lists only that key. Changing the secret rotates both derived keys at once.
- During a rotation, expect a short burst of rejected tokens: tokens signed by not-yet-updated replicas, plus apps that still cache the old JWKS (the gateway sends `Cache-Control: max-age=60`; most libraries also refetch on an unknown `kid`). Roll out quickly, at a quiet time.
- After a suspected leak, replace the secret immediately; already issued tokens expire within 120 seconds.

### Advanced: key files instead of a derived key

Instead of deriving from the shared secret, you can mount unencrypted PKCS#8 PEM private keys read-only:

| Variable | Key type |
| --- | --- |
| `GATEWAY_IDENTITY_SIGNING_KEY_FILE` | Ed25519 key for `EdDSA` |
| `GATEWAY_IDENTITY_ES256_SIGNING_KEY_FILE` | P-256 key for `ES256` |

A key file takes precedence over the derived key for its algorithm. Mount the same file on every replica.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| Gateway refuses to start: route requires a configured identity signing key | Set `GATEWAY_SHARED_SECRET`, or a key file matching the route's `identity_algorithm`. |
| Gateway refuses to start: shared secret invalid | The value must be standard base64 of exactly 32 bytes, as produced by `openssl rand -base64 32`. |
| JWKS URL returns 404 or the app's own page | Use the exact host and port of `GATEWAY_PUBLIC_URL`. For `ES256`, use `GATEWAY_IDENTITY_ES256_JWKS_PATH`. |
| App sees no token | Check that the route has `identity_audience` and that the app reads the header named in `identity_header`. |
| Signature fails intermittently | Replicas have different secrets or key files. |
| Signature fails after a key change | The app is caching the old JWKS; restart it or wait for its cache to refresh. |
| Signature valid but app rejects the token | Compare the app's expected issuer and audience with the route, and check that both clocks are synchronized. |
| Request answered with `503 identity_unavailable` | The session or grant has no stable Google subject; sign in again or reauthorize the client. |

## Reference

- Token format: compact JWS ([RFC 7515](https://www.rfc-editor.org/rfc/rfc7515)) carrying JWT claims ([RFC 7519](https://www.rfc-editor.org/rfc/rfc7519)); keys published as JWKS ([RFC 7517](https://www.rfc-editor.org/rfc/rfc7517)).
- `EdDSA` keys use `kty: OKP`, `crv: Ed25519` ([RFC 8037](https://www.rfc-editor.org/rfc/rfc8037)). `ES256` keys use `kty: EC`, `crv: P-256` with `x` and `y`.
- `kid` is derived from a SHA-256 hash of the public key, so it is the same on every replica that has the same key.
- Derived keys use HMAC-SHA256 over the shared secret with a separate label per algorithm, so the two keys are independent.
- Headers always removed from incoming requests before forwarding: `X-Gateway-Identity`, `X-Forwarded-Email`, `X-Forwarded-User`, `X-Auth-Request-Email`, `X-Auth-Request-User`, `X-Remote-User`, `Remote-User`, plus every route's `identity_header` and `GATEWAY_STRIP_IDENTITY_HEADERS`.
- `identity_header` cannot be `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto` or `X-Auth-Request-Email`.
- The JWKS response carries `Cache-Control: public, max-age=60`.
- The gateway cannot see whether your app actually verifies the token. An app that trusts the header without verification is only as safe as its network isolation.
