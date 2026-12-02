# MCP Client ID Metadata Documents (CIMD)

With a Client ID Metadata Document (CIMD), an MCP client identifies itself with the URL of a small public JSON file instead of registering first. The URL is the client's `client_id`; the file lists the client's name and the callback URLs it may use. The gateway fetches the file during sign-in, so you store nothing and need no registration step. Read this guide to restrict which hosted clients may connect, or if you are writing a client and want to publish your own document.

For the overall connection flow and the choice between CIMD and Dynamic Client Registration (DCR), start with [MCP OAuth](MCP_OAUTH.md#4-choose-how-clients-identify-themselves).

## Before you start

- A working [MCP OAuth setup](MCP_OAUTH.md).
- The gateway needs outbound HTTPS access to the internet and working public DNS, because it fetches client documents itself.
- If you use a third-party client such as ChatGPT or Claude.ai, it already publishes its document: skip step 1.

## 1. Publish a client document (client authors only)

Serve this JSON at `https://client.example.com/oauth/client-metadata.json`, replacing the host and callbacks with your own. Keep the loopback callback only if your client runs a local callback listener.

```json
{
  "client_id": "https://client.example.com/oauth/client-metadata.json",
  "client_name": "Example MCP Client",
  "redirect_uris": [
    "https://client.example.com/oauth/callback",
    "http://127.0.0.1:48000/callback"
  ],
  "grant_types": ["authorization_code", "refresh_token"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "none"
}
```

Check the raw response without following redirects:

```sh
curl -i https://client.example.com/oauth/client-metadata.json
```

Expect a direct `200` with `Content-Type: application/json`, no `Content-Encoding`, and a `client_id` exactly equal to the URL you requested. A redirect, a compressed body or a different content type makes the gateway reject the client.

## 2. Choose which clients the gateway accepts

By default the gateway accepts a CIMD client on any public domain. To accept only specific clients, list their hosts in the gateway's environment:

```dotenv
MCP_ALLOWED_CLIENT_ID_DOMAINS=chatgpt.com,chat.openai.com,claude.ai,*.partners.example.com
MCP_DCR_ENABLED=false
```

- Each entry is an exact host, or `*.domain` for its subdomains. `*.partners.example.com` allows `a.partners.example.com` but not `partners.example.com` itself; add both if you need both.
- Setting an allowlist turns DCR off unless you set `MCP_DCR_ENABLED=true`. The allowlist does not apply to DCR clients, so turning DCR back on lets any client register.
- Changing the allowlist also affects tokens already issued: a client outside the new list stops working on its next request.
- To find a client's host, try to connect it and read the `client_id` in the gateway's `oauth_cimd_client_rejected` warning.

Restart the gateway after changing these variables.

## 3. Check discovery and authorize

```sh
curl -fsS https://auth.example.com/.well-known/oauth-authorization-server
```

Expect `"client_id_metadata_document_supported": true`. With the example settings above, `registration_endpoint` is absent because DCR is off.

Connect the client to your MCP URL and start authorization. On the consent page, check that the client name and the redirect URL are what you expect before approving.

## Troubleshooting

All CIMD failures return `invalid_client`. The gateway logs an `oauth_cimd_client_rejected` warning with the `request_id`, the `client_id` URL (only if it is a valid public URL) and a `reason`.

| Symptom | Check |
| --- | --- |
| `reason`: client domain is not allowed | Match the host exactly, or add a `*.` entry for subdomains. A parent domain does not cover its subdomains. |
| Document opens in a browser but is rejected | Check the raw response with `curl -i`: redirects, compression and non-JSON content types are refused. Every DNS address of the host must be public. |
| `reason` mentions retrieval failed or timeout | The gateway itself needs public DNS, outbound HTTPS on port 443 and a trusted certificate chain for the client host. |
| Document was just changed | The previous version may be cached for up to 5 minutes per replica (only if the response allowed caching). Retry with a new authorization. |
| Client only supports DCR | Set `MCP_DCR_ENABLED=true`, or remove the domain allowlist. |
| `invalid_request` instead of `invalid_client` | The `redirect_uri` the client sent is not in its document. |

## Reference

### Client ID URL rules

- `https://` only, port 443, a public DNS hostname with at least one dot, lowercase.
- No IP addresses, query string, fragment, user info, percent-encoding, or `.`/`..`/`//` in the path; the path must not be `/`.
- Hostnames ending in `.local`, `.localhost`, `.internal`, `.test`, `.example`, `.invalid` or `.onion` are refused.

### Document rules

- Valid UTF-8 JSON, a single object, no duplicate keys, at most 64 KiB.
- `client_id` equals the document URL exactly. `client_name` is nonempty, at most 120 characters, without leading or trailing spaces.
- `redirect_uris`: 1-10 unique entries, each HTTPS or HTTP on `localhost`, `127.0.0.1` or `::1`. Redirects match exactly, except the port of an HTTP loopback redirect, which may vary.
- `response_types`: absent or only `"code"`.
- `grant_types`: absent, empty, or an array of strings containing `"authorization_code"`. Extra values are ignored; the token endpoint still supports only `authorization_code` and `refresh_token`.
- `token_endpoint_auth_method`: absent, empty or `"none"`. Any other value is accepted only if `token_endpoint_auth_methods_supported` is an array of strings that includes `"none"`; the client is then treated as public. `private_key_jwt` and client secrets are not supported.
- Unknown optional fields (such as `client_uri`, `logo_uri`, `jwks_uri`) are ignored.
- The consent page shows the client name and the actual redirect URI.

### When the document is fetched

- At `/oauth/authorize` and again on the consent page, so a changed or removed document takes effect before approval.
- Never at the token endpoint: code exchange and refresh use the client, redirect, resource and PKCE values already bound to the grant.
- Cached per replica only when the response sends `Cache-Control: max-age`, for at most 5 minutes; `no-store`, `no-cache` and `private` disable caching. At most 128 entries.

### Protection against server-side request forgery

Because the client chooses the URL, a careless fetch could make the gateway call your internal network (server-side request forgery, SSRF). The fetch is restricted:

- DNS is resolved once; the fetch is refused if any of the returned addresses is private, loopback, link-local or otherwise reserved, including IPv4-mapped and transition IPv6 forms.
- The gateway connects to the vetted IP directly while validating the certificate for the original hostname. If one vetted address fails, another from the same answer may be tried.
- No redirects, no environment proxies, port 443 only.
- Timeouts: 5 seconds total, 1 second per connection attempt, 3 seconds each for the TLS handshake and response headers. TLS 1.2 or later.
- Only a `200` with `application/json` and no `Content-Encoding` is accepted.
- Failures never fall back to an unverified redirect. Document bodies are never logged.

Add outbound network restrictions on the gateway as defense in depth.

### Standards

[IETF OAuth Client ID Metadata Document draft](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/).
