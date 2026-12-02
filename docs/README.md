# Panda OAuth Gateway documentation

Not sure where to start? Pick the row that matches what you are trying to do.

## Get started

| Guide | Read it when you want to… |
| --- | --- |
| [Quickstart](QUICKSTART.md) | Run the gateway locally with a demo app, then put it behind HTTPS. |
| [Architecture](ARCHITECTURE.md) | Understand the components, how a request flows and what is stored in Valkey. |

## Protect web apps

| Guide | Read it when you want to… |
| --- | --- |
| [Routes and policies](PROXY_POLICIES.md) | Map hostnames and paths to private services and decide who can reach them. |
| [Browser sign-in with Google](BROWSER_OIDC.md) | Create the Google OAuth client, tune sessions and logout. |
| [Identity JWT](IDENTITY_JWT.md) | Let your app know who the user is by verifying the token the gateway forwards. |

## Connect AI clients to MCP servers

| Guide | Read it when you want to… |
| --- | --- |
| [MCP OAuth](MCP_OAUTH.md) | Connect ChatGPT, Claude or another MCP client to a private MCP server. |
| [MCP client metadata](MCP_CIMD.md) | Control which MCP clients may connect, or publish metadata for your own client. |
| [MCP tool policy](MCP_TOOL_POLICY.md) | Hide or block specific tools exposed by an MCP server. |
| [Refresh tokens](REFRESH_TOKEN_FAMILIES.md) | Understand why a client may be asked to sign in again and tune token replay handling. |

## Run it in production

| Guide | Read it when you want to… |
| --- | --- |
| [High availability](HIGH_AVAILABILITY.md) | Run several replicas with Valkey Sentinel and survive node or Valkey failures. |
| [Security](SECURITY.md) | Review trust boundaries, the deployment checklist and known limitations. |

## Contribute

| Guide | Read it when you want to… |
| --- | --- |
| [Development](DEVELOPMENT.md) | Build from source, run the test suites and find your way around the code. |
