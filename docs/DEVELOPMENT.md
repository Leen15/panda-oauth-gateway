# Develop and test the gateway

Use this guide to build Panda OAuth Gateway from source, run its tests and propose a change. The Go test suite covers request handling and the OAuth flows with in-memory test doubles. Separate container-based tests cover the real Valkey and Sentinel behavior. To try the gateway by hand with a browser or MCP client, use the [quickstart](QUICKSTART.md) instead.

## Before you start

- Go 1.26 or newer.
- For the container tests: Docker with the Compose plugin, and network access to pull the Valkey and Go images.
- Run every command from the repository root.

## 1. Run the Go checks

```sh
gofmt -l cmd internal
go vet ./...
go test ./...
go test -race ./...
go build -o bin/panda-oauth-gateway ./cmd/gateway
```

Expected result: `gofmt` prints nothing, and all tests pass. Tests that need real Valkey or Sentinel show `SKIP` until you run the steps below. CI runs the same checks on every pull request.

To run the binary outside Docker, create a route file (for example by copying `config/routes.local.example.json` to `config/routes.local.json`), export the settings the gateway reads at startup, then start it:

```sh
export GATEWAY_ROUTES_FILE="$PWD/config/routes.local.json"
export VALKEY_ADDR=127.0.0.1:16379
./bin/panda-oauth-gateway
```

The gateway reads only environment variables. The `.env` file is used by Docker Compose, not by a native process. A reachable Valkey is required; the next step starts one on `127.0.0.1:16379`.

## 2. Run tests against real Valkey

This starts a disposable Valkey bound to loopback port `16379`, runs the integration tests and deletes it.

```sh
docker compose -p panda-family-test -f compose.yaml -f compose.family-test.yaml up -d --wait valkey
VALKEY_TEST_ADDR=127.0.0.1:16379 go test -count=1 -v ./internal/browser ./internal/storage
docker compose -p panda-family-test -f compose.yaml -f compose.family-test.yaml down -v
```

Expected result: the Valkey cases now run and pass. They cover browser sessions and logout, the refresh-token family scripts, rate limiting and the handling of a missing replica acknowledgment. Sentinel-only cases still skip; they run in step 4. Only Valkey is started, so port `8080` stays free.

## 3. Check gateway probes during an outage

This runs the full stack, stops Valkey and checks that readiness follows it. You need a free loopback port `8080`, a checkout with the default demo settings and empty Google credentials.

```sh
docker compose -p panda-probe-test up -d --build --wait
curl -i http://127.0.0.1:8080/readyz
docker compose -p panda-probe-test stop valkey
curl -i http://127.0.0.1:8080/livez
curl -i http://127.0.0.1:8080/readyz
docker compose -p panda-probe-test up -d --wait valkey
curl -i http://127.0.0.1:8080/readyz
docker compose -p panda-probe-test down -v
```

Expected result: readiness goes from 200 to 503 and back to 200. Liveness stays 200 while the process runs. The container `healthcheck` follows readiness.

## 4. Exercise Sentinel failover in isolation

Each script builds a disposable topology of three Valkey servers, three Sentinels and a Go test runner from [compose.sentinel-test.yaml](../compose.sentinel-test.yaml), publishes no ports, and removes its volumes at the end. Run them one at a time.

```sh
bash scripts/test-sentinel-failover.sh
bash scripts/test-sentinel-availability.sh
```

| Script | What it checks | Detailed log |
| --- | --- | --- |
| `test-sentinel-failover.sh` | Reconnection and state retention after a primary crash, then outcomes when a second crash overlaps ongoing refreshes. | `.tmp/sentinel-test/test-output.log` |
| `test-sentinel-availability.sh` | Refresh behavior while replicas are lost, refusal of token-family changes without a Sentinel majority, and recovery. | `.tmp/sentinel-availability/test-output.log` |

These scripts cover controlled failures only. A refresh that fails during a crash may still have been written; see [refresh-token families](REFRESH_TOKEN_FAMILIES.md) for what replication can and cannot guarantee.

## Contribute a change

See the [contribution terms](../CONTRIBUTING.md) before opening a pull request.

1. Read the [README](../README.md), the guide for the area you are changing, and the [security model](SECURITY.md) if you touch authentication, authorization, proxying, storage or logging.
2. Keep the change focused. Add a regression test next to the code you change.
3. Update the matching guide in `docs/` when behavior, configuration or defaults change.
4. Run the checks in step 1, plus steps 2 to 4 if you changed Valkey or Sentinel code.
5. Open a pull request describing the behavior change and which checks you ran (unit tests, real Valkey, Sentinel scripts, or a real client).

When reporting a bug, include the HTTP status, the `X-Request-ID` response header and a redacted log excerpt. Never paste tokens, cookies or secrets.

## Releases

Choose a release commit on `main` and run `gh release create vX.Y.Z --generate-notes`.
If the tag does not exist, the command tags the tip of the default branch. For
an earlier commit on `main`, add `--target <commit-sha>`. The tag push runs CI
and checks that the commit is reachable from `origin/main`. After CI passes,
the workflow publishes `X.Y.Z`, `X.Y`, and `latest` images for Linux amd64 and
arm64. The workflow then packages and publishes the Helm chart to
`oci://ghcr.io/leen15/charts/panda-oauth-gateway`. Packaging takes both the chart
version and the default image tag from `X.Y.Z`. The versions in the source
`Chart.yaml` serve as placeholders for local Helm commands. If you push the tag
yourself, the workflow creates the GitHub release with generated notes after
publishing the image and chart.

The `main` and `main-<sha8>` image tags are for development builds.

## Project layout

| Path | Contents |
| --- | --- |
| `cmd/gateway` | Entry point: loads configuration, wires components, serves HTTP and implements the `healthcheck` subcommand. |
| `internal/auth` | Authenticator interface and the deny-all fallback used when no sign-in is configured. |
| `internal/browser` | Browser sign-in with Google OIDC, central callback, single-use tickets, sessions and logout. |
| `internal/clientip` | Client IP resolution from trusted proxy hops, used for rate limits and logs. |
| `internal/config` | Environment variable parsing and validation. |
| `internal/identity` | Signing keys derived from the shared secret, identity JWTs and the published JWKS (JSON Web Key Set). |
| `internal/mcpfilter` | MCP JSON-RPC tool policy: request checks, `tools/list` response filtering and audit fields. |
| `internal/mcpoauth` | MCP OAuth authorization server: discovery metadata, client registration and metadata documents, consent, token endpoint and rate limits. |
| `internal/policy` | Route authorization decisions such as the email allowlist. |
| `internal/proxy` | Reverse proxy to upstreams, including credential and header stripping. |
| `internal/routing` | Route file schema, validation and host/path matching. |
| `internal/server` | HTTP dispatch, probes, request IDs and access logging. |
| `internal/storage` | Valkey client (direct and Sentinel), atomic scripts, replica acknowledgments and Sentinel quorum checks. |
| `internal/tokenstate` | Storage contract for refresh-token families, with an in-memory implementation for tests. |
| `internal/webui` | Shared HTML styling and security headers for the gateway's own pages. |

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Valkey tests show `SKIP` | Set `VALKEY_TEST_ADDR` on the `go test` command and confirm the loopback port is listening. Sentinel cases only run through the scripts. |
| A port is already in use | For integration tests, start only Valkey (step 2). Free port `8080` before the probe test. |
| The gateway container is unhealthy | Read the gateway and Valkey logs for that Compose project and check the mounted route file. |
| A real client behaves differently from the tests | Reproduce on an isolated HTTPS deployment with that client. Record the status and request ID, and redact credentials. |
