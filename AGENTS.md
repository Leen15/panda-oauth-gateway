# Contributor guidance

Read the [README](README.md) and the relevant topic guide before changing behavior. Read the [security model](docs/SECURITY.md) before touching authentication, authorization, proxying, storage or logging. Update the documentation and regression tests alongside behavior changes.

## Verification

Run the Go checks from the repository root.

```sh
gofmt -l cmd internal
go vet ./...
go test ./...
go test -race ./...
```

The format check should print nothing. Valkey integration tests require the disposable Compose stack described in [Development](docs/DEVELOPMENT.md). Use only disposable stacks for fault injection. When reporting results, distinguish unit tests, real Valkey integration and end-to-end client checks.

## Implementation

- Keep application packages under `internal/` and configuration parsing in `internal/config`. Reuse existing helpers and pass bounded contexts to network and Valkey operations.
- Deny access on authentication or authorization errors. Verify identity before applying route policy, sanitize proxy headers and strip gateway credentials before forwarding.
- Keep single-use state consumption and multi-key credential transitions atomic. Preserve validated redirect targets and the outbound fetch restrictions for client metadata.
- Keep tokens, authorization codes, cookies, query strings, tool arguments and secrets out of logs. Use structured logging and propagate the gateway-generated request ID.
- Keep credentials and private route configuration outside version control.
