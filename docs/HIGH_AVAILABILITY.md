# High availability

Panda OAuth Gateway is built to run as several identical replicas in front of a replicated Valkey. Replicas running the same version and configuration can serve the same requests, so you can lose a node or restart a pod without interrupting clients. See the [upgrade note](REFRESH_TOKEN_FAMILIES.md#upgrade-and-configure-idle-expiry) for the MCP refresh-token format change.

This guide explains what makes that work and how to deploy it.

## How it works

The gateway process keeps no user state in memory. Everything that must survive a request lives in Valkey:

- browser login flows and sessions;
- MCP OAuth clients, authorization codes, access grants and refresh-token families;
- rate-limit counters.

Everything that must be identical across replicas comes from configuration:

- the route file and environment variables;
- `GATEWAY_SHARED_SECRET`, from which the identity-JWT signing keys and the MCP refresh-token MAC key are derived. Every replica therefore signs with the same keys and publishes the same JWKS. Session cookies are opaque references to records in Valkey, so any replica can validate them.

The only per-replica data is a small cache of MCP client metadata documents, which is rebuilt on demand.

```text
               ingress / load balancer
              /          |           \
      gateway-1     gateway-2     gateway-3      (stateless, any count)
              \          |           /
        Sentinel x3 --> Valkey primary + 2 replicas
```

## What a minimal HA setup needs

| Component | Recommendation | Why |
| --- | --- | --- |
| Gateway replicas | 2 or more, on different nodes | One can be restarted or lost while the other serves traffic. |
| Valkey | 1 primary + 2 replicas | Sessions and tokens survive the loss of the primary. |
| Sentinel | 3 instances, on different nodes | Majority vote to detect a failed primary and promote a replica. |
| `GATEWAY_SHARED_SECRET` | Same persistent value on every replica | Same identity-JWT keys and JWKS everywhere. Generate it once with `openssl rand -base64 32`. |
| Route file and env | Identical on every replica | Any replica must make the same routing and policy decisions. |

## Configure Sentinel mode

```sh
VALKEY_MODE=sentinel
VALKEY_MASTER_NAME=mymaster
VALKEY_SENTINELS=sentinel-1:26379,sentinel-2:26379,sentinel-3:26379
VALKEY_PASSWORD=<data-node password>
# Optional, when Sentinel has its own credentials:
VALKEY_SENTINEL_USERNAME=
VALKEY_SENTINEL_PASSWORD=
```

The gateway asks Sentinel for the current primary and follows it after a failover. In Sentinel mode, MCP refresh-token rotations wait for at least one replica to acknowledge the write (`VALKEY_REFRESH_MIN_REPLICA_ACKS`, default `1`, up to `VALKEY_REFRESH_REPLICA_ACK_TIMEOUT`, default `500ms`). This makes it much less likely that a failover loses a rotation a client has already received.

Any Valkey Sentinel deployment works, for example a Helm chart on Kubernetes or three small VMs.

## Deploy the gateway replicas

On Kubernetes:

- set `replicas: 2` or more and spread pods across nodes (pod anti-affinity or topology spread constraints);
- use a rolling update with `maxUnavailable: 0` so a new pod is ready before an old one stops;
- add a `PodDisruptionBudget` with `minAvailable: 1` so node drains never remove every replica;
- probe `GET /livez` for liveness and `GET /readyz` for readiness, sending a non-application `Host` header such as `panda-probe.invalid` (the container's `healthcheck` subcommand already does this).

Readiness checks that the replica can reach Valkey. A replica that loses Valkey is taken out of the load balancer until it reconnects.

Because routes and settings are read at startup, configuration changes are applied with a rolling restart; with two or more replicas this causes no downtime.

## What happens during failures

| Event | Effect on users |
| --- | --- |
| A gateway replica crashes or is restarted | None. The load balancer sends requests to the remaining replicas; sessions are in Valkey. |
| A node is drained | None, as long as the PodDisruptionBudget keeps one replica running. |
| Valkey primary fails | Sentinel promotes a replica after its failure-detection timeout (a few seconds with typical settings). Requests during the switch may fail briefly; sessions and grants already replicated are kept. |
| Sentinel loses its majority | Reads keep working; MCP refresh-token rotations are refused until quorum returns, to avoid split decisions. |
| All of Valkey is lost | Every user must sign in again and MCP clients must reauthorize. |

Valkey replication is asynchronous. A write acknowledged just before the primary fails can still be lost, and a partitioned old primary is not fenced. In practice this means a client may occasionally need to sign in or reauthorize again; see [refresh-token families](REFRESH_TOKEN_FAMILIES.md) for the details.

## Test failover locally

The repository includes disposable three-node Valkey and Sentinel topologies:

```sh
bash scripts/test-sentinel-failover.sh
bash scripts/test-sentinel-availability.sh
```

They crash the primary, remove replicas and break the Sentinel majority while tokens are being refreshed, then verify recovery. See [Development](DEVELOPMENT.md#4-exercise-sentinel-failover-in-isolation).
