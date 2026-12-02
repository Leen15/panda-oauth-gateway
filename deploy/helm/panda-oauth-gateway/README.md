# Panda OAuth Gateway Helm chart

The chart runs two gateway replicas and the official Valkey chart in Sentinel mode. By default Valkey uses three data pods with one PVC each and three Sentinel pods. Use Helm 3.10 or later and Kubernetes 1.23 or later. Provide a default StorageClass or set `valkey.persistence.storageClass`. For higher availability, provide at least three worker nodes across the intended failure domains. The default hostname spread constraints are advisory.

## Install from OCI

Create a namespace and provision the credentials in it. The example uses files with one credential each, with no trailing newline. Keep the files private and use separate strong passwords for the Valkey data nodes and Sentinel. Generate the gateway signing secret with `openssl rand -base64 32` and keep that value across installs and upgrades.

```sh
kubectl create namespace gateway
kubectl -n gateway create secret generic panda-valkey-credentials \
  --from-file=valkey-password=./secrets/valkey-password \
  --from-file=sentinel-password=./secrets/sentinel-password
kubectl -n gateway create secret generic panda-credentials \
  --from-file=GATEWAY_SHARED_SECRET=./secrets/gateway-shared-secret \
  --from-file=GOOGLE_OIDC_CLIENT_ID=./secrets/google-client-id \
  --from-file=GOOGLE_OIDC_CLIENT_SECRET=./secrets/google-client-secret
```

Prepare `routes.json` using the [route configuration example](../../../config/routes.example.json). Put the protected hosts in the route file and the authentication and protected hosts in the Ingress. For example, save the following as `values.local.yaml` and replace the example hosts, ingress class and TLS Secret name. Configure `GATEWAY_TRUSTED_PROXY_CIDRS` with the addresses of your own ingress hops. Register the authentication origin followed by `/auth/callback` on your Google web client. See the [security model](../../../docs/SECURITY.md) for network isolation and ingress requirements.

```yaml
existingSecret: panda-credentials
env:
  GATEWAY_PUBLIC_URL: https://auth.example.com
ingress:
  enabled: true
  className: nginx
  hosts:
    - host: auth.example.com
    - host: app.example.com
  tls:
    - secretName: panda-tls
      hosts: [auth.example.com, app.example.com]
```

Create the TLS Secret or configure your ingress certificate automation, then replace `X.Y.Z` with a published chart version:

```sh
helm upgrade --install panda oci://ghcr.io/leen15/charts/panda-oauth-gateway \
  --version X.Y.Z --namespace gateway --wait --timeout 10m \
  -f values.local.yaml --set-file routes.json=./routes.json
```

## Configuration

| Values | Purpose |
| --- | --- |
| `env` | Non-secret settings from [`.env.example`](../../../.env.example). Set `GATEWAY_PUBLIC_URL` to the auth origin. If you change the listen port, set `containerPort` to match. |
| `routes.json`, `routes.existingConfigMap` | Inline JSON or an existing ConfigMap with a `routes.json` key. The chart mounts the file at `env.GATEWAY_ROUTES_FILE`. Docker Compose's `GATEWAY_ROUTES_HOST_FILE` is represented by these routes values. |
| `existingSecret`, `secrets` | Use a dedicated Secret in the release namespace or set values for a chart-created Secret. The supported keys are `GATEWAY_SHARED_SECRET`, `GOOGLE_OIDC_CLIENT_ID`, `GOOGLE_OIDC_CLIENT_SECRET`, `VALKEY_PASSWORD` and `VALKEY_SENTINEL_PASSWORD`. Supply both Google credentials to enable sign-in. Use `existingSecret` to keep credentials out of Helm release values. |
| `valkey` | Bundled Valkey, enabled by default. Configure data and Sentinel credentials with `valkey.auth.usersExistingSecret` and `valkey.sentinel.existingSecret` (both default to `<release>-valkey-credentials`). The keys default to `valkey-password` and `sentinel-password` respectively. The gateway queries individual Sentinel pods through the headless Service. |
| `externalValkey` | Connection settings when `valkey.enabled=false`. Set `mode: direct` and `addr`, or `mode: sentinel` with `masterName`, a list of distinct `sentinels` and optionally `sentinelUsername`. Supply required passwords through the gateway Secret. Keep these endpoints on a private network. |
| `replicaCount`, `autoscaling`, `podDisruptionBudget` | Default two gateway replicas with one available during voluntary disruptions. Enable the HPA with `autoscaling.enabled` and a resource metrics API. The chart omits the gateway PDB when the fixed replica count or HPA minimum is below two, so a drain can evict the sole pod. |
| `service`, `ingress`, `serviceAccount` | Service type and port, ingress class and annotations, hosts and TLS, and the gateway service account. Each ingress host defaults to a `/` Prefix path. |
| `resources`, `nodeSelector`, `tolerations`, `affinity`, `topologySpreadConstraints` | Gateway resource settings and placement. Configure Valkey and Sentinel placement under `valkey` and `valkey.sentinel`. |
| `extraEnv`, `extraEnvFrom`, `extraVolumes`, `extraVolumeMounts` | Additional Kubernetes fields, for example to mount an optional signing key from a Secret. Keep extra environment variables distinct from chart-managed names. |

For chart-managed Valkey credentials, clear `valkey.auth.usersExistingSecret`, `valkey.auth.aclUsers.default.passwordKey` and `valkey.sentinel.existingSecret`. Supply separate private values for `valkey.auth.aclUsers.default.password` and `valkey.sentinel.password`. These create the Valkey subchart's auth Secret. The gateway supplies Sentinel's `sentinel` ACL username automatically. See the [upstream Valkey chart](https://github.com/valkey-io/valkey-helm/tree/main/valkey) for more dependency settings.

Leave `env.VALKEY_REFRESH_MIN_REPLICA_ACKS` empty to use one acknowledgment in Sentinel mode. An explicit value must fit the number of available replicas, excluding the primary. The chart sets zero acknowledgments in direct mode. The default acknowledgment timeout is `500ms`. See [High availability](../../../docs/HIGH_AVAILABILITY.md) for how acknowledgments affect failover.

Helm upgrades roll the gateway when chart-managed configuration or credentials change. When replacing an existing Secret or ConfigMap in place, change `rolloutRevision` on the next Helm upgrade or restart the gateway Deployment so it reads the new inputs. Coordinate any external password rotation with the Valkey and Sentinel workloads.

## Size each workload

| Workload | Pod count | Per-pod requests and limits |
| --- | --- | --- |
| Gateway | `replicaCount` or `autoscaling.minReplicas` and `autoscaling.maxReplicas` with the HPA | `resources` |
| Valkey data | `valkey.replica.replicas` counts all data pods, including the primary | `valkey.resources` |
| Sentinel | `valkey.sentinel.replicas`. Set `valkey.sentinel.quorum` to a majority, for example 3 for 5 pods | `valkey.sentinel.resources` |

For example, the following values provision three gateway pods, four data pods (one primary and three replicas), and five Sentinel pods.

```yaml
replicaCount: 3
resources:
  requests: {cpu: 20m, memory: 48Mi}
  limits: {cpu: 250m, memory: 128Mi}
valkey:
  replica:
    replicas: 4
  resources:
    requests: {cpu: 30m, memory: 64Mi}
    limits: {cpu: 300m, memory: 192Mi}
  sentinel:
    replicas: 5
    quorum: 3
    resources:
      requests: {cpu: 15m, memory: 24Mi}
      limits: {cpu: 120m, memory: 80Mi}
```

### Single gateway and standalone Valkey

Download [`examples/values-minimal.yaml`](examples/values-minimal.yaml) and add `-f values-minimal.yaml` before `-f values.local.yaml` in the install command. The profile uses smaller resource settings, one gateway, one persistent Valkey data pod and zero Sentinel pods. It disables `valkey.replica.enabled` and `valkey.sentinel.enabled`. The gateway connects directly to the bundled Valkey Service and uses the data password when Valkey authentication is enabled. Provision only the `valkey-password` key in the bundled Valkey credentials Secret for this profile.

Use this profile for a new instance. The standalone Deployment and replicated StatefulSet use different persistent volume claims. Plan a data migration before switching an existing installation between them.

## Chart and image versions

For a release tag `vX.Y.Z`, the workflow first publishes the gateway image, then sets both `version` and `appVersion` to `X.Y.Z` when packaging the chart for GHCR. The values in the source `Chart.yaml` are placeholders for local Helm commands. Set package visibility to public for unauthenticated installs.

The published chart uses `appVersion` as its default image tag and `IfNotPresent` as its pull policy. Set `image.tag` to override the image version. For advanced testing of unreleased amd64 builds, pin `image.tag: main-<sha8>`.
