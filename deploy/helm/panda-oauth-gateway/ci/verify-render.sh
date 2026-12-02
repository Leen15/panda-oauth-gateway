#!/usr/bin/env bash
set -euo pipefail

if [[ $1 == negative ]]; then
  chart=$2
  assert_render_failure() {
    local name=$1 expected=$2 output
    shift 2
    if output=$(helm template demo "$chart" --namespace gateway -f "$chart/ci/values-common.yaml" "$@" 2>&1); then
      echo "$name: render unexpectedly succeeded" >&2
      exit 1
    fi
    local line
    while IFS= read -r line; do
      if [[ $line == *"$expected"* ]]; then
        printf '%s: %s\n' "$name" "${line#*): }"
        return
      fi
    done <<< "$output"
    printf '%s: expected "%s", got:\n%s\n' "$name" "$expected" "$output" >&2
    exit 1
  }

  assert_render_failure missing-shared-secret 'Set secrets.GATEWAY_SHARED_SECRET' \
    --set replicaCount=1 --set-string secrets.GATEWAY_SHARED_SECRET=
  assert_render_failure missing-shared-secret-with-hpa 'requires GATEWAY_SHARED_SECRET because gateway replicaCount or HPA maximum exceeds one' \
    --set autoscaling.enabled=true,autoscaling.minReplicas=1 \
    --set-string secrets.GATEWAY_SHARED_SECRET=,env.GATEWAY_IDENTITY_SIGNING_KEY_FILE=/keys/identity.pem
  assert_render_failure partial-google-credentials 'set both GOOGLE_OIDC_CLIENT_ID and GOOGLE_OIDC_CLIENT_SECRET' \
    --set-string secrets.GOOGLE_OIDC_CLIENT_ID=render-test-google-only
  assert_render_failure insecure-public-url 'GATEWAY_PUBLIC_URL must use HTTPS' \
    --set-string env.GATEWAY_PUBLIC_URL=http://auth.example.test
  assert_render_failure bad-sentinel-quorum 'valkey.sentinel.quorum must be a majority' \
    --set valkey.sentinel.replicas=5,valkey.sentinel.quorum=2
  assert_render_failure external-sentinel-without-endpoints 'Set externalValkey.sentinels to at least one' \
    --set valkey.enabled=false --set externalValkey.mode=sentinel
  assert_render_failure ingress-missing-auth-host 'ingress.hosts must include the auth hostname auth.example.test' \
    --set ingress.enabled=true --set-string 'env.GATEWAY_PUBLIC_URL=https://auth.example.test,ingress.hosts[0].host=app.example.test'
  assert_render_failure external-replica-acks-too-high 'VALKEY_REFRESH_MIN_REPLICA_ACKS exceeds externalValkey.replicaCount' \
    -f "$chart/ci/external-sentinel.yaml" --set externalValkey.replicaCount=0
  exit 0
fi

scenario=$1
manifest=$2
export EXPECTED_APP_VERSION=$3

context='[.] | . as $docs
  | ($docs | map(select(.kind == "Deployment" and .metadata.labels."app.kubernetes.io/component" == "gateway")) | .[0]) as $gateway
  | $gateway.spec.template.spec as $pod
  | ($pod.containers | map(select(.name == "gateway")) | .[0]) as $container
  | ($container.env | map({(.name): .}) | .[] as $entry ireduce ({}; . * $entry)) as $env
  | ($docs | map(select(.kind == "StatefulSet" and .metadata.labels."app.kubernetes.io/component" == "sentinel")) | .[0]) as $sentinel
  | ($docs | map(select(.kind == "Service" and .metadata.name == $sentinel.spec.serviceName)) | .[0]) as $headless
  | ($docs | map(select(.kind == "Service" and .metadata.labels."app.kubernetes.io/component" == "primary")) | .[0]) as $primary
  | $env.VALKEY_PASSWORD.valueFrom.secretKeyRef as $valkeyRef
  | $env.VALKEY_SENTINEL_PASSWORD.valueFrom.secretKeyRef as $sentinelRef'

read_manifest() {
  yq eval-all --unwrapScalar "$context | ($1)" "$manifest"
}

check() {
  local description=$1
  local expression=$2
  if [[ $(read_manifest "$expression") != true ]]; then
    echo "$scenario: $description" >&2
    exit 1
  fi
}

check 'Gateway probes must use /livez and /readyz' '
  $container.livenessProbe.httpGet.path == "/livez" and
  $container.readinessProbe.httpGet.path == "/readyz"'
if [[ "$scenario" != scaled ]]; then
  check 'Gateway must use the chart appVersion with IfNotPresent' '
    $container.image == ("ghcr.io/leen15/panda-oauth-gateway:" + strenv(EXPECTED_APP_VERSION)) and
    $container.imagePullPolicy == "IfNotPresent"'
fi

case "$scenario" in
  default|ingress|scaled)
    if [[ "$scenario" == scaled ]]; then
      export EXPECTED_SENTINELS=5
    else
      export EXPECTED_SENTINELS=3
    fi
    check 'Sentinel must use the configured replica count and a headless Service' '
      $sentinel.spec.replicas == env(EXPECTED_SENTINELS) and $headless.spec.clusterIP == "None"'
    stateful_set=$(read_manifest '$sentinel.metadata.name')
    service=$(read_manifest '$headless.metadata.name')
    port=$(read_manifest '$headless.spec.ports[0].port')
    endpoints=()
    for ((index = 0; index < EXPECTED_SENTINELS; index++)); do
      endpoints+=("$stateful_set-$index.$service.gateway.svc.cluster.local:$port")
    done
    EXPECTED_ENDPOINTS=$(IFS=,; echo "${endpoints[*]}")
    export EXPECTED_ENDPOINTS
    check 'Gateway must query each Sentinel pod with the Sentinel ACL user' '
      $env.VALKEY_MODE.value == "sentinel" and
      $env.VALKEY_SENTINEL_USERNAME.value == "sentinel" and
      $env.VALKEY_SENTINELS.value == strenv(EXPECTED_ENDPOINTS) and
      $env.VALKEY_REFRESH_MIN_REPLICA_ACKS.value == ""'
    check 'Gateway and Sentinel must read the same Secret key' '
      ($sentinel.spec.template.spec.volumes | map(select(.name == "sentinel-auth")) | .[0].secret) as $auth |
      ($sentinelRef.name == $auth.secretName and $sentinelRef.key == $auth.items[0].key)'
    ;;
  external-direct|external-sentinel)
    check 'External Valkey must disable bundled workloads' '
      ($docs | map(select(.kind == "StatefulSet" or
        .metadata.labels."app.kubernetes.io/component" == "valkey")) | length) == 0'
    ;;
esac

case "$scenario" in
  default)
    check 'Default HA profile must use the bundled credentials and two gateway pods' '
      $valkeyRef.name == "demo-valkey-credentials" and $valkeyRef.key == "valkey-password" and
      $env.VALKEY_MASTER_NAME.value == "mymaster" and $gateway.spec.replicas == 2 and
      ($docs | map(select(.kind == "StatefulSet" and .metadata.labels."app.kubernetes.io/component" == "valkey")) | .[0].spec.replicas) == 3'
    ;;
  minimal)
    check 'Minimal profile must have one gateway, one Valkey and no Sentinel or disruption budget' '
      ($docs | map(select(.kind == "Deployment" and .metadata.labels."app.kubernetes.io/component" == "valkey"))) as $data |
      ($gateway.spec.replicas == 1 and ($data | length) == 1 and $data[0].spec.replicas == 1 and
        ($docs | map(select(.kind == "StatefulSet" or .kind == "PodDisruptionBudget" or .kind == "HorizontalPodAutoscaler" or
          .metadata.labels."app.kubernetes.io/component" == "sentinel" or
          (.metadata.name | contains("-sentinel")))) | length) == 0)'
    service=$(read_manifest '$primary.metadata.name')
    port=$(read_manifest '$primary.spec.ports[0].port')
    export EXPECTED_VALKEY_ADDR="$service.gateway.svc.cluster.local:$port"
    check 'Standalone gateway must use the data Service, credentials and zero replica ACKs' '
      ($docs | map(select(.kind == "Deployment" and .metadata.name == $primary.metadata.name)) |
        .[0].spec.template.spec.containers[0].env | map(select(.name == "VALKEY_PROBE_PASSWORD")) | .[0].valueFrom.secretKeyRef) as $dataRef |
      ($env.VALKEY_MODE.value == "direct" and
        $env.VALKEY_ADDR.value == strenv(EXPECTED_VALKEY_ADDR) and
        $env.VALKEY_REFRESH_MIN_REPLICA_ACKS.value == "0" and $env.VALKEY_SENTINELS == null and
        $valkeyRef.name == "demo-valkey-credentials" and $valkeyRef.key == "valkey-password" and
        $valkeyRef.name == $dataRef.name and $valkeyRef.key == $dataRef.key)'
    ;;
  external-direct)
    check 'External direct must use the configured address and existing inputs' '
      $env.VALKEY_MODE.value == "direct" and $env.VALKEY_ADDR.value == "standalone.example.test:6379" and
      $env.VALKEY_REFRESH_MIN_REPLICA_ACKS.value == "0" and $env.VALKEY_SENTINELS == null and
      $container.envFrom[0].secretRef.name == "gateway-test-credentials" and
      $pod.volumes[0].configMap.name == "gateway-test-routes" and
      ($docs | map(select(.kind == "Secret" or .kind == "ConfigMap")) | length) == 0'
    ;;
  external-sentinel)
    check 'External Sentinel must use the configured master, endpoints and user' '
      $env.VALKEY_MODE.value == "sentinel" and $env.VALKEY_MASTER_NAME.value == "external-primary" and
      $env.VALKEY_SENTINELS.value == "sentinel-0.example.test:26379,sentinel-1.example.test:26379,sentinel-2.example.test:26379" and
      $env.VALKEY_SENTINEL_USERNAME.value == "sentinel-client"'
    ;;
  ingress)
    check 'Gateway must use the generated subchart keys and overridden master' '
      ($docs | map(select(.kind == "Secret" and .metadata.name == $sentinelRef.name)) | .[0]) as $secret |
      ($valkeyRef.name == $sentinelRef.name and
        ($secret.data | keys | sort | join(",")) == (($valkeyRef.key + "," + $sentinelRef.key)) and
        $env.VALKEY_MASTER_NAME.value == "example-primary")'
    check 'Ingress and TLS must cover both hosts and the HPA must control gateway replicas' '
      ($docs | map(select(.kind == "Ingress")) | .[0]) as $ingress |
      (($ingress.spec.rules | map(.host) | join(",")) == "auth.example.test,app.example.test" and
        ($ingress.spec.tls[0].hosts | join(",")) == "auth.example.test,app.example.test" and
        ($docs | map(select(.kind == "HorizontalPodAutoscaler")) | length) == 1 and
        ($gateway.spec | has("replicas") | not))'
    ;;
  scaled)
    EXPECTED_VALUES="$(dirname "$0")/scaled.yaml"
    export EXPECTED_VALUES
    check 'All workloads must honor the replica and resource overrides' '
      load(strenv(EXPECTED_VALUES)) as $values |
      ($docs | map(select(.kind == "StatefulSet" and .metadata.labels."app.kubernetes.io/component" == "valkey")) | .[0]) as $data |
      ($gateway.spec.replicas == $values.replicaCount and $data.spec.replicas == $values.valkey.replica.replicas and
        $container.image == ("ghcr.io/leen15/panda-oauth-gateway:" + $values.image.tag) and
        ($container.resources | sort_keys(..) | to_json) == ($values.resources | sort_keys(..) | to_json) and
        ($data.spec.template.spec.containers[0].resources | sort_keys(..) | to_json) == ($values.valkey.resources | sort_keys(..) | to_json) and
        ($sentinel.spec.template.spec.containers[0].resources | sort_keys(..) | to_json) == ($values.valkey.sentinel.resources | sort_keys(..) | to_json))'
    ;;
  *)
    echo "Unknown scenario: $scenario" >&2
    exit 1
    ;;
esac

echo "$scenario: manifest assertions passed"
