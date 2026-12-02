{{- define "panda-oauth-gateway.validate" -}}
{{- $env := .Values.env -}}
{{- $secretKeys := list "GATEWAY_SHARED_SECRET" "GOOGLE_OIDC_CLIENT_ID" "GOOGLE_OIDC_CLIENT_SECRET" "VALKEY_PASSWORD" "VALKEY_SENTINEL_PASSWORD" -}}
{{- $valkeyKeys := list "VALKEY_MODE" "VALKEY_ADDR" "VALKEY_MASTER_NAME" "VALKEY_SENTINELS" "VALKEY_SENTINEL_USERNAME" -}}
{{- $managed := concat $secretKeys $valkeyKeys -}}
{{- range $managed -}}
{{- if hasKey $env . -}}
{{- fail (printf "Configure %s through secrets, existingSecret or the Valkey settings instead of env." .) -}}
{{- end -}}
{{- end -}}
{{- $publicURL := toString $env.GATEWAY_PUBLIC_URL -}}
{{- $label := "[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?" -}}
{{- $hostPattern := printf "(%s([.]%s)*|[[][0-9A-Fa-f:.]+[]])" $label $label -}}
{{- if not (regexMatch (printf "^https?://%s(:[0-9]{1,5})?$" $hostPattern) $publicURL) -}}
{{- fail "Set env.GATEWAY_PUBLIC_URL to an HTTPS origin such as https://auth.example.com, with no path, query or fragment." -}}
{{- end -}}
{{- $authority := index (urlParse $publicURL) "host" -}}
{{- $authHost := regexReplaceAll ":[0-9]+$" $authority "" | lower -}}
{{- $port := regexFind ":[0-9]+$" $authority | trimPrefix ":" -}}
{{- if and $port (or (lt (atoi $port) 1) (gt (atoi $port) 65535)) -}}
{{- fail "Set env.GATEWAY_PUBLIC_URL with a port between 1 and 65535, or omit the port." -}}
{{- end -}}
{{- if and (hasPrefix "http://" $publicURL) (not (has $authHost (list "localhost" "127.0.0.1"))) -}}
{{- fail "env.GATEWAY_PUBLIC_URL must use HTTPS. HTTP is allowed only for localhost or 127.0.0.1." -}}
{{- end -}}

{{- if and (not .Values.routes.existingConfigMap) (not (trim (default "" .Values.routes.json))) -}}
{{- fail "Set routes.json to the route JSON or routes.existingConfigMap to a ConfigMap with a routes.json key." -}}
{{- end -}}
{{- if .Values.ingress.enabled -}}
{{- if not .Values.ingress.hosts -}}
{{- fail "ingress.enabled requires at least one ingress.hosts entry. Add the auth hostname from env.GATEWAY_PUBLIC_URL." -}}
{{- end -}}
{{- $hosts := list -}}
{{- range .Values.ingress.hosts -}}
{{- $hosts = append $hosts .host -}}
{{- end -}}
{{- if not (has $authHost $hosts) -}}
{{- fail (printf "ingress.hosts must include the auth hostname %s from env.GATEWAY_PUBLIC_URL. Add an exact host entry." $authHost) -}}
{{- end -}}
{{- end -}}

{{- $hpa := .Values.autoscaling -}}
{{- if and $hpa.enabled (gt (int $hpa.minReplicas) (int $hpa.maxReplicas)) -}}
{{- fail "autoscaling.minReplicas must be at most autoscaling.maxReplicas. Increase maxReplicas or lower minReplicas." -}}
{{- end -}}
{{- $keyFiles := list "GATEWAY_IDENTITY_SIGNING_KEY_FILE" "GATEWAY_IDENTITY_ES256_SIGNING_KEY_FILE" -}}
{{- $reserved := concat $managed (list "GATEWAY_PUBLIC_URL" "VALKEY_REFRESH_MIN_REPLICA_ACKS" "GATEWAY_TRUSTED_PROXY_CIDRS") -}}
{{- $explicitKeys := dict -}}
{{- range $keyFiles -}}
{{- $_ := set $explicitKeys . (not (empty (trim (default "" (index $env .))))) -}}
{{- end -}}
{{- $seen := dict -}}
{{- range .Values.extraEnv -}}
{{- if hasKey $seen .name -}}
{{- fail (printf "extraEnv contains %s twice. Keep one entry for each environment variable." .name) -}}
{{- end -}}
{{- $_ := set $seen .name true -}}
{{- if has .name $keyFiles -}}
{{- $_ := set $explicitKeys .name (or (not (empty (trim (default "" .value)))) (not (empty .valueFrom))) -}}
{{- else if has .name $reserved -}}
{{- fail (printf "Configure %s through env, secrets, existingSecret or the Valkey settings instead of extraEnv." .name) -}}
{{- end -}}
{{- end -}}
{{- $maxGateway := ternary $hpa.maxReplicas .Values.replicaCount $hpa.enabled | int -}}
{{- if not .Values.existingSecret -}}
{{- if and (not .Values.secrets.GATEWAY_SHARED_SECRET) (le $maxGateway 1) (not (has true (values $explicitKeys))) -}}
{{- fail "Set secrets.GATEWAY_SHARED_SECRET (generate it with openssl rand -base64 32) or configure a mounted identity PEM key via GATEWAY_IDENTITY_SIGNING_KEY_FILE or GATEWAY_IDENTITY_ES256_SIGNING_KEY_FILE." -}}
{{- end -}}
{{- include "panda-oauth-gateway.validateGatewaySecret" (dict "root" . "data" .Values.secrets "source" "secrets" "multipleGateways" (gt $maxGateway 1)) -}}
{{- end -}}

{{- include "panda-oauth-gateway.validateValkey" . -}}
{{- if .Values.validation.clusterLookups -}}
{{- include "panda-oauth-gateway.validateReferences" . -}}
{{- end -}}
{{- end -}}

{{- define "panda-oauth-gateway.validateGatewaySecret" -}}
{{- $shared := default "" .data.GATEWAY_SHARED_SECRET -}}
{{- if and .multipleGateways (not $shared) -}}
{{- fail "The chart-created Secret requires GATEWAY_SHARED_SECRET because gateway replicaCount or HPA maximum exceeds one. Set secrets.GATEWAY_SHARED_SECRET to a persistent value generated with openssl rand -base64 32." -}}
{{- end -}}
{{- if and $shared (not (regexMatch "^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$" $shared)) -}}
{{- fail (printf "%s has an invalid GATEWAY_SHARED_SECRET. Provide a base64-encoded 32-byte value generated with openssl rand -base64 32." .source) -}}
{{- end -}}
{{- $googleID := trim (default "" .data.GOOGLE_OIDC_CLIENT_ID) -}}
{{- $googleSecret := default "" .data.GOOGLE_OIDC_CLIENT_SECRET -}}
{{- if ne (empty $googleID) (empty $googleSecret) -}}
{{- fail (printf "%s must set both GOOGLE_OIDC_CLIENT_ID and GOOGLE_OIDC_CLIENT_SECRET, or leave both empty." .source) -}}
{{- end -}}
{{- $external := .root.Values.externalValkey -}}
{{- if and (not .root.Values.valkey.enabled) (eq $external.mode "sentinel") (trim (default "" $external.sentinelUsername)) (not .data.VALKEY_SENTINEL_PASSWORD) -}}
{{- fail (printf "%s requires VALKEY_SENTINEL_PASSWORD when externalValkey.sentinelUsername is set. Add the Sentinel user's password." .source) -}}
{{- end -}}
{{- end -}}

{{- define "panda-oauth-gateway.validateValkey" -}}
{{- $ackSetting := "" -}}
{{- if hasKey .Values.env "VALKEY_REFRESH_MIN_REPLICA_ACKS" -}}
{{- $ackSetting = trim (toString .Values.env.VALKEY_REFRESH_MIN_REPLICA_ACKS) -}}
{{- end -}}
{{- if not (has $ackSetting (list "" "0" "1" "2")) -}}
{{- fail "Set env.VALKEY_REFRESH_MIN_REPLICA_ACKS to 0, 1, 2 or an empty string for the mode default." -}}
{{- end -}}
{{- $acks := int $ackSetting -}}
{{- $bundled := .Values.valkey.enabled -}}
{{- $external := .Values.externalValkey -}}
{{- $sentinel := ternary .Values.valkey.sentinel.enabled (eq $external.mode "sentinel") $bundled -}}
{{- if not $sentinel -}}
{{- if gt $acks 0 -}}
{{- fail "Direct Valkey mode uses zero replica ACKs. Set env.VALKEY_REFRESH_MIN_REPLICA_ACKS to 0 or leave it empty." -}}
{{- end -}}
{{- if and (not $bundled) (not $external.addr) -}}
{{- fail "Set externalValkey.addr to a host:port for direct mode." -}}
{{- end -}}
{{- else -}}
{{- if not $ackSetting -}}
{{- $acks = 1 -}}
{{- end -}}
{{- if $bundled -}}
{{- $replicaValues := .Values.valkey.replica -}}
{{- $sentinelValues := .Values.valkey.sentinel -}}
{{- if not $replicaValues.enabled -}}
{{- fail "Bundled Sentinel requires valkey.replica.enabled=true. Enable it or disable valkey.sentinel.enabled for standalone Valkey." -}}
{{- end -}}
{{- $replicas := int $sentinelValues.replicas -}}
{{- $quorum := int $sentinelValues.quorum -}}
{{- if or (le $quorum (int (div $replicas 2))) (gt $quorum $replicas) -}}
{{- fail (printf "valkey.sentinel.quorum must be a majority and at most valkey.sentinel.replicas. Set it between %d and %d for the configured replica count." (add (div $replicas 2) 1) $replicas) -}}
{{- end -}}
{{- if gt $acks (int (sub (int $replicaValues.replicas) 1)) -}}
{{- fail "env.VALKEY_REFRESH_MIN_REPLICA_ACKS exceeds the number of bundled Valkey replicas excluding the primary. Lower the ACK count or increase valkey.replica.replicas." -}}
{{- end -}}
{{- else -}}
{{- if not $external.sentinels -}}
{{- fail "Set externalValkey.sentinels to at least one individual Sentinel host:port endpoint." -}}
{{- end -}}
{{- if not (trim (default "" $external.masterName)) -}}
{{- fail "Set externalValkey.masterName to the master set monitored by your Sentinels." -}}
{{- end -}}
{{- if and (gt $acks 0) (kindIs "invalid" $external.replicaCount) -}}
{{- fail "Set externalValkey.replicaCount to the number of data replicas excluding the primary when replica ACKs are enabled, or set env.VALKEY_REFRESH_MIN_REPLICA_ACKS to 0." -}}
{{- end -}}
{{- if gt $acks (int $external.replicaCount) -}}
{{- fail "env.VALKEY_REFRESH_MIN_REPLICA_ACKS exceeds externalValkey.replicaCount. Lower the ACK count or provision more Valkey data replicas and update the count." -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "panda-oauth-gateway.validateReferences" -}}
{{- $secrets := dict -}}
{{- with .Values.existingSecret -}}
{{- $_ := set $secrets . (list "GATEWAY_SHARED_SECRET") -}}
{{- end -}}
{{- if .Values.valkey.enabled -}}
{{- $valkey := .Subcharts.valkey -}}
{{- $auth := $valkey.Values.auth -}}
{{- if and $auth.enabled $auth.usersExistingSecret -}}
{{- $name := tpl $auth.usersExistingSecret $valkey -}}
{{- $keys := get $secrets $name | default (list) -}}
{{- range $username, $user := $auth.aclUsers -}}
{{- if or (eq $username "default") (not $user.password) -}}
{{- $keys = append $keys (default $username $user.passwordKey) -}}
{{- end -}}
{{- end -}}
{{- $_ := set $secrets $name $keys -}}
{{- end -}}
{{- $sentinel := $valkey.Values.sentinel -}}
{{- if and $sentinel.enabled $sentinel.existingSecret -}}
{{- $name := tpl $sentinel.existingSecret $valkey -}}
{{- $_ := set $secrets $name (concat (get $secrets $name | default (list)) (list $sentinel.passwordKey)) -}}
{{- end -}}
{{- end -}}
{{- if .Values.ingress.enabled -}}
{{- range .Values.ingress.tls -}}
{{- with .secretName -}}
{{- $_ := set $secrets . (concat (get $secrets . | default (list)) (list "tls.crt" "tls.key")) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- $namespace := .Release.Namespace -}}
{{- $routes := .Values.routes.existingConfigMap -}}
{{/* A live ConfigMap LIST returns a list object even in an empty namespace.
     Client-side Helm returns an empty result for both LIST and named GET. */}}
{{- if and (or $secrets $routes) (lookup "v1" "ConfigMap" $namespace "") -}}
{{- range $name, $keys := $secrets -}}
{{- $secret := lookup "v1" "Secret" $namespace $name -}}
{{- if not $secret -}}
{{- fail (printf "Secret %s/%s is missing. Create it before installing with keys: %s." $namespace $name (join ", " (uniq $keys))) -}}
{{- end -}}
{{- $data := $secret.data | default dict -}}
{{- range uniq $keys -}}
{{- if not (get $data .) -}}
{{- fail (printf "Secret %s/%s is missing a non-empty %s key. Add the key before installing." $namespace $name .) -}}
{{- end -}}
{{- end -}}
{{- if eq $name $.Values.existingSecret -}}
{{- $decoded := dict -}}
{{- range list "GATEWAY_SHARED_SECRET" "GOOGLE_OIDC_CLIENT_ID" "GOOGLE_OIDC_CLIENT_SECRET" "VALKEY_SENTINEL_PASSWORD" -}}
{{- $_ := set $decoded . (get $data . | b64dec) -}}
{{- end -}}
{{- include "panda-oauth-gateway.validateGatewaySecret" (dict "root" $ "data" $decoded "source" (printf "Secret %s/%s" $namespace $name)) -}}
{{- end -}}
{{- end -}}
{{- if $routes -}}
{{- $configMap := lookup "v1" "ConfigMap" $namespace $routes -}}
{{- if not $configMap -}}
{{- fail (printf "ConfigMap %s/%s is missing. Create it before installing with a routes.json key." $namespace $routes) -}}
{{- end -}}
{{- if not (trim (get ($configMap.data | default dict) "routes.json")) -}}
{{- fail (printf "ConfigMap %s/%s is missing a non-empty routes.json key. Add the route JSON before installing." $namespace $routes) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
