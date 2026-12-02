{{- define "panda-oauth-gateway.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "panda-oauth-gateway.selectorLabels" -}}
app.kubernetes.io/name: {{ default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: gateway
{{- end -}}

{{- define "panda-oauth-gateway.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "panda-oauth-gateway.selectorLabels" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "panda-oauth-gateway.serviceAccount" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "panda-oauth-gateway.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "panda-oauth-gateway.routesName" -}}
{{- default (printf "%s-routes" (include "panda-oauth-gateway.fullname" .)) .Values.routes.existingConfigMap -}}
{{- end -}}

{{- define "panda-oauth-gateway.secretName" -}}
{{- default (printf "%s-credentials" (include "panda-oauth-gateway.fullname" .)) .Values.existingSecret -}}
{{- end -}}

{{- define "panda-oauth-gateway.valkeyEnv" -}}
{{- if .Values.valkey.enabled -}}
{{- $valkey := .Subcharts.valkey -}}
{{- $sentinel := $valkey.Values.sentinel -}}
{{- if $valkey.Values.tls.enabled -}}
{{- fail "The gateway requires bundled Valkey with valkey.tls.enabled=false" -}}
{{- end -}}
{{- if $sentinel.enabled -}}
{{- if and (ne (toString .Values.env.VALKEY_REFRESH_MIN_REPLICA_ACKS) "") (ge (int .Values.env.VALKEY_REFRESH_MIN_REPLICA_ACKS) (int $valkey.Values.replica.replicas)) -}}
{{- fail "VALKEY_REFRESH_MIN_REPLICA_ACKS cannot exceed the number of bundled Valkey replicas excluding the primary" -}}
{{- end -}}
{{- $statefulSet := include "valkey.sentinel.fullname" $valkey -}}
{{- $headless := include "valkey.sentinel.headlessServiceName" $valkey -}}
{{- $endpoints := list -}}
{{- range $index := until (int $sentinel.replicas) -}}
{{- $endpoints = append $endpoints (printf "%s-%d.%s.%s.svc.%s:%d" $statefulSet $index $headless $.Release.Namespace $valkey.Values.clusterDomain (int $sentinel.port)) -}}
{{- end }}
- name: VALKEY_MODE
  value: sentinel
- name: VALKEY_MASTER_NAME
  value: {{ $sentinel.masterSet | quote }}
- name: VALKEY_SENTINELS
  value: {{ join "," $endpoints | quote }}
- name: VALKEY_SENTINEL_USERNAME
  value: sentinel
- name: VALKEY_SENTINEL_PASSWORD
  valueFrom:
    secretKeyRef:
      {{- if $sentinel.existingSecret }}
      name: {{ tpl $sentinel.existingSecret $valkey | quote }}
      key: {{ $sentinel.passwordKey | quote }}
      {{- else }}
      name: {{ include "valkey.fullname" $valkey }}-auth
      key: sentinel-password
      {{- end }}
{{- else }}
- name: VALKEY_MODE
  value: direct
- name: VALKEY_ADDR
  value: {{ printf "%s.%s.svc.%s:%d" (include "valkey.fullname" $valkey) .Release.Namespace $valkey.Values.clusterDomain (int $valkey.Values.service.port) | quote }}
{{- end }}
{{- if $valkey.Values.auth.enabled }}
{{- $auth := $valkey.Values.auth }}
{{- $user := required "Bundled Valkey auth requires valkey.auth.aclUsers.default" (index $auth.aclUsers "default") }}
- name: VALKEY_PASSWORD
  valueFrom:
    secretKeyRef:
      {{- if $auth.usersExistingSecret }}
      name: {{ tpl $auth.usersExistingSecret $valkey | quote }}
      key: {{ default "default" $user.passwordKey | quote }}
      {{- else }}
      name: {{ include "valkey.fullname" $valkey }}-auth
      key: default-password
      {{- end }}
{{- else }}
- name: VALKEY_PASSWORD
  value: ""
{{- end }}
{{- else }}
{{- $external := .Values.externalValkey }}
- name: VALKEY_MODE
  value: {{ $external.mode | quote }}
{{- if eq $external.mode "direct" }}
- name: VALKEY_ADDR
  value: {{ required "externalValkey.addr is required in direct mode" $external.addr | quote }}
{{- else if eq $external.mode "sentinel" }}
{{- if not $external.sentinels }}
{{- fail "externalValkey.sentinels must list the individual Sentinel endpoints" }}
{{- end }}
- name: VALKEY_MASTER_NAME
  value: {{ required "externalValkey.masterName is required in sentinel mode" $external.masterName | quote }}
- name: VALKEY_SENTINELS
  value: {{ join "," $external.sentinels | quote }}
- name: VALKEY_SENTINEL_USERNAME
  value: {{ $external.sentinelUsername | quote }}
{{- else }}
{{- fail "externalValkey.mode must be direct or sentinel" }}
{{- end }}
{{- end }}
{{- end -}}
