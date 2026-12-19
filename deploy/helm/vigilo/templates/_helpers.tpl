{{/*
Expand the name of the chart.
*/}}
{{- define "vigilo.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "vigilo.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "vigilo.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "vigilo.labels" -}}
helm.sh/chart: {{ include "vigilo.chart" . }}
{{ include "vigilo.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "vigilo.selectorLabels" -}}
app.kubernetes.io/name: {{ include "vigilo.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Component-scoped labels and selector labels
*/}}
{{- define "vigilo.componentLabels" -}}
{{ include "vigilo.labels" .context }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{- define "vigilo.componentSelectorLabels" -}}
{{ include "vigilo.selectorLabels" .context }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{/*
ServiceAccount name
*/}}
{{- define "vigilo.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "vigilo.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Component resource names
*/}}
{{- define "vigilo.ui.fullname" -}}
{{- printf "%s-ui" (include "vigilo.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "vigilo.api.fullname" -}}
{{- printf "%s-api" (include "vigilo.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "vigilo.api.internalFullname" -}}
{{- printf "%s-api-internal" (include "vigilo.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "vigilo.worker.fullname" -}}
{{- printf "%s-worker" (include "vigilo.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "vigilo.greyboxWorker.fullname" -}}
{{- printf "%s-greybox-worker" (include "vigilo.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "vigilo.postgresql.fullname" -}}
{{- printf "%s-postgresql" (include "vigilo.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "vigilo.temporal.fullname" -}}
{{- printf "%s-temporal" (include "vigilo.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "vigilo.mailhog.fullname" -}}
{{- printf "%s-mailhog" (include "vigilo.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Secret names (supports single existingSecret or per-zone existingSecrets)
*/}}
{{- define "vigilo.platformSecretName" -}}
{{- if .Values.secrets.existingSecret }}
{{- .Values.secrets.existingSecret }}
{{- else }}
{{- printf "%s-platform" (include "vigilo.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{- define "vigilo.vaultSecretName" -}}
{{- if .Values.secrets.existingVaultSecret }}
{{- .Values.secrets.existingVaultSecret }}
{{- else if .Values.secrets.existingSecret }}
{{- .Values.secrets.existingSecret }}
{{- else }}
{{- printf "%s-vault" (include "vigilo.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{- define "vigilo.databaseSecretName" -}}
{{- if .Values.secrets.existingDatabaseSecret }}
{{- .Values.secrets.existingDatabaseSecret }}
{{- else if .Values.secrets.existingSecret }}
{{- .Values.secrets.existingSecret }}
{{- else }}
{{- printf "%s-db" (include "vigilo.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{- define "vigilo.modelSecretName" -}}
{{- if .Values.model.existingSecret }}
{{- .Values.model.existingSecret }}
{{- else if .Values.model.secretEnv }}
{{- printf "%s-model" (include "vigilo.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{- define "vigilo.modelConfigMapName" -}}
{{- printf "%s-model" (include "vigilo.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Format a Vigilo image reference (prefixes global.imageRegistry when set).
Usage: include "vigilo.image" (dict "image" .Values.api.image "global" .Values.global "appVersion" .Chart.AppVersion)
*/}}
{{- define "vigilo.image" -}}
{{- $registry := .global.imageRegistry | default "" -}}
{{- $repo := .image.repository -}}
{{- $tag := .image.tag | default .appVersion | default "latest" -}}
{{- if $registry }}
{{- printf "%s/%s:%s" (trimSuffix "/" $registry) $repo $tag }}
{{- else }}
{{- printf "%s:%s" $repo $tag }}
{{- end }}
{{- end }}

{{/*
Resolve greybox-worker image (falls back to api.image, then Chart.AppVersion).
*/}}
{{- define "vigilo.greyboxWorker.image" -}}
{{- $repo := default .Values.api.image.repository .Values.greybox.worker.image.repository -}}
{{- $tag := default .Values.api.image.tag .Values.greybox.worker.image.tag -}}
{{- include "vigilo.image" (dict "image" (dict "repository" $repo "tag" $tag) "global" .Values.global "appVersion" .Chart.AppVersion) }}
{{- end }}

{{/*
Effective Temporal address
*/}}
{{- define "vigilo.temporalAddress" -}}
{{- if .Values.temporal.enabled }}
{{- printf "%s:%v" (include "vigilo.temporal.fullname" .) .Values.temporal.service.port }}
{{- else }}
{{- required "temporal.external.address is required when temporal.enabled is false" .Values.temporal.external.address }}
{{- end }}
{{- end }}

{{/*
Internal API secret-redemption URL (never exposed externally)
*/}}
{{- define "vigilo.internalApiUrl" -}}
{{- printf "http://%s:%v" (include "vigilo.api.internalFullname" .) .Values.api.service.internalPort }}
{{- end }}

{{/*
Effective SMTP host and port
*/}}
{{- define "vigilo.smtpHost" -}}
{{- if .Values.smtp.host }}
{{- .Values.smtp.host }}
{{- else if .Values.mailhog.enabled }}
{{- include "vigilo.mailhog.fullname" . }}
{{- end }}
{{- end }}

{{- define "vigilo.smtpPort" -}}
{{- if .Values.smtp.host }}
{{- .Values.smtp.port }}
{{- else if .Values.mailhog.enabled }}
{{- .Values.mailhog.service.smtpPort }}
{{- end }}
{{- end }}

{{/*
Public UI base URL (used in email links)
*/}}
{{- define "vigilo.uiBaseUrl" -}}
{{- if .Values.api.config.uiBaseUrl }}
{{- .Values.api.config.uiBaseUrl }}
{{- else if and .Values.ingress.enabled (gt (len .Values.ingress.hosts) 0) }}
{{- $scheme := ternary "https" "http" (gt (len .Values.ingress.tls) 0) }}
{{- printf "%s://%s" $scheme (index .Values.ingress.hosts 0).host }}
{{- end }}
{{- end }}

{{/*
NO_PROXY value combining internal service names and optional user overrides
*/}}
{{- define "vigilo.noProxy" -}}
{{- $items := list "localhost" "127.0.0.1" "0.0.0.0" (include "vigilo.api.fullname" .) (include "vigilo.api.internalFullname" .) (include "vigilo.temporal.fullname" .) (include "vigilo.postgresql.fullname" .) ".svc" ".cluster.local" -}}
{{- if .Values.mailhog.enabled }}
{{- $items = append $items (include "vigilo.mailhog.fullname" .) -}}
{{- end }}
{{- if .Values.proxy.extraNoProxy }}
{{- $items = append $items .Values.proxy.extraNoProxy -}}
{{- end }}
{{- join "," $items }}
{{- end }}

{{/*
Grey-box blocked hosts: always include this release's internal K8s Services
in short, namespace-qualified, .svc, and .svc.cluster.local forms so
netguard.host_blocked catches every Kubernetes DNS spelling even when
greybox.allowPrivateTargets is true.
*/}}
{{- define "vigilo.greyboxBlockedHosts" -}}
{{- $svcs := list (include "vigilo.api.fullname" .) (include "vigilo.api.internalFullname" .) (include "vigilo.ui.fullname" .) (include "vigilo.postgresql.fullname" .) (include "vigilo.temporal.fullname" .) -}}
{{- if .Values.mailhog.enabled }}
{{- $svcs = append $svcs (include "vigilo.mailhog.fullname" .) -}}
{{- end }}
{{- $hosts := list -}}
{{- $ns := .Release.Namespace -}}
{{- range $svc := $svcs }}
{{- $hosts = concat $hosts (list $svc (printf "%s.%s" $svc $ns) (printf "%s.%s.svc" $svc $ns) (printf "%s.%s.svc.cluster.local" $svc $ns)) -}}
{{- end }}
{{- if .Values.greybox.blockedHosts }}
{{- $hosts = append $hosts .Values.greybox.blockedHosts -}}
{{- end }}
{{- join "," $hosts }}
{{- end }}

{{/*
PVC names
*/}}
{{- define "vigilo.jobsClaimName" -}}
{{- if .Values.storage.jobs.existingClaim }}
{{- .Values.storage.jobs.existingClaim }}
{{- else }}
{{- printf "%s-jobs" (include "vigilo.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{- define "vigilo.uploadsClaimName" -}}
{{- if .Values.storage.uploads.existingClaim }}
{{- .Values.storage.uploads.existingClaim }}
{{- else }}
{{- printf "%s-uploads" (include "vigilo.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{/*
Render imagePullSecrets block if configured
*/}}
{{- define "vigilo.imagePullSecrets" -}}
{{- with .Values.global.imagePullSecrets }}
imagePullSecrets:
{{- toYaml . | nindent 2 }}
{{- end }}
{{- end }}
