{{- define "nullsec.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "nullsec.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "nullsec.labels" -}}
app.kubernetes.io/part-of: nullsec
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}

{{- define "nullsec.serverUrl" -}}
{{- if .Values.server.externalUrl -}}
{{- .Values.server.externalUrl -}}
{{- else -}}
http://{{ include "nullsec.fullname" . }}-server:{{ .Values.server.service.port }}
{{- end -}}
{{- end -}}
