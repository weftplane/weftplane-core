{{/* Standard Helm helpers for the weftplane-core chart. */}}

{{- define "weftplane-core.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{- define "weftplane-core.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{ include "weftplane-core.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "weftplane-core.selectorLabels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/* Image reference: digest pin (repository@digest) takes precedence over tag. */}}
{{- define "weftplane-core.image" -}}
{{- $repository := .Values.image.repository -}}
{{- $digest := .Values.image.digest | default "" | toString -}}
{{- if $digest -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" $digest) -}}
{{- fail (printf "image.digest must be sha256:<64 lowercase hex> (got %q)" $digest) -}}
{{- end -}}
{{- printf "%s@%s" $repository $digest -}}
{{- else -}}
{{- printf "%s:%s" $repository (.Values.image.tag | default (printf "v%s" .Chart.AppVersion)) -}}
{{- end -}}
{{- end }}

{{/*
Strict CIDR validation for NetworkPolicy values: <ip>/<prefix>, no whitespace
or zone. IPv4 = 4 decimal octets 0-255 / prefix 0-32; IPv6 = 1-4 hex digit
groups, at most one "::" (exactly 8 groups without it, fewer with it) /
prefix 0-128. Catch-all means prefix length 0 for either family.
Params: value (string), key (values path), allowCatchAll (bool),
catchAllHint (string appended to the catch-all failure message).
*/}}
{{- define "weftplane-core.validateCIDR" -}}
{{- $value := .value -}}
{{- $key := .key -}}
{{- if not (kindIs "string" $value) -}}
{{- fail (printf "%s: CIDR entry must be a string (got %s)" $key (kindOf $value)) -}}
{{- end -}}
{{- if not (regexMatch "^[0-9A-Fa-f:.]+/[0-9]{1,3}$" $value) -}}
{{- fail (printf "%s: %q is not a valid CIDR (<ip>/<prefix>, no whitespace or zone)" $key $value) -}}
{{- end -}}
{{- $parts := splitList "/" $value -}}
{{- $addr := index $parts 0 -}}
{{- $prefix := int (index $parts 1) -}}
{{- if contains ":" $addr -}}
{{- if or (contains "." $addr) (not (regexMatch "^[0-9A-Fa-f:]+$" $addr)) -}}
{{- fail (printf "%s: %q is not a valid IPv6 CIDR (hex groups, at most one ::)" $key $value) -}}
{{- end -}}
{{- $halves := splitList "::" $addr -}}
{{- if gt (len $halves) 2 -}}
{{- fail (printf "%s: %q is not a valid IPv6 CIDR (at most one ::)" $key $value) -}}
{{- end -}}
{{- $groups := list -}}
{{- if eq (len $halves) 1 -}}
{{- $groups = splitList ":" $addr -}}
{{- if ne (len $groups) 8 -}}
{{- fail (printf "%s: %q IPv6 CIDR without :: must have exactly 8 groups" $key $value) -}}
{{- end -}}
{{- else -}}
{{- $left := list -}}
{{- if ne (index $halves 0) "" -}}
{{- $left = splitList ":" (index $halves 0) -}}
{{- end -}}
{{- $right := list -}}
{{- if ne (index $halves 1) "" -}}
{{- $right = splitList ":" (index $halves 1) -}}
{{- end -}}
{{- $groups = concat $left $right -}}
{{- if gt (len $groups) 7 -}}
{{- fail (printf "%s: %q IPv6 CIDR with :: must have fewer than 8 groups" $key $value) -}}
{{- end -}}
{{- end -}}
{{- range $groups -}}
{{- if not (regexMatch "^[0-9A-Fa-f]{1,4}$" .) -}}
{{- fail (printf "%s: %q has an invalid IPv6 group %q" $key $value .) -}}
{{- end -}}
{{- end -}}
{{- if gt $prefix 128 -}}
{{- fail (printf "%s: %q has an invalid IPv6 prefix length (must be 0-128)" $key $value) -}}
{{- end -}}
{{- else -}}
{{- if not (regexMatch "^[0-9]{1,3}(\\.[0-9]{1,3}){3}$" $addr) -}}
{{- fail (printf "%s: %q is not a valid IPv4 CIDR (four decimal octets 0-255)" $key $value) -}}
{{- end -}}
{{- range splitList "." $addr -}}
{{- if or (lt (int .) 0) (gt (int .) 255) -}}
{{- fail (printf "%s: %q has an out-of-range IPv4 octet" $key $value) -}}
{{- end -}}
{{- end -}}
{{- if gt $prefix 32 -}}
{{- fail (printf "%s: %q has an invalid IPv4 prefix length (must be 0-32)" $key $value) -}}
{{- end -}}
{{- end -}}
{{- if and (eq $prefix 0) (not .allowCatchAll) -}}
{{- fail (printf "%s: %s is a catch-all CIDR (prefix length 0); %s" $key $value (.catchAllHint | default "list explicit CIDRs")) -}}
{{- end -}}
{{- end }}
