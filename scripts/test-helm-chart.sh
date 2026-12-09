#!/usr/bin/env bash
set -euo pipefail
trap 'echo "Helm chart test failed at line $LINENO" >&2' ERR

chart_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../helm/secureflow" && pwd)"
helm_bin="${HELM_BIN:-helm}"

# Run helm-unittest suites if the plugin is installed
if "$helm_bin" plugin list 2>/dev/null | grep -q 'unittest'; then
  echo "Running helm-unittest..."
  "$helm_bin" unittest "$chart_dir"
fi

for monitor in false true; do
  "$helm_bin" lint "$chart_dir" \
    --set secrets.authSecret=local-test-only \
    --set serviceMonitor.enabled="$monitor"
  "$helm_bin" template check "$chart_dir" \
    --set secrets.authSecret=local-test-only \
    --set serviceMonitor.enabled="$monitor" > /dev/null
done

# Schema validation negative test (#1984)
invalid_values_file="$chart_dir/tests/invalid-values.yaml"
if [ -f "$invalid_values_file" ]; then
  echo "Testing schema validation rejection on invalid values file..."
  schema_output="$("$helm_bin" lint "$chart_dir" -f "$invalid_values_file" 2>&1 || true)"
  if grep -q -E "additional properties|Additional property|got string, want integer|Invalid type|maximum:|Must be less|value must be one of|must be one of the following|minimum:|Must be greater" <<< "$schema_output"; then
    echo "Helm schema correctly rejected invalid values file."
  else
    echo "Helm schema failed to reject invalid values file!" >&2
    exit 1
  fi
fi

# One Service for the app, which also carries the ServiceMonitor wiring (#1143, #1467).
app_service="$("$helm_bin" template check "$chart_dir" \
  --show-only templates/app-service.yaml \
  --set secrets.authSecret=local-test-only \
  --set app.service.port=9010 \
  --set service.portName=metrics)"
service_monitor="$("$helm_bin" template check "$chart_dir" \
  --show-only templates/servicemonitor.yaml \
  --set secrets.authSecret=local-test-only \
  --set serviceMonitor.enabled=true \
  --set service.portName=metrics)"

grep -Fq 'targetPort: http' <<< "$app_service"
grep -Fq 'port: 9010' <<< "$app_service"
grep -Fq 'name: metrics' <<< "$app_service"
grep -Fq 'port: metrics' <<< "$service_monitor"
grep -Fq 'secureflow-metrics: "true"' <<< "$app_service"
grep -Fq 'secureflow-metrics: "true"' <<< "$service_monitor"

# Regression (#1467): the redundant metrics Service template must stay removed,
# and exactly one rendered Service may carry the metrics label.
if [ -e "$chart_dir/templates/service.yaml" ]; then
  echo 'templates/service.yaml duplicates app-service.yaml and must not exist' >&2
  exit 1
fi
default_render="$("$helm_bin" template check "$chart_dir" \
  --set secrets.authSecret=local-test-only)"
if [ "$(grep -c 'secureflow-metrics: "true"' <<< "$default_render")" -ne 1 ]; then
  echo 'Exactly one Service must carry the secureflow-metrics label' >&2
  exit 1
fi

# Grafana Dashboard ConfigMap (#1784)
for gd_enabled in false true; do
  "$helm_bin" lint "$chart_dir" \
    --set secrets.authSecret=local-test-only \
    --set grafanaDashboard.enabled="$gd_enabled"
  "$helm_bin" template check "$chart_dir" \
    --set secrets.authSecret=local-test-only \
    --set grafanaDashboard.enabled="$gd_enabled" > /dev/null
done

# When disabled, no ConfigMap with grafana_dashboard: "1" should be rendered
if grep -Fq 'grafana_dashboard: "1"' <<< "$default_render"; then
  echo 'Default render must not include Grafana dashboard ConfigMap' >&2
  exit 1
fi

# When enabled, ConfigMap must be rendered with grafana_dashboard: "1", custom labels, and dashboard content
gd_rendered="$("$helm_bin" template check "$chart_dir" \
  --show-only templates/grafana-dashboard-configmap.yaml \
  --set secrets.authSecret=local-test-only \
  --set grafanaDashboard.enabled=true \
  --set grafanaDashboard.namespace=monitoring \
  --set grafanaDashboard.additionalLabels.folder=Security)"

grep -Fq 'name: check-secureflow-grafana-dashboard' <<< "$gd_rendered"
grep -Fq 'namespace: monitoring' <<< "$gd_rendered"
grep -Fq 'grafana_dashboard: "1"' <<< "$gd_rendered"
grep -Fq 'folder: Security' <<< "$gd_rendered"
grep -Fq 'secureflow-overview.json:' <<< "$gd_rendered"
grep -Fq 'secureflow_scans_total' <<< "$gd_rendered"

for np_enabled in false true; do
  "$helm_bin" lint "$chart_dir" \
    --set secrets.authSecret=local-test-only \
    --set networkPolicy.enabled="$np_enabled"
  "$helm_bin" template check "$chart_dir" \
    --set secrets.authSecret=local-test-only \
    --set networkPolicy.enabled="$np_enabled" > /dev/null
done

# Verify PodDisruptionBudget templates with both disabled (default) and enabled (#2505)
default_pdb_render="$("$helm_bin" template check "$chart_dir" \
  --set secrets.authSecret=local-test-only)"
if grep -Fq 'kind: PodDisruptionBudget' <<< "$default_pdb_render"; then
  echo 'Default render must not include PodDisruptionBudget resources when disabled by default' >&2
  exit 1
fi
if grep -Fq 'kind: NetworkPolicy' <<< "$default_pdb_render"; then
  echo 'Default render must not include NetworkPolicy resources when disabled by default' >&2
  exit 1
fi

for pdb_enabled in false true; do
  "$helm_bin" lint "$chart_dir" \
    --set secrets.authSecret=local-test-only \
    --set app.podDisruptionBudget.enabled="$pdb_enabled" \
    --set worker.podDisruptionBudget.enabled="$pdb_enabled" \
    --set postgresql.podDisruptionBudget.enabled="$pdb_enabled" \
    --set redis.podDisruptionBudget.enabled="$pdb_enabled"
  "$helm_bin" template check "$chart_dir" \
    --set secrets.authSecret=local-test-only \
    --set app.podDisruptionBudget.enabled="$pdb_enabled" \
    --set worker.podDisruptionBudget.enabled="$pdb_enabled" \
    --set postgresql.podDisruptionBudget.enabled="$pdb_enabled" \
    --set redis.podDisruptionBudget.enabled="$pdb_enabled" > /dev/null
done

# Verify DB, GitHub, and Groq egress CIDRs render for worker-egress and app-egress (#2505)
scoped_egress="$("$helm_bin" template check "$chart_dir" \
  --show-only templates/networkpolicy.yaml \
  --set secrets.authSecret=local-test-only \
  --set networkPolicy.enabled=true \
  --set 'networkPolicy.egress.dbCIDRs[0]=10.0.10.0/24' \
  --set 'networkPolicy.egress.githubCIDRs[0]=140.82.112.0/20' \
  --set 'networkPolicy.egress.groqCIDRs[0]=104.18.0.0/20')"
grep -Fq 'name: check-secureflow-app-egress' <<< "$scoped_egress"
grep -Fq 'cidr: "10.0.10.0/24"' <<< "$scoped_egress"
grep -Fq 'cidr: "140.82.112.0/20"' <<< "$scoped_egress"
grep -Fq 'cidr: "104.18.0.0/20"' <<< "$scoped_egress"

for bad_pub in 169.254.169.254/32 10.0.0.0/8 192.168.1.0/24; do
  if "$helm_bin" template check "$chart_dir" \
    --set secrets.authSecret=local-test-only \
    --set networkPolicy.enabled=true \
    --set "networkPolicy.egress.githubCIDRs[0]=$bad_pub" >/dev/null 2>&1; then
    echo "Accepted unsafe CIDR in networkPolicy.egress.githubCIDRs: $bad_pub" >&2
    exit 1
  fi
  if "$helm_bin" template check "$chart_dir" \
    --set secrets.authSecret=local-test-only \
    --set networkPolicy.enabled=true \
    --set "networkPolicy.egress.groqCIDRs[0]=$bad_pub" >/dev/null 2>&1; then
    echo "Accepted unsafe CIDR in networkPolicy.egress.groqCIDRs: $bad_pub" >&2
    exit 1
  fi
done

network_policies="$("$helm_bin" template check "$chart_dir" \
  --show-only templates/networkpolicy.yaml \
  --set secrets.authSecret=local-test-only \
  --set networkPolicy.enabled=true)"

grep -Fq 'name: check-secureflow-postgresql' <<< "$network_policies"
grep -Fq 'name: check-secureflow-redis' <<< "$network_policies"
grep -Fq 'port: 5432' <<< "$network_policies"
grep -Fq 'port: 6379' <<< "$network_policies"
grep -Fq 'app.kubernetes.io/component: postgresql' <<< "$network_policies"
grep -Fq 'app.kubernetes.io/component: redis' <<< "$network_policies"
grep -Fq 'values:' <<< "$network_policies"
grep -Fq -- '- app' <<< "$network_policies"
grep -Fq -- '- worker' <<< "$network_policies"
grep -Fq -- '- migration' <<< "$network_policies"
grep -Fq -- '- retention' <<< "$network_policies"

# Worker egress and disruption-budget selector contracts (#1755, #1954).
grep -Fq 'name: check-secureflow-worker-egress' <<< "$network_policies"
grep -Fq -- '- Egress' <<< "$network_policies"
grep -Fq 'k8s-app: kube-dns' <<< "$network_policies"
grep -Fq 'port: 53' <<< "$network_policies"
if grep -Fq 'ipBlock:' <<< "$network_policies"; then
  echo 'Default worker egress must not allow external IP blocks' >&2
  exit 1
fi

# Worker internal egress allows communication to postgresql and redis (#1954)
grep -Fq 'app.kubernetes.io/component: postgresql' <<< "$network_policies"
grep -Fq 'app.kubernetes.io/component: redis' <<< "$network_policies"

# Worker pod labels match worker egress selector (#1954)
worker_manifest="$("$helm_bin" template check "$chart_dir" \
  --show-only templates/worker-deployment.yaml \
  --set secrets.authSecret=local-test-only)"
grep -Fq 'app.kubernetes.io/component: worker' <<< "$worker_manifest"

# Retention job pod labels match postgresql/redis ingress allowed components (#1954)
retention_manifest="$("$helm_bin" template check "$chart_dir" \
  --show-only templates/retention-cronjob.yaml \
  --set secrets.authSecret=local-test-only)"
grep -Fq 'app.kubernetes.io/component: retention' <<< "$retention_manifest"

# Verify disabled postgresql or redis removes corresponding policies (#1954)
no_pg="$("$helm_bin" template check "$chart_dir" \
  --show-only templates/networkpolicy.yaml \
  --set secrets.authSecret=local-test-only \
  --set networkPolicy.enabled=true \
  --set postgresql.enabled=false)"
if grep -Fq 'name: check-secureflow-postgresql' <<< "$no_pg"; then
  echo 'Disabled postgresql must not render postgresql network policy' >&2
  exit 1
fi

no_redis="$("$helm_bin" template check "$chart_dir" \
  --show-only templates/networkpolicy.yaml \
  --set secrets.authSecret=local-test-only \
  --set networkPolicy.enabled=true \
  --set redis.enabled=false)"
if grep -Fq 'name: check-secureflow-redis' <<< "$no_redis"; then
  echo 'Disabled redis must not render redis network policy' >&2
  exit 1
fi

# Verify disabled retention does not render retention CronJob (#1954)
retention_disabled="$("$helm_bin" template check "$chart_dir" \
  --show-only templates/retention-cronjob.yaml \
  --set secrets.authSecret=local-test-only \
  --set retention.enabled=false 2>/dev/null || true)"
if [ -n "$retention_disabled" ] && grep -Fq 'kind: CronJob' <<< "$retention_disabled"; then
  echo 'Disabled retention must not render retention CronJob' >&2
  exit 1
fi
external="$("$helm_bin" template check "$chart_dir" \
  --show-only templates/networkpolicy.yaml \
  --set secrets.authSecret=local-test-only --set networkPolicy.enabled=true \
  --set 'networkPolicy.workerEgress.externalCIDRs[0]=0.0.0.0/0' \
  --set 'networkPolicy.workerEgress.externalPorts[0]=8443' \
  --set 'networkPolicy.workerEgress.dns.ports[0]=5353')"
for denied in 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 168.63.129.16/32 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16; do
  grep -Fq -- "- $denied" <<< "$external"
done
grep -Fq 'port: 8443' <<< "$external"
grep -Fq 'port: 5353' <<< "$external"
for cidr in 8.8.8.0/24 1.1.1.1/32; do
  narrow="$("$helm_bin" template check "$chart_dir" \
    --show-only templates/networkpolicy.yaml \
    --set secrets.authSecret=local-test-only --set networkPolicy.enabled=true \
    --set "networkPolicy.workerEgress.externalCIDRs[0]=$cidr")"
  grep -Fq "cidr: \"$cidr\"" <<< "$narrow"
  if grep -Fq 'except:' <<< "$narrow"; then
    echo 'Narrow public CIDRs must not contain out-of-range exceptions' >&2
    exit 1
  fi
done
for cidr in 169.254.169.254/32 168.63.129.16/32 10.0.0.0/8 100.100.100.200/32 172.16.0.0/12 192.168.1.0/24 8.8.8.1/24 999.1.1.1/32 8.8.8.0/33; do
  if "$helm_bin" template check "$chart_dir" \
    --set secrets.authSecret=local-test-only --set networkPolicy.enabled=true \
    --set "networkPolicy.workerEgress.externalCIDRs[0]=$cidr" >/dev/null 2>&1; then
    echo "Accepted unsafe or invalid worker external CIDR: $cidr" >&2
    exit 1
  fi
done
for setting in 'externalPorts[0]=0' 'externalPorts[0]=65536' 'externalPorts[0]=https' 'dns.ports[0]=-1' 'dns.podLabels=null'; do
  if "$helm_bin" template check "$chart_dir" \
    --set secrets.authSecret=local-test-only \
    --set "networkPolicy.workerEgress.$setting" >/dev/null 2>&1; then
    echo "Accepted invalid worker egress setting: $setting" >&2
    exit 1
  fi
done

# Explicitly whitelisted external API endpoints contract (#1767).
whitelisted="$("$helm_bin" template check "$chart_dir" \
  --show-only templates/networkpolicy.yaml \
  --set secrets.authSecret=local-test-only --set networkPolicy.enabled=true \
  --set 'networkPolicy.workerEgress.whitelistedEndpoints[0].name=llm-providers' \
  --set 'networkPolicy.workerEgress.whitelistedEndpoints[0].cidrs[0]=104.18.0.0/20' \
  --set 'networkPolicy.workerEgress.whitelistedEndpoints[0].ports[0]=443' \
  --set 'networkPolicy.workerEgress.whitelistedEndpoints[1].name=container-registries' \
  --set 'networkPolicy.workerEgress.whitelistedEndpoints[1].cidrs[0]=140.82.112.0/20' \
  --set 'networkPolicy.workerEgress.whitelistedEndpoints[1].ports[0]=8443')"
grep -Fq 'cidr: "104.18.0.0/20"' <<< "$whitelisted"
grep -Fq 'cidr: "140.82.112.0/20"' <<< "$whitelisted"
grep -Fq 'port: 443' <<< "$whitelisted"
grep -Fq 'port: 8443' <<< "$whitelisted"

for bad_cidr in 169.254.169.254/32 10.0.0.0/8 192.168.1.0/24; do
  if "$helm_bin" template check "$chart_dir" \
    --set secrets.authSecret=local-test-only --set networkPolicy.enabled=true \
    --set 'networkPolicy.workerEgress.whitelistedEndpoints[0].name=test-provider' \
    --set "networkPolicy.workerEgress.whitelistedEndpoints[0].cidrs[0]=$bad_cidr" >/dev/null 2>&1; then
    echo "Accepted unsafe CIDR in worker whitelistedEndpoints: $bad_cidr" >&2
    exit 1
  fi
done

for setting in 'whitelistedEndpoints[0].ports[0]=0' 'whitelistedEndpoints[0].ports[0]=65536' 'whitelistedEndpoints[0].cidrs=null'; do
  if "$helm_bin" template check "$chart_dir" \
    --set secrets.authSecret=local-test-only \
    --set "networkPolicy.workerEgress.$setting" >/dev/null 2>&1; then
    echo "Accepted invalid whitelistedEndpoints setting: $setting" >&2
    exit 1
  fi
done
for release in check alternate; do
  args=(--set secrets.authSecret=local-test-only --set nameOverride=custom-name --set worker.podDisruptionBudget.enabled=true)
  worker="$("$helm_bin" template "$release" "$chart_dir" "${args[@]}" --show-only templates/worker-deployment.yaml)"
  pdb="$("$helm_bin" template "$release" "$chart_dir" "${args[@]}" --show-only templates/worker-pdb.yaml)"
  pod_labels="$(awk '{sub(/\r$/, "")} /^  template:/ {t=1} t && /^      labels:/ {l=1; next} l && /^    spec:/ {exit} l {sub(/^ +/, ""); print}' <<< "$worker" | sort)"
  pdb_selector="$(awk '{sub(/\r$/, "")} /^    matchLabels:/ {s=1; next} s {sub(/^ +/, ""); print}' <<< "$pdb" | sort)"
  if [ -z "$pod_labels" ] || [ "$pod_labels" != "$pdb_selector" ]; then
    echo 'Worker PDB selector must match worker pod labels for release/name overrides' >&2
    exit 1
  fi
done
disabled="$("$helm_bin" template check "$chart_dir" --set secrets.authSecret=local-test-only \
  --set networkPolicy.enabled=true --set worker.enabled=false --set worker.podDisruptionBudget.enabled=true)"
if grep -Eq 'name: check-secureflow-worker(-egress)?$' <<< "$disabled"; then
  echo 'Disabled workers must not render a worker PDB or egress policy' >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# Resource requests/limits (#1186)
#
# Every workload container must render non-empty cpu and memory requests AND
# limits, otherwise a large concurrent repository scan can exhaust the node.
# ---------------------------------------------------------------------------
rendered="$("$helm_bin" template check "$chart_dir" \
  --set secrets.authSecret=local-test-only)"

# Walk every container resources: block in the rendered manifests. PVC
# volumeClaimTemplates also have a resources: block (storage only); those are
# skipped. Prints one error per container block that is missing a field.
resource_errors="$(awk '
  function indent(s) { match(s, /[^ ]/); return RSTART - 1 }
  function finish(   ok) {
    if (!inblock) return
    inblock = 0
    if (storage) return
    checked++
    if (!(lim_cpu && lim_mem && req_cpu && req_mem)) {
      printf "container resources block at rendered line %d is missing cpu/memory requests or limits\n", start
    }
  }
  /^---/ { finish() }
  {
    if (inblock) {
      if ($0 ~ /^[[:space:]]*$/ || indent($0) > base) {
        if ($0 ~ /^[[:space:]]*limits:/)   section = "lim"
        if ($0 ~ /^[[:space:]]*requests:/) section = "req"
        if ($0 ~ /^[[:space:]]*storage:/)  storage = 1
        if (section == "lim" && $0 ~ /^[[:space:]]*cpu: *[^ ]/)    lim_cpu = 1
        if (section == "lim" && $0 ~ /^[[:space:]]*memory: *[^ ]/) lim_mem = 1
        if (section == "req" && $0 ~ /^[[:space:]]*cpu: *[^ ]/)    req_cpu = 1
        if (section == "req" && $0 ~ /^[[:space:]]*memory: *[^ ]/) req_mem = 1
        next
      }
      finish()
    }
    if ($0 ~ /^[[:space:]]*resources:[[:space:]]*$/) {
      inblock = 1; base = indent($0); start = NR; section = ""; storage = 0
      lim_cpu = lim_mem = req_cpu = req_mem = 0
    }
  }
  END { finish(); if (checked < 6) printf "expected at least 6 container resource blocks (app, worker, migration, retention, postgresql, redis), found %d\n", checked }
' <<< "$rendered")"

if [ -n "$resource_errors" ]; then
  echo "$resource_errors" >&2
  exit 1
fi

# app and worker also bound ephemeral-storage (requests and limits).
for tpl in app-deployment worker-deployment; do
  manifest="$("$helm_bin" template check "$chart_dir" \
    --show-only "templates/$tpl.yaml" \
    --set secrets.authSecret=local-test-only)"
  if [ "$(grep -c 'ephemeral-storage:' <<< "$manifest")" -ne 2 ]; then
    echo "$tpl must set ephemeral-storage in both requests and limits" >&2
    exit 1
  fi
done

# The ephemeral-storage defaults must survive a partial resources override.
partial="$("$helm_bin" template check "$chart_dir" \
  --show-only templates/worker-deployment.yaml \
  --set secrets.authSecret=local-test-only \
  --set worker.resources.limits.cpu=3)"
grep -Fq 'ephemeral-storage:' <<< "$partial"

# Worker graceful shutdown and lifecycle hooks (#1894)
worker_manifest="$("$helm_bin" template check "$chart_dir" \
  --show-only templates/worker-deployment.yaml \
  --set secrets.authSecret=local-test-only)"
grep -Fq 'terminationGracePeriodSeconds: 35' <<< "$worker_manifest"
grep -Fq 'preStop:' <<< "$worker_manifest"
grep -Fq 'sleep 2' <<< "$worker_manifest"

# Custom terminationGracePeriodSeconds override
worker_override="$("$helm_bin" template check "$chart_dir" \
  --show-only templates/worker-deployment.yaml \
  --set secrets.authSecret=local-test-only \
  --set worker.terminationGracePeriodSeconds=60)"
grep -Fq 'terminationGracePeriodSeconds: 60' <<< "$worker_override"

# values.schema.json must reject missing or malformed resource blocks.
expect_schema_rejection() {
  if "$helm_bin" template check "$chart_dir" \
      --set secrets.authSecret=local-test-only "$@" > /dev/null 2>&1; then
    echo "values.schema.json accepted invalid resources: $*" >&2
    exit 1
  fi
}
for workload in app worker migration retention postgresql redis; do
  expect_schema_rejection --set "$workload.resources.limits.memory=null"
  expect_schema_rejection --set "$workload.resources.requests.cpu=null"
  expect_schema_rejection --set "$workload.resources.limits=null"
  expect_schema_rejection --set "$workload.resources.requests=null"
  expect_schema_rejection --set "$workload.resources.limits.cpu=lots"
done

# Secret provider modes (#1552). Use complete controller fixtures so failures
# cannot be mistaken for their missing-payload validation.
external_args=(--set externalSecrets.enabled=true
  --set externalSecrets.secretStoreRef.name=local-test-store
  --set 'externalSecrets.data[0].secretKey=AUTH_SECRET'
  --set 'externalSecrets.data[0].remoteRef.key=local-test-key')
sealed_args=(--set sealedSecrets.enabled=true
  --set-string sealedSecrets.encryptedData.AUTH_SECRET=synthetic-encrypted-fixture)

grep -Fq '# Source: secureflow/templates/secret.yaml' <<< "$rendered"
for provider in existing external sealed; do
  case "$provider" in
    existing) args=(--set secrets.existingSecret=precreated-secret) ;;
    external) args=("${external_args[@]}") ;;
    sealed) args=("${sealed_args[@]}") ;;
  esac
  # No authSecret: controller/existing modes must not need plaintext values.
  manifest="$("$helm_bin" template check "$chart_dir" "${args[@]}")"
  if grep -Fq '# Source: secureflow/templates/secret.yaml' <<< "$manifest"; then
    echo "$provider mode rendered a raw Secret" >&2
    exit 1
  fi
  case "$provider" in
    external) grep -Eq '^kind: ExternalSecret[[:space:]]*$' <<< "$manifest" ;;
    sealed) grep -Eq '^kind: SealedSecret[[:space:]]*$' <<< "$manifest" ;;
    existing) grep -Fq 'name: precreated-secret' <<< "$manifest" ;;
  esac
done

expect_provider_rejection() {
  local output
  if output="$("$helm_bin" template check "$chart_dir" "$@" 2>&1)"; then
    echo "accepted conflicting secret providers: $*" >&2
    exit 1
  fi
  # Distinguish the schema guard and template guard from unrelated failures.
  if [[ " $* " == *' --skip-schema-validation '* ]]; then
    grep -Fq 'Secret providers are mutually exclusive' <<< "$output"
  else
    grep -Eq "Must not validate the schema \(not\)|'not' failed" <<< "$output"
  fi
}
for validation in schema template; do
  skip=()
  if [ "$validation" = template ]; then skip=(--skip-schema-validation); fi
  expect_provider_rejection "${skip[@]}" "${external_args[@]}" "${sealed_args[@]}"
  expect_provider_rejection "${skip[@]}" --set secrets.existingSecret=precreated-secret "${external_args[@]}"
  expect_provider_rejection "${skip[@]}" --set secrets.existingSecret=precreated-secret "${sealed_args[@]}"
  expect_provider_rejection "${skip[@]}" --set secrets.existingSecret=precreated-secret "${external_args[@]}" "${sealed_args[@]}"
done

# Local AI inference and queue-depth HPA triggers (#1797)
for local_inf in false true; do
  "$helm_bin" lint "$chart_dir" \
    --set secrets.authSecret=local-test-only \
    --set worker.localInference.enabled="$local_inf"
  "$helm_bin" template check "$chart_dir" \
    --set secrets.authSecret=local-test-only \
    --set worker.localInference.enabled="$local_inf" > /dev/null
done

# Verify local inference environment variables and GPU resource limits in worker deployment
worker_local_inf="$("$helm_bin" template check "$chart_dir" \
  --show-only templates/worker-deployment.yaml \
  --set secrets.authSecret=local-test-only \
  --set worker.localInference.enabled=true \
  --set worker.localInference.url="http://ollama-service.internal:11434/v1" \
  --set worker.localInference.model="llama3-custom" \
  --set worker.localInference.fallbackModels="llama3.2:1b" \
  --set worker.localInference.vramConcurrencyThreshold=2 \
  --set worker.localInference.maxQueueWaitMs=45000 \
  --set 'worker.localInference.resources.limits.nvidia\.com/gpu=1' \
  --set 'worker.localInference.resources.requests.nvidia\.com/gpu=1')"

grep -Fq 'name: LOCAL_AI_URL' <<< "$worker_local_inf"
grep -Fq 'value: "http://ollama-service.internal:11434/v1"' <<< "$worker_local_inf"
grep -Fq 'name: LOCAL_AI_MODEL' <<< "$worker_local_inf"
grep -Fq 'value: "llama3-custom"' <<< "$worker_local_inf"
grep -Fq 'name: LOCAL_AI_FALLBACK_MODELS' <<< "$worker_local_inf"
grep -Fq 'value: "llama3.2:1b"' <<< "$worker_local_inf"
grep -Fq 'name: VRAM_CONCURRENCY_THRESHOLD' <<< "$worker_local_inf"
grep -Fq 'value: "2"' <<< "$worker_local_inf"
grep -Fq 'name: LOCAL_AI_MAX_QUEUE_WAIT_MS' <<< "$worker_local_inf"
grep -Fq 'value: "45000"' <<< "$worker_local_inf"
grep -Fq 'nvidia.com/gpu: 1' <<< "$worker_local_inf"

# Verify worker HPA with external queue trigger
worker_hpa_queue="$("$helm_bin" template check "$chart_dir" \
  --show-only templates/worker-hpa.yaml \
  --set secrets.authSecret=local-test-only \
  --set worker.autoscaling.enabled=true \
  --set worker.autoscaling.queueTrigger.enabled=true \
  --set worker.autoscaling.queueTrigger.metricName="secureflow_bullmq_scan_queue_waiting" \
  --set worker.autoscaling.queueTrigger.targetAverageValue=25 \
  --set worker.autoscaling.queueTrigger.metricType="Value")"

grep -Fq 'type: External' <<< "$worker_hpa_queue"
grep -Fq 'name: "secureflow_bullmq_scan_queue_waiting"' <<< "$worker_hpa_queue"
grep -Fq 'type: Value' <<< "$worker_hpa_queue"
grep -Fq 'value: 25' <<< "$worker_hpa_queue"

# Verify AverageValue metric type in queue trigger
worker_hpa_avg="$("$helm_bin" template check "$chart_dir" \
  --show-only templates/worker-hpa.yaml \
  --set secrets.authSecret=local-test-only \
  --set worker.autoscaling.enabled=true \
  --set worker.autoscaling.queueTrigger.enabled=true \
  --set worker.autoscaling.queueTrigger.targetAverageValue=15 \
  --set worker.autoscaling.queueTrigger.metricType="AverageValue")"

grep -Fq 'type: AverageValue' <<< "$worker_hpa_avg"
grep -Fq 'averageValue: 15' <<< "$worker_hpa_avg"

# Verify HPA, Ingress (with TLS), ExternalSecret, and SealedSecret are disabled by default
for disabled_kind in "kind: HorizontalPodAutoscaler" "kind: Ingress" "kind: ExternalSecret" "kind: SealedSecret"; do
  if grep -Fq "$disabled_kind" <<< "$default_render"; then
    echo "Default render must not include $disabled_kind when disabled by default" >&2
    exit 1
  fi
done

# Verify HPA + Ingress with TLS + existingSecret pass both helm lint and helm template (#2657)
"$helm_bin" lint "$chart_dir" \
  --set secrets.existingSecret=precreated-secret \
  --set app.autoscaling.enabled=true \
  --set worker.autoscaling.enabled=true \
  --set ingress.enabled=true \
  --set 'ingress.tls[0].secretName=secureflow-tls' \
  --set 'ingress.tls[0].hosts[0]=secureflow.example.com'

enabled_render="$("$helm_bin" template check "$chart_dir" \
  --set secrets.existingSecret=precreated-secret \
  --set app.autoscaling.enabled=true \
  --set worker.autoscaling.enabled=true \
  --set ingress.enabled=true \
  --set 'ingress.tls[0].secretName=secureflow-tls' \
  --set 'ingress.tls[0].hosts[0]=secureflow.example.com')"

grep -Fq 'name: check-secureflow-app' <<< "$enabled_render"
grep -Fq 'kind: HorizontalPodAutoscaler' <<< "$enabled_render"
grep -Fq 'kind: Ingress' <<< "$enabled_render"
grep -Fq 'secretName: secureflow-tls' <<< "$enabled_render"
if grep -Fq '# Source: secureflow/templates/secret.yaml' <<< "$enabled_render"; then
  echo 'existingSecret mode must not render templates/secret.yaml' >&2
  exit 1
fi

# Verify external PostgreSQL and Redis existingSecrets wire secretKeyRef overrides
ext_conn_render="$("$helm_bin" template check "$chart_dir" \
  --show-only templates/app-deployment.yaml \
  --set secrets.existingSecret=precreated-secret \
  --set postgresql.enabled=false \
  --set postgresql.external.existingSecret=rds-conn-secret \
  --set redis.enabled=false \
  --set redis.external.existingSecret=redis-conn-secret)"
grep -Fq 'name: "rds-conn-secret"' <<< "$ext_conn_render"
grep -Fq 'name: "redis-conn-secret"' <<< "$ext_conn_render"
