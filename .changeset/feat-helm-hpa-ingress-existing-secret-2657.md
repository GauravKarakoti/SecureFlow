---
"secureflow": patch
---

Add Helm unit tests for app/worker HPAs, wire `postgresql.external.existingSecret` and `redis.external.existingSecret` references across all workloads, expand `helm lint` / `helm template` contract checks, and document all HPA, Ingress, and Secret values in `helm/secureflow/README.md` (#2657).
