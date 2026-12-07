---
"secureflow": minor
---

Enforce custom policy name uniqueness (case-insensitive) and explicit server-side max-length limits (`POLICY_NAME_MAX_LENGTH=128`, `POLICY_DESCRIPTION_MAX_LENGTH=4096`) in `createPolicy`/`editPolicy`, returning structured `fieldErrors` displayed inline next to each relevant field in `PolicyCreateModal` and `PolicyEditModal`.
