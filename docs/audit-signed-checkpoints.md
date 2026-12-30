# Signed Audit Checkpoints & Offline Verification

SecureFlow's SHA-256 `AuditLog` hash chain detects row edits inside PostgreSQL, but an attacker with direct database write access could alter rows and recompute the entire chain from genesis. External signed checkpoints anchor `(chainHead, entryCount, timestamp)` outside the database with a rotating asymmetric key so auditors can independently verify exported audit logs without database access.

## Checkpoint Format

Each checkpoint (`src/lib/audit/signed-checkpoints.ts`) is signed over domain-separated canonical JSON (`SECUREFLOW_AUDIT_CHECKPOINT_V1|...`) and contains:

- `chainHead`: Latest SHA-256 `entryHash` in `AuditLog` (`AUDIT_LOG_GENESIS_HASH` when empty).
- `previousChainHead`: Optional prior checkpoint head for continuity.
- `entryCount`: Total number of chained entries at checkpoint creation time.
- `timestamp`: ISO-8601 UTC timestamp when the checkpoint was issued.
- `keyId`: Identifier of the rotating signing key.
- `algorithm`: `Ed25519` (recommended), `SHA256-ECDSA`, or `SHA256-RSA`.
- `signature`: Base64 signature over the canonical payload.

## Key Management & Rotation

Keep private signing keys **outside PostgreSQL** (for example in a Secrets Manager / KMS secret, Kubernetes Secret, or CI/worker environment variables) and never store them in the application database.

### 1. Generate a Keypair

```bash
npm run audit:checkpoint -- --generate-key --key-id=audit-2026-q4 --out-private-key=./audit-2026-q4.key.pem --out-public-key=./audit-2026-q4.pub.pem
```

- Set `AUDIT_CHECKPOINT_KEY_ID` (for example `audit-2026-q4`) and `AUDIT_CHECKPOINT_PRIVATE_KEY` (PEM contents) on the worker environment.
- Optionally pass a multi-key keyring in `AUDIT_CHECKPOINT_SIGNING_KEYS` as a JSON array `[{ "keyId": "...", "privateKeyPem": "...", "publicKeyPem": "...", "status": "active" | "retired" }]`.

### 2. Rotate Keys Without Breaking History

1. Generate a new keypair with a new `keyId` (for example `audit-2027-q1`).
2. Mark the previous key `"retired"` (never `"revoked"` unless compromised) in your public key bundle so historical checkpoints remain verifiable.
3. Update `AUDIT_CHECKPOINT_KEY_ID` / `AUDIT_CHECKPOINT_PRIVATE_KEY` on the worker to the new key.
4. Only mark a key `"revoked"` in `public-keys.json` if the private key was compromised; `verifyOfflineAuditExport` rejects checkpoints signed by `"revoked"` or unknown keys.

## Public Key Distribution

Distribute public keys through an independent read-only channel outside PostgreSQL:

- **Static `public-keys.json` bundle** synced automatically to `AUDIT_CHECKPOINT_STORE_DIR/public-keys.json` (format `{ "keys": [{ "keyId", "publicKeyPem", "status", "createdAt", "retiredAt" }] }`).
- **GitHub Release / artifact repository**: Publish `public-keys.json` alongside checkpoint assets under an immutable release tag.
- **Documentation / security page**: Publish key IDs and SHA-256 fingerprints so auditors can compare before verifying.

## Periodic Signing & External Publishing

Configure the worker (`scripts/start-worker.ts`) or run manually:

```bash
npm run audit:checkpoint -- --store-dir=./audit-checkpoints
```

Environment variables:

- `AUDIT_CHECKPOINT_ENABLED`: Defaults to enabled when `AUDIT_CHECKPOINT_PRIVATE_KEY` or `AUDIT_CHECKPOINT_SIGNING_KEYS` is set (`"false"` disables).
- `AUDIT_CHECKPOINT_INTERVAL_MS`: Signing cadence in milliseconds (default `3600000`, 1 hour).
- `AUDIT_CHECKPOINT_STORE_DIR`: External directory where `checkpoints.jsonl`, `<checkpointId>.json`, and `public-keys.json` are written.
- `AUDIT_CHECKPOINT_EXTERNAL_URL` & `AUDIT_CHECKPOINT_EXTERNAL_TOKEN`: Optional HTTPS append-only log endpoint (`POST` JSON).
- `AUDIT_CHECKPOINT_GITHUB_REPO`, `AUDIT_CHECKPOINT_GITHUB_TAG`, `AUDIT_CHECKPOINT_GITHUB_TOKEN`: Optional GitHub Release asset publisher (`audit-checkpoints` release tag by default).

## Offline Audit Log Verification (No Database Access)

Auditors verify an exported audit log JSON/NDJSON file against external checkpoints and public keys using:

```bash
npm run audit:verify-export -- \
  --export=./audit-export.json \
  --checkpoints=./audit-checkpoints/checkpoints.jsonl \
  --public-keys=./audit-checkpoints/public-keys.json
```

The offline verifier (`src/lib/audit/offline-verifier.ts`) exits with code `0` when valid and `1` upon detecting:

- `MODIFIED_ENTRY`: Any modified entry field or `entryHash` mismatch.
- `DELETED_ENTRIES`: Deleted entries at the start, middle, or end of the export.
- `REORDERED_ENTRIES`: Swapped or out-of-order entries.
- `CHECKPOINT_HEAD_MISMATCH`: A full database hash-chain rewrite that diverges from externally signed checkpoints.
- `INVALID_CHECKPOINT_SIGNATURE` / `UNKNOWN_SIGNING_KEY` / `REVOKED_SIGNING_KEY`: Forged, unrecognized, or revoked checkpoint signatures.
