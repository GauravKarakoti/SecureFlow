# Envelope Encryption & Key Rotation

SecureFlow encrypts sensitive database columns with per-record 256-bit Data Encryption Keys (DEKs) wrapped by a versioned Master Key (KEK) or KMS-compatible provider (`src/lib/security/envelope-encryption.ts`). Every encrypted value embeds its key version so old records stay readable across zero-downtime key rotations.

## Protected Columns

- **Installation & OAuth / SSO Tokens**: `Account.access_token`, `Account.refresh_token`, `Account.id_token`, `OrganizationSsoConfig.encryptedClientSecret`
- **Notification Webhooks & Signing Secrets**: `User.slackWebhookUrl`, `User.chatWebhookUrl`, `User.teamsWebhookUrl`, `ChatAlertChannel.encryptedUrl`, `OutboundWebhook.secret`
- **Stored Snippets**: `Finding.codeSnippet`, `Finding.explanation` (plus `Finding.encryptionKeyId`)

## Envelope Format

Values are encrypted with authenticated `aes-256-gcm` (unique 32-byte DEK and 12-byte IV per record) with `keyVersion` authenticated as AAD:

```text
env:v2:<keyVersion>:<wrappedDekBase64Url>:<ivBase64Url>:<tagBase64Url>:<ciphertextBase64Url>
```

Reads (`decryptSensitiveFieldSync`, `decryptText`, `decryptWebhookUrl`, and Prisma query hooks in `src/lib/prisma.ts`) inspect the record's key version automatically and remain backward-compatible with legacy `enc:<keyId>:aes-256-gcm:...` rows.

## Configuration

### Option A: Environment Master Key Ring

Generate a 256-bit key:

```bash
npm run encryption:rotate -- --generate-master-key
```

Set active version and key ring (supports `_FILE` secret paths):

```bash
ENVELOPE_ENCRYPTION_ENABLED=true
ENCRYPTION_MASTER_KEY_VERSION=v2
ENCRYPTION_MASTER_KEYS='{"v1":"<old-64-hex>","v2":"<new-64-hex>"}'
```

### Option B: KMS-Compatible Provider

```bash
ENVELOPE_ENCRYPTION_ENABLED=true
ENCRYPTION_KMS_ENDPOINT=https://kms.internal.example/v1
ENCRYPTION_KMS_KEY_ID=kms-v2
ENCRYPTION_KMS_TOKEN=<bearer-token>
```

`HttpKmsKeyWrappingProvider` sends authenticated `POST /wrap` and `POST /unwrap` requests without holding raw master key bytes in application memory.

## Zero-Downtime Batched Key Rotation

1. Add the new master key version (`v2`) to `ENCRYPTION_MASTER_KEYS` while keeping the old key (`v1`) in the keyring so in-flight reads succeed.
2. Run the resumable batched rotation command:

```bash
npm run encryption:rotate -- \
  --target-key-version=v2 \
  --batch-size=100 \
  --state-file=./rotation-v2.state.json
```

If interrupted partway, re-run the same command with `--state-file=./rotation-v2.state.json` to resume from the last completed model and cursor ID. Once `totalFailed === 0` and all models complete, you may safely remove retired key `v1` from `ENCRYPTION_MASTER_KEYS`.
