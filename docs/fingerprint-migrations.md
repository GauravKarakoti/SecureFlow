# Fingerprint Stability & Migration Process

Finding fingerprints tie together scan results across pushes, persistent triage decisions (dismissals, false positives, resolutions), and deduplication between deterministic rules and LLM findings.

Every deterministic rule fixture under `src/lib/rules/fixtures/` (plus inline rule-family fixtures) has its computed `fingerprint` and `dynamicFingerprint` recorded in `src/lib/rules/__snapshots__/fixture-fingerprints.snapshot.json` and verified offline in CI by `src/lib/rules/fingerprint-stability.test.ts`.

## Why Fingerprint Stability Matters

- **Cross-push continuity**: `computeFingerprint()` in `src/lib/armor/fingerprint.ts` hashes `(repositoryId, fileLocation, type, normalizeSnippetForFingerprint(codeSnippet))` without line numbers so code shifting up or down keeps the same identity.
- **Dismissal & suppression retention**: Triage dismissals and ignore records match findings by `fingerprint`. A silent change to normalization, separator format, `type`, or rule snippet extraction breaks existing dismissals and creates duplicate findings.
- **Zero-day signature composition**: `computeDynamicFingerprint()` combines `baseHash` with `dynamicFingerprintEngine.getActiveVersion()` and matched signature IDs.

## When a Test Fails

If `src/lib/rules/fingerprint-stability.test.ts` fails:

1. **Unintended drift**: If a refactor to normalization, rule matching, or `codeSnippet` extraction unintentionally altered hashes, revert or adjust the refactor until existing fixture fingerprints match again.
2. **New fixture added**: Every `*.vulnerable.*` file in `src/lib/rules/fixtures/` must have a stored fingerprint entry. If you added a brand-new fixture without changing fingerprint computation, run `npm run fingerprints:update` (`--force` is not needed when existing fixture hashes match).
3. **Intentional fingerprint algorithm or signature change**: Follow the migration process below.

## Intentional Fingerprint Change Process

Follow all steps before merging an intentional fingerprint change:

1. **Bump the explicit version**:
   - Update `FINGERPRINT_ALGORITHM_VERSION` in `src/lib/armor/fingerprint.ts` when changing `computeFingerprint()` or `normalizeSnippetForFingerprint()`, or bump the dynamic signature version when changing `DEFAULT_PAYLOAD_SIGNATURES` / `computeDynamicFingerprint()`.
2. **Record a migration note below**:
   - Add a new entry under **Migration History** with the new version, date, summary of the hash/normalization change, and operator guidance (whether historical findings/dismissals need a backfill or expire naturally).
3. **Regenerate the offline fixture snapshot**:
   ```bash
   npx tsx scripts/update-fingerprint-snapshot.ts --note "Bump FINGERPRINT_ALGORITHM_VERSION to X.Y.Z: <short reason>"
   ```
4. **Verify offline tests pass**:
   ```bash
   npx vitest run src/lib/rules/fingerprint-stability.test.ts
   ```

## Migration History

| Version | Dynamic Version | Date       | Migration Note                                                                                                                                                                                                                                                        | Dismissal Impact                                |
| ------- | --------------- | ---------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------- |
| `1.0.0` | `1.0.0`         | 2026-12-18 | Initial baseline fingerprint snapshot covering all `.vulnerable.*` rule fixtures and offline deterministic rule families (`#2917`).                                                                                                                                   | Baseline; no migration required.                |
| `1.0.1` | `1.0.0`         | 2026-12-24 | Added fixture fingerprint snapshots for `password-manager-keepass.vulnerable.kdbx`, `password-manager-bitwarden.vulnerable.json`, and `password-manager-1password.vulnerable.csv` (`#3062`).                                                                          | Additive only; existing fingerprints unchanged. |
| `1.0.2` | `1.0.0`         | 2026-12-24 | Added fixture fingerprint snapshots for `docker-auth-config.vulnerable.json` (`#3061`).                                                                                                                                                                               | Additive only; existing fingerprints unchanged. |
| `1.0.2` | `1.0.0`         | 2026-12-24 | Added fixture fingerprint snapshots for `mail-archive-pst.vulnerable.pst`, `mail-archive-eml.vulnerable.eml`, and `mail-archive-mbox.vulnerable.mbox` (`#3063`).                                                                                                      | Additive only; existing fingerprints unchanged. |
| `1.0.2` | `1.0.0`         | 2026-12-24 | Added fixture fingerprint snapshots for `user-dump-sql.vulnerable.txt` and `user-dump-csv.vulnerable.csv` (`#3064`).                                                                                                                                                  | Additive only; existing fingerprints unchanged. |
| `1.0.2` | `1.0.0`         | 2026-12-24 | Added fixture fingerprint snapshots for `fw-config-web.vulnerable.config`, `fw-config-appsettings.vulnerable.json`, `fw-config-application-props.vulnerable.properties`, and `fw-config-application-yaml.vulnerable.yml` (`#3065`).                                   | Additive only; existing fingerprints unchanged. |
| `1.0.2` | `1.0.0`         | 2026-12-24 | Added fixture fingerprint snapshots for `social-facebook.vulnerable.env`, `social-x.vulnerable.env`, `social-linkedin.vulnerable.env`, `gaming-twitch.vulnerable.env`, `gaming-steam.vulnerable.env`, and `social-discord.vulnerable.env` (`#3067`).                  | Additive only; existing fingerprints unchanged. |
| `1.0.2` | `1.0.0`         | 2026-12-24 | Added fixture fingerprint snapshots for `framework-django.vulnerable.py`, `framework-rails-secrets.vulnerable.yml`, `framework-laravel.vulnerable.env`, and `framework-wordpress-wp-config.vulnerable.php` (`#3066`).                                                 | Additive only; existing fingerprints unchanged. |
| `1.0.2` | `1.0.0`         | 2026-12-24 | Added fixture fingerprint snapshots for `apple-apns-AuthKey_9X8Y7Z6W5V.vulnerable.p8`, `apple-appstore-AuthKey_3A4B5C6D7E.vulnerable.p8`, `google-client-secret.vulnerable.json`, and `firebase-adminsdk.vulnerable.json` (`#3068`).                                  | Additive only; existing fingerprints unchanged. |
| `1.0.2` | `1.0.0`         | 2026-12-24 | Added fixture fingerprint snapshots for `dns-cloudflare.vulnerable.env`, `dns-godaddy.vulnerable.ts`, `dns-namecheap.vulnerable.env`, `cdn-fastly.vulnerable.env`, and `cdn-akamai-edgerc.vulnerable.edgerc` (`#3069`).                                               | Additive only; existing fingerprints unchanged. |
| `1.0.2` | `1.0.0`         | 2026-12-24 | Added fixture fingerprint snapshots for `broker-amqp.vulnerable.env`, `broker-nats.vulnerable.creds`, `search-meilisearch.vulnerable.ts`, and `search-typesense.vulnerable.ts` (`#3070`).                                                                             | Additive only; existing fingerprints unchanged. |
| `1.0.2` | `1.0.0`         | 2026-12-24 | Added fixture fingerprint snapshots for `auth-cms-clerk.vulnerable.env`, `auth-cms-cognito.vulnerable.ts`, `auth-cms-keycloak.vulnerable.json`, `auth-cms-contentful.vulnerable.ts`, `auth-cms-sanity.vulnerable.ts`, and `auth-cms-strapi.vulnerable.env` (`#3071`). | Additive only; existing fingerprints unchanged. |
| `1.0.2` | `1.0.0`         | 2026-12-24 | Added fixture fingerprint snapshots for `crypto-exchange-binance.vulnerable.env`, `crypto-exchange-coinbase.vulnerable.ts`, and `crypto-exchange-kraken.vulnerable.py` (`#3072`).                                                                                     | Additive only; existing fingerprints unchanged. |

- **1.0.3** (2026-12-30): Initial baseline fingerprint snapshot (#2917). — Fixture "inline:obfuscation-rules" (obfuscation-rules) finding count changed: expected 1, got 2. Changing fingerprints silently breaks user dismissals and PR deduplication — see docs/fingerprint-migrations.md if intentional.; Fixture "inline:unicode-rules" (unicode-rules) finding count changed: expected 1, got 2. Changing fingerprints silently breaks user dismissals and PR deduplication — see docs/fingerprint-migrations.md if intentional.; Fixture "package-typosquat.vulnerable.json" (dependency-rules) finding count changed: expected 2, got 4. Changing fingerprints silently breaks user dismissals and PR deduplication — see docs/fingerprint-migrations.md if intentional.

- **1.0.4** (2026-12-30): Initial baseline fingerprint snapshot (#2917). — Fixture "inline:obfuscation-rules" (obfuscation-rules) finding count changed: expected 2, got 1. Changing fingerprints silently breaks user dismissals and PR deduplication — see docs/fingerprint-migrations.md if intentional.; Fixture "inline:unicode-rules" (unicode-rules) finding count changed: expected 2, got 1. Changing fingerprints silently breaks user dismissals and PR deduplication — see docs/fingerprint-migrations.md if intentional.
