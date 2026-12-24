/**
 * Text redaction shared by the error handler and the logger (#563).
 *
 * `scrubSensitiveData` lived in `src/lib/middleware/error-handler.ts` and was
 * applied to exactly one thing: the message returned to the client. The
 * `logger.error(...)` call three lines above it wrote the *unredacted* message,
 * stack, Prisma `code` and Prisma `meta` to stdout — which, on a hosted log
 * drain, is where the connection string actually ends up.
 *
 * Extracting it here lets both paths share it without `error-handler.ts` and
 * `logger.ts` importing each other. `error-handler.ts` re-exports
 * `scrubSensitiveData` unchanged, so nothing that imports it from there breaks.
 *
 * The split into two functions is the substantive part. Path redaction is right
 * for a client-facing message — a caller has no business learning our directory
 * layout — but actively harmful in a log, where `src/lib/armor/scanner.ts` is
 * the most useful thing in the record. The logger therefore applies only
 * {@link scrubCredentials}.
 */

/**
 * Remove credentials from free text.
 *
 * Covers the three shapes that actually show up in this codebase's failures:
 * a Postgres/Redis URL with an inline password, any other `scheme://user:pass@`
 * authority, and a `SOMETHING_SECRET=value` pair from an environment dump.
 */
import { DEFAULT_SECRET_VARS } from "./secret-config";

/**
 * Credential shapes that identify themselves by their issuer prefix.
 *
 * Kept in step with the same shapes `@/lib/armor/secret-masking` recognises in
 * scanned source; the difference is that this module runs over error messages
 * and log lines rather than over a diff.
 */
const TOKEN_PREFIXES =
  /\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9\-_]{16,}|glcbt-[A-Za-z0-9\-_]{16,}|gldt-[A-Za-z0-9\-_]{16,}|sk-(?:proj-|ant-api\d*-)?[A-Za-z0-9\-_]{16,}|sk_(?:live|test)_[A-Za-z0-9_=-]{20,}|sk[A-Za-z0-9]{100,240}|CFPAT-[A-Za-z0-9_-]{32,}|GOCSPX-[A-Za-z0-9_-]{20,}|A{10,30}[B-Za-z0-9%_-][A-Za-z0-9%_-]{23,160}|django-insecure-[A-Za-z0-9_@.+=-]{16,}|S[UAO][A-Z2-7]{52,60}|akab-[A-Za-z0-9_-]{12,}-[A-Za-z0-9_-]{12,}|xox[baprse]-[A-Za-z0-9-]{10,}|(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}|LTAI[A-Za-z0-9]{16,24}|AKID[A-Za-z0-9]{32,}|npm_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,}|r8_[A-Za-z0-9]{20,}|pplx-[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{24,}|rubygems_[a-f0-9]{32,}|oy2[a-z0-9]{38,}|cio[A-Za-z0-9]{24,}|dckr_pat_[A-Za-z0-9_-]{20,}|dapi[a-f0-9]{32}(?:-\d+)?|pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_=-]{16,}|sb_secret_[A-Za-z0-9_-]{20,}|(?:sandbox-)?sq0cs[bp]-[A-Za-z0-9_-]{20,}|EAAA[A-Za-z0-9_-]{40,}|cfsk_ma_(?:prod|test)_[A-Za-z0-9_-]{16,}|AQE[A-Za-z0-9+/=_-]{40,}|ATATT[A-Za-z0-9_-]{24,}|pat[A-Za-z0-9]{14}\.[a-f0-9]{32,64}|pat-(?:na\d|eu\d|ap\d)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|00D[A-Za-z0-9]{12,15}![A-Za-z0-9._]{24,}|shp(?:at|ca|pa|ss)_[a-f0-9]{32,}|ntn_[A-Za-z0-9]{32,}|secret_[A-Za-z0-9]{36,}|(?:hvs\.[A-Za-z0-9_-]{20,}|s\.[A-Za-z0-9_-]{20,}))\b/g;

/**
 * Matches PEM private key blocks (complete or leading header).
 */
const PRIVATE_KEY_BLOCK_REGEX =
  /-----BEGIN (?:[A-Z0-9_-]+ )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:[A-Z0-9_-]+ )?PRIVATE KEY(?: BLOCK)?-----|$)/g;

/**
 * Returns any configured secret values currently active in the process environment
 * or options, filtering out blank or trivially short values (e.g. < 4 chars) to prevent false positives.
 */
export function getConfiguredSecretValues(env: NodeJS.ProcessEnv = process.env): string[] {
  const values: string[] = [];
  for (const key of DEFAULT_SECRET_VARS) {
    const val = env[key];
    if (typeof val === "string" && val.trim().length >= 4) {
      values.push(val.trim());
    }
  }
  return values;
}

export function scrubCredentials(text: string, options?: { configuredSecrets?: string[] }): string {
  if (!text) return text;
  let sanitized = text;

  // PEM private key blocks: complete block or trailing unterminated block
  sanitized = sanitized.replace(PRIVATE_KEY_BLOCK_REGEX, "[REDACTED_PRIVATE_KEY]");

  // postgresql://user:password@host/db — the shape a Prisma connection error
  // puts straight into its message.
  sanitized = sanitized.replace(
    /[a-zA-Z]+:\/\/[^/\s]+:[^/\s]+@[^\s]+/g,
    "[REDACTED_CONNECTION_STRING]",
  );

  // Any remaining userinfo in a URL authority.
  sanitized = sanitized.replace(/:\/\/[^@\s]+@/g, "://[REDACTED_CREDENTIALS]@");

  // `Authorization: Bearer <token>` or `sso-key <key>:<secret>` as it appears in an HTTP client's error.
  sanitized = sanitized.replace(
    /\b(Bearer|Basic|Token|SSWS|ApiKey|sso-key)\s+[A-Za-z0-9\-._~+/:]{8,}=*/gi,
    "$1 [REDACTED_TOKEN]",
  );

  // Explicit sensitive HTTP headers printed in raw request/error dumps.
  sanitized = sanitized.replace(
    /\b(authorization|proxy-authorization|x-api-key|x-hub-signature(?:-256)?|cookie|set-cookie)\s*:(?!\s*(?:Bearer|Basic|Token)\s+\[REDACTED_TOKEN\])\s*[^\r\n,;]+/gi,
    "$1: [REDACTED_SECRET]",
  );

  // Configured secrets from process.env or options
  const secrets = options?.configuredSecrets ?? getConfiguredSecretValues();
  for (const secret of secrets) {
    if (secret && secret.length >= 4 && sanitized.includes(secret)) {
      sanitized = sanitized.split(secret).join("[REDACTED_SECRET]");
    }
  }

  // GITHUB_CLIENT_SECRET=..., authToken = ..., etc.
  sanitized = sanitized.replace(
    /[\w.-]*(?:key|secret|token|password|auth|db_url|database_url)[\w.-]*\s*=\s*[^\s]+/gi,
    "[REDACTED_SECRET]",
  );

  // A credential quoted in prose rather than assigned to anything. The rules
  // above are all shaped around `name=value` or a URL authority, so a provider
  // message such as `Bad credentials for token ghp_…` went through untouched —
  // and that is precisely the message GitHub returns (#690).
  //
  // Matched on the issuer prefixes rather than on entropy: these are
  // unambiguous, so there is no false positive to trade against. Ordinary hex
  // digests and base64 blobs are deliberately left alone, since a fingerprint
  // in a log line is evidence rather than a leak.
  sanitized = sanitized.replace(TOKEN_PREFIXES, "[REDACTED_TOKEN]");

  return sanitized;
}

/**
 * Remove absolute filesystem paths from free text.
 *
 * Applied to client-facing messages only. A stack trace returned to a caller
 * otherwise advertises the deployment's directory layout and, on a developer
 * machine, the developer's home directory name.
 */
export function scrubFilesystemPaths(text: string): string {
  if (!text) return text;
  let sanitized = text;

  // Windows: D:\Struggle\Open Source\SecureFlow\...
  sanitized = sanitized.replace(/[a-zA-Z]:\\[\\\w\s.-]+/g, "[REDACTED_PATH]");
  // Unix: /usr/local/bin/... — anchored on a leading slash, so a repository
  // -relative path such as `src/db.ts` is left alone.
  sanitized = sanitized.replace(/\/(?:[a-zA-Z0-9._-]+\/)+[a-zA-Z0-9._-]+/g, "[REDACTED_PATH]");

  return sanitized;
}

/**
 * Full scrub for anything crossing the boundary to a client.
 *
 * Behaviour is identical to the previous implementation in `error-handler.ts`;
 * only the location changed.
 */
export function scrubSensitiveData(text: string): string {
  if (!text) return text;
  return scrubFilesystemPaths(scrubCredentials(text));
}
