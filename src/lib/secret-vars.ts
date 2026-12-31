// Kept free of Node imports: `redaction.ts` is also bundled for the browser.

/**
 * Default list of sensitive environment variable names supported by SecureFlow.
 * Each of these variables can be configured either directly (<NAME>) or
 * via a file path (<NAME>_FILE), which is recommended in Docker Swarm and Kubernetes.
 */
export const DEFAULT_SECRET_VARS: readonly string[] = [
  "DATABASE_URL",
  "DATABASE_POOL_URL",
  "GROQ_API_KEY",
  "GITHUB_WEBHOOK_SECRET",
  "GITHUB_PRIVATE_KEY",
  "GITHUB_CLIENT_SECRET",
  "AUTH_SECRET",
  "ARMORIQ_API_KEY",
  "ARMORIQ_PROOF_SIGNING_KEY",
  "UPSTASH_REDIS_REST_TOKEN",
  "ELEVENLABS_API_KEY",
  "BREVO_API_KEY",
  "SMTP_PASS",
  "REDIS_URL",
  "ENCRYPTION_KEY",
] as const;
