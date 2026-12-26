import { z } from "zod";
import { scrubCredentials } from "./redaction";
import {
  DEFAULT_SECRET_VARS,
  resolveFileSecrets,
  resolveSecretValue,
  trimTrailingNewline,
} from "./secret-config";
import {
  SECRET_ENV_VARS,
  isSecretEnvVar,
  envSchema,
  getConditionalEnvIssues,
  ENV_SCHEMA_KEYS,
  type Env,
} from "./env-schema";

export {
  SECRET_ENV_VARS,
  isSecretEnvVar,
  envSchema,
  getConditionalEnvIssues,
  ENV_SCHEMA_KEYS,
  type Env,
};

function scrubIssueMessage(message: string, source: Record<string, string | undefined>): string {
  const secretValues: string[] = [];
  for (const [key, val] of Object.entries(source)) {
    if (typeof val === "string" && val.trim().length >= 4 && isSecretEnvVar(key)) {
      secretValues.push(val.trim());
    }
  }
  return scrubCredentials(message, { configuredSecrets: secretValues });
}

/**
 * Format validation issues into grouped missing vs malformed sections without ever printing secret values.
 */
export function formatEnvErrors(
  issues: z.ZodIssue[],
  source: Record<string, string | undefined>,
): string {
  const missingLines: string[] = [];
  const invalidLines: string[] = [];
  const seen = new Set<string>();

  for (const issue of issues) {
    const varName = issue.path.join(".") || "ENV";
    const dedupeKey = `${varName}:${issue.message}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);

    const rawValue = source[varName];
    const isEmpty = rawValue === undefined || rawValue.trim() === "";
    const isMissing =
      isEmpty &&
      (issue.code === "invalid_type" ||
        issue.code === "too_small" ||
        /is required/i.test(issue.message));

    const safeMessage = scrubIssueMessage(issue.message, source);
    const line = isSecretEnvVar(varName)
      ? `  - ${varName}: ${safeMessage} [value redacted]`
      : `  - ${varName}: ${safeMessage}`;

    if (isMissing) {
      missingLines.push(line);
    } else {
      invalidLines.push(line);
    }
  }

  const sections: string[] = [];
  if (missingLines.length > 0) {
    sections.push(`Missing required variables:\n${missingLines.join("\n")}`);
  }
  if (invalidLines.length > 0) {
    sections.push(`Invalid or malformed variables:\n${invalidLines.join("\n")}`);
  }
  return sections.join("\n\n");
}

export function validateEnv(source: Record<string, string | undefined> = process.env): Env {
  // Resolve file-based secrets (<NAME>_FILE -> <NAME>) before validating schema (#1893)
  resolveFileSecrets(source, {
    mutateProcessEnv: source === process.env,
  });

  const result = envSchema.safeParse(source);

  if (!result.success) {
    const conditionalIssues: z.ZodIssue[] = getConditionalEnvIssues(source).map((issue) => ({
      code: z.ZodIssueCode.custom,
      path: issue.path,
      message: issue.message,
    }));
    const errorDetails = formatEnvErrors([...result.error.issues, ...conditionalIssues], source);
    const message = scrubIssueMessage(
      `❌ Invalid environment configuration. The server failed to start because the following environment variables are missing or malformed:\n${errorDetails}\n\nPlease check your .env file or environment settings.`,
      source,
    );

    // Ensure error output never leaks secrets
    throw new Error(message);
  }

  return result.data;
}

export { DEFAULT_SECRET_VARS, resolveFileSecrets, resolveSecretValue, trimTrailingNewline };

const isTest =
  process.env.NODE_ENV === "test" ||
  process.env.VITEST === "true" ||
  process.env.SKIP_ENV_VALIDATION === "true";

export const env: Env = isTest ? (process.env as unknown as Env) : validateEnv();

export function getEnv(): Env {
  return env;
}
