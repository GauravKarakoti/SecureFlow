import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

declare const __SECUREFLOW_CLI_VERSION__: string | undefined;

/**
 * Resolves the active SecureFlow CLI semantic version across ESM builds,
 * tsx source execution, environment overrides, and bundled SEA binaries.
 */
export function resolveCliVersion(): string {
  if (
    typeof __SECUREFLOW_CLI_VERSION__ === "string" &&
    __SECUREFLOW_CLI_VERSION__.trim().length > 0
  ) {
    return __SECUREFLOW_CLI_VERSION__.trim();
  }

  const envVersion = process.env.SECUREFLOW_CLI_VERSION?.trim();
  if (envVersion) {
    return envVersion;
  }

  for (const candidate of getPackageJsonCandidates()) {
    try {
      if (!fs.existsSync(candidate)) {
        continue;
      }
      const parsed = JSON.parse(fs.readFileSync(candidate, "utf8")) as {
        name?: unknown;
        version?: unknown;
      };
      if (typeof parsed.version === "string" && parsed.version.trim().length > 0) {
        return parsed.version.trim();
      }
    } catch {
      // Ignore unreadable candidates and continue checking fallbacks
    }
  }

  return "0.0.0-dev";
}

function getPackageJsonCandidates(): string[] {
  const candidates: string[] = [];

  try {
    if (typeof import.meta !== "undefined" && typeof import.meta.url === "string") {
      const currentDir = path.dirname(fileURLToPath(import.meta.url));
      candidates.push(
        path.resolve(currentDir, "../package.json"),
        path.resolve(currentDir, "../../package.json"),
      );
    }
  } catch {
    // import.meta.url may be unavailable in bundled CJS SEA contexts
  }

  if (typeof __dirname === "string") {
    candidates.push(
      path.resolve(__dirname, "../package.json"),
      path.resolve(__dirname, "../../package.json"),
    );
  }

  candidates.push(
    path.resolve(process.cwd(), "packages/cli/package.json"),
    path.resolve(process.cwd(), "package.json"),
  );

  return Array.from(new Set(candidates));
}
