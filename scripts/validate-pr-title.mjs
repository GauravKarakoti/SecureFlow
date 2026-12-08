import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const DEFAULT_CONFIG_PATH = path.resolve(
  __dirname,
  "..",
  ".github",
  "conventional-commits.json",
);

const CONVENTIONAL_HEADER_REGEX = /^([a-z][a-z0-9-]*)(?:\(([^)]*)\))?(!)?:\s+(.*)$/;

/**
 * Load and validate the single Conventional Commits configuration file.
 */
export function loadConventionalCommitsConfig(configPath = DEFAULT_CONFIG_PATH) {
  const raw = fs.readFileSync(configPath, "utf8");
  const parsed = JSON.parse(raw);

  if (!Array.isArray(parsed.types) || parsed.types.length === 0) {
    throw new Error(`Invalid Conventional Commits config at ${configPath}: missing "types" array.`);
  }
  if (!Array.isArray(parsed.scopes) || parsed.scopes.length === 0) {
    throw new Error(
      `Invalid Conventional Commits config at ${configPath}: missing "scopes" array.`,
    );
  }

  return {
    types: parsed.types,
    scopes: parsed.scopes,
    allowEmptyScope: parsed.allowEmptyScope !== false,
    allowMultipleScopes: parsed.allowMultipleScopes !== false,
    minDescriptionLength:
      typeof parsed.minDescriptionLength === "number" ? parsed.minDescriptionLength : 3,
    allowDependabot: parsed.allowDependabot !== false,
    dependabotBots: Array.isArray(parsed.dependabotBots)
      ? parsed.dependabotBots
      : ["dependabot[bot]"],
    dependabotTitlePatterns: Array.isArray(parsed.dependabotTitlePatterns)
      ? parsed.dependabotTitlePatterns
      : [],
  };
}

/**
 * Check whether a PR is an automated Dependabot update by author or title format.
 */
export function isDependabotPullRequest(title, author, config) {
  if (!config.allowDependabot) return false;

  const normalizedAuthor = typeof author === "string" ? author.trim().toLowerCase() : "";
  if (
    normalizedAuthor &&
    config.dependabotBots.some((bot) => bot.trim().toLowerCase() === normalizedAuthor)
  ) {
    return true;
  }

  return config.dependabotTitlePatterns.some((pattern) => new RegExp(pattern, "i").test(title));
}

/**
 * Validate a PR title against Conventional Commits + repo scopes in `.github/conventional-commits.json`.
 */
export function validatePrTitle(rawTitle, options = {}) {
  const config = options.config ?? loadConventionalCommitsConfig(options.configPath);
  const title = typeof rawTitle === "string" ? rawTitle.trim() : "";

  if (!title) {
    return {
      valid: false,
      reason: "PR title is empty.",
      config,
    };
  }

  if (isDependabotPullRequest(title, options.author, config)) {
    return {
      valid: true,
      isDependabot: true,
      title,
      config,
    };
  }

  const match = title.match(CONVENTIONAL_HEADER_REGEX);
  if (!match) {
    return {
      valid: false,
      title,
      reason:
        "PR title must follow `<type>(<optional-scope>): <description>` (for example `feat(scanner): support paginated PR diffs`).",
      config,
    };
  }

  const [, type, rawScope, breakingMarker, description] = match;

  if (!config.types.includes(type)) {
    return {
      valid: false,
      title,
      type,
      reason: `Unsupported type "${type}".`,
      config,
    };
  }

  let parsedScopes = [];
  if (rawScope !== undefined) {
    if (rawScope.trim() === "") {
      return {
        valid: false,
        title,
        type,
        reason: "Scope parentheses cannot be empty (`()`). Omit parentheses or provide a scope.",
        config,
      };
    }

    parsedScopes = rawScope.split(",").map((s) => s.trim());
    if (!config.allowMultipleScopes && parsedScopes.length > 1) {
      return {
        valid: false,
        title,
        type,
        scopes: parsedScopes,
        reason: "Multiple comma-separated scopes are not enabled.",
        config,
      };
    }

    const unknownScopes = parsedScopes.filter((scope) => !config.scopes.includes(scope));
    if (unknownScopes.length > 0) {
      return {
        valid: false,
        title,
        type,
        scopes: parsedScopes,
        unknownScopes,
        reason: `Unknown scope(s): ${unknownScopes.map((s) => `"${s}"`).join(", ")}.`,
        config,
      };
    }
  } else if (!config.allowEmptyScope) {
    return {
      valid: false,
      title,
      type,
      reason: "A scope is required in `<type>(<scope>): <description>`.",
      config,
    };
  }

  const trimmedDescription = (description ?? "").trim();
  if (trimmedDescription.length < config.minDescriptionLength) {
    return {
      valid: false,
      title,
      type,
      scopes: parsedScopes,
      reason: `Description must be at least ${config.minDescriptionLength} characters after ": ".`,
      config,
    };
  }

  return {
    valid: true,
    isDependabot: false,
    title,
    type,
    scopes: parsedScopes,
    breaking: Boolean(breakingMarker),
    description: trimmedDescription,
    config,
  };
}

/**
 * Format an actionable error message pointing contributors to valid types, scopes, and CONTRIBUTING.md.
 */
export function formatPrTitleValidationError(result) {
  const { config } = result;
  return [
    `❌ Invalid Pull Request title: ${result.title ? `"${result.title}"` : "(empty)"}`,
    `Reason: ${result.reason}`,
    "",
    "Expected format:",
    "  <type>(<optional-scope>): <description>",
    "",
    `Allowed types (${config.types.length}):`,
    `  ${config.types.join(", ")}`,
    "",
    `Allowed scopes (${config.scopes.length}):`,
    `  ${config.scopes.join(", ")}`,
    "",
    "Examples:",
    "  - feat(scanner): paginate pull request files up to GitHub API limit",
    "  - fix(webhooks): verify signature before reading payload body",
    "  - docs: document PR title checks in CONTRIBUTING.md",
    "  - Bump lodash from 4.17.20 to 4.17.21 (Dependabot)",
    "",
    "See CONTRIBUTING.md and .github/conventional-commits.json for details.",
  ].join("\n");
}

function parseCliArgs(argv) {
  let title = process.env.PR_TITLE ?? "";
  let author = process.env.PR_AUTHOR ?? "";
  let configPath = DEFAULT_CONFIG_PATH;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--title" && argv[i + 1] !== undefined) {
      title = argv[++i];
    } else if (arg === "--author" && argv[i + 1] !== undefined) {
      author = argv[++i];
    } else if (arg === "--config" && argv[i + 1] !== undefined) {
      configPath = path.resolve(argv[++i]);
    }
  }

  return { title, author, configPath };
}

const isEntrypoint =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  const { title, author, configPath } = parseCliArgs(process.argv.slice(2));
  const result = validatePrTitle(title, { author, configPath });

  if (!result.valid) {
    console.error(formatPrTitleValidationError(result));
    process.exit(1);
  }

  console.log(
    result.isDependabot
      ? `✅ Accepted Dependabot PR title: "${result.title}"`
      : `✅ Valid Conventional Commit PR title: "${result.title}"`,
  );
}
