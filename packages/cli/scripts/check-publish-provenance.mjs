import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const EXPECTED_REPOSITORY_SLUG = "GauravKarakoti/SecureFlow";

/**
 * Normalizes a git repository URL to its GitHub `owner/repo` slug when applicable.
 */
export function normalizeRepoSlug(rawUrl) {
  if (typeof rawUrl !== "string") {
    return "";
  }
  const trimmed = rawUrl
    .trim()
    .replace(/^git\+/, "")
    .replace(/\.git$/i, "");
  const match = trimmed.match(/github\.com[:/]([^/]+\/[^/]+)$/i);
  return match ? match[1] : trimmed;
}

/**
 * Validates that packages/cli/package.json has the metadata required for npm provenance.
 */
export function inspectCliPackageManifest(manifest, options = {}) {
  const errors = [];
  const requireProvenance = options.requireProvenance ?? true;

  if (!manifest || typeof manifest !== "object") {
    return { valid: false, errors: ["CLI package.json could not be parsed as an object."] };
  }

  const publishConfig = manifest.publishConfig;
  if (!publishConfig || publishConfig.access !== "public") {
    errors.push('publishConfig.access must be set to "public".');
  }
  if (requireProvenance && (!publishConfig || publishConfig.provenance !== true)) {
    errors.push("publishConfig.provenance must be set to true.");
  }
  if (publishConfig && publishConfig.provenance === false) {
    errors.push("publishConfig.provenance must not be set to false.");
  }

  const repoUrl =
    typeof manifest.repository === "string"
      ? manifest.repository
      : manifest.repository && typeof manifest.repository === "object"
        ? manifest.repository.url
        : "";

  const slug = normalizeRepoSlug(repoUrl);
  if (!slug) {
    errors.push(
      `repository.url must point to https://github.com/${EXPECTED_REPOSITORY_SLUG}.git for npm provenance matching.`,
    );
  } else if (slug.toLowerCase() !== EXPECTED_REPOSITORY_SLUG.toLowerCase()) {
    errors.push(
      `repository.url resolves to "${slug}", expected "${EXPECTED_REPOSITORY_SLUG}" for npm provenance.`,
    );
  }

  return {
    valid: errors.length === 0,
    errors,
  };
}

/**
 * Evaluates whether the current environment is permitted to publish secureflow-cli
 * and whether npm provenance attestation will be attached.
 */
export function evaluatePublishEnvironment(env = process.env, manifest = null) {
  const warnings = [];
  const errors = [];

  const isCi = env.GITHUB_ACTIONS === "true";
  const isDryRun = env.npm_config_dry_run === "true";
  const provenanceDisabled = env.npm_config_provenance === "false";
  const hasOidcToken = Boolean(env.ACTIONS_ID_TOKEN_REQUEST_URL);
  const allowUnsignedLocal = env.SECUREFLOW_ALLOW_UNSIGNED_PUBLISH === "1";

  if (manifest) {
    const manifestCheck = inspectCliPackageManifest(manifest, {
      requireProvenance: isCi,
    });
    errors.push(...manifestCheck.errors);
  }

  if (isCi) {
    if (provenanceDisabled) {
      errors.push(
        "CI publishes must not disable npm provenance (--provenance=false / npm_config_provenance=false is disallowed in GitHub Actions).",
      );
      return { allowed: false, signed: false, mode: "ci-blocked", errors, warnings };
    }

    if (!isDryRun && !hasOidcToken) {
      errors.push(
        "GitHub Actions OIDC token endpoint (ACTIONS_ID_TOKEN_REQUEST_URL) is missing. Ensure the release job grants `id-token: write` permission.",
      );
      return { allowed: false, signed: false, mode: "ci-missing-oidc", errors, warnings };
    }

    if (isDryRun && !hasOidcToken) {
      warnings.push(
        "Dry run executing without ACTIONS_ID_TOKEN_REQUEST_URL; real publishes require `id-token: write` in a trusted release environment.",
      );
    }

    return {
      allowed: errors.length === 0,
      signed: hasOidcToken,
      mode: isDryRun ? "ci-dry-run" : "ci-provenance",
      errors,
      warnings,
    };
  }

  if (isDryRun) {
    warnings.push(
      "UNSIGNED LOCAL DRY RUN: Running outside GitHub Actions OIDC; no npm provenance attestation can be generated locally.",
    );
    return {
      allowed: errors.length === 0,
      signed: false,
      mode: "local-dry-run",
      errors,
      warnings,
    };
  }

  if (!allowUnsignedLocal) {
    errors.push(
      [
        "Blocked unsigned local publish of secureflow-cli.",
        "Official releases must run through `.github/workflows/publish-cli.yml` (`npm-publish` trusted environment) so published versions carry an npm Sigstore provenance badge.",
        "For an emergency or test-registry unsigned publish, explicitly opt in with: SECUREFLOW_ALLOW_UNSIGNED_PUBLISH=1 npm publish --provenance=false",
      ].join(" "),
    );
    return {
      allowed: false,
      signed: false,
      mode: "local-blocked",
      errors,
      warnings,
    };
  }

  if (!provenanceDisabled) {
    errors.push(
      "Unsigned local publish override requires `--provenance=false` alongside SECUREFLOW_ALLOW_UNSIGNED_PUBLISH=1 because Sigstore OIDC provenance cannot be minted from a local workstation.",
    );
    return {
      allowed: false,
      signed: false,
      mode: "local-missing-provenance-false",
      errors,
      warnings,
    };
  }

  warnings.push(
    "UNSIGNED LOCAL PUBLISH: SECUREFLOW_ALLOW_UNSIGNED_PUBLISH=1 with --provenance=false is active. This release is NOT signed and will NOT display an npm provenance badge.",
  );

  return {
    allowed: errors.length === 0,
    signed: false,
    mode: "local-unsigned-override",
    errors,
    warnings,
  };
}

/**
 * CLI entrypoint executed during `prepublishOnly`.
 */
export function main(env = process.env) {
  const scriptDir = path.dirname(fileURLToPath(import.meta.url));
  const pkgPath = path.resolve(scriptDir, "..", "package.json");
  const manifest = JSON.parse(fs.readFileSync(pkgPath, "utf8"));

  const result = evaluatePublishEnvironment(env, manifest);

  for (const warning of result.warnings) {
    console.warn(`⚠️  ${warning}`);
  }

  if (!result.allowed) {
    for (const error of result.errors) {
      console.error(`❌ ${error}`);
    }
    return 1;
  }

  if (result.signed) {
    const repo = env.GITHUB_REPOSITORY ?? EXPECTED_REPOSITORY_SLUG;
    const sha = env.GITHUB_SHA ?? "unknown-sha";
    const workflowRef = env.GITHUB_WORKFLOW_REF ?? ".github/workflows/publish-cli.yml";
    console.log(
      `🔐 Verified npm provenance environment (${result.mode}): repo=${repo}, sha=${sha}, workflow=${workflowRef}`,
    );
  }

  return 0;
}

const isDirectExecution =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
  process.exit(main());
}
