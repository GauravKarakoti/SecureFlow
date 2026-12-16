#!/usr/bin/env node
/**
 * CI Example Workflow Linter (#2723)
 *
 * Validates every `.yml` / `.yaml` workflow snippet in `docs/ci-examples/`:
 *   1. Strict YAML 1.2 parsing (rejects syntax errors and duplicate keys).
 *   2. At least 5 distinct example workflows, each carrying a `# Purpose:` line
 *      and documented in `docs/ci-examples/index.md`.
 *   3. Every `uses:` action step is pinned to a full 40-char commit SHA.
 *   4. Least-privilege `permissions` declared explicitly without `write-all`,
 *      `read-all`, or dangerous broad scopes (`administration`, `actions`, `secrets`, `workflows`).
 *   5. No unsafe `pull_request_target` with untrusted PR head checkout.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseDocument } from "yaml";

const PINNED_ACTION_REF_RE =
  /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$/;
const LOCAL_ACTION_REF_RE = /^\.\//;
const FORBIDDEN_WRITE_SCOPES = new Set([
  "administration",
  "actions",
  "secrets",
  "workflows",
  "packages",
]);

export function isPinnedActionReference(usesValue) {
  if (typeof usesValue !== "string") return false;
  const trimmed = usesValue.trim();
  if (LOCAL_ACTION_REF_RE.test(trimmed)) return true;
  return PINNED_ACTION_REF_RE.test(trimmed);
}

export function validatePermissionsBlock(permissions, locationLabel, errors) {
  if (permissions === undefined || permissions === null) {
    errors.push(`${locationLabel}: missing explicit 'permissions' block.`);
    return;
  }
  if (typeof permissions === "string") {
    if (permissions === "write-all" || permissions === "read-all") {
      errors.push(
        `${locationLabel}: coarse permissions '${permissions}' violates least privilege.`,
      );
    } else {
      errors.push(`${locationLabel}: unexpected permissions value '${permissions}'.`);
    }
    return;
  }
  if (typeof permissions !== "object" || Array.isArray(permissions)) {
    errors.push(`${locationLabel}: 'permissions' must be a mapping.`);
    return;
  }

  for (const [scope, level] of Object.entries(permissions)) {
    if (FORBIDDEN_WRITE_SCOPES.has(scope) && level === "write") {
      errors.push(`${locationLabel}: overly broad permission '${scope}: write' is not allowed.`);
    }
  }
}

export function lintWorkflowExampleContent(filename, content) {
  const errors = [];

  if (!/^#\s*Purpose:\s+\S+/m.test(content)) {
    errors.push(`${filename}: missing '# Purpose: <description>' header comment.`);
  }

  const doc = parseDocument(content, { uniqueKeys: true });
  if (doc.errors.length > 0) {
    for (const err of doc.errors) {
      errors.push(`${filename}: YAML parse error: ${err.message}`);
    }
    return errors;
  }

  const parsed = doc.toJS();
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    errors.push(`${filename}: workflow root must be a YAML mapping.`);
    return errors;
  }

  if (typeof parsed.name !== "string" || !parsed.name.trim()) {
    errors.push(`${filename}: missing top-level workflow 'name'.`);
  }

  if (
    !parsed.on ||
    (typeof parsed.on !== "object" && typeof parsed.on !== "string" && !Array.isArray(parsed.on))
  ) {
    errors.push(`${filename}: missing top-level 'on' trigger.`);
  }

  const hasPrTarget =
    (typeof parsed.on === "string" && parsed.on === "pull_request_target") ||
    (Array.isArray(parsed.on) && parsed.on.includes("pull_request_target")) ||
    (parsed.on &&
      typeof parsed.on === "object" &&
      !Array.isArray(parsed.on) &&
      "pull_request_target" in parsed.on);

  if (parsed.permissions !== undefined) {
    validatePermissionsBlock(parsed.permissions, `${filename} (workflow)`, errors);
  }

  if (
    !parsed.jobs ||
    typeof parsed.jobs !== "object" ||
    Array.isArray(parsed.jobs) ||
    Object.keys(parsed.jobs).length === 0
  ) {
    errors.push(`${filename}: workflow must define at least one job under 'jobs'.`);
    return errors;
  }

  for (const [jobId, job] of Object.entries(parsed.jobs)) {
    if (!job || typeof job !== "object") {
      errors.push(`${filename} (job '${jobId}'): job definition must be a mapping.`);
      continue;
    }

    if (!job["runs-on"]) {
      errors.push(`${filename} (job '${jobId}'): missing 'runs-on'.`);
    }

    if (job.permissions !== undefined) {
      validatePermissionsBlock(job.permissions, `${filename} (job '${jobId}')`, errors);
    } else if (parsed.permissions === undefined) {
      errors.push(`${filename} (job '${jobId}'): neither workflow nor job defines 'permissions'.`);
    }

    if (!Array.isArray(job.steps) || job.steps.length === 0) {
      errors.push(`${filename} (job '${jobId}'): must contain at least one step.`);
      continue;
    }

    for (let idx = 0; idx < job.steps.length; idx++) {
      const step = job.steps[idx];
      if (!step || typeof step !== "object") continue;

      if (typeof step.uses === "string") {
        if (!isPinnedActionReference(step.uses)) {
          errors.push(
            `${filename} (job '${jobId}', step ${idx + 1}): action '${step.uses}' must be pinned to a full 40-char commit SHA.`,
          );
        }

        if (
          hasPrTarget &&
          step.uses.startsWith("actions/checkout@") &&
          typeof step.with?.ref === "string" &&
          step.with.ref.includes("pull_request.head")
        ) {
          errors.push(
            `${filename} (job '${jobId}', step ${idx + 1}): unsafe pull_request_target checkout of PR head ref.`,
          );
        }
      }
    }
  }

  return errors;
}

export function lintCiExamplesDirectory(rootDir = process.cwd(), options = {}) {
  const minExamples = options.minExamples ?? 5;
  const examplesDir = path.join(rootDir, "docs", "ci-examples");
  const errors = [];

  if (!fs.existsSync(examplesDir)) {
    return {
      ok: false,
      filesChecked: [],
      errors: ["Missing docs/ci-examples directory."],
    };
  }

  const yamlFiles = fs
    .readdirSync(examplesDir)
    .filter((name) => name.endsWith(".yml") || name.endsWith(".yaml"))
    .sort();

  if (yamlFiles.length < minExamples) {
    errors.push(
      `Expected at least ${minExamples} distinct CI workflow examples in docs/ci-examples/, found ${yamlFiles.length}.`,
    );
  }

  const indexPath = path.join(examplesDir, "index.md");
  const indexContent = fs.existsSync(indexPath) ? fs.readFileSync(indexPath, "utf8") : "";
  if (!indexContent) {
    errors.push("Missing docs/ci-examples/index.md gallery overview.");
  }

  for (const file of yamlFiles) {
    const content = fs.readFileSync(path.join(examplesDir, file), "utf8");
    errors.push(...lintWorkflowExampleContent(file, content));
    if (indexContent && !indexContent.includes(file)) {
      errors.push(`docs/ci-examples/index.md does not reference workflow file '${file}'.`);
    }
  }

  return {
    ok: errors.length === 0,
    filesChecked: yamlFiles,
    errors,
  };
}

const isEntrypoint =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  const result = lintCiExamplesDirectory(process.cwd());
  if (!result.ok) {
    console.error("❌ CI example workflow lint failed:");
    for (const err of result.errors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }
  console.log(
    `✅ Linted ${result.filesChecked.length} CI workflow example(s) (${result.filesChecked.join(", ")}) with zero errors.`,
  );
}
