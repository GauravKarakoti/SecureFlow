#!/usr/bin/env node
/**
 * Node.js Version Consistency Check (#2724)
 *
 * Ensures supported Node.js versions stay aligned across:
 *   1. `.nvmrc`
 *   2. `engines.node` in root `package.json` and `packages/cli/package.json`
 *   3. CI test/CLI matrices in `.github/workflows/ci.yml`
 *   4. Documented supported versions in `README.md`
 *
 * Exits non-zero if any source drifts out of sync.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Parses a `.nvmrc` value (e.g. "22", "v22", "22.14.0") and returns its major version number.
 */
export function parseNvmrcMajor(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  const match = trimmed.match(/^v?(\d+)(?:\.\d+)?(?:\.\d+)?$/i);
  if (!match) return null;
  return Number.parseInt(match[1], 10);
}

/**
 * Extracts the minimum supported major Node version from a package `engines.node` range
 * (e.g. ">=22.0.0", ">=22", "^22.12.0 || ^24.0.0").
 */
export function parseEnginesMinMajor(range) {
  if (typeof range !== "string" || !range.trim()) return null;
  const matches = [...range.matchAll(/(?:>=|\^|~|v)?(\d+)(?:\.\d+)?(?:\.\d+)?/g)];
  if (matches.length === 0) return null;
  const majors = matches
    .map((m) => Number.parseInt(m[1], 10))
    .filter((n) => Number.isFinite(n) && n > 0);
  if (majors.length === 0) return null;
  return Math.min(...majors);
}

/**
 * Extracts the `matrix.node-version` list from a top-level job block in `.github/workflows/ci.yml`.
 */
export function extractWorkflowJobNodeVersions(workflowYaml, jobName) {
  if (typeof workflowYaml !== "string") return [];
  const lines = workflowYaml.split(/\r?\n/);

  let inJob = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^  [a-zA-Z0-9_-]+:\s*(?:#.*)?$/.test(line)) {
      const currentJob = line.trim().replace(/:.*/, "");
      if (currentJob === jobName) {
        inJob = true;
        continue;
      }
      if (inJob) break;
    }

    if (!inJob) continue;

    // Inline YAML list: `node-version: ["22", "24"]` or `node-version: [22, 24]`
    const inlineListMatch = line.match(/^\s+node-version:\s*\[([^\]]+)\]/);
    if (inlineListMatch) {
      return inlineListMatch[1]
        .split(",")
        .map((item) => item.trim().replace(/^["']|["']$/g, ""))
        .map((item) => parseNvmrcMajor(item))
        .filter((n) => n !== null);
    }

    // Scalar `node-version: "22"` (non-matrix job)
    const scalarMatch = line.match(/^\s+node-version:\s*["']?([^"'\s#]+)["']?/);
    if (scalarMatch && !scalarMatch[1].startsWith("${{")) {
      const major = parseNvmrcMajor(scalarMatch[1]);
      return major !== null ? [major] : [];
    }

    // Multiline YAML list under `node-version:`
    if (/^\s+node-version:\s*(?:#.*)?$/.test(line)) {
      const baseIndent = line.search(/\S/);
      const collected = [];
      for (let j = i + 1; j < lines.length; j++) {
        const sub = lines[j];
        if (!sub.trim() || /^\s*#/.test(sub)) continue;
        const subIndent = sub.search(/\S/);
        if (subIndent <= baseIndent) break;
        const itemMatch = sub.match(/^\s*-\s*["']?([^"'\s#]+)["']?/);
        if (itemMatch) {
          const major = parseNvmrcMajor(itemMatch[1]);
          if (major !== null) collected.push(major);
        }
      }
      if (collected.length > 0) return collected;
    }
  }

  return [];
}

/**
 * Finds all explicit `node-version:` majors referenced anywhere in a workflow YAML file.
 */
export function extractAllStaticWorkflowNodeMajors(workflowYaml) {
  if (typeof workflowYaml !== "string") return [];
  const majors = new Set();
  for (const line of workflowYaml.split(/\r?\n/)) {
    const inlineListMatch = line.match(/^\s+node-version:\s*\[([^\]]+)\]/);
    if (inlineListMatch) {
      for (const raw of inlineListMatch[1].split(",")) {
        const major = parseNvmrcMajor(raw.trim().replace(/^["']|["']$/g, ""));
        if (major !== null) majors.add(major);
      }
      continue;
    }
    const scalarMatch = line.match(/^\s+node-version:\s*["']?([^"'\s#]+)["']?/);
    if (scalarMatch && !scalarMatch[1].startsWith("${{")) {
      const major = parseNvmrcMajor(scalarMatch[1]);
      if (major !== null) majors.add(major);
    }
  }
  return [...majors].sort((a, b) => a - b);
}

/**
 * Extracts documented supported Node.js major versions from the README Prerequisites section.
 */
export function extractReadmeSupportedNodeMajors(readmeText) {
  if (typeof readmeText !== "string") return { minMajor: null, ltsMajors: [] };

  const nodeLine =
    readmeText
      .split(/\r?\n/)
      .find((line) => /node\.js/i.test(line) && /(?:supported|lts|minimum|>=|nvmrc)/i.test(line)) ??
    "";

  const minMatch = nodeLine.match(/>=\s*(\d+)(?:\.\d+)?(?:\.\d+)?/);
  const ltsMatches = [...nodeLine.matchAll(/\b(\d+)\s*LTS\b/gi)].map((m) =>
    Number.parseInt(m[1], 10),
  );
  const versionMatches = [...nodeLine.matchAll(/\bNode\.js\s+(\d+)\b/gi)].map((m) =>
    Number.parseInt(m[1], 10),
  );

  const ltsMajors = [...new Set([...ltsMatches, ...versionMatches])].sort((a, b) => a - b);
  const minMajor = minMatch
    ? Number.parseInt(minMatch[1], 10)
    : ltsMajors.length > 0
      ? Math.min(...ltsMajors)
      : null;

  return { minMajor, ltsMajors };
}

/**
 * Validates version alignment across `.nvmrc`, package `engines.node`, `.github/workflows/ci.yml`,
 * and `README.md`.
 */
export function checkNodeVersionConsistency(rootDir = process.cwd()) {
  const errors = [];

  const nvmrcPath = path.join(rootDir, ".nvmrc");
  const rootPkgPath = path.join(rootDir, "package.json");
  const cliPkgPath = path.join(rootDir, "packages/cli/package.json");
  const ciPath = path.join(rootDir, ".github/workflows/ci.yml");
  const readmePath = path.join(rootDir, "README.md");

  let nvmrcMajor = null;
  if (!fs.existsSync(nvmrcPath)) {
    errors.push("Missing .nvmrc file at repository root.");
  } else {
    nvmrcMajor = parseNvmrcMajor(fs.readFileSync(nvmrcPath, "utf8"));
    if (nvmrcMajor === null) {
      errors.push(".nvmrc does not contain a valid Node.js version number.");
    }
  }

  let rootEngines = null;
  let rootMinMajor = null;
  if (!fs.existsSync(rootPkgPath)) {
    errors.push("Missing root package.json.");
  } else {
    const rootPkg = JSON.parse(fs.readFileSync(rootPkgPath, "utf8"));
    rootEngines = rootPkg?.engines?.node ?? null;
    if (!rootEngines) {
      errors.push("Root package.json is missing engines.node.");
    } else {
      rootMinMajor = parseEnginesMinMajor(rootEngines);
      if (rootMinMajor === null) {
        errors.push(`Root package.json engines.node ('${rootEngines}') could not be parsed.`);
      } else if (nvmrcMajor !== null && rootMinMajor !== nvmrcMajor) {
        errors.push(
          `Root package.json engines.node ('${rootEngines}', min major ${rootMinMajor}) does not match .nvmrc (${nvmrcMajor}).`,
        );
      }
    }
  }

  let cliEngines = null;
  let cliMinMajor = null;
  if (!fs.existsSync(cliPkgPath)) {
    errors.push("Missing packages/cli/package.json.");
  } else {
    const cliPkg = JSON.parse(fs.readFileSync(cliPkgPath, "utf8"));
    cliEngines = cliPkg?.engines?.node ?? null;
    if (!cliEngines) {
      errors.push("packages/cli/package.json is missing engines.node.");
    } else {
      cliMinMajor = parseEnginesMinMajor(cliEngines);
      if (cliMinMajor === null) {
        errors.push(
          `packages/cli/package.json engines.node ('${cliEngines}') could not be parsed.`,
        );
      } else if (nvmrcMajor !== null && cliMinMajor !== nvmrcMajor) {
        errors.push(
          `packages/cli/package.json engines.node ('${cliEngines}', min major ${cliMinMajor}) does not match .nvmrc (${nvmrcMajor}).`,
        );
      }
      if (rootEngines && cliEngines !== rootEngines) {
        errors.push(
          `packages/cli/package.json engines.node ('${cliEngines}') differs from root package.json ('${rootEngines}').`,
        );
      }
    }
  }

  let testJobVersions = [];
  let cliJobVersions = [];
  if (!fs.existsSync(ciPath)) {
    errors.push("Missing .github/workflows/ci.yml.");
  } else {
    const ciYaml = fs.readFileSync(ciPath, "utf8");
    testJobVersions = extractWorkflowJobNodeVersions(ciYaml, "test");
    cliJobVersions = extractWorkflowJobNodeVersions(ciYaml, "cli");

    if (testJobVersions.length === 0) {
      errors.push(".github/workflows/ci.yml 'test' job has no configured node-version.");
    } else {
      if (nvmrcMajor !== null && !testJobVersions.includes(nvmrcMajor)) {
        errors.push(
          `.github/workflows/ci.yml 'test' job (${testJobVersions.join(", ")}) must include .nvmrc minimum Node ${nvmrcMajor}.`,
        );
      }
      if (testJobVersions.length < 2) {
        errors.push(
          `.github/workflows/ci.yml 'test' job must run across multiple supported Node LTS versions (found: ${testJobVersions.join(", ")}).`,
        );
      }
    }

    if (cliJobVersions.length === 0) {
      errors.push(".github/workflows/ci.yml 'cli' job has no configured node-version.");
    } else if (
      testJobVersions.length > 0 &&
      JSON.stringify([...cliJobVersions].sort((a, b) => a - b)) !==
        JSON.stringify([...testJobVersions].sort((a, b) => a - b))
    ) {
      errors.push(
        `.github/workflows/ci.yml 'cli' job Node versions (${cliJobVersions.join(", ")}) do not match 'test' job (${testJobVersions.join(", ")}).`,
      );
    }

    if (nvmrcMajor !== null) {
      for (const staticMajor of extractAllStaticWorkflowNodeMajors(ciYaml)) {
        if (staticMajor < nvmrcMajor) {
          errors.push(
            `.github/workflows/ci.yml references Node ${staticMajor}, which is below minimum supported Node ${nvmrcMajor}.`,
          );
        }
      }
    }
  }

  let readmeInfo = { minMajor: null, ltsMajors: [] };
  if (!fs.existsSync(readmePath)) {
    errors.push("Missing README.md.");
  } else {
    const readme = fs.readFileSync(readmePath, "utf8");
    readmeInfo = extractReadmeSupportedNodeMajors(readme);
    if (readmeInfo.ltsMajors.length === 0) {
      errors.push("README.md Prerequisites does not list supported Node.js LTS versions.");
    } else {
      if (nvmrcMajor !== null && readmeInfo.minMajor !== nvmrcMajor) {
        errors.push(
          `README.md minimum Node.js version (${readmeInfo.minMajor ?? "unknown"}) does not match .nvmrc (${nvmrcMajor}).`,
        );
      }
      for (const ciVersion of testJobVersions) {
        if (!readmeInfo.ltsMajors.includes(ciVersion)) {
          errors.push(
            `README.md is missing CI-tested Node.js LTS version ${ciVersion} (listed: ${readmeInfo.ltsMajors.join(", ")}).`,
          );
        }
      }
      for (const docVersion of readmeInfo.ltsMajors) {
        if (testJobVersions.length > 0 && !testJobVersions.includes(docVersion)) {
          errors.push(
            `README.md lists Node.js ${docVersion}, which is not tested in .github/workflows/ci.yml 'test' job (${testJobVersions.join(", ")}).`,
          );
        }
      }
    }
  }

  return {
    ok: errors.length === 0,
    errors,
    summary: {
      nvmrcMajor,
      rootEngines,
      cliEngines,
      testJobVersions,
      cliJobVersions,
      readmeInfo,
    },
  };
}

const isEntrypoint =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  const result = checkNodeVersionConsistency(process.cwd());
  if (!result.ok) {
    console.error("❌ Node.js version drift detected across repository configuration:");
    for (const err of result.errors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }
  console.log(
    `✅ Node.js versions aligned: .nvmrc=${result.summary.nvmrcMajor}, engines=${result.summary.rootEngines}, CI=[${result.summary.testJobVersions.join(", ")}], README=[${result.summary.readmeInfo.ltsMajors.join(", ")}]`,
  );
}
