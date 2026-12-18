import fs from "node:fs";
import path from "node:path";
import type { WorkspacePolicyConfig } from "./types";

function stripJsonComments(input: string): string {
  return input.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
}

function globToRegex(glob: string): RegExp {
  const normalized = glob
    .replace(/\\/g, "/")
    .replace(/^\.?\//, "")
    .trim();
  let regexStr = "";
  let i = 0;
  while (i < normalized.length) {
    const ch = normalized[i]!;
    if (ch === "*" && normalized[i + 1] === "*") {
      if (normalized[i + 2] === "/") {
        regexStr += "(?:.*/)?";
        i += 3;
        continue;
      }
      regexStr += ".*";
      i += 2;
      continue;
    }
    if (ch === "*") {
      regexStr += "[^/]*";
      i++;
      continue;
    }
    if (ch === "?") {
      regexStr += "[^/]";
      i++;
      continue;
    }
    regexStr += ch.replace(/[.+^${}()|[\]\\]/g, "\\$&");
    i++;
  }
  return new RegExp(`^${regexStr}$`, "i");
}

export function parseSecureFlowIgnoreContent(content: string): string[] {
  const patterns: string[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    let line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    // Strip optional inline comment or trailing `[expires:...]` metadata
    line = line
      .replace(/\s+#.*$/, "")
      .replace(/\s+\[[^\]]+\]$/, "")
      .trim();
    if (line) patterns.push(line);
  }
  return patterns;
}

export function isPathIgnored(
  filePath: string,
  workspaceRoot: string,
  ignorePatterns: readonly string[],
): boolean {
  if (ignorePatterns.length === 0) return false;
  const rel = path
    .relative(workspaceRoot, filePath)
    .replace(/\\/g, "/")
    .replace(/^\.?\//, "");
  const basename = path.posix.basename(rel);

  for (const rawPattern of ignorePatterns) {
    const pattern = rawPattern
      .replace(/\\/g, "/")
      .replace(/^\.?\//, "")
      .replace(/\/+$/, "");
    if (!pattern) continue;
    if (rel === pattern || rel.startsWith(`${pattern}/`) || basename === pattern) {
      return true;
    }
    const re = globToRegex(pattern);
    if (re.test(rel) || re.test(basename)) {
      return true;
    }
  }
  return false;
}

export function loadWorkspacePolicyConfig(workspaceRoot: string): WorkspacePolicyConfig {
  const jsonPath = path.join(workspaceRoot, ".secureflow.json");
  const ignorePath = path.join(workspaceRoot, ".secureflowignore");

  const hasSecureFlowJson = fs.existsSync(jsonPath);
  const hasSecureFlowIgnore = fs.existsSync(ignorePath);

  const ignorePatterns: string[] = [];
  const disabledRules = new Set<string>();

  if (hasSecureFlowIgnore) {
    try {
      const rawIgnore = fs.readFileSync(ignorePath, "utf8");
      ignorePatterns.push(...parseSecureFlowIgnoreContent(rawIgnore));
    } catch {
      // Ignore unreadable file safely
    }
  }

  if (hasSecureFlowJson) {
    try {
      const rawJson = fs.readFileSync(jsonPath, "utf8");
      const parsed = JSON.parse(stripJsonComments(rawJson)) as Record<string, unknown>;

      const addIgnores = (arr: unknown) => {
        if (!Array.isArray(arr)) return;
        for (const item of arr) {
          if (typeof item === "string" && item.trim()) {
            ignorePatterns.push(item.trim());
          }
        }
      };

      const addDisabled = (arr: unknown) => {
        if (!Array.isArray(arr)) return;
        for (const item of arr) {
          if (typeof item === "string" && item.trim()) {
            disabledRules.add(item.trim());
          }
        }
      };

      addIgnores(parsed.ignore);
      addIgnores(parsed.ignorePaths);
      addDisabled(parsed.disabledRules);

      if (parsed.gate && typeof parsed.gate === "object" && !Array.isArray(parsed.gate)) {
        const gate = parsed.gate as Record<string, unknown>;
        addIgnores(gate.ignore);
        addIgnores(gate.ignorePaths);
        addDisabled(gate.disabledRules);
      }

      if (parsed.rules && typeof parsed.rules === "object" && !Array.isArray(parsed.rules)) {
        const rules = parsed.rules as Record<string, unknown>;
        addDisabled(rules.disabled);
        addDisabled(rules.disabledRules);
      }
    } catch {
      // Malformed .secureflow.json is ignored gracefully so scanning still operates
    }
  }

  return {
    hasSecureFlowJson,
    hasSecureFlowIgnore,
    secureFlowJsonPath: hasSecureFlowJson ? jsonPath : null,
    secureFlowIgnorePath: hasSecureFlowIgnore ? ignorePath : null,
    ignorePatterns,
    disabledRules,
  };
}
