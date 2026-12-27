/**
 * GitHub CODEOWNERS glob parser & automatic finding assignee router (#2817).
 */

export interface CodeownersRule {
  pattern: string;
  owners: string[];
  lineNumber: number;
}

export interface FindingOwnerRoute {
  fileLocation: string;
  matchedPattern: string | null;
  owners: string[];
  primaryAssignee: string | null;
}

export function parseCodeowners(content: string): CodeownersRule[] {
  const rules: CodeownersRule[] = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    const stripped = raw.replace(/\s+#.*$/, "").trim();
    if (!stripped || stripped.startsWith("#")) continue;

    const parts = stripped.split(/\s+/);
    const pattern = parts[0];
    if (!pattern) continue;

    const owners = parts.slice(1).filter((o) => o.startsWith("@") || o.includes("@"));
    rules.push({
      pattern,
      owners,
      lineNumber: i + 1,
    });
  }

  return rules;
}

function escapeRegex(str: string): string {
  return str.replace(/[.+?^${}()|[\]\\]/g, "\\$&");
}

function globToRegex(glob: string): RegExp {
  const normalized = glob.replace(/\\/g, "/");
  let regexStr = "";
  let i = 0;
  while (i < normalized.length) {
    if (normalized[i] === "*" && normalized[i + 1] === "*") {
      if (normalized[i + 2] === "/") {
        regexStr += "(?:.*/)?";
        i += 3;
      } else {
        regexStr += ".*";
        i += 2;
      }
    } else if (normalized[i] === "*") {
      regexStr += "[^/]*";
      i += 1;
    } else {
      regexStr += escapeRegex(normalized[i]!);
      i += 1;
    }
  }
  return new RegExp(`^${regexStr}$`);
}

export function matchCodeownersPattern(pattern: string, filePath: string): boolean {
  const cleanFile = filePath.replace(/\\/g, "/").replace(/^\/+/, "");
  if (!cleanFile) return false;
  if (pattern === "*") return true;

  let pat = pattern.replace(/\\/g, "/");
  const anchored = pat.startsWith("/");
  if (anchored) pat = pat.slice(1);

  if (pat.endsWith("/")) {
    pat = `${pat}**`;
  }

  if (!anchored && !pat.includes("/")) {
    const baseName = cleanFile.split("/").pop() ?? cleanFile;
    return globToRegex(pat).test(baseName) || globToRegex(pat).test(cleanFile);
  }

  return globToRegex(pat).test(cleanFile);
}

export function resolveCodeownersForFile(
  rules: readonly CodeownersRule[],
  fileLocation: string,
): { matchedPattern: string | null; owners: string[] } {
  let matchedPattern: string | null = null;
  let owners: string[] = [];

  // GitHub CODEOWNERS uses last-match-wins precedence
  for (const rule of rules) {
    if (matchCodeownersPattern(rule.pattern, fileLocation)) {
      matchedPattern = rule.pattern;
      owners = [...rule.owners];
    }
  }

  return { matchedPattern, owners };
}

export function routeFindingsToCodeowners(
  codeownersContent: string,
  findings: ReadonlyArray<{ fileLocation: string }>,
): FindingOwnerRoute[] {
  const rules = parseCodeowners(codeownersContent);
  return findings.map((f) => {
    const match = resolveCodeownersForFile(rules, f.fileLocation);
    return {
      fileLocation: f.fileLocation,
      matchedPattern: match.matchedPattern,
      owners: match.owners,
      primaryAssignee: match.owners[0] ?? null,
    };
  });
}

export function resolveDeduplicatedCodeownersForFiles(
  codeownersContent: string,
  filePaths: readonly string[],
): {
  routes: FindingOwnerRoute[];
  uniqueOwners: string[];
} {
  const routes = routeFindingsToCodeowners(
    codeownersContent,
    filePaths.map((fileLocation) => ({ fileLocation })),
  );
  const ownerSet = new Set<string>();
  for (const r of routes) {
    for (const o of r.owners) {
      ownerSet.add(o);
    }
  }
  return {
    routes,
    uniqueOwners: Array.from(ownerSet).sort(),
  };
}
