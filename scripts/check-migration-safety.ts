import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Migration Safety Checker for Prisma Migrations (#2104)
 *
 * Scans new migration SQL for destructive statements:
 * - DROP TABLE
 * - DROP COLUMN
 * - ALTER COLUMN ... TYPE
 * - RENAME COLUMN ... TO ...
 * - RENAME TO ...
 *
 * Fails CI unless the migration contains an approved marker comment with a reason:
 *   -- @secureflow-allow-destructive: <reason>
 *   or
 *   -- @allow-destructive: <reason>
 */

export const SAFE_MIGRATION_DOCS_URL = "https://secureflow-docs.netlify.app/safe-migrations";

export const APPROVED_MARKER_REGEX =
  /(?:--|\/\*)\s*@(?:secureflow-)?allow-destructive:\s*(.+?)(?:\*\/|$)/im;

export interface DestructiveStatement {
  type: "DROP TABLE" | "DROP COLUMN" | "ALTER COLUMN TYPE" | "RENAME";
  statement: string;
  lineNumber: number;
}

export interface MigrationScanResult {
  filePath: string;
  isDestructive: boolean;
  destructiveStatements: DestructiveStatement[];
  approved: boolean;
  approvalReason: string | null;
}

/**
 * Strips comments from SQL lines while tracking comment contents for approval markers.
 */
export function extractApprovalReason(sql: string): string | null {
  const match = sql.match(APPROVED_MARKER_REGEX);
  if (!match || !match[1]) return null;
  const reason = match[1].trim();
  return reason.length > 0 ? reason : null;
}

interface ParsedSqlStatement {
  text: string;
  lineNumber: number;
}

/**
 * Strips SQL comments and masks string / dollar-quoted literals while preserving line numbers,
 * then splits into individual semicolon-terminated statements.
 */
function splitSqlStatements(sql: string): ParsedSqlStatement[] {
  const statements: ParsedSqlStatement[] = [];
  let current = "";
  let statementLine = 1;
  let hasNonWhitespace = false;
  let line = 1;
  let i = 0;

  while (i < sql.length) {
    const ch = sql[i]!;
    const next = sql[i + 1];

    // Single-line comment: -- ...
    if (ch === "-" && next === "-") {
      i += 2;
      while (i < sql.length && sql[i] !== "\n") {
        i++;
      }
      if (hasNonWhitespace) current += " ";
      continue;
    }

    // Block comment: /* ... */
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < sql.length && !(sql[i] === "*" && sql[i + 1] === "/")) {
        if (sql[i] === "\n") line++;
        i++;
      }
      if (i < sql.length) i += 2;
      if (hasNonWhitespace) current += " ";
      continue;
    }

    // Single-quoted string literal: '...' (supporting '' escapes)
    if (ch === "'") {
      if (!hasNonWhitespace) {
        statementLine = line;
        hasNonWhitespace = true;
      }
      current += "''";
      i++;
      while (i < sql.length) {
        if (sql[i] === "'" && sql[i + 1] === "'") {
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          i++;
          break;
        }
        if (sql[i] === "\n") line++;
        i++;
      }
      continue;
    }

    // Dollar-quoted literal: $tag$...$tag$
    if (ch === "$") {
      const rest = sql.slice(i);
      const tagMatch = rest.match(/^\$([A-Za-z_][A-Za-z0-9_]*)?\$/);
      if (tagMatch) {
        const tag = tagMatch[0];
        if (!hasNonWhitespace) {
          statementLine = line;
          hasNonWhitespace = true;
        }
        current += "''";
        i += tag.length;
        const closeIdx = sql.indexOf(tag, i);
        const endPos = closeIdx === -1 ? sql.length : closeIdx;
        for (let k = i; k < endPos; k++) {
          if (sql[k] === "\n") line++;
        }
        i = closeIdx === -1 ? sql.length : closeIdx + tag.length;
        continue;
      }
    }

    if (ch === ";") {
      const trimmed = current.replace(/\s+/g, " ").trim();
      if (trimmed.length > 0) {
        statements.push({ text: trimmed, lineNumber: statementLine });
      }
      current = "";
      hasNonWhitespace = false;
      i++;
      continue;
    }

    if (ch === "\n") {
      line++;
      if (hasNonWhitespace) current += " ";
      i++;
      continue;
    }

    if (/\s/.test(ch)) {
      if (hasNonWhitespace) current += " ";
      i++;
      continue;
    }

    if (!hasNonWhitespace) {
      statementLine = line;
      hasNonWhitespace = true;
    }
    current += ch;
    i++;
  }

  const trailing = current.replace(/\s+/g, " ").trim();
  if (trailing.length > 0) {
    statements.push({ text: trailing, lineNumber: statementLine });
  }

  return statements;
}

/**
 * Scans SQL string statement-by-statement (including multi-line DDL) for destructive operations.
 * Ignores comments, string literals, and non-destructive statements.
 */
export function scanSqlForDestructiveOperations(sql: string): DestructiveStatement[] {
  const destructiveStatements: DestructiveStatement[] = [];
  const statements = splitSqlStatements(sql);

  for (const { text, lineNumber } of statements) {
    // 1. DROP TABLE
    if (/\bDROP\s+TABLE\b/i.test(text)) {
      destructiveStatements.push({
        type: "DROP TABLE",
        statement: text,
        lineNumber,
      });
    }

    // 2. DROP COLUMN
    if (/\bDROP\s+COLUMN\b/i.test(text)) {
      destructiveStatements.push({
        type: "DROP COLUMN",
        statement: text,
        lineNumber,
      });
    }

    // 3. ALTER COLUMN ... TYPE / SET DATA TYPE (avoid matching column named "type")
    if (
      /\bALTER\s+COLUMN\s+(?:"(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_$]*)\s+(?:SET\s+DATA\s+)?TYPE\b/i.test(
        text,
      )
    ) {
      destructiveStatements.push({
        type: "ALTER COLUMN TYPE",
        statement: text,
        lineNumber,
      });
    }

    // 4. Renames (RENAME COLUMN, RENAME TO)
    if (
      /\bRENAME\s+COLUMN\b/i.test(text) ||
      /\bRENAME\s+TO\b/i.test(text) ||
      /\bALTER\s+TABLE\b[\s\S]*?\bRENAME\b/i.test(text)
    ) {
      destructiveStatements.push({
        type: "RENAME",
        statement: text,
        lineNumber,
      });
    }
  }

  return destructiveStatements;
}

/**
 * Evaluates a single migration file or SQL content.
 */
export function checkMigrationSql(filePath: string, sql: string): MigrationScanResult {
  const destructiveStatements = scanSqlForDestructiveOperations(sql);
  const isDestructive = destructiveStatements.length > 0;
  const approvalReason = extractApprovalReason(sql);
  const approved = isDestructive ? Boolean(approvalReason) : true;

  return {
    filePath,
    isDestructive,
    destructiveStatements,
    approved,
    approvalReason,
  };
}

/**
 * Finds all migration.sql files in a directory or changed in git diff.
 */
export function findMigrationFiles(
  migrationsDir = "prisma/migrations",
  targetFiles?: string[],
): string[] {
  if (targetFiles && targetFiles.length > 0) {
    return targetFiles.filter(
      (f) => f.endsWith("migration.sql") && fs.existsSync(f) && fs.statSync(f).isFile(),
    );
  }

  if (!fs.existsSync(migrationsDir)) return [];

  const files: string[] = [];
  const entries = fs.readdirSync(migrationsDir, { withFileTypes: true });

  for (const entry of entries) {
    if (entry.isDirectory()) {
      const sqlFile = path.join(migrationsDir, entry.name, "migration.sql");
      if (fs.existsSync(sqlFile)) {
        files.push(sqlFile);
      }
    }
  }

  return files.sort();
}

function runGitLines(args: string[], cwd: string): string[] {
  const output = execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    stdio: ["pipe", "pipe", "pipe"],
  });
  return output
    .split(/\r?\n/)
    .map((f) => f.trim())
    .filter(Boolean);
}

/**
 * Gets newly added or modified migration.sql files from git diff against base branch
 * (plus any uncommitted/untracked local migration files).
 */
export function getChangedMigrationFiles(
  baseBranch = "origin/main",
  cwd = process.cwd(),
): string[] {
  const candidates = new Set<string>();

  try {
    for (const file of runGitLines(
      ["diff", "--name-only", "--diff-filter=AMR", `${baseBranch}...HEAD`],
      cwd,
    )) {
      candidates.add(file);
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Failed to diff Prisma migrations against "${baseBranch}". Ensure the base ref is fetched (e.g. actions/checkout with fetch-depth: 0). Details: ${message}`,
    );
  }

  // Also include local working-tree modifications or untracked migrations during local runs
  for (const args of [
    ["diff", "--name-only", "--diff-filter=AMR", "HEAD", "--", "prisma/migrations"],
    ["ls-files", "--others", "--exclude-standard", "--", "prisma/migrations"],
  ]) {
    try {
      for (const file of runGitLines(args, cwd)) {
        candidates.add(file);
      }
    } catch {
      // Ignore if repo has no commits yet
    }
  }

  return Array.from(candidates)
    .filter((f) => f.includes("prisma/migrations") && f.endsWith("migration.sql"))
    .filter((f) => fs.existsSync(path.join(cwd, f)))
    .sort();
}

export function runMigrationSafetyCheck(
  options: {
    files?: string[];
    baseBranch?: string;
    checkAll?: boolean;
    cwd?: string;
  } = {},
): {
  results: MigrationScanResult[];
  hasViolations: boolean;
  formattedOutput: string;
} {
  const cwd = options.cwd ?? process.cwd();
  let filesToCheck: string[] = [];

  if (options.files !== undefined) {
    filesToCheck = options.files;
  } else if (!options.checkAll) {
    filesToCheck = getChangedMigrationFiles(options.baseBranch ?? "origin/main", cwd);
  }

  // If no git diff found and not checkAll, fall back to checking target migrations or skip
  if (filesToCheck.length === 0 && options.checkAll) {
    filesToCheck = findMigrationFiles(path.join(cwd, "prisma/migrations"));
  }

  const results: MigrationScanResult[] = [];
  let hasViolations = false;
  const outputLines: string[] = [];

  if (filesToCheck.length === 0) {
    outputLines.push("ℹ️ No new or modified Prisma migrations detected.");
    return {
      results: [],
      hasViolations: false,
      formattedOutput: outputLines.join("\n"),
    };
  }

  outputLines.push(
    `🔍 Scanning ${filesToCheck.length} Prisma migration(s) for destructive changes...\n`,
  );

  for (const file of filesToCheck) {
    const fullPath = path.isAbsolute(file) ? file : path.join(cwd, file);
    if (!fs.existsSync(fullPath)) continue;

    const sql = fs.readFileSync(fullPath, "utf8");
    const scan = checkMigrationSql(file, sql);
    results.push(scan);

    if (scan.isDestructive) {
      if (scan.approved) {
        outputLines.push(`✅ [APPROVED DESTRUCTIVE] ${file}`);
        outputLines.push(`   Reason: ${scan.approvalReason}`);
        for (const st of scan.destructiveStatements) {
          outputLines.push(`   - Line ${st.lineNumber}: [${st.type}] ${st.statement}`);
        }
        outputLines.push("");
      } else {
        hasViolations = true;
        outputLines.push(`❌ [UNAPPROVED DESTRUCTIVE] ${file}`);
        outputLines.push(
          `   Error: Destructive statement(s) detected without an approved reason marker.`,
        );
        for (const st of scan.destructiveStatements) {
          outputLines.push(`   - Line ${st.lineNumber}: [${st.type}] ${st.statement}`);
        }
        outputLines.push("");
      }
    } else {
      outputLines.push(`✅ [SAFE] ${file}`);
    }
  }

  if (hasViolations) {
    outputLines.push("──────────────────────────────────────────────────────────");
    outputLines.push("🚨 Migration safety check FAILED!");
    outputLines.push(
      "Destructive schema operations (DROP TABLE, DROP COLUMN, ALTER COLUMN TYPE, RENAME)",
    );
    outputLines.push("can destroy production data or cause downtime during rolling deployments.");
    outputLines.push("");
    outputLines.push("If this destructive migration is intentional and safe:");
    outputLines.push("1. Follow the expand-and-contract pattern described in CONTRIBUTING.md.");
    outputLines.push("2. Add an approved marker comment to the migration SQL:");
    outputLines.push(
      "   -- @secureflow-allow-destructive: <Reason why this destructive change is safe>",
    );
    outputLines.push("");
    outputLines.push(`📖 Safe migration guidance: ${SAFE_MIGRATION_DOCS_URL}`);
    outputLines.push("──────────────────────────────────────────────────────────");
  } else {
    outputLines.push("\n✨ All scanned migrations are safe or explicitly approved.");
  }

  return {
    results,
    hasViolations,
    formattedOutput: outputLines.join("\n"),
  };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const checkAll = process.argv.includes("--all");
  const baseBranchArg = process.argv.find((a) => a.startsWith("--base="))?.slice(7);
  const files = process.argv.slice(2).filter((a) => !a.startsWith("-"));

  const outcome = runMigrationSafetyCheck({
    files: files.length > 0 ? files : undefined,
    baseBranch: baseBranchArg,
    checkAll,
  });

  console.log(outcome.formattedOutput);
  if (outcome.hasViolations) {
    process.exit(1);
  }
}
