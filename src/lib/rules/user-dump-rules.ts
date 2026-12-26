/**
 * Deterministic SQL & CSV User Dump Password Hash Rules (#3064)
 *
 * Detects user-account dumps containing hashed passwords regardless of filename:
 *  1. SQL `INSERT` statements for user-like tables / `(email, password_hash)` columns
 *     containing bcrypt, argon2, scrypt, or PBKDF2 hashes (`SEC_DUMP_SQL_PASSWORD_HASHES`)
 *  2. CSV headers containing user/email + password hash columns alongside rows with
 *     recognised password hashes (`SEC_DUMP_CSV_PASSWORD_HASHES`)
 *
 * Privacy & Severity policy:
 *  - Never outputs any raw email address or raw password hash in `codeSnippet`,
 *    `description`, `remediation`, or fingerprints. Reports counts and algorithm
 *    summaries with masked samples instead.
 *  - Production/unknown email domains -> `HIGH`
 *  - Seed/fixture dumps where all detected emails use obvious dummy domains (`@example.com`,
 *    `@test.com`, `@localhost`, etc.) -> `LOW`
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { maskFindingText, REDACTION_PLACEHOLDER } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const USER_DUMP_RULE_IDS = {
  SQL_PASSWORD_HASHES: "SEC_DUMP_SQL_PASSWORD_HASHES",
  CSV_PASSWORD_HASHES: "SEC_DUMP_CSV_PASSWORD_HASHES",
} as const;

export type UserDumpRuleId = (typeof USER_DUMP_RULE_IDS)[keyof typeof USER_DUMP_RULE_IDS];

export type HashAlgorithm = "bcrypt" | "argon2" | "scrypt" | "pbkdf2";

export interface UserDumpRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
}

interface HashHit {
  algorithm: HashAlgorithm;
  lineNumber: number;
  lineContent: string;
}

const MAX_SCAN_LINES = 5000;
const MAX_LINE_CHARS = 8192;

const USER_TABLE_NAME_RE =
  /^(?:[a-z0-9_]+\.)?(?:["`[]?(?:users|user|accounts|account|members|member|customers|customer|employees|admins|admin_users|auth_user|auth_users|profiles|identities|logins|credentials|app_users|web_users)["`\]]?)$/i;

const USER_EMAIL_COL_RE =
  /^(?:["`[]?(?:email|e[-_]?mail|user_email|username|user_name|login|account_email)["`\]]?)$/i;

const HASH_COL_RE =
  /^(?:["`[]?(?:password_hash|passwd_hash|pwd_hash|encrypted_password|hashed_password|password_digest|password|passwd|pass_hash|hash|bcrypt_hash|argon2_hash)["`\]]?)$/i;

const SQL_INSERT_HEADER_RE =
  /^[ \t]*INSERT[ \t]+(?:OR[ \t]+\w+[ \t]+)?(?:IGNORE[ \t]+)?INTO[ \t]+([^\s(]+)(?:[ \t]*\(([^)\r\n]{1,400})\))?/i;

const HASH_PATTERNS: ReadonlyArray<{ algorithm: HashAlgorithm; re: RegExp }> = [
  { algorithm: "bcrypt", re: /\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}/g },
  {
    algorithm: "argon2",
    re: /\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=]{6,64}\$[A-Za-z0-9+/=]{12,128}/g,
  },
  {
    algorithm: "scrypt",
    re: /(?:\$scrypt\$[A-Za-z0-9=,]{4,40}\$[A-Za-z0-9+/=_-]{6,64}\$[A-Za-z0-9+/=_-]{16,128}|scrypt:\d+:\d+:\d+\$[A-Za-z0-9+/=_-]{6,64}\$[A-Za-z0-9+/=_-]{16,128})/g,
  },
  {
    algorithm: "pbkdf2",
    re: /(?:pbkdf2_sha(?:256|512|1)\$\d+\$[A-Za-z0-9+/=._-]{4,64}\$[A-Za-z0-9+/=._-]{16,128}|\$pbkdf2-sha(?:256|512)\$\d+\$[./A-Za-z0-9]{4,64}\$[./A-Za-z0-9]{16,128}|pbkdf2:sha(?:256|512)(?::\d+)?\$[A-Za-z0-9+/=_-]{4,64}\$[A-Za-z0-9+/=_-]{16,128})/g,
  },
];

const EMAIL_EXTRACT_RE = /\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,24})\b/g;

const DUMMY_EMAIL_DOMAIN_RE =
  /^(?:example\.com|example\.org|example\.net|test\.com|test\.org|test\.local|localhost\.localdomain|mailinator\.com|invalid\.local|seed\.local|demo\.local|.*\.example|.*\.test|.*\.local)$/i;

const DUMMY_EMAIL_LOCAL_RE =
  /^(?:dummy|test|testuser\d*|seed|seeduser\d*|sample|demo|example|fake|mockuser\d*|noreply)$/i;

const SEED_FILENAME_CUE_RE = /(?:seed|fixture|mock|sample|test[_-]?data)/i;

const REMEDIATION = [
  "1. Remove committed database/CSV user dumps from version control (`git rm --cached <file>`) and scrub Git history if production hashes or emails were exposed.",
  "2. Replace real exports with synthetic fixture factories or anonymized non-production seed generators without real user emails or password hashes.",
  "3. Enforce `.gitignore` rules for dump exports and audit downstream account security / force resets if real credential hashes leaked.",
].join("\n");

function extractLines(file: FileChange): string[] | null {
  if (typeof file.content === "string" && file.content.length > 0) {
    if (file.content.includes("\u0000")) return null;
    return file.content.replace(/\r\n/g, "\n").split("\n").slice(0, MAX_SCAN_LINES);
  }
  const patch = file.patch ?? "";
  if (!patch.trim() || patch.includes("\u0000")) return null;

  if (patch.includes("@@") && (patch.includes("\n+") || patch.startsWith("+"))) {
    try {
      const parsed = parseUnifiedPatch(patch);
      if (parsed.lines.length > 0) {
        return parsed.lines.slice(0, MAX_SCAN_LINES).map((l) => l.content);
      }
    } catch {
      // Fallback below
    }
  }

  return patch.replace(/\r\n/g, "\n").split("\n").slice(0, MAX_SCAN_LINES);
}

function detectHashesInLine(line: string): HashAlgorithm[] {
  const algos: HashAlgorithm[] = [];
  for (const spec of HASH_PATTERNS) {
    spec.re.lastIndex = 0;
    if (spec.re.test(line)) {
      algos.push(spec.algorithm);
    }
  }
  return algos;
}

function extractEmailsInText(lines: readonly string[]): Array<{ local: string; domain: string }> {
  const emails: Array<{ local: string; domain: string }> = [];
  for (const line of lines) {
    EMAIL_EXTRACT_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = EMAIL_EXTRACT_RE.exec(line)) !== null) {
      emails.push({ local: m[1]!, domain: m[2]! });
      if (emails.length >= 200) return emails;
    }
  }
  return emails;
}

function isDummySeedEmail(email: { local: string; domain: string }): boolean {
  return DUMMY_EMAIL_DOMAIN_RE.test(email.domain) || DUMMY_EMAIL_LOCAL_RE.test(email.local);
}

function classifyDumpSeverity(
  filename: string,
  emails: ReadonlyArray<{ local: string; domain: string }>,
): { severity: Severity; isDummySeed: boolean } {
  if (emails.length > 0 && emails.every(isDummySeedEmail)) {
    return { severity: "LOW", isDummySeed: true };
  }
  if (emails.length === 0 && SEED_FILENAME_CUE_RE.test(filename)) {
    return { severity: "LOW", isDummySeed: true };
  }
  return { severity: "HIGH", isDummySeed: false };
}

function formatAlgorithmCounts(hits: readonly HashHit[]): string {
  const counts = new Map<HashAlgorithm, number>();
  for (const h of hits) {
    counts.set(h.algorithm, (counts.get(h.algorithm) ?? 0) + 1);
  }
  return [...counts.entries()].map(([algo, count]) => `${count} ${algo}`).join(", ");
}

/**
 * Strips all raw emails and password hashes from any sample line so neither appears in output.
 */
function maskDumpSampleLine(sample: string): string {
  let masked = sample.trim().slice(0, MAX_LINE_CHARS);
  for (const spec of HASH_PATTERNS) {
    masked = masked.replace(spec.re, `[REDACTED_${spec.algorithm.toUpperCase()}_HASH]`);
  }
  masked = masked.replace(EMAIL_EXTRACT_RE, "[REDACTED_EMAIL]");
  masked = masked.replace(/'[^']{16,}'/g, `'${REDACTION_PLACEHOLDER}'`);
  return maskFindingText(masked);
}

function inspectSqlInsertDump(lines: readonly string[]): {
  matched: boolean;
  tableName: string;
  columns: string[];
  firstLine: number;
  lastLine: number;
  hits: HashHit[];
  rowEmails: Array<{ local: string; domain: string }>;
} | null {
  let activeTable: string | null = null;
  let activeCols: string[] = [];
  let inInsertStatement = false;
  let firstLine = 0;
  let lastLine = 0;

  const hits: HashHit[] = [];
  const rowLines: string[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("--") || trimmed.startsWith("/*")) continue;

    const insertMatch = SQL_INSERT_HEADER_RE.exec(trimmed);
    if (insertMatch) {
      const tbl = insertMatch[1]!.replace(/["`[\]]/g, "");
      const colsRaw = insertMatch[2] ?? "";
      const cols = colsRaw
        ? colsRaw
            .split(",")
            .map((c) => c.trim().replace(/["`[\]]/g, ""))
            .filter(Boolean)
        : [];

      const hasUserTable = USER_TABLE_NAME_RE.test(tbl);
      const hasEmailAndHashCols =
        cols.some((c) => USER_EMAIL_COL_RE.test(c)) || cols.some((c) => HASH_COL_RE.test(c));

      if (hasUserTable || hasEmailAndHashCols) {
        activeTable = tbl;
        if (cols.length > 0) activeCols = cols;
        inInsertStatement = true;
        if (firstLine === 0) firstLine = i + 1;
      } else {
        inInsertStatement = false;
      }
    }

    if (inInsertStatement) {
      const algos = detectHashesInLine(line);
      if (algos.length > 0) {
        rowLines.push(line);
        for (const algo of algos) {
          hits.push({ algorithm: algo, lineNumber: i + 1, lineContent: line });
        }
        lastLine = i + 1;
      }
      if (trimmed.endsWith(";")) {
        inInsertStatement = false;
      }
    }
  }

  if (hits.length === 0 || !activeTable) return null;

  return {
    matched: true,
    tableName: activeTable,
    columns: activeCols,
    firstLine,
    lastLine: Math.max(firstLine, lastLine),
    hits,
    rowEmails: extractEmailsInText(rowLines),
  };
}

function splitCsvHeaderCells(
  line: string,
): { cells: string[]; delimiter: "," | ";" | "\t" } | null {
  if (SQL_INSERT_HEADER_RE.test(line) || /[();=]/.test(line)) {
    return null;
  }
  for (const delimiter of [",", ";", "\t"] as const) {
    if (!line.includes(delimiter)) continue;
    const cells = line.split(delimiter).map((c) =>
      c
        .trim()
        .replace(/^["']|["']$/g, "")
        .trim(),
    );
    if (cells.length >= 2 && cells.every((c) => /^[A-Za-z0-9_.\- ]{1,64}$/.test(c))) {
      return { cells, delimiter };
    }
  }
  return null;
}

function inspectCsvUserDump(lines: readonly string[]): {
  headerCols: string[];
  headerLine: number;
  lastLine: number;
  hits: HashHit[];
  rowEmails: Array<{ local: string; domain: string }>;
} | null {
  let headerLine = 0;
  let headerCols: string[] = [];
  let delimiter: "," | ";" | "\t" = ",";

  for (let i = 0; i < Math.min(lines.length, 25); i++) {
    const trimmed = lines[i]!.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const split = splitCsvHeaderCells(trimmed);
    if (!split) continue;

    const hasUserCol = split.cells.some((c) => USER_EMAIL_COL_RE.test(c));
    const hasHashCol = split.cells.some((c) => HASH_COL_RE.test(c));
    if (hasHashCol || (hasUserCol && split.cells.length >= 2)) {
      headerLine = i + 1;
      headerCols = split.cells;
      delimiter = split.delimiter;
      break;
    }
  }

  if (headerLine === 0) return null;

  const hits: HashHit[] = [];
  const rowLines: string[] = [];
  let lastLine = headerLine;

  for (let i = headerLine; i < lines.length; i++) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (!trimmed || !trimmed.includes(delimiter)) continue;

    const algos = detectHashesInLine(line);
    if (algos.length > 0) {
      rowLines.push(line);
      for (const algo of algos) {
        hits.push({ algorithm: algo, lineNumber: i + 1, lineContent: line });
      }
      lastLine = i + 1;
    }
  }

  if (hits.length === 0) return null;

  return {
    headerCols,
    headerLine,
    lastLine,
    hits,
    rowEmails: extractEmailsInText(rowLines),
  };
}

/**
 * Detects SQL INSERT and CSV user dumps containing hashed passwords (`bcrypt`,
 * `argon2`, `scrypt`, `PBKDF2`) regardless of filename, reporting counts and masked
 * samples without ever exposing raw email or hash values (#3064).
 */
export function runUserDumpRules(
  fileChanges: readonly FileChange[],
  options: UserDumpRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "userDumps",
  );
  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const findings: ScanFinding[] = [];

  for (const file of fileChanges) {
    const lines = extractLines(file);
    if (!lines || lines.length === 0) continue;

    // 1. SQL INSERT dump detection
    if (!filter.isRuleDisabled(USER_DUMP_RULE_IDS.SQL_PASSWORD_HASHES)) {
      const sqlDump = inspectSqlInsertDump(lines);
      if (sqlDump) {
        const { severity, isDummySeed } = classifyDumpSeverity(file.filename, sqlDump.rowEmails);
        const uniqueRowLines = new Set(sqlDump.hits.map((h) => h.lineNumber)).size;
        const algoSummary = formatAlgorithmCounts(sqlDump.hits);
        const maskedSample = maskDumpSampleLine(sqlDump.hits[0]!.lineContent);
        const colNote = sqlDump.columns.length > 0 ? ` (${sqlDump.columns.join(", ")})` : "";
        const seedNote = isDummySeed
          ? " Detected only dummy/seed email domains, so severity is lowered to `LOW`."
          : "";

        const description = `[${USER_DUMP_RULE_IDS.SQL_PASSWORD_HASHES}] (SQL User Dump / CWE-312) Detected ${uniqueRowLines} SQL row(s) with password hashes (${algoSummary}) inserted into user table \`${sqlDump.tableName}\`${colNote} in \`${file.filename}\`.${seedNote} Raw emails and hashes are withheld from this report.\n\n${REMEDIATION}`;

        const fpKey = `${USER_DUMP_RULE_IDS.SQL_PASSWORD_HASHES}:${sqlDump.tableName}:${uniqueRowLines}:${algoSummary}:${severity}`;
        const standardFp = computeFingerprint(repositoryId, file.filename, "Secret", fpKey);
        const dynFp = computeDynamicFingerprint(repositoryId, file.filename, "Secret", fpKey);

        findings.push({
          type: "Secret",
          category: "secret",
          severity,
          confidence: "HIGH",
          confidenceReason: `Deterministic SQL user dump detector: ${USER_DUMP_RULE_IDS.SQL_PASSWORD_HASHES}`,
          fileLocation: file.filename,
          lineStart: sqlDump.hits[0]!.lineNumber,
          lineEnd: sqlDump.lastLine,
          codeSnippet: `INSERT INTO ${sqlDump.tableName}${colNote} — ${uniqueRowLines} row(s) [${algoSummary}] | sample: ${maskedSample}`,
          description,
          remediation: REMEDIATION,
          guidance: REMEDIATION,
          cwe: "CWE-312",
          matchedSignatures: [USER_DUMP_RULE_IDS.SQL_PASSWORD_HASHES],
          fingerprint: standardFp,
          dynamicFingerprint: dynFp.fingerprint,
        });
      }
    }

    // 2. CSV header + hash row dump detection
    if (!filter.isRuleDisabled(USER_DUMP_RULE_IDS.CSV_PASSWORD_HASHES)) {
      const csvDump = inspectCsvUserDump(lines);
      if (csvDump) {
        const { severity, isDummySeed } = classifyDumpSeverity(file.filename, csvDump.rowEmails);
        const uniqueRowLines = new Set(csvDump.hits.map((h) => h.lineNumber)).size;
        const algoSummary = formatAlgorithmCounts(csvDump.hits);
        const maskedSample = maskDumpSampleLine(csvDump.hits[0]!.lineContent);
        const headerSummary = csvDump.headerCols.join(", ");
        const seedNote = isDummySeed
          ? " Detected only dummy/seed email domains, so severity is lowered to `LOW`."
          : "";

        const description = `[${USER_DUMP_RULE_IDS.CSV_PASSWORD_HASHES}] (CSV User Dump / CWE-312) Detected CSV header (${headerSummary}) followed by ${uniqueRowLines} row(s) containing password hashes (${algoSummary}) in \`${file.filename}\`.${seedNote} Raw emails and hashes are withheld from this report.\n\n${REMEDIATION}`;

        const fpKey = `${USER_DUMP_RULE_IDS.CSV_PASSWORD_HASHES}:${headerSummary}:${uniqueRowLines}:${algoSummary}:${severity}`;
        const standardFp = computeFingerprint(repositoryId, file.filename, "Secret", fpKey);
        const dynFp = computeDynamicFingerprint(repositoryId, file.filename, "Secret", fpKey);

        findings.push({
          type: "Secret",
          category: "secret",
          severity,
          confidence: "HIGH",
          confidenceReason: `Deterministic CSV user dump detector: ${USER_DUMP_RULE_IDS.CSV_PASSWORD_HASHES}`,
          fileLocation: file.filename,
          lineStart: csvDump.headerLine,
          lineEnd: csvDump.lastLine,
          codeSnippet: `CSV[${headerSummary}] — ${uniqueRowLines} row(s) [${algoSummary}] | sample: ${maskedSample}`,
          description,
          remediation: REMEDIATION,
          guidance: REMEDIATION,
          cwe: "CWE-312",
          matchedSignatures: [USER_DUMP_RULE_IDS.CSV_PASSWORD_HASHES],
          fingerprint: standardFp,
          dynamicFingerprint: dynFp.fingerprint,
        });
      }
    }
  }

  return findings;
}
