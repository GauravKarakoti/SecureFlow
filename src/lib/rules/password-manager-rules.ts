/**
 * Deterministic Password Manager Vault Export Rules (#3062)
 *
 * Detects committed password manager database and export files from their
 * binary signatures and structural schemas (not solely by filename):
 *  1. KeePass `.kdbx` / `.kdb` encrypted databases (`03 D9 A2 9A` magic bytes)
 *     and KeePass XML exports (`<KeePassFile>`).
 *  2. Bitwarden JSON exports (encrypted or unencrypted vault dumps) and CSV
 *     exports (`folder,favorite,type,name,...,login_uri,login_username,login_password`).
 *  3. 1Password `.1pux` exports (ZIP container with `export.data` / `export.attributes`
 *     or unpacked `export.data` JSON) and 1Password CSV exports (`Title,Url,Username,Password,...`).
 *
 * Severity, Privacy & Allowlist Controls:
 *  - Every committed non-empty vault export finding is marked `CRITICAL` and
 *    includes explicit guidance to rotate EVERY stored credential.
 *  - Empty exports (zero items/rows) are ignored.
 *  - Sample or test exports matching `allowlist` (paths, basenames, or globs)
 *    are skipped cleanly without emitting findings.
 *  - Raw passwords, TOTP seeds, notes, and usernames are never included in
 *    `codeSnippet`, `description`, `remediation`, or fingerprints.
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { createRuleDisableFilter } from "./disable-resolver";

export const PASSWORD_MANAGER_RULE_IDS = {
  KEEPASS_EXPORT: "SEC_KEEPASS_DATABASE_EXPORT",
  BITWARDEN_EXPORT: "SEC_BITWARDEN_VAULT_EXPORT",
  ONEPASSWORD_EXPORT: "SEC_ONEPASSWORD_VAULT_EXPORT",
} as const;

export type PasswordManagerRuleId =
  (typeof PASSWORD_MANAGER_RULE_IDS)[keyof typeof PASSWORD_MANAGER_RULE_IDS];

export type PasswordManagerFormat =
  | "keepass-kdbx"
  | "keepass-kdb"
  | "keepass-xml"
  | "bitwarden-json"
  | "bitwarden-csv"
  | "onepassword-1pux"
  | "onepassword-csv";

export interface PasswordManagerRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  /** Exact file paths, basenames, or glob patterns (`samples/**`, `*.sample.*`) to ignore. */
  allowlist?: readonly string[];
}

export interface DetectedPasswordManagerExport {
  ruleId: PasswordManagerRuleId;
  provider: "KeePass" | "Bitwarden" | "1Password";
  format: PasswordManagerFormat;
  entryCount: number | null;
  detail: string;
}

const MAX_JSON_INSPECT_BYTES = 2 * 1024 * 1024; // 2 MiB
const MAX_CSV_LINES = 5000;

const BITWARDEN_CORE_CSV_HEADERS = ["folder", "favorite", "type", "name"] as const;
const BITWARDEN_LOGIN_CSV_HEADERS = ["login_uri", "login_username", "login_password"] as const;

function normalizePathForMatch(value: string): string {
  return value.trim().replace(/\\/g, "/").replace(/^\.\//, "").toLowerCase();
}

function getBasename(filename: string): string {
  const norm = normalizePathForMatch(filename);
  const idx = norm.lastIndexOf("/");
  return idx >= 0 ? norm.slice(idx + 1) : norm;
}

/**
 * Matches a file path against configured `allowlist` entries (exact path,
 * basename, prefix dir glob `dir/**`, or extension/wildcard `*` glob).
 */
export function isAllowlistedPasswordManagerSample(
  filename: string,
  allowlist: readonly string[] = [],
): boolean {
  if (!filename || allowlist.length === 0) return false;
  const normFile = normalizePathForMatch(filename);
  const base = getBasename(normFile);

  for (const rawEntry of allowlist) {
    if (typeof rawEntry !== "string") continue;
    const entry = normalizePathForMatch(rawEntry);
    if (!entry) continue;

    if (entry === normFile || entry === base) {
      return true;
    }

    if (entry.endsWith("/**")) {
      const prefix = entry.slice(0, -3);
      if (prefix && (normFile === prefix || normFile.startsWith(`${prefix}/`))) {
        return true;
      }
      continue;
    }

    if (entry.includes("*")) {
      // Split by `*` to avoid constructing dynamic RegExp from user allowlist strings.
      const segments = entry.split("*");
      const target = entry.includes("/") ? normFile : base;
      if (matchWildcardSegments(target, segments)) {
        return true;
      }
    }
  }

  return false;
}

function matchWildcardSegments(value: string, segments: readonly string[]): boolean {
  if (segments.length === 0) return false;
  let pos = 0;

  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]!;
    if (!seg) continue;
    if (i === 0) {
      if (!value.startsWith(seg)) return false;
      pos = seg.length;
    } else if (i === segments.length - 1) {
      return value.indexOf(seg, pos) !== -1 && value.endsWith(seg);
    } else {
      const found = value.indexOf(seg, pos);
      if (found < 0) return false;
      pos = found + seg.length;
    }
  }

  return true;
}

function extractRawPayload(file: FileChange): {
  rawText: string;
  isBinaryDiffMarker: boolean;
} | null {
  if (typeof file.content === "string" && file.content.length > 0) {
    return { rawText: file.content, isBinaryDiffMarker: false };
  }

  const patch = file.patch ?? "";
  if (!patch.trim()) return null;

  if (/^Binary files .+ differ$/m.test(patch) || /^GIT binary patch$/m.test(patch)) {
    return { rawText: patch, isBinaryDiffMarker: true };
  }

  if (patch.includes("@@") && (patch.includes("\n+") || patch.startsWith("+"))) {
    try {
      const parsed = parseUnifiedPatch(patch);
      if (parsed.lines.length > 0) {
        return {
          rawText: parsed.lines
            .filter((l) => l.kind === "added" || l.kind === "context")
            .map((l) => l.content)
            .join("\n"),
          isBinaryDiffMarker: false,
        };
      }
    } catch {
      // Fallback below
    }
  }

  return {
    rawText: patch
      .replace(/\r\n/g, "\n")
      .split("\n")
      .map((line) => (line.startsWith("+") && !line.startsWith("+++") ? line.slice(1) : line))
      .join("\n"),
    isBinaryDiffMarker: false,
  };
}

function parseCsvRowCells(line: string): string[] {
  const cells: string[] = [];
  let current = "";
  let inQuotes = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
      continue;
    }
    if (ch === "," && !inQuotes) {
      cells.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }

  cells.push(current.trim());
  return cells;
}

function startsWithMagicBytes(rawText: string, magic: readonly number[]): boolean {
  if (rawText.length >= magic.length) {
    let charCodeMatched = true;
    for (let i = 0; i < magic.length; i++) {
      if ((rawText.charCodeAt(i) & 0xff) !== magic[i]) {
        charCodeMatched = false;
        break;
      }
    }
    if (charCodeMatched) return true;
  }

  // Also check raw UTF-8 encoded byte sequence if binary string was preserved directly as bytes
  const buf = Buffer.from(rawText.slice(0, 64), "utf8");
  if (buf.length >= magic.length) {
    for (let i = 0; i < magic.length; i++) {
      if (buf[i] !== magic[i]) return false;
    }
    return true;
  }

  return false;
}

function detectKeePassExport(
  filename: string,
  rawText: string,
  isBinaryDiffMarker: boolean,
): DetectedPasswordManagerExport | null {
  const lowerName = filename.trim().toLowerCase();

  // MS-KDB / KeePass 1/2 binary signatures (little-endian 0x9AA2D903):
  // KDBX: 03 D9 A2 9A 67 FB 4B B5 (or pre-release 66 FB 4B B5)
  // KDB : 03 D9 A2 9A 65 FB 4B B5
  if (
    startsWithMagicBytes(rawText, [0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5]) ||
    startsWithMagicBytes(rawText, [0x03, 0xd9, 0xa2, 0x9a, 0x66, 0xfb, 0x4b, 0xb5])
  ) {
    return {
      ruleId: PASSWORD_MANAGER_RULE_IDS.KEEPASS_EXPORT,
      provider: "KeePass",
      format: "keepass-kdbx",
      entryCount: null,
      detail: "KeePass 2.x KDBX database signature (`03 D9 A2 9A 67 FB 4B B5`)",
    };
  }

  if (startsWithMagicBytes(rawText, [0x03, 0xd9, 0xa2, 0x9a, 0x65, 0xfb, 0x4b, 0xb5])) {
    return {
      ruleId: PASSWORD_MANAGER_RULE_IDS.KEEPASS_EXPORT,
      provider: "KeePass",
      format: "keepass-kdb",
      entryCount: null,
      detail: "KeePass 1.x KDB database signature (`03 D9 A2 9A 65 FB 4B B5`)",
    };
  }

  if (isBinaryDiffMarker && (lowerName.endsWith(".kdbx") || lowerName.endsWith(".kdb"))) {
    const isKdbx = lowerName.endsWith(".kdbx");
    return {
      ruleId: PASSWORD_MANAGER_RULE_IDS.KEEPASS_EXPORT,
      provider: "KeePass",
      format: isKdbx ? "keepass-kdbx" : "keepass-kdb",
      entryCount: null,
      detail: `Committed binary KeePass vault file (\`${isKdbx ? ".kdbx" : ".kdb"}\`)`,
    };
  }

  // KeePass XML 2.x export (`<KeePassFile>` with `<Meta>` / `<Root>` and `<Entry>`)
  if (!rawText.includes("\u0000") && rawText.includes("<KeePassFile")) {
    const hasMetaOrRoot = rawText.includes("<Meta>") || rawText.includes("<Root>");
    if (hasMetaOrRoot) {
      const entryMatches = rawText.match(/<Entry>/g);
      const entryCount = entryMatches ? entryMatches.length : 0;
      // Ignore empty KeePass XML exports with 0 `<Entry>` records
      if (entryCount === 0) return null;
      return {
        ruleId: PASSWORD_MANAGER_RULE_IDS.KEEPASS_EXPORT,
        provider: "KeePass",
        format: "keepass-xml",
        entryCount,
        detail: `KeePass XML export containing ${entryCount} entry record(s)`,
      };
    }
  }

  return null;
}

function isBitwardenItemObject(item: unknown): boolean {
  if (!item || typeof item !== "object" || Array.isArray(item)) return false;
  const obj = item as Record<string, unknown>;
  const hasLogin = Boolean(obj.login && typeof obj.login === "object");
  const hasCard = Boolean(obj.card && typeof obj.card === "object");
  const hasIdentity = Boolean(obj.identity && typeof obj.identity === "object");
  const hasSecureNote = Boolean(obj.secureNote && typeof obj.secureNote === "object");
  const hasFields = Array.isArray(obj.fields) && obj.fields.length > 0;
  return (
    typeof obj.name === "string" &&
    typeof obj.type === "number" &&
    (hasLogin || hasCard || hasIdentity || hasSecureNote || hasFields)
  );
}

function detectBitwardenJsonExport(parsed: unknown): DetectedPasswordManagerExport | null {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const obj = parsed as Record<string, unknown>;

  // Encrypted Bitwarden JSON export (`encrypted: true` + `data: "2. ...|..."` or `encKeyValidation_`)
  if (obj.encrypted === true) {
    const hasEncKeyValidation = Object.keys(obj).some((k) => k.startsWith("encKeyValidation_"));
    const hasCipherString = typeof obj.data === "string" && /^2\.[^|]{4,}\|[^|]{4,}/.test(obj.data);
    const encryptedItems = Array.isArray(obj.items) ? obj.items : [];
    const hasEncryptedItems = encryptedItems.some(
      (it) =>
        Boolean(it) &&
        typeof it === "object" &&
        typeof (it as Record<string, unknown>).name === "string" &&
        /^2\.[^|]{4,}\|/.test(String((it as Record<string, unknown>).name)),
    );

    if (hasEncKeyValidation || hasCipherString || hasEncryptedItems) {
      if (Array.isArray(obj.items) && encryptedItems.length === 0 && !hasCipherString) {
        return null;
      }
      return {
        ruleId: PASSWORD_MANAGER_RULE_IDS.BITWARDEN_EXPORT,
        provider: "Bitwarden",
        format: "bitwarden-json",
        entryCount: encryptedItems.length > 0 ? encryptedItems.length : null,
        detail:
          encryptedItems.length > 0
            ? `Encrypted Bitwarden JSON export (${encryptedItems.length} encrypted item(s))`
            : "Encrypted Bitwarden JSON vault export",
      };
    }
  }

  // Unencrypted Bitwarden JSON export (`items` array with Bitwarden item structure)
  if (
    Array.isArray(obj.items) &&
    (typeof obj.encrypted === "boolean" || Array.isArray(obj.folders))
  ) {
    const validItems = obj.items.filter((item) => isBitwardenItemObject(item));
    // Empty Bitwarden JSON export (`items: []`) is ignored
    if (obj.items.length === 0 || validItems.length === 0) {
      return null;
    }
    return {
      ruleId: PASSWORD_MANAGER_RULE_IDS.BITWARDEN_EXPORT,
      provider: "Bitwarden",
      format: "bitwarden-json",
      entryCount: validItems.length,
      detail: `Unencrypted Bitwarden JSON vault export containing ${validItems.length} item(s)`,
    };
  }

  return null;
}

function detectOnePasswordJsonExport(parsed: unknown): DetectedPasswordManagerExport | null {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const obj = parsed as Record<string, unknown>;

  // 1Password `.1pux` inner `export.data` JSON structure:
  // `{ accounts: [{ attrs: ..., vaults: [{ attrs: ..., items: [{ uuid, categoryUuid, overview, details }] }] }] }`
  if (!Array.isArray(obj.accounts)) return null;

  let sawVaultStructure = false;
  let totalItems = 0;

  for (const acc of obj.accounts) {
    if (!acc || typeof acc !== "object" || Array.isArray(acc)) continue;
    const accObj = acc as Record<string, unknown>;
    if (!Array.isArray(accObj.vaults)) continue;
    sawVaultStructure = true;

    for (const vault of accObj.vaults) {
      if (!vault || typeof vault !== "object" || Array.isArray(vault)) continue;
      const vObj = vault as Record<string, unknown>;
      if (!Array.isArray(vObj.items)) continue;
      for (const item of vObj.items) {
        if (!item || typeof item !== "object" || Array.isArray(item)) continue;
        const iObj = item as Record<string, unknown>;
        if (
          iObj.overview &&
          typeof iObj.overview === "object" &&
          iObj.details &&
          typeof iObj.details === "object"
        ) {
          totalItems += 1;
        }
      }
    }
  }

  // Empty `.1pux` `export.data` (0 items) is ignored
  if (!sawVaultStructure || totalItems === 0) return null;

  return {
    ruleId: PASSWORD_MANAGER_RULE_IDS.ONEPASSWORD_EXPORT,
    provider: "1Password",
    format: "onepassword-1pux",
    entryCount: totalItems,
    detail: `1Password 1PUX vault export data containing ${totalItems} item(s)`,
  };
}

function detectOnePassword1puxContainer(
  filename: string,
  rawText: string,
  isBinaryDiffMarker: boolean,
): DetectedPasswordManagerExport | null {
  const lowerName = filename.trim().toLowerCase();

  // `.1pux` files are ZIP containers (`PK\x03\x04`) housing `export.data` and `export.attributes`
  const hasZipMagic = startsWithMagicBytes(rawText, [0x50, 0x4b, 0x03, 0x04]);
  if (hasZipMagic && (rawText.includes("export.data") || rawText.includes("export.attributes"))) {
    return {
      ruleId: PASSWORD_MANAGER_RULE_IDS.ONEPASSWORD_EXPORT,
      provider: "1Password",
      format: "onepassword-1pux",
      entryCount: null,
      detail: "1Password `.1pux` ZIP export archive (`export.data` / `export.attributes`)",
    };
  }

  if (isBinaryDiffMarker && lowerName.endsWith(".1pux")) {
    return {
      ruleId: PASSWORD_MANAGER_RULE_IDS.ONEPASSWORD_EXPORT,
      provider: "1Password",
      format: "onepassword-1pux",
      entryCount: null,
      detail: "Committed binary 1Password `.1pux` archive",
    };
  }

  return null;
}

function detectCsvPasswordManagerExport(rawText: string): DetectedPasswordManagerExport | null {
  if (rawText.includes("\u0000")) return null;
  const lines = rawText.replace(/\r\n/g, "\n").split("\n").slice(0, MAX_CSV_LINES);

  let headerIdx = -1;
  for (let i = 0; i < Math.min(lines.length, 20); i++) {
    if (lines[i]!.trim().length > 0) {
      headerIdx = i;
      break;
    }
  }
  if (headerIdx < 0) return null;

  const headerLine = lines[headerIdx]!.replace(/^\uFEFF/, "");
  const headerCells = parseCsvRowCells(headerLine).map((c) => c.toLowerCase());
  if (headerCells.length < 4) return null;
  const headerSet = new Set(headerCells);

  // Bitwarden CSV signature: `folder,favorite,type,name,...,login_uri,login_username,login_password`
  const isBitwardenCsv =
    BITWARDEN_CORE_CSV_HEADERS.every((col) => headerSet.has(col)) &&
    BITWARDEN_LOGIN_CSV_HEADERS.every((col) => headerSet.has(col));

  // 1Password CSV signature:
  // v8: `Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes`
  // v7/legacy: `Title,Website,Username,Password,Notes` or `Title,Username,Password,URL,Notes,Type`
  const has1pUrlOrWebsite = headerSet.has("url") || headerSet.has("website");
  const has1pExtras =
    headerSet.has("otpauth") ||
    headerSet.has("favorite") ||
    headerSet.has("archived") ||
    (headerSet.has("tags") && headerSet.has("notes")) ||
    (headerSet.has("notes") && headerSet.has("type"));
  const is1PasswordCsv =
    headerSet.has("title") &&
    headerSet.has("username") &&
    headerSet.has("password") &&
    has1pUrlOrWebsite &&
    (has1pExtras || headerCells.join(",") === "title,website,username,password,notes");

  if (!isBitwardenCsv && !is1PasswordCsv) return null;

  // Count non-empty credential rows (empty header-only CSV exports are ignored)
  let nonEmptyRows = 0;
  for (let i = headerIdx + 1; i < lines.length; i++) {
    const row = lines[i]!.trim();
    if (!row) continue;
    const cells = parseCsvRowCells(row);
    if (cells.some((c) => c.length > 0)) {
      nonEmptyRows += 1;
    }
  }

  if (nonEmptyRows === 0) return null;

  if (isBitwardenCsv) {
    return {
      ruleId: PASSWORD_MANAGER_RULE_IDS.BITWARDEN_EXPORT,
      provider: "Bitwarden",
      format: "bitwarden-csv",
      entryCount: nonEmptyRows,
      detail: `Bitwarden CSV vault export containing ${nonEmptyRows} entry row(s)`,
    };
  }

  return {
    ruleId: PASSWORD_MANAGER_RULE_IDS.ONEPASSWORD_EXPORT,
    provider: "1Password",
    format: "onepassword-csv",
    entryCount: nonEmptyRows,
    detail: `1Password CSV vault export containing ${nonEmptyRows} entry row(s)`,
  };
}

/**
 * Identifies a committed KeePass, Bitwarden, or 1Password vault/export from
 * file bytes, ZIP/JSON/XML structure, or CSV column schema (independent of
 * filename). Returns `null` for non-matching files or empty exports.
 */
export function detectPasswordManagerExport(
  file: FileChange,
): DetectedPasswordManagerExport | null {
  const payload = extractRawPayload(file);
  if (!payload) return null;

  const { rawText, isBinaryDiffMarker } = payload;

  // 1. KeePass binary signatures & XML exports
  const keePassHit = detectKeePassExport(file.filename, rawText, isBinaryDiffMarker);
  if (keePassHit) return keePassHit;

  // 2. 1Password `.1pux` ZIP container
  const onepuxZipHit = detectOnePassword1puxContainer(file.filename, rawText, isBinaryDiffMarker);
  if (onepuxZipHit) return onepuxZipHit;

  if (rawText.includes("\u0000") || isBinaryDiffMarker) {
    return null;
  }

  // 3. Bitwarden JSON / unpacked 1Password `export.data` JSON
  const trimmed = rawText.trimStart();
  if (trimmed.startsWith("{") && Buffer.byteLength(rawText, "utf8") <= MAX_JSON_INSPECT_BYTES) {
    try {
      const parsed: unknown = JSON.parse(rawText);
      const bwJson = detectBitwardenJsonExport(parsed);
      if (bwJson) return bwJson;
      const opJson = detectOnePasswordJsonExport(parsed);
      if (opJson) return opJson;
    } catch {
      // Not valid JSON; continue to CSV checks
    }
  }

  // 4. Bitwarden CSV / 1Password CSV
  return detectCsvPasswordManagerExport(rawText);
}

function buildRotationRemediation(
  filename: string,
  detected: DetectedPasswordManagerExport,
): string {
  return [
    `1. **Rotate EVERY stored credential immediately**: Treat committing a ${detected.provider} vault/export as a full vault compromise — rotate all passwords, API keys, TOTP MFA seeds, SSH keys, passkeys, and recovery codes stored inside it (do not rotate only a single account).`,
    `2. **Remove from Git index and rewrite history**: Delete \`${filename}\` (\`git rm --cached ${filename}\`) and scrub it from Git history using \`git filter-repo\` or BFG Repo Cleaner before force-pushing.`,
    `3. **Prevent re-introduction**: Add password manager database/export patterns (\`*.kdbx\`, \`*.kdb\`, \`*.1pux\`, \`bitwarden_export*\`) to \`.gitignore\`, and move shared credentials into an audited secrets manager. If this file is a synthetic sample fixture, exclude its path via \`rules.passwordManagers.allowlist\`.`,
  ].join("\n");
}

/**
 * Runs deterministic password manager export rules across changed files (#3062).
 */
export function runPasswordManagerExportRules(
  fileChanges: readonly FileChange[],
  options: PasswordManagerRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "passwordManagers",
  );
  if (filter.familyDisabled) return [];

  const repositoryId = options.repositoryId || "default-repo";
  const allowlist = options.allowlist ?? [];
  const findings: ScanFinding[] = [];
  const seen = new Set<string>();

  for (const file of fileChanges) {
    if (isAllowlistedPasswordManagerSample(file.filename, allowlist)) {
      continue;
    }

    const detected = detectPasswordManagerExport(file);
    if (!detected) continue;

    if (filter.isRuleDisabled(detected.ruleId)) {
      continue;
    }

    const dedupKey = `${file.filename}:${detected.ruleId}`;
    if (seen.has(dedupKey)) continue;
    seen.add(dedupKey);

    const safeSnippet = `${detected.provider} vault export detected (${detected.format}, ${detected.entryCount !== null ? `${detected.entryCount} entries` : "binary/encrypted container"})`;
    const remediation = buildRotationRemediation(file.filename, detected);
    const sigInput = `${detected.ruleId}:${detected.format}:${safeSnippet}`;

    findings.push({
      type: "Secret",
      severity: "CRITICAL",
      confidence: "HIGH",
      confidenceReason: `Deterministic password manager signature/structure rule: ${detected.ruleId}`,
      fileLocation: file.filename,
      lineStart: 1,
      lineEnd: 1,
      codeSnippet: safeSnippet,
      description: `[${detected.ruleId}] (CWE-312) ${detected.detail} committed in \`${file.filename}\`. A committed password manager export exposes every stored account and requires rotating all credentials contained in the vault.\n\n${remediation}`,
      remediation,
      guidance: remediation,
      cwe: "CWE-312",
      matchedSignatures: [detected.ruleId],
      fingerprint: computeFingerprint(repositoryId, file.filename, "Secret", sigInput),
      dynamicFingerprint: computeDynamicFingerprint(repositoryId, file.filename, "Secret", sigInput)
        .fingerprint,
    });
  }

  return findings;
}
