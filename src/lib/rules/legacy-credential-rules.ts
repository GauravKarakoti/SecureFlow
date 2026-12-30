/**
 * Deterministic Legacy Protocol & Transfer Credential Rules (#3075)
 *
 * Detects embedded literal passwords in scripts and configuration files for:
 *  - `smtplib` (Python) and `nodemailer` (Node.js) authentication
 *  - LDAP bind passwords (`ldap` / `ldap3` / `ldapjs` / `ldapsearch -w`)
 *  - `ftp://` and `sftp://` URLs with embedded userinfo passwords
 *  - `rsync` password settings (`RSYNC_PASSWORD`, `rsync_password`, `rsync://`)
 *  - `curl -u` / `--user` `username:password` CLI arguments
 *
 * Variables, environment lookups (`$VAR`, `${VAR}`, `process.env.*`,
 * `os.getenv`, `os.environ`, bare identifiers), and known placeholders are
 * ignored, and matched passwords are masked in every finding field.
 */

import { addedLines, parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder } from "@/lib/armor/secret-detector";
import { maskFindingText, REDACTION_PLACEHOLDER } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";
import { isRemovedFileChange, type RuleFileChange } from "./rule-contracts";

export const LEGACY_CREDENTIAL_RULE_IDS = {
  MAIL_CREDENTIALS: "SEC_LEGACY_MAIL_CREDENTIALS",
  LDAP_BIND_PASSWORD: "SEC_LEGACY_LDAP_BIND_PASSWORD",
  FTP_URL_CREDENTIALS: "SEC_LEGACY_FTP_URL_CREDENTIALS",
  RSYNC_PASSWORD: "SEC_LEGACY_RSYNC_PASSWORD",
  CURL_CREDENTIALS: "SEC_LEGACY_CURL_CREDENTIALS",
} as const;

export type LegacyCredentialRuleId =
  (typeof LEGACY_CREDENTIAL_RULE_IDS)[keyof typeof LEGACY_CREDENTIAL_RULE_IDS];

export interface LegacyCredentialRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
}

interface NumberedLine {
  number: number;
  content: string;
}

const MAX_SCAN_LINES = 4000;
const MAX_LINE_CHARS = 8192;

const ENV_OR_TEMPLATE_VALUE_RE =
  /^\$|^\$\{|^%[A-Za-z0-9_]+%$|^<[A-Za-z0-9_.-]+>$|^\{[A-Za-z0-9_.-]+\}$|^\{\{[^}]+\}\}$|^\[?(?:REDACTED|MASKED|HIDDEN|SECRET|OMITTED)\]?$/i;

const KNOWN_SAFE_LITERAL_RE =
  /^(?:anonymous|guest|changeme|change-me|change_me|your[_-]?(?:password|pass|secret|token)|example|sample|placeholder|dummy|mock|test|xxx+|\*{3,})$/i;

// 1. smtplib.login("user", "pass") / smtplib.SMTP(...).login("user", "pass")
const SMTPLIB_LOGIN_RE =
  /\b(?:smtp(?:lib)?|server|mailer|client)\.login\([ \t]*(?:(?:"[^"\r\n]{1,160}"|'[^'\r\n]{1,160}'|[^\s,"'\r\n][^,\r\n]{0,120}),[ \t]*)?(?:password[ \t]*=[ \t]*)?(["'])([^"'\r\n]{4,256})\1/i;

// 2. nodemailer createTransport / auth object: auth: { user: "...", pass: "..." }
const NODEMAILER_AUTH_INLINE_RE =
  /\bauth\s*:\s*\{[^}\r\n]{0,200}\bpass(?:word)?\s*:\s*(["'])([^"'\r\n]{4,256})\1/i;
const NODEMAILER_MULTILINE_PASS_RE = /^\s*pass(?:word)?\s*:\s*(["'])([^"'\r\n]{4,256})\1\s*,?$/i;
const NODEMAILER_CONTEXT_RE = /\b(?:nodemailer|createTransport|smtp|mail(?:er|Host|Port))\b/i;

// 3. LDAP bind passwords across Python (ldap/ldap3), Node (ldapjs), and shell (-w)
const PYTHON_LDAP_BIND_RE =
  /\.(?:simple_bind(?:_s)?|bind(?:_s)?)\([ \t]*(?:"[^"\r\n]{1,200}"|'[^'\r\n]{1,200}'|[^\s,"'\r\n][^,\r\n]{0,160}),[ \t]*(?:password[ \t]*=[ \t]*)?(["'])([^"'\r\n]{4,256})\1/;
const NODE_LDAP_BIND_RE =
  /\bclient\.bind\([ \t]*(?:"[^"\r\n]{1,200}"|'[^'\r\n]{1,200}'|[^\s,"'\r\n][^,\r\n]{0,160}),[ \t]*(["'])([^"'\r\n]{4,256})\1/;
const LDAP_CONN_OBJ_PASSWORD_RE =
  /\b(?:Connection|createClient)\s*\([^)\r\n]{0,200}\b(?:password|bindCredentials)\s*[:=]\s*(["'])([^"'\r\n]{4,256})\1/i;
const LDAP_CLI_PASSWORD_RE =
  /\bldap(?:search|modify|add|delete|whoami|passwd|compare)\b[^#\r\n]{0,240}\s-w\s+(?:(["'])([^"'\r\n]{4,256})\1|([^\s"'#;\r\n]{4,256}))/;
const LDAP_ENV_ASSIGN_RE =
  /^\s*(?:export[ \t]+)?(?:LDAP_BIND_PASSWORD|LDAP_PASSWORD|LDAP_SECRET)[ \t]*=[ \t]*(?:(["'])([^"'\r\n]{4,256})\1|([^\s"'#;\r\n]{4,256}))/i;

// 4. ftp:// and sftp:// URLs with embedded passwords (plus ftplib.login)
const FTP_SFTP_URL_RE =
  /\b(?:s?ftp):\/\/[^:/\s"'`<>]{1,128}:([^@\s"'`<>]{4,256})@[A-Za-z0-9._-]+(?::\d{1,5})?/i;
const PYTHON_FTP_LOGIN_RE =
  /\b(?:FTP(?:_TLS)?\([^)\r\n]{0,120}\)|ftp(?:_client)?)\.login\([ \t]*(?:"[^"\r\n]{1,160}"|'[^'\r\n]{1,160}'|[^\s,"'\r\n][^,\r\n]{0,160}),[ \t]*(["'])([^"'\r\n]{4,256})\1/;

// 5. rsync password settings: RSYNC_PASSWORD=..., {"RSYNC_PASSWORD": "..."}, --password=..., rsync://user:pass@host
const RSYNC_PASSWORD_ASSIGN_RE =
  /(?:^|[\s'"(;])(?:export[ \t]+)?(?:RSYNC_PASSWORD|rsync_password|rsyncPassword)[ \t]*=[ \t]*(?:(["'])([^"'\r\n]{4,256})\1|([^\s"'`;,)\r\n]{4,256}))/;
const RSYNC_OBJECT_SETTING_RE =
  /["']?(?:RSYNC_PASSWORD|rsync_password|rsyncPassword)["']?[ \t]*:[ \t]*(["'])([^"'\r\n]{4,256})\1/i;
const RSYNC_CLI_PASSWORD_INLINE_RE =
  /\brsync\b[^#\r\n]{0,240}\s--password=(?:(["'])([^"'\r\n]{4,256})\1|([^\s"'#;\r\n]{4,256}))/;
const RSYNC_URL_CREDS_RE = /\brsync:\/\/[^:/\s"'`<>]{1,128}:([^@\s"'`<>]{4,256})@[A-Za-z0-9._-]+/i;

// 6. curl -u user:password / --user user:password / --user=user:password
const CURL_USER_FLAG_RE =
  /\bcurl\b[^#\r\n]{0,260}\s(?:-u|--user)(?:=|[ \t]+)(?:(["'])([^:\s"'\r\n]{1,128}):([^"'\r\n]{4,256})\1|([^:\s"'#;\r\n]{1,128}):([^\s"'#;\r\n]{4,256}))/;

function extractLinesToScan(file: FileChange): NumberedLine[] {
  if (typeof file.content === "string" && file.content.length > 0) {
    return file.content
      .replace(/\r\n/g, "\n")
      .split("\n")
      .slice(0, MAX_SCAN_LINES)
      .map((content, idx) => ({
        number: idx + 1,
        content: content.length > MAX_LINE_CHARS ? content.slice(0, MAX_LINE_CHARS) : content,
      }));
  }

  const patch = file.patch ?? "";
  if (!patch.trim()) return [];

  if (patch.includes("@@")) {
    try {
      const parsed = addedLines(parseUnifiedPatch(patch));
      if (parsed.length > 0) {
        return parsed.slice(0, MAX_SCAN_LINES).map((line) => ({
          number: line.number,
          content:
            line.content.length > MAX_LINE_CHARS
              ? line.content.slice(0, MAX_LINE_CHARS)
              : line.content,
        }));
      }
    } catch {
      // Fall back to line splitting below
    }
  }

  return patch
    .replace(/\r\n/g, "\n")
    .split("\n")
    .slice(0, MAX_SCAN_LINES)
    .map((content, idx) => ({
      number: idx + 1,
      content: content.length > MAX_LINE_CHARS ? content.slice(0, MAX_LINE_CHARS) : content,
    }));
}

function isIgnorablePasswordValue(
  rawPassword: string,
  customPlaceholders: readonly string[],
): boolean {
  const trimmed = rawPassword.trim();
  if (!trimmed || trimmed.length < 4) return true;
  if (ENV_OR_TEMPLATE_VALUE_RE.test(trimmed)) return true;
  if (KNOWN_SAFE_LITERAL_RE.test(trimmed)) return true;
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  // Unquoted shell variable expansion or substitution
  if (trimmed.includes("$") || trimmed.includes("`")) return true;
  return false;
}

function maskPasswordInSnippet(line: string, rawPassword: string): string {
  const replaced = line.split(rawPassword).join(REDACTION_PLACEHOLDER);
  return maskFindingText(replaced.trim());
}

function isCommentLine(trimmedLine: string): boolean {
  return (
    trimmedLine.startsWith("#") ||
    trimmedLine.startsWith("//") ||
    trimmedLine.startsWith("/*") ||
    trimmedLine.startsWith("*")
  );
}

/**
 * Inspects added/changed code across shell scripts, Python, Node.js, and config files
 * for hardcoded credentials in smtplib, nodemailer, LDAP, FTP/SFTP URLs, rsync, and curl (#3075).
 */
export function inspectLegacyCredentials(
  fileChanges: readonly RuleFileChange[],
  options: LegacyCredentialRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "legacyCredentials",
  );
  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const findings: ScanFinding[] = [];
  const seenKeys = new Set<string>();

  for (const file of fileChanges) {
    if (isRemovedFileChange(file)) continue;
    const lines = extractLinesToScan(file);
    if (lines.length === 0) continue;

    const fullContext = lines.map((l) => l.content).join("\n");
    const hasNodemailerContext = NODEMAILER_CONTEXT_RE.test(fullContext);

    const recordFinding = (params: {
      ruleId: LegacyCredentialRuleId;
      severity: Severity;
      lineNumber: number;
      lineText: string;
      rawPassword: string;
      title: string;
      remediation: string;
    }) => {
      if (filter.isRuleDisabled(params.ruleId)) return;
      if (isIgnorablePasswordValue(params.rawPassword, customPlaceholders)) return;

      const dedupKey = `${file.filename}:${params.lineNumber}:${params.ruleId}`;
      if (seenKeys.has(dedupKey)) return;
      seenKeys.add(dedupKey);

      const safeSnippet = maskPasswordInSnippet(params.lineText, params.rawPassword);
      const standardFp = computeFingerprint(
        repositoryId,
        file.filename,
        "Secret",
        `${params.ruleId}:${params.lineNumber}:${safeSnippet}`,
      );
      const dynFp = computeDynamicFingerprint(
        repositoryId,
        file.filename,
        "Secret",
        `${params.ruleId}:${params.lineNumber}:${safeSnippet}`,
      );

      findings.push({
        type: "Secret",
        severity: params.severity,
        confidence: "HIGH",
        confidenceReason: `Deterministic legacy service credential rule: ${params.ruleId}`,
        fileLocation: file.filename,
        lineStart: params.lineNumber,
        lineEnd: params.lineNumber,
        codeSnippet: safeSnippet,
        description: `[${params.ruleId}] (CWE-798) ${params.title} in \`${file.filename}\` at line ${params.lineNumber}. Embedded service passwords can be extracted by anyone with repository access.`,
        remediation: params.remediation,
        guidance: params.remediation,
        cwe: "CWE-798",
        matchedSignatures: [params.ruleId],
        fingerprint: standardFp,
        dynamicFingerprint: dynFp.fingerprint,
      });
    };

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!;
      const text = line.content;
      const trimmed = text.trim();
      if (!trimmed || isCommentLine(trimmed)) continue;

      // 1a. Python smtplib login()
      const smtpMatch = SMTPLIB_LOGIN_RE.exec(text);
      if (smtpMatch?.[2]) {
        recordFinding({
          ruleId: LEGACY_CREDENTIAL_RULE_IDS.MAIL_CREDENTIALS,
          severity: "HIGH",
          lineNumber: line.number,
          lineText: text,
          rawPassword: smtpMatch[2],
          title: "Hardcoded SMTP/smtplib authentication password detected",
          remediation:
            'Load SMTP credentials from environment variables (e.g. `os.environ["SMTP_PASSWORD"]`) or a secrets manager instead of hardcoding `login()` passwords.',
        });
      }

      // 1b. Node nodemailer auth.pass (inline or inside auth block)
      const nmInline = NODEMAILER_AUTH_INLINE_RE.exec(text);
      if (nmInline?.[2]) {
        recordFinding({
          ruleId: LEGACY_CREDENTIAL_RULE_IDS.MAIL_CREDENTIALS,
          severity: "HIGH",
          lineNumber: line.number,
          lineText: text,
          rawPassword: nmInline[2],
          title: "Hardcoded Nodemailer SMTP password detected",
          remediation:
            "Configure Nodemailer `auth.pass` from `process.env.SMTP_PASSWORD` or an OAuth2/IAM secret provider instead of committing literals.",
        });
      } else if (hasNodemailerContext) {
        const nmMulti = NODEMAILER_MULTILINE_PASS_RE.exec(text);
        if (nmMulti?.[2]) {
          const prevWindow = lines
            .slice(Math.max(0, i - 4), i + 1)
            .map((l) => l.content)
            .join("\n");
          if (/\bauth\s*:/.test(prevWindow)) {
            recordFinding({
              ruleId: LEGACY_CREDENTIAL_RULE_IDS.MAIL_CREDENTIALS,
              severity: "HIGH",
              lineNumber: line.number,
              lineText: text,
              rawPassword: nmMulti[2],
              title: "Hardcoded Nodemailer SMTP password detected",
              remediation:
                "Configure Nodemailer `auth.pass` from `process.env.SMTP_PASSWORD` or a secret manager instead of committing literal credentials.",
            });
          }
        }
      }

      // 2. LDAP bind passwords
      const pyLdap = PYTHON_LDAP_BIND_RE.exec(text);
      if (pyLdap?.[2]) {
        recordFinding({
          ruleId: LEGACY_CREDENTIAL_RULE_IDS.LDAP_BIND_PASSWORD,
          severity: "HIGH",
          lineNumber: line.number,
          lineText: text,
          rawPassword: pyLdap[2],
          title: "Hardcoded LDAP bind password detected",
          remediation:
            "Read the LDAP bind password from a secret manager or `os.environ` instead of passing a literal to `simple_bind_s()` / `bind_s()`.",
        });
      }

      const nodeLdap = NODE_LDAP_BIND_RE.exec(text);
      if (nodeLdap?.[2]) {
        recordFinding({
          ruleId: LEGACY_CREDENTIAL_RULE_IDS.LDAP_BIND_PASSWORD,
          severity: "HIGH",
          lineNumber: line.number,
          lineText: text,
          rawPassword: nodeLdap[2],
          title: "Hardcoded LDAP client.bind password detected",
          remediation:
            "Provide the LDAP bind secret via `process.env.LDAP_BIND_PASSWORD` or runtime secrets injection rather than committing it in `client.bind()`.",
        });
      }

      const ldapConn = LDAP_CONN_OBJ_PASSWORD_RE.exec(text);
      if (ldapConn?.[2] && /\b(?:ldap|bind|server|dc=)/i.test(fullContext)) {
        recordFinding({
          ruleId: LEGACY_CREDENTIAL_RULE_IDS.LDAP_BIND_PASSWORD,
          severity: "HIGH",
          lineNumber: line.number,
          lineText: text,
          rawPassword: ldapConn[2],
          title: "Hardcoded LDAP connection bind password detected",
          remediation: "Move LDAP bind credentials to environment variables or a secret store.",
        });
      }

      const ldapCli = LDAP_CLI_PASSWORD_RE.exec(text);
      const ldapCliPwd = ldapCli?.[2] ?? ldapCli?.[3];
      if (ldapCliPwd) {
        recordFinding({
          ruleId: LEGACY_CREDENTIAL_RULE_IDS.LDAP_BIND_PASSWORD,
          severity: "HIGH",
          lineNumber: line.number,
          lineText: text,
          rawPassword: ldapCliPwd,
          title: "Hardcoded LDAP CLI bind password (`-w`) detected",
          remediation:
            "Use `-W` (prompt) or `-y <password-file>` managed outside version control instead of passing `-w <password>` in scripts.",
        });
      }

      const ldapEnv = LDAP_ENV_ASSIGN_RE.exec(text);
      const ldapEnvPwd = ldapEnv?.[2] ?? ldapEnv?.[3];
      if (ldapEnvPwd) {
        recordFinding({
          ruleId: LEGACY_CREDENTIAL_RULE_IDS.LDAP_BIND_PASSWORD,
          severity: "HIGH",
          lineNumber: line.number,
          lineText: text,
          rawPassword: ldapEnvPwd,
          title: "Hardcoded LDAP bind password variable detected",
          remediation:
            "Inject `LDAP_BIND_PASSWORD` at runtime via your secret manager or CI environment settings.",
        });
      }

      // 3. ftp:// and sftp:// URLs with passwords (+ ftplib.login)
      const ftpUrl = FTP_SFTP_URL_RE.exec(text);
      if (ftpUrl?.[1]) {
        recordFinding({
          ruleId: LEGACY_CREDENTIAL_RULE_IDS.FTP_URL_CREDENTIALS,
          severity: "HIGH",
          lineNumber: line.number,
          lineText: text,
          rawPassword: ftpUrl[1],
          title: "FTP/SFTP URL with embedded password detected",
          remediation:
            "Use SSH key authentication for SFTP or read transfer credentials dynamically instead of embedding passwords in `ftp://` or `sftp://` URLs.",
        });
      }

      const pyFtpLogin = PYTHON_FTP_LOGIN_RE.exec(text);
      if (pyFtpLogin?.[2]) {
        recordFinding({
          ruleId: LEGACY_CREDENTIAL_RULE_IDS.FTP_URL_CREDENTIALS,
          severity: "HIGH",
          lineNumber: line.number,
          lineText: text,
          rawPassword: pyFtpLogin[2],
          title: "Hardcoded Python FTP login password detected",
          remediation:
            "Retrieve FTP credentials from `os.environ` or migrate to SFTP with key-based authentication.",
        });
      }

      // 4. rsync password settings & rsync:// URLs
      const rsyncAssign = RSYNC_PASSWORD_ASSIGN_RE.exec(text);
      const rsyncObj = rsyncAssign ? null : RSYNC_OBJECT_SETTING_RE.exec(text);
      const rsyncAssignPwd = rsyncAssign?.[2] ?? rsyncAssign?.[3] ?? rsyncObj?.[2];
      if (rsyncAssignPwd) {
        recordFinding({
          ruleId: LEGACY_CREDENTIAL_RULE_IDS.RSYNC_PASSWORD,
          severity: "HIGH",
          lineNumber: line.number,
          lineText: text,
          rawPassword: rsyncAssignPwd,
          title: "Hardcoded `RSYNC_PASSWORD` setting detected",
          remediation:
            "Pass `RSYNC_PASSWORD` via your runtime secret store or use SSH key authentication (`rsync -e ssh`) instead of hardcoding passwords.",
        });
      }

      const rsyncCli = RSYNC_CLI_PASSWORD_INLINE_RE.exec(text);
      const rsyncCliPwd = rsyncCli?.[2] ?? rsyncCli?.[3];
      if (rsyncCliPwd) {
        recordFinding({
          ruleId: LEGACY_CREDENTIAL_RULE_IDS.RSYNC_PASSWORD,
          severity: "HIGH",
          lineNumber: line.number,
          lineText: text,
          rawPassword: rsyncCliPwd,
          title: "Hardcoded rsync password argument detected",
          remediation:
            "Avoid inline rsync passwords; use SSH key authentication or an untracked `--password-file` injected at runtime.",
        });
      }

      const rsyncUrl = RSYNC_URL_CREDS_RE.exec(text);
      if (rsyncUrl?.[1]) {
        recordFinding({
          ruleId: LEGACY_CREDENTIAL_RULE_IDS.RSYNC_PASSWORD,
          severity: "HIGH",
          lineNumber: line.number,
          lineText: text,
          rawPassword: rsyncUrl[1],
          title: "Hardcoded password in `rsync://` URL detected",
          remediation:
            "Remove inline credentials from `rsync://` URLs and authenticate via SSH keys or runtime secrets.",
        });
      }

      // 5. curl -u user:password / --user user:password
      const curlMatch = CURL_USER_FLAG_RE.exec(text);
      const curlPwd = curlMatch?.[3] ?? curlMatch?.[5];
      if (curlPwd) {
        recordFinding({
          ruleId: LEGACY_CREDENTIAL_RULE_IDS.CURL_CREDENTIALS,
          severity: "HIGH",
          lineNumber: line.number,
          lineText: text,
          rawPassword: curlPwd,
          title: "Hardcoded credentials in `curl -u` / `--user` command detected",
          remediation:
            'Provide credentials via environment variables (`-u "$API_USER:$API_PASS"`) or an untracked `.netrc` file rather than embedding literals.',
        });
      }
    }
  }

  return findings;
}

/**
 * Synchronous rule runner compatible with `RULE_RUNNER_REGISTRY`.
 */
export function runLegacyCredentialRules(
  fileChanges: readonly RuleFileChange[],
  options: LegacyCredentialRuleOptions = {},
): ScanFinding[] {
  return inspectLegacyCredentials(fileChanges, options);
}
