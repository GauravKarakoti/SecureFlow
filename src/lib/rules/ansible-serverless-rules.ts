import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import type { Severity } from "@/lib/severity";

/**
 * Deterministic Ansible Playbook & Serverless Framework Security Rules (#2848)
 *
 * Examines Ansible playbooks/task/vars YAML and Serverless Framework configs:
 * - Ansible variables storing plaintext secrets outside Ansible Vault
 * - Ansible credential-handling tasks missing `no_log: true`
 * - Ansible tasks disabling TLS certificate validation
 * - Serverless IAM statements using wildcard actions/resources
 * - Serverless `environment:` blocks containing hardcoded secrets
 */

export const ANSIBLE_SERVERLESS_RULE_IDS = {
  ANSIBLE_UNENCRYPTED_SECRET: "SEC_ANSIBLE_UNENCRYPTED_SECRET",
  ANSIBLE_MISSING_NO_LOG: "SEC_ANSIBLE_MISSING_NO_LOG",
  ANSIBLE_DISABLED_CERT_VALIDATION: "SEC_ANSIBLE_DISABLED_CERT_VALIDATION",
  SERVERLESS_WILDCARD_IAM: "SEC_SERVERLESS_WILDCARD_IAM",
  SERVERLESS_ENVIRONMENT_SECRET: "SEC_SERVERLESS_ENVIRONMENT_SECRET",
} as const;

export type AnsibleServerlessRuleId =
  (typeof ANSIBLE_SERVERLESS_RULE_IDS)[keyof typeof ANSIBLE_SERVERLESS_RULE_IDS];

export type ConfigTargetKind = "ansible" | "serverless";

export interface AnsibleServerlessFinding {
  ruleId: AnsibleServerlessRuleId;
  target: ConfigTargetKind;
  cwe: string;
  severity: Severity;
  type: "Secret" | "Security";
  scopeName: string;
  fileLocation: string;
  lineStart: number;
  lineEnd: number;
  snippet: string;
  description: string;
  remediation: string;
}

export interface AnsibleServerlessRuleOptions {
  repositoryId?: string;
  enabled?: boolean;
  disabledRules?: readonly string[];
}

const REMEDIATIONS: Readonly<Record<AnsibleServerlessRuleId, string>> = {
  [ANSIBLE_SERVERLESS_RULE_IDS.ANSIBLE_UNENCRYPTED_SECRET]: [
    "Encrypt secret Ansible variables with `ansible-vault encrypt_string` or load them from Vault/external secret stores rather than plaintext YAML.",
    "Example: `db_password: !vault |` with `$ANSIBLE_VAULT;1.1;AES256` ciphertext or `\"{{ lookup('env', 'DB_PASSWORD') }}\"`.",
  ].join("\n"),
  [ANSIBLE_SERVERLESS_RULE_IDS.ANSIBLE_MISSING_NO_LOG]: [
    "Set `no_log: true` on Ansible tasks and plays that pass passwords, tokens, API keys, or private keys so credentials are omitted from stdout/logs.",
    'Example:\n```yaml\n- name: Create DB user\n  ansible.builtin.postgresql_user:\n    name: app\n    password: "{{ vault_db_password }}"\n  no_log: true\n```',
  ].join("\n"),
  [ANSIBLE_SERVERLESS_RULE_IDS.ANSIBLE_DISABLED_CERT_VALIDATION]: [
    "Enable TLS certificate verification (`validate_certs: true` / remove `insecure: true` or `curl -k`) and configure a trusted CA bundle via `ca_path` if using an internal PKI.",
  ].join("\n"),
  [ANSIBLE_SERVERLESS_RULE_IDS.SERVERLESS_WILDCARD_IAM]: [
    "Restrict Serverless IAM policy statements to explicit AWS actions and scoped resource ARNs instead of `*` or `service:*` wildcards.",
    "Example:\n```yaml\niam:\n  role:\n    statements:\n      - Effect: Allow\n        Action:\n          - dynamodb:GetItem\n          - dynamodb:PutItem\n        Resource: arn:aws:dynamodb:us-east-1:123456789012:table/orders\n```",
  ].join("\n"),
  [ANSIBLE_SERVERLESS_RULE_IDS.SERVERLESS_ENVIRONMENT_SECRET]: [
    "Reference secrets dynamically from AWS SSM Parameter Store or Secrets Manager (e.g. `${ssm:/prod/api_key}` or `${env:API_KEY}`) rather than hardcoding literals in `serverless.yml`.",
  ].join("\n"),
};

const SECRET_VAR_KEY_REGEX =
  /(?:^|[_-])(?:password|passwd|pwd|secret|token|api_key|apikey|private_key|signing_key|auth_key|client_secret|access_key|secret_key|db_pass|jwt_secret|webhook_secret|encryption_key|ssh_pass|become_pass|ansible_password|ansible_become_pass|ansible_ssh_pass|database_url|connection_string)$/i;

const SECRET_COMPOUND_KEY_REGEX =
  /(?:password|passwd|secret|private_key|signing_key|api_key|apikey|client_secret|access_key|auth_token|bearer_token|refresh_token|jwt_secret|webhook_secret)/i;

const NON_SECRET_VAR_EXCLUSION_REGEX =
  /^(?:no_log|use_vault|require_password|password_length|max_tokens|token_ttl|token_expiry|secret_name|vault_path|ssm_parameter_name|key_id|public_key_id)$/i;

const PLACEHOLDER_REGEX =
  /^(?:""|''|null|~|omit|your[_-].*|placeholder.*|change[_-]?me|replace[_-]?me|xxx+|mock[_-].*|fake[_-].*|dummy[_-].*)$/i;

const LITERAL_SECRET_VALUE_REGEX =
  /(?:-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|^(?:ghp_|github_pat_|sk_live_|rk_live_|AKIA|ASIA|xox[baprse]-)|^(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis):\/\/[^/\s:]+:[^/\s@]+@)/i;

const CREDENTIAL_HANDLING_KEY_REGEX =
  /^(?:password|passwd|pwd|url_password|bind_pw|secret|secret_key|token|oauth_token|api_key|apikey|client_secret|private_key|private_key_content|ansible_password|ansible_become_pass|ansible_ssh_pass)$/i;

const CREDENTIAL_MODULE_REGEX =
  /^(?:ansible\.builtin\.)?(?:user|mysql_user|postgresql_user|mongodb_user|docker_login|htpasswd|vault_read|vault_kv2_get|authorized_key)$/i;

const SAFE_SHELL_CERT_FLAGS_REGEX =
  /(?:\bcurl\b[^\n]*(?:\s-k\b|\s--insecure\b)|\bwget\b[^\n]*--no-check-certificate\b)/i;

function isYamlFile(filename: string): boolean {
  const lower = filename.toLowerCase();
  return lower.endsWith(".yml") || lower.endsWith(".yaml");
}

function maskKeyValueSnippet(key: string, value: string): string {
  const rawLine = `${key}: ${value}`;
  const masked = maskFindingText(rawLine);
  if (masked !== rawLine) return masked;
  const unwrapped = stripYamlQuotes(value);
  const preview = unwrapped.length > 6 ? `${unwrapped.slice(0, 3)}...[MASKED]` : "***[MASKED]";
  return `${key}: "${preview}"`;
}

function stripYamlComment(line: string): string {
  let quote: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === quote && line[i - 1] !== "\\") quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === "#" && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

function stripYamlQuotes(val: string): string {
  const trimmed = val.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function isTruthyYamlBool(val: string): boolean {
  return /^(?:true|yes|on|1)$/i.test(stripYamlQuotes(val));
}

function isFalsyYamlBool(val: string): boolean {
  return /^(?:false|no|off|0)$/i.test(stripYamlQuotes(val));
}

function isVaultOrParameterizedValue(val: string): boolean {
  const trimmed = val.trim();
  const unwrapped = stripYamlQuotes(trimmed);
  if (!unwrapped || PLACEHOLDER_REGEX.test(unwrapped)) return true;
  if (trimmed.startsWith("!vault") || unwrapped.startsWith("$ANSIBLE_VAULT;")) return true;
  // Jinja2 lookups / vault references (e.g. "{{ vault_db_pass }}", "{{ lookup('env', ...) }}")
  if (/^\{\{[\s\S]+\}\}$/.test(unwrapped)) return true;
  // Serverless variable lookups & CloudFormation intrinsics
  if (
    /^\$\{(?:env|ssm|secretsmanager|self|cf|aws|opt|file|sls|param)[:(]/i.test(unwrapped) ||
    /^!(?:Ref|Sub|GetAtt|ImportValue)\b/.test(trimmed)
  ) {
    return true;
  }
  return false;
}

function classifyYamlTarget(filename: string, source: string): ConfigTargetKind | null {
  if (!isYamlFile(filename)) return null;
  const normalized = filename.replace(/\\/g, "/").toLowerCase();
  const base = normalized.split("/").pop() ?? "";

  if (normalized.includes(".github/workflows/")) return null;

  if (
    base === "serverless.yml" ||
    base === "serverless.yaml" ||
    /^serverless\.[^/]+\.ya?ml$/.test(base) ||
    base.endsWith(".serverless.yml") ||
    base.endsWith(".serverless.yaml")
  ) {
    return "serverless";
  }

  const hasServiceAndProvider =
    /^service\s*:/m.test(source) &&
    /^provider\s*:/m.test(source) &&
    !/^\s*-?\s*hosts\s*:/m.test(source);
  if (hasServiceAndProvider) {
    return "serverless";
  }

  const looksLikeAnsiblePath =
    /(?:^|\/)(?:playbooks?|ansible|roles|tasks|handlers|group_vars|host_vars)\//.test(normalized) ||
    /^(?:playbook|site|deploy|main)[._-]?.*ya?ml$/.test(base) ||
    base.includes("playbook");

  const hasAnsibleSignals =
    /^\s*-?\s*hosts\s*:/m.test(source) ||
    /^\s*tasks\s*:/m.test(source) ||
    /\bansible\.builtin\./.test(source) ||
    /\bno_log\s*:/m.test(source) ||
    /\bvalidate_certs\s*:/m.test(source) ||
    /\$ANSIBLE_VAULT;|!vault\b/.test(source);

  if (looksLikeAnsiblePath || hasAnsibleSignals) {
    // Do not misclassify Kubernetes manifests with apiVersion + kind
    if (/^\s*apiVersion\s*:/m.test(source) && /^\s*kind\s*:/m.test(source) && !hasAnsibleSignals) {
      return null;
    }
    return "ansible";
  }

  return null;
}

function getLineIndent(rawLine: string): number {
  let count = 0;
  for (let i = 0; i < rawLine.length; i++) {
    if (rawLine[i] === " ") count++;
    else if (rawLine[i] === "\t") count += 2;
    else break;
  }
  return count;
}

function scanAnsiblePlaybookSource(source: string, filename: string): AnsibleServerlessFinding[] {
  const lines = source.replace(/\r\n/g, "\n").split("\n");
  const findings: AnsibleServerlessFinding[] = [];
  const defaultScope = filename.split("/").pop() || filename;

  let vaultBlockIndent: number | null = null;
  let currentPlayName = defaultScope;
  let playIndent = -1;
  let playNoLog = false;
  let inVarsSection = false;
  let varsSectionIndent = -1;
  let inTasksSection = false;
  let tasksSectionIndent = -1;
  let taskCounter = 0;

  interface ActiveTaskState {
    indent: number;
    startLine: number;
    name: string;
    hasNoLogTrue: boolean;
    hasNoLogFalse: boolean;
    handlesCredentials: boolean;
    credentialReasonLine: number | null;
    credentialSnippet: string;
    certDisabledHits: Array<{ line: number; snippet: string }>;
  }

  let activeTask: ActiveTaskState | null = null;

  const flushTask = () => {
    if (!activeTask) return;
    const scopeName = `play "${currentPlayName}" / task "${activeTask.name}"`;

    if (
      activeTask.handlesCredentials &&
      activeTask.credentialReasonLine !== null &&
      !(activeTask.hasNoLogTrue || (playNoLog && !activeTask.hasNoLogFalse))
    ) {
      findings.push({
        ruleId: ANSIBLE_SERVERLESS_RULE_IDS.ANSIBLE_MISSING_NO_LOG,
        target: "ansible",
        cwe: "CWE-532",
        severity: "MEDIUM",
        type: "Security",
        scopeName,
        fileLocation: filename,
        lineStart: activeTask.credentialReasonLine,
        lineEnd: activeTask.credentialReasonLine,
        snippet: activeTask.credentialSnippet,
        description: `Credential-handling task in ${scopeName} is missing \`no_log: true\`, risking secret leakage in Ansible output.`,
        remediation: REMEDIATIONS[ANSIBLE_SERVERLESS_RULE_IDS.ANSIBLE_MISSING_NO_LOG],
      });
    }

    for (const hit of activeTask.certDisabledHits) {
      findings.push({
        ruleId: ANSIBLE_SERVERLESS_RULE_IDS.ANSIBLE_DISABLED_CERT_VALIDATION,
        target: "ansible",
        cwe: "CWE-295",
        severity: "HIGH",
        type: "Security",
        scopeName,
        fileLocation: filename,
        lineStart: hit.line,
        lineEnd: hit.line,
        snippet: hit.snippet,
        description: `TLS certificate validation is disabled in ${scopeName}.`,
        remediation: REMEDIATIONS[ANSIBLE_SERVERLESS_RULE_IDS.ANSIBLE_DISABLED_CERT_VALIDATION],
      });
    }

    activeTask = null;
  };

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const withoutComment = stripYamlComment(rawLine);
    const trimmed = withoutComment.trim();
    if (!trimmed) continue;

    const indent = getLineIndent(withoutComment);

    // Skip ciphertext lines inside a !vault block scalar
    if (vaultBlockIndent !== null) {
      if (indent > vaultBlockIndent) {
        continue;
      }
      vaultBlockIndent = null;
    }

    if (inVarsSection && indent <= varsSectionIndent && !trimmed.startsWith("-")) {
      inVarsSection = false;
    }

    if (
      activeTask &&
      (indent < activeTask.indent || (indent === activeTask.indent && trimmed.startsWith("- ")))
    ) {
      flushTask();
    }
    if (inTasksSection && indent <= tasksSectionIndent && !trimmed.startsWith("-")) {
      inTasksSection = false;
    }

    // Play start header: `- name: ...` when not inside tasks, OR `- hosts: ...`
    const isListItem = trimmed.startsWith("- ");
    const contentText = isListItem ? trimmed.slice(2).trim() : trimmed;
    const kvMatch = /^([a-zA-Z0-9_.-]+)\s*:\s*(.*)$/.exec(contentText);

    if (isListItem && !inTasksSection && kvMatch) {
      const k = kvMatch[1];
      const v = stripYamlQuotes(kvMatch[2]);
      if (k === "name" || k === "hosts") {
        flushTask();
        playIndent = indent;
        currentPlayName = v || defaultScope;
        playNoLog = false;
        inVarsSection = false;
        inTasksSection = false;
        taskCounter = 0;
        continue;
      }
    }

    if (!isListItem && playIndent >= 0 && indent <= playIndent + 2 && kvMatch) {
      if (kvMatch[1] === "hosts") {
        if (currentPlayName === defaultScope) {
          currentPlayName = stripYamlQuotes(kvMatch[2]) || defaultScope;
        }
        continue;
      }
      if (kvMatch[1] === "no_log") {
        playNoLog = isTruthyYamlBool(kvMatch[2]);
        continue;
      }
    }

    // Detect vars / environment / tasks blocks
    if (!isListItem && kvMatch && kvMatch[2].trim() === "") {
      const sectionKey = kvMatch[1];
      if (sectionKey === "vars" || sectionKey === "environment") {
        inVarsSection = true;
        varsSectionIndent = indent;
        continue;
      }
      if (
        sectionKey === "tasks" ||
        sectionKey === "pre_tasks" ||
        sectionKey === "post_tasks" ||
        sectionKey === "handlers" ||
        sectionKey === "block"
      ) {
        inTasksSection = true;
        tasksSectionIndent = indent;
        inVarsSection = false;
        continue;
      }
    }

    // Check `!vault` multiline block start
    if (kvMatch && kvMatch[2].trim().startsWith("!vault")) {
      vaultBlockIndent = indent;
      continue;
    }

    // New task inside tasks section (or standalone task list file)
    const isStandaloneTaskFile =
      !hasPlayHeaderInFile(source) && isListItem && isTaskFilePath(filename);
    if ((inTasksSection && isListItem && indent >= tasksSectionIndent) || isStandaloneTaskFile) {
      flushTask();
      taskCounter++;
      const initialName =
        kvMatch && kvMatch[1] === "name" ? stripYamlQuotes(kvMatch[2]) : `task #${taskCounter}`;
      activeTask = {
        indent,
        startLine: i + 1,
        name: initialName,
        hasNoLogTrue: false,
        hasNoLogFalse: false,
        handlesCredentials: false,
        credentialReasonLine: null,
        credentialSnippet: "",
        certDisabledHits: [],
      };
      // Handle `- module: ...` when task omits `name:`
      if (kvMatch && kvMatch[1] !== "name") {
        if (CREDENTIAL_MODULE_REGEX.test(kvMatch[1])) {
          activeTask.handlesCredentials = true;
          activeTask.credentialReasonLine = i + 1;
          activeTask.credentialSnippet = trimmed;
        }
      }
      continue;
    }

    // Inside an active task
    if (activeTask && indent >= activeTask.indent) {
      if (kvMatch) {
        const key = kvMatch[1];
        const val = kvMatch[2].trim();

        if (key === "no_log") {
          if (isTruthyYamlBool(val)) activeTask.hasNoLogTrue = true;
          else if (isFalsyYamlBool(val)) activeTask.hasNoLogFalse = true;
          continue;
        }

        if (
          ((key === "validate_certs" ||
            key === "ssl_verify" ||
            key === "verify_ssl" ||
            key === "check_ssl") &&
            isFalsyYamlBool(val)) ||
          ((key === "insecure" || key === "tls_insecure") && isTruthyYamlBool(val))
        ) {
          activeTask.certDisabledHits.push({ line: i + 1, snippet: trimmed });
        }

        if (
          (key === "shell" ||
            key === "command" ||
            key === "ansible.builtin.shell" ||
            key === "ansible.builtin.command") &&
          SAFE_SHELL_CERT_FLAGS_REGEX.test(val)
        ) {
          activeTask.certDisabledHits.push({ line: i + 1, snippet: trimmed });
        }

        const isCredKey = CREDENTIAL_HANDLING_KEY_REGEX.test(key);
        const isCredUrlAuth = key === "headers" || key === "url_password";
        const isCredShellUsage =
          (key === "shell" ||
            key === "command" ||
            key === "ansible.builtin.shell" ||
            key === "ansible.builtin.command" ||
            key === "msg") &&
          /(?:password|secret|token|api_key|private_key)/i.test(val);

        if (isCredKey || isCredUrlAuth || isCredShellUsage || CREDENTIAL_MODULE_REGEX.test(key)) {
          activeTask.handlesCredentials = true;
          if (activeTask.credentialReasonLine === null) {
            activeTask.credentialReasonLine = i + 1;
            activeTask.credentialSnippet = isCredKey ? maskKeyValueSnippet(key, val) : trimmed;
          }
        }

        // Plaintext secret assigned directly inside task vars / environment / module params
        const isPlaintextSecretVar =
          inVarsSection &&
          (SECRET_VAR_KEY_REGEX.test(key) || SECRET_COMPOUND_KEY_REGEX.test(key)) &&
          !NON_SECRET_VAR_EXCLUSION_REGEX.test(key) &&
          !isVaultOrParameterizedValue(val);

        const isLiteralSecretInTaskParam =
          isCredKey && !isVaultOrParameterizedValue(val) && !/^\{\{/.test(stripYamlQuotes(val));

        if (isPlaintextSecretVar || isLiteralSecretInTaskParam) {
          findings.push({
            ruleId: ANSIBLE_SERVERLESS_RULE_IDS.ANSIBLE_UNENCRYPTED_SECRET,
            target: "ansible",
            cwe: "CWE-798",
            severity: "HIGH",
            type: "Secret",
            scopeName: `play "${currentPlayName}"`,
            fileLocation: filename,
            lineStart: i + 1,
            lineEnd: i + 1,
            snippet: maskKeyValueSnippet(key, val),
            description: `Unencrypted Ansible secret variable "${key}" in play "${currentPlayName}" stored outside Ansible Vault.`,
            remediation: REMEDIATIONS[ANSIBLE_SERVERLESS_RULE_IDS.ANSIBLE_UNENCRYPTED_SECRET],
          });
        }
      } else if (SAFE_SHELL_CERT_FLAGS_REGEX.test(trimmed)) {
        activeTask.certDisabledHits.push({ line: i + 1, snippet: trimmed });
      }
      continue;
    }

    // Playbook `vars:` or standalone vars files (`group_vars/`, `vars/main.yml`, `defaults/main.yml`)
    const isVarsFile = /(?:^|\/)(?:group_vars|host_vars|vars|defaults)\//.test(
      filename.replace(/\\/g, "/").toLowerCase(),
    );
    if (kvMatch && (inVarsSection || isVarsFile)) {
      const key = kvMatch[1];
      const val = kvMatch[2].trim();
      if (
        (SECRET_VAR_KEY_REGEX.test(key) ||
          SECRET_COMPOUND_KEY_REGEX.test(key) ||
          LITERAL_SECRET_VALUE_REGEX.test(stripYamlQuotes(val))) &&
        !NON_SECRET_VAR_EXCLUSION_REGEX.test(key) &&
        !isVaultOrParameterizedValue(val)
      ) {
        findings.push({
          ruleId: ANSIBLE_SERVERLESS_RULE_IDS.ANSIBLE_UNENCRYPTED_SECRET,
          target: "ansible",
          cwe: "CWE-798",
          severity: "HIGH",
          type: "Secret",
          scopeName: `play "${currentPlayName}"`,
          fileLocation: filename,
          lineStart: i + 1,
          lineEnd: i + 1,
          snippet: maskKeyValueSnippet(key, val),
          description: `Unencrypted Ansible variable "${key}" in play "${currentPlayName}" stored outside Ansible Vault.`,
          remediation: REMEDIATIONS[ANSIBLE_SERVERLESS_RULE_IDS.ANSIBLE_UNENCRYPTED_SECRET],
        });
      }
    }
  }

  flushTask();
  return findings;
}

function hasPlayHeaderInFile(source: string): boolean {
  return /^\s*-\s*(?:name|hosts)\s*:/m.test(source);
}

function isTaskFilePath(filename: string): boolean {
  return /(?:^|\/)(?:tasks|handlers)\//.test(filename.replace(/\\/g, "/").toLowerCase());
}

function parseInlineYamlListOrScalar(raw: string): string[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
    return trimmed
      .slice(1, -1)
      .split(",")
      .map((s) => stripYamlQuotes(s))
      .filter(Boolean);
  }
  return [stripYamlQuotes(trimmed)].filter(Boolean);
}

function isWildcardIamAction(val: string): boolean {
  const clean = stripYamlQuotes(val);
  return clean === "*" || /^[a-z0-9-]+:\*$/i.test(clean);
}

function isWildcardIamResource(val: string): boolean {
  const clean = stripYamlQuotes(val);
  return clean === "*" || clean === "arn:aws:*:*:*" || clean.endsWith(":*");
}

function scanServerlessSource(source: string, filename: string): AnsibleServerlessFinding[] {
  const lines = source.replace(/\r\n/g, "\n").split("\n");
  const findings: AnsibleServerlessFinding[] = [];

  let serviceName = "serverless";
  let currentTopSection = "";
  let currentFunctionName: string | null = null;
  let functionEntryIndent = -1;
  let inEnvironmentBlock = false;
  let envBlockIndent = -1;
  let inIamStatements = false;
  let iamStatementsIndent = -1;

  interface IamStatementState {
    indent: number;
    startLine: number;
    effect: string;
    wildcardActionLines: Array<{ line: number; snippet: string }>;
    wildcardResourceLines: Array<{ line: number; snippet: string }>;
    activeListField: "action" | "resource" | null;
    scopeName: string;
  }

  let activeStmt: IamStatementState | null = null;

  const flushStmt = () => {
    if (!activeStmt) return;
    if (activeStmt.effect.toLowerCase() !== "deny") {
      const hit = activeStmt.wildcardActionLines[0] ?? activeStmt.wildcardResourceLines[0];
      if (hit) {
        findings.push({
          ruleId: ANSIBLE_SERVERLESS_RULE_IDS.SERVERLESS_WILDCARD_IAM,
          target: "serverless",
          cwe: "CWE-284",
          severity: "HIGH",
          type: "Security",
          scopeName: activeStmt.scopeName,
          fileLocation: filename,
          lineStart: hit.line,
          lineEnd: hit.line,
          snippet: hit.snippet,
          description: `Wildcard IAM statement in ${activeStmt.scopeName} (service "${serviceName}") grants overly permissive access.`,
          remediation: REMEDIATIONS[ANSIBLE_SERVERLESS_RULE_IDS.SERVERLESS_WILDCARD_IAM],
        });
      }
    }
    activeStmt = null;
  };

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const trimmed = stripYamlComment(rawLine).trim();
    if (!trimmed) continue;

    const indent = getLineIndent(rawLine);

    if (activeStmt && indent < activeStmt.indent) {
      flushStmt();
    }
    if (inEnvironmentBlock && indent <= envBlockIndent) {
      inEnvironmentBlock = false;
    }
    if (inIamStatements && indent <= iamStatementsIndent && !trimmed.startsWith("-")) {
      flushStmt();
      inIamStatements = false;
    }

    if (indent === 0) {
      const topKv = /^([a-zA-Z0-9_-]+)\s*:\s*(.*)$/.exec(trimmed);
      if (topKv) {
        currentTopSection = topKv[1];
        if (currentTopSection === "service" && topKv[2].trim()) {
          serviceName = stripYamlQuotes(topKv[2]);
        }
        currentFunctionName = null;
        functionEntryIndent = -1;
      }
    }

    // Detect function name inside top-level `functions:`
    if (currentTopSection === "functions" && indent > 0) {
      const fnMatch = /^([a-zA-Z0-9_-]+)\s*:\s*$/.exec(trimmed);
      if (fnMatch && (functionEntryIndent < 0 || indent <= functionEntryIndent)) {
        flushStmt();
        functionEntryIndent = indent;
        currentFunctionName = fnMatch[1];
        inEnvironmentBlock = false;
        inIamStatements = false;
        continue;
      }
      if (functionEntryIndent >= 0 && indent < functionEntryIndent) {
        currentFunctionName = null;
        functionEntryIndent = -1;
      }
    }

    const scopeLabel = currentFunctionName
      ? `function "${currentFunctionName}"`
      : `provider (service "${serviceName}")`;

    // Detect `environment:` or IAM statements block headers
    if (!trimmed.startsWith("-")) {
      const kv = /^([a-zA-Z0-9_.-]+)\s*:\s*(.*)$/.exec(trimmed);
      if (kv) {
        const key = kv[1];
        const val = kv[2].trim();

        if (key === "environment" && val === "") {
          inEnvironmentBlock = true;
          envBlockIndent = indent;
          continue;
        }

        if (
          (key === "iamRoleStatements" || key === "statements" || key === "Statement") &&
          val === ""
        ) {
          inIamStatements = true;
          iamStatementsIndent = indent;
          continue;
        }

        if (inEnvironmentBlock && indent > envBlockIndent) {
          const unwrapped = stripYamlQuotes(val);
          if (
            (SECRET_VAR_KEY_REGEX.test(key) ||
              SECRET_COMPOUND_KEY_REGEX.test(key) ||
              LITERAL_SECRET_VALUE_REGEX.test(unwrapped)) &&
            !NON_SECRET_VAR_EXCLUSION_REGEX.test(key) &&
            !isVaultOrParameterizedValue(val)
          ) {
            findings.push({
              ruleId: ANSIBLE_SERVERLESS_RULE_IDS.SERVERLESS_ENVIRONMENT_SECRET,
              target: "serverless",
              cwe: "CWE-798",
              severity: "HIGH",
              type: "Secret",
              scopeName: scopeLabel,
              fileLocation: filename,
              lineStart: i + 1,
              lineEnd: i + 1,
              snippet: maskKeyValueSnippet(key, val),
              description: `Plaintext secret "${key}" configured in ${scopeLabel} environment block.`,
              remediation: REMEDIATIONS[ANSIBLE_SERVERLESS_RULE_IDS.SERVERLESS_ENVIRONMENT_SECRET],
            });
          }
          continue;
        }
      }
    }

    // IAM Statements inspection
    if (inIamStatements) {
      if (trimmed.startsWith("- ") && indent >= iamStatementsIndent) {
        const afterDash = trimmed.slice(2).trim();
        // Either start of a new statement object (`- Effect: Allow`) or a list element under Action/Resource (`- "*"`)
        const stmtKv = /^([a-zA-Z0-9_.-]+)\s*:\s*(.*)$/.exec(afterDash);
        if (
          stmtKv &&
          (stmtKv[1] === "Effect" ||
            stmtKv[1] === "Action" ||
            stmtKv[1] === "Resource" ||
            stmtKv[1] === "Sid")
        ) {
          flushStmt();
          activeStmt = {
            indent,
            startLine: i + 1,
            effect: "Allow",
            wildcardActionLines: [],
            wildcardResourceLines: [],
            activeListField: null,
            scopeName: scopeLabel,
          };
          processIamKeyValue(stmtKv[1], stmtKv[2], i + 1, trimmed, activeStmt);
          continue;
        }

        if (activeStmt && activeStmt.activeListField) {
          if (activeStmt.activeListField === "action" && isWildcardIamAction(afterDash)) {
            activeStmt.wildcardActionLines.push({ line: i + 1, snippet: trimmed });
          } else if (
            activeStmt.activeListField === "resource" &&
            isWildcardIamResource(afterDash)
          ) {
            activeStmt.wildcardResourceLines.push({ line: i + 1, snippet: trimmed });
          }
          continue;
        }
      }

      if (activeStmt) {
        const kv = /^([a-zA-Z0-9_.-]+)\s*:\s*(.*)$/.exec(trimmed);
        if (kv) {
          processIamKeyValue(kv[1], kv[2], i + 1, trimmed, activeStmt);
        }
      }
    }
  }

  flushStmt();
  return findings;
}

function processIamKeyValue(
  key: string,
  val: string,
  lineNumber: number,
  rawTrimmed: string,
  stmt: {
    effect: string;
    wildcardActionLines: Array<{ line: number; snippet: string }>;
    wildcardResourceLines: Array<{ line: number; snippet: string }>;
    activeListField: "action" | "resource" | null;
  },
): void {
  const cleanVal = val.trim();
  if (key === "Effect") {
    stmt.effect = stripYamlQuotes(cleanVal);
    stmt.activeListField = null;
    return;
  }
  if (key === "Action") {
    stmt.activeListField = cleanVal === "" ? "action" : null;
    const entries = parseInlineYamlListOrScalar(cleanVal);
    if (entries.some(isWildcardIamAction)) {
      stmt.wildcardActionLines.push({ line: lineNumber, snippet: rawTrimmed });
    }
    return;
  }
  if (key === "Resource") {
    stmt.activeListField = cleanVal === "" ? "resource" : null;
    const entries = parseInlineYamlListOrScalar(cleanVal);
    if (entries.some(isWildcardIamResource)) {
      stmt.wildcardResourceLines.push({ line: lineNumber, snippet: rawTrimmed });
    }
    return;
  }
  stmt.activeListField = null;
}

/**
 * Scans raw Ansible playbook/vars or `serverless.yml` YAML text for issues (#2848).
 */
export function scanSourceForAnsibleAndServerless(
  source: string,
  filename: string,
): AnsibleServerlessFinding[] {
  if (!source || typeof source !== "string") return [];
  const kind = classifyYamlTarget(filename, source);
  if (!kind) return [];

  return kind === "ansible"
    ? scanAnsiblePlaybookSource(source, filename)
    : scanServerlessSource(source, filename);
}

function extractPatchNewSide(file: FileChange): {
  source: string;
  addedLinesSet: Set<number> | null;
} {
  if (file.content && file.content.trim()) {
    return { source: file.content.replace(/\r\n/g, "\n"), addedLinesSet: null };
  }
  const patch = file.patch ?? "";
  if (!patch.trim()) return { source: "", addedLinesSet: null };

  if (patch.includes("@@")) {
    const parsed = parseUnifiedPatch(patch);
    const addedSet = new Set<number>();
    const byNum = new Map<number, string>();
    let maxNum = 0;

    for (const line of parsed.lines) {
      byNum.set(line.number, line.content);
      if (line.number > maxNum) maxNum = line.number;
      if (line.kind === "added") addedSet.add(line.number);
    }
    const rebuilt: string[] = [];
    for (let n = 1; n <= maxNum; n++) {
      rebuilt.push(byNum.get(n) ?? "");
    }
    return {
      source: rebuilt.join("\n"),
      addedLinesSet: addedSet.size > 0 ? addedSet : null,
    };
  }

  const lines = patch.replace(/\r\n/g, "\n").split("\n");
  const hasMarkers =
    /^diff --git /m.test(patch) || lines.some((l) => l.startsWith("+") && !l.startsWith("+++"));
  if (hasMarkers) {
    const kept: string[] = [];
    const addedSet = new Set<number>();
    let num = 1;
    for (const l of lines) {
      if (l.startsWith("+++") || l.startsWith("---")) continue;
      if (l.startsWith("+")) {
        kept.push(l.slice(1));
        addedSet.add(num);
        num++;
      } else if (!l.startsWith("-")) {
        kept.push(l.startsWith(" ") ? l.slice(1) : l);
        num++;
      }
    }
    return { source: kept.join("\n"), addedLinesSet: addedSet };
  }

  return { source: patch.replace(/\r\n/g, "\n"), addedLinesSet: null };
}

/**
 * Scans a single changed Ansible or Serverless file into `ScanFinding[]`.
 */
export function scanFileWithAnsibleServerlessRules(
  file: FileChange,
  options: AnsibleServerlessRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];
  const { source, addedLinesSet } = extractPatchNewSide(file);
  if (!source.trim()) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  const repositoryId = options.repositoryId ?? "default-repo";

  return scanSourceForAnsibleAndServerless(source, file.filename)
    .filter((finding) => !disabledSet.has(finding.ruleId))
    .filter((finding) => !addedLinesSet || addedLinesSet.has(finding.lineStart))
    .map((finding) => {
      const standardFp = computeFingerprint(
        repositoryId,
        file.filename,
        finding.type,
        finding.snippet,
      );
      const dynFp = computeDynamicFingerprint(
        repositoryId,
        file.filename,
        finding.type,
        finding.snippet,
      );

      return {
        type: finding.type,
        severity: finding.severity,
        confidence: "HIGH",
        confidenceReason: `Deterministic ${finding.target} rule: ${finding.ruleId}`,
        description: `[${finding.ruleId}] (${finding.cwe}) ${finding.description}`,
        fileLocation: file.filename,
        lineStart: finding.lineStart,
        lineEnd: finding.lineEnd,
        codeSnippet: finding.snippet,
        remediation: finding.remediation,
        matchedSignatures: [finding.ruleId],
        cwe: finding.cwe,
        fingerprint: standardFp,
        dynamicFingerprint: dynFp.fingerprint,
      };
    });
}

/**
 * Runs deterministic Ansible and Serverless Framework rules across changed files (#2848).
 */
export function runAnsibleServerlessRules(
  files: readonly FileChange[],
  options: AnsibleServerlessRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has("ansible") ||
    disabledSet.has("serverless") ||
    disabledSet.has("ansibleServerless") ||
    disabledSet.has("ansible-serverless")
  ) {
    return [];
  }

  const findings: ScanFinding[] = [];
  for (const file of files) {
    findings.push(...scanFileWithAnsibleServerlessRules(file, options));
  }
  return findings;
}
