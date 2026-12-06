/**
 * Input validation, sanitization, and output normalization utilities for
 * SecureFlow's Rovo agent actions and MCP tool surface.
 *
 * All regexes use explicit bounded quantifiers and linear string scans are used
 * instead of ambiguous repetition patterns to prevent ReDoS vulnerabilities.
 */

export const VALID_SEVERITIES = Object.freeze(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);

export const SEVERITY_RANK = Object.freeze({
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
});

export const VALID_ENVIRONMENTS = Object.freeze([
  "production",
  "staging",
  "preview",
  "development",
]);

export const VALID_PRIORITIES = Object.freeze(["Highest", "High", "Medium", "Low", "Lowest"]);

// Bounded Jira project/issue pattern (e.g. SEC-42, PROJ_1-1024).
const JIRA_ISSUE_KEY_PATTERN = /^[A-Z][A-Z0-9_]{0,19}-[0-9]{1,8}$/;
const CONFLUENCE_SPACE_PATTERN = /^[A-Za-z0-9_-]{1,32}$/;
const SAFE_LABEL_PATTERN = /^[A-Za-z0-9._:-]{1,64}$/;
const SAFE_ACCOUNT_ID_PATTERN = /^[A-Za-z0-9:_-]{2,128}$/;

export class ValidationError extends Error {
  constructor(message) {
    super(message);
    this.name = "ValidationError";
  }
}

/**
 * Extracts action payload regardless of whether callers wrap inputs in
 * `{ payload: ... }` (Rovo action invocation) or pass arguments directly.
 */
export function extractPayload(event) {
  if (event && typeof event === "object" && event.payload && typeof event.payload === "object") {
    return event.payload;
  }
  if (event && typeof event === "object" && !Array.isArray(event)) {
    return event;
  }
  return {};
}

/**
 * Removes trailing forward slashes in O(n) time without polynomial regexes.
 */
export function trimTrailingSlashes(value) {
  if (typeof value !== "string") {
    return "";
  }
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return value.slice(0, end);
}

/**
 * Normalizes a required non-empty string input with upper length enforcement.
 */
export function normalizeRequiredString(value, fieldName, maxLength = 256) {
  if (typeof value !== "string") {
    throw new ValidationError(`Parameter "${fieldName}" is required and must be a string.`);
  }
  const trimmed = value.trim();
  if (!trimmed) {
    throw new ValidationError(`Parameter "${fieldName}" must be a non-empty string.`);
  }
  if (trimmed.length > maxLength) {
    throw new ValidationError(
      `Parameter "${fieldName}" exceeds maximum length of ${maxLength} characters.`,
    );
  }
  return trimmed;
}

/**
 * Normalizes an optional string input; returns `undefined` when omitted or blank.
 */
export function normalizeOptionalString(value, fieldName, maxLength = 256) {
  if (value === undefined || value === null || value === "") {
    return undefined;
  }
  if (typeof value !== "string") {
    throw new ValidationError(`Parameter "${fieldName}" must be a string.`);
  }
  const trimmed = value.trim();
  if (!trimmed) {
    return undefined;
  }
  if (trimmed.length > maxLength) {
    throw new ValidationError(
      `Parameter "${fieldName}" exceeds maximum length of ${maxLength} characters.`,
    );
  }
  return trimmed;
}

/**
 * Parses an optional boolean parameter strictly.
 */
export function normalizeOptionalBoolean(value, fieldName, defaultValue) {
  if (value === undefined || value === null) {
    return defaultValue;
  }
  if (typeof value === "boolean") {
    return value;
  }
  if (typeof value === "string") {
    const normalized = value.trim().toLowerCase();
    if (normalized === "true") {
      return true;
    }
    if (normalized === "false") {
      return false;
    }
  }
  throw new ValidationError(`Parameter "${fieldName}" must be a boolean.`);
}

/**
 * Parses an optional bounded integer parameter.
 */
export function normalizeOptionalInteger(value, fieldName, { min = 1, max = 50, defaultValue }) {
  if (value === undefined || value === null || value === "") {
    return defaultValue;
  }
  const parsed = typeof value === "number" ? value : Number(value);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) {
    throw new ValidationError(
      `Parameter "${fieldName}" must be an integer between ${min} and ${max}.`,
    );
  }
  return parsed;
}

/**
 * Validates and uppercases an optional severity filter or badge.
 * @param {unknown} value
 * @param {string} [fieldName]
 * @param {string | undefined} [defaultValue]
 */
export function normalizeSeverity(value, fieldName = "severityFilter", defaultValue = undefined) {
  const raw = normalizeOptionalString(value, fieldName, 32);
  if (!raw) {
    return defaultValue;
  }
  const upper = raw.toUpperCase();
  if (!VALID_SEVERITIES.includes(upper)) {
    throw new ValidationError(
      `Invalid ${fieldName} "${raw}". Expected one of: ${VALID_SEVERITIES.join(", ")}.`,
    );
  }
  return upper;
}

/**
 * Validates and uppercases a required Jira issue key (e.g. SEC-42).
 */
export function normalizeJiraKey(value, fieldName = "issueKey") {
  const raw = normalizeRequiredString(value, fieldName, 32).toUpperCase();
  if (!JIRA_ISSUE_KEY_PATTERN.test(raw)) {
    throw new ValidationError(`Invalid ${fieldName} "${raw}". Expected a Jira key such as SEC-42.`);
  }
  return raw;
}

/**
 * Checks whether an arbitrary target string represents a Jira issue key.
 */
export function isJiraIssueKey(value) {
  return typeof value === "string" && JIRA_ISSUE_KEY_PATTERN.test(value.trim().toUpperCase());
}

/**
 * Validates an optional Confluence space key.
 */
export function normalizeSpaceKey(value) {
  const raw = normalizeOptionalString(value, "spaceKey", 32);
  if (!raw) {
    return undefined;
  }
  if (!CONFLUENCE_SPACE_PATTERN.test(raw)) {
    throw new ValidationError(
      `Invalid spaceKey "${raw}". Use 1-32 alphanumeric, hyphen, or underscore characters.`,
    );
  }
  return raw;
}

/**
 * Validates an optional Jira priority name using case-insensitive canonical matching.
 */
export function normalizePriority(value) {
  const raw = normalizeOptionalString(value, "priority", 32);
  if (!raw) {
    return undefined;
  }
  const matched = VALID_PRIORITIES.find(
    (candidate) => candidate.toLowerCase() === raw.toLowerCase(),
  );
  if (!matched) {
    throw new ValidationError(
      `Invalid priority "${raw}". Expected one of: ${VALID_PRIORITIES.join(", ")}.`,
    );
  }
  return matched;
}

/**
 * Validates an optional Jira label token.
 */
export function normalizeLabel(value) {
  const raw = normalizeOptionalString(value, "addLabel", 64);
  if (!raw) {
    return undefined;
  }
  if (!SAFE_LABEL_PATTERN.test(raw)) {
    throw new ValidationError(
      `Invalid addLabel "${raw}". Labels must be 1-64 characters without spaces (A-Z, a-z, 0-9, ., _, :, -).`,
    );
  }
  return raw;
}

/**
 * Validates an optional Jira accountId or `"self"` sentinel.
 */
export function normalizeAssigneeAccountId(value) {
  const raw = normalizeOptionalString(value, "assigneeAccountId", 128);
  if (!raw) {
    return undefined;
  }
  if (raw.toLowerCase() === "self") {
    return "self";
  }
  if (!SAFE_ACCOUNT_ID_PATTERN.test(raw)) {
    throw new ValidationError(
      `Invalid assigneeAccountId "${raw}". Expected an Atlassian accountId or "self".`,
    );
  }
  return raw;
}

/**
 * Validates target environment for release readiness checks.
 */
export function normalizeEnvironment(value) {
  const raw = normalizeOptionalString(value, "environment", 32);
  if (!raw) {
    return "production";
  }
  const lower = raw.toLowerCase();
  if (!VALID_ENVIRONMENTS.includes(lower)) {
    throw new ValidationError(
      `Invalid environment "${raw}". Expected one of: ${VALID_ENVIRONMENTS.join(", ")}.`,
    );
  }
  return lower;
}

function stripChecklistPrefix(line) {
  let index = 0;
  const trimmed = line.trim();
  while (
    index < trimmed.length &&
    (trimmed[index] === "-" ||
      trimmed[index] === "*" ||
      trimmed[index] === " " ||
      trimmed[index] === "\t")
  ) {
    index += 1;
  }
  const rest = trimmed.slice(index);
  if (rest === "[ ]" || rest === "[x]" || rest === "[X]") {
    return "";
  }
  if (rest.startsWith("[ ] ") || rest.startsWith("[x] ") || rest.startsWith("[X] ")) {
    return rest.slice(4).trim();
  }
  return rest.trim();
}

/**
 * Parses checklist items separated by newlines or semicolons into clean steps.
 */
export function parseChecklistItems(value) {
  const raw = normalizeRequiredString(value, "checklistItems", 4000);
  const parts = raw
    .split(/[\r\n;]+/)
    .map(stripChecklistPrefix)
    .filter(Boolean);

  if (parts.length === 0) {
    throw new ValidationError(
      'Parameter "checklistItems" must contain at least one actionable item.',
    );
  }

  return parts.slice(0, 25);
}

/**
 * Escapes double quotes and backslashes for safe embedding in JQL/CQL string literals.
 */
export function escapeQueryLiteral(value) {
  return String(value ?? "")
    .replaceAll("\\", "\\\\")
    .replaceAll('"', '\\"')
    .replaceAll("\r", " ")
    .replaceAll("\n", " ");
}
