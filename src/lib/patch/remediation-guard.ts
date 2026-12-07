/**
 * Guard rails around AI remediation patch generation (#1709).
 *
 * Pure and deterministic: no network, no filesystem, no model calls. A patch from
 * a model is a proposal for a human to review. It is never executed, and it is
 * only ever allowed to touch the one file the finding points at.
 *
 * - `prepareRemediationPromptInput` redacts secrets and bounds what is sent to the
 *   provider, and makes the embedded code unable to close its own fence.
 * - `validateGeneratedPatch` bounds and strictly validates what comes back.
 */
import { REDACTION_PLACEHOLDER, maskSecrets } from "@/lib/armor/secret-masking";
import { verifyUnifiedPatchSafety, type PatchSafetyViolation } from "./patch-safety";

// Built from code points so no invisible characters sit in this source file.
function charClass(ranges: Array<[number, number]>): string {
  const hex = (n: number) => `${String.fromCharCode(92)}u${n.toString(16).padStart(4, "0")}`;
  return `[${ranges.map(([a, b]) => (a === b ? hex(a) : `${hex(a)}-${hex(b)}`)).join("")}]`;
}
// C0 controls except tab/LF/CR, DEL, zero-width and bidi override/isolate characters, BOM.
const UNSAFE_RANGES: Array<[number, number]> = [
  [0x00, 0x08],
  [0x0b, 0x0c],
  [0x0e, 0x1f],
  [0x7f, 0x7f],
  [0x200b, 0x200f],
  [0x202a, 0x202e],
  [0x2066, 0x2069],
  [0xfeff, 0xfeff],
];
const HIDDEN_CHARS_RE = new RegExp(charClass(UNSAFE_RANGES), "g");
const UNSAFE_PATCH_CHARS_RE = new RegExp(charClass(UNSAFE_RANGES));

export const REMEDIATION_LIMITS = {
  /** Characters of source code sent to the provider. */
  maxCodeChars: 12_000,
  /** Characters of the finding description sent to the provider. */
  maxDescriptionChars: 2_000,
  /** Characters allowed in a generated patch. */
  maxPatchChars: 20_000,
  /** Lines allowed in a generated patch. */
  maxPatchLines: 400,
  /** Characters allowed in the generated explanation. */
  maxExplanationChars: 1_000,
  /** Hunks allowed in a generated patch. */
  maxHunks: 5,
  /** Deleted lines allowed in a generated patch. */
  maxDeletedLines: 100,
  /** Characters allowed in a file path. */
  maxPathChars: 300,
} as const;

/** Files a patch is never allowed to propose changes to, whatever the finding says. */
const SENSITIVE_PATH_PATTERNS: RegExp[] = [
  /(^|\/)\.git(\/|$)/i,
  /(^|\/)\.github\/workflows(\/|$)/i,
  /(^|\/)\.env(\.|$)/i,
  /(^|\/)\.ssh(\/|$)/i,
  /(^|\/)\.npmrc$/i,
  /(^|\/)id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/i,
  /\.(pem|key|p12|pfx|jks|keystore)$/i,
  /(^|\/)node_modules(\/|$)/i,
];

export type RemediationPathCheck =
  | { ok: true; path: string; absolute: boolean }
  | { ok: false; code: "INVALID_PATH" | "SENSITIVE_PATH"; message: string };

/**
 * Accepts a plain path with no traversal or control characters. Relative by default;
 * `allowAbsolute` is for trusted server-side callers that pass a workspace path.
 */
export function checkRemediationPath(
  rawPath: string,
  options: { allowAbsolute?: boolean } = {},
): RemediationPathCheck {
  if (typeof rawPath !== "string" || !rawPath.trim()) {
    return { ok: false, code: "INVALID_PATH", message: "File path is empty." };
  }
  if (rawPath.length > REMEDIATION_LIMITS.maxPathChars) {
    return { ok: false, code: "INVALID_PATH", message: "File path is too long." };
  }
  if (/[\u0000-\u001f\u007f]/.test(rawPath)) {
    return { ok: false, code: "INVALID_PATH", message: "File path has control characters." };
  }
  const path = rawPath.replace(/\\/g, "/").replace(/^\.\//, "");
  const absolute = path.startsWith("/") || /^[a-zA-Z]:\//.test(path);
  if (
    (absolute && !options.allowAbsolute) ||
    /^[a-zA-Z]:(?!\/)/.test(path) ||
    path.startsWith("~")
  ) {
    return { ok: false, code: "INVALID_PATH", message: "File path must be relative." };
  }
  if (path.split("/").includes("..")) {
    return { ok: false, code: "INVALID_PATH", message: "File path must not contain '..'." };
  }
  if (SENSITIVE_PATH_PATTERNS.some((re) => re.test(path))) {
    return {
      ok: false,
      code: "SENSITIVE_PATH",
      message: "Patches for secrets, CI and VCS files are not generated automatically.",
    };
  }
  return { ok: true, path, absolute };
}

export interface PreparedPromptInput {
  code: string;
  description: string;
  filePath: string;
  /** True when secret-like values were masked before the prompt was built. */
  redacted: boolean;
  /** True when the code or description was cut to fit the size limits. */
  truncated: boolean;
}

function stripControlChars(text: string): string {
  // Keep tab, LF and CR; drop other C0 controls, DEL and bidi/zero-width formatting
  // characters that can hide instructions from a human reviewer.
  return text.replace(HIDDEN_CHARS_RE, "");
}

/**
 * Break any run of three or more backticks so hostile code cannot end the fenced
 * block the prompt puts it in.
 */
function neutralizeFences(text: string): string {
  return text.replace(/`{3,}/g, (run) => run.split("").join(String.fromCodePoint(0x2063)));
}

function bound(text: string, max: number): { text: string; truncated: boolean } {
  if (text.length <= max) return { text, truncated: false };
  return { text: `${text.slice(0, max)}\n[... truncated ...]`, truncated: true };
}

/**
 * Redact secrets, then bound and neutralize everything that goes to the provider.
 * Redaction runs first so a secret cannot survive by straddling the cut.
 */
export function prepareRemediationPromptInput(input: {
  vulnerableCode: string;
  findingDescription: string;
  filePath: string;
}): PreparedPromptInput {
  const rawCode = stripControlChars(input.vulnerableCode ?? "");
  const rawDescription = stripControlChars(input.findingDescription ?? "");

  const maskedCode = maskSecrets(rawCode);
  const maskedDescription = maskSecrets(rawDescription);
  const redacted = maskedCode !== rawCode || maskedDescription !== rawDescription;

  const code = bound(maskedCode, REMEDIATION_LIMITS.maxCodeChars);
  const description = bound(maskedDescription, REMEDIATION_LIMITS.maxDescriptionChars);

  return {
    code: neutralizeFences(code.text),
    description: neutralizeFences(description.text).replace(/\s*\n\s*/g, " "),
    filePath: input.filePath.replace(/[\r\n]/g, " "),
    redacted,
    truncated: code.truncated || description.truncated,
  };
}

export type PatchRejectionCode =
  | PatchSafetyViolation["code"]
  | "INVALID_PATH"
  | "SENSITIVE_PATH"
  | "PATCH_TOO_LARGE"
  | "EXPLANATION_TOO_LARGE"
  | "TOO_MANY_HUNKS"
  | "MULTI_FILE_PATCH"
  | "UNSUPPORTED_HEADER"
  | "CONTROL_CHARACTERS"
  | "REDACTION_MARKER";

export interface PatchValidation {
  valid: boolean;
  reasons: Array<{ code: PatchRejectionCode; message: string }>;
}

// Git extended headers that rename, copy, create, delete or re-mode a file.
const UNSUPPORTED_HEADER_RE =
  /^(rename (from|to)|copy (from|to)|similarity index|dissimilarity index|new file mode|deleted file mode|old mode|new mode|index )/;

/**
 * Strictly validate a generated unified diff. The patch must edit only `filePath`,
 * stay within the size limits and not create, delete, rename or re-mode anything.
 */
export function validateGeneratedPatch(
  patchDiff: string,
  explanation: string,
  filePath: string,
): PatchValidation {
  const reasons: PatchValidation["reasons"] = [];
  const add = (code: PatchRejectionCode, message: string) => reasons.push({ code, message });

  const pathCheck = checkRemediationPath(filePath, { allowAbsolute: true });
  if (!pathCheck.ok) {
    add(pathCheck.code, pathCheck.message);
    return { valid: false, reasons };
  }

  if ((explanation ?? "").length > REMEDIATION_LIMITS.maxExplanationChars) {
    add("EXPLANATION_TOO_LARGE", "Explanation exceeds the size limit.");
  }
  if (patchDiff.length > REMEDIATION_LIMITS.maxPatchChars) {
    add("PATCH_TOO_LARGE", `Patch exceeds ${REMEDIATION_LIMITS.maxPatchChars} characters.`);
    return { valid: false, reasons };
  }
  const lines = patchDiff.replace(/\r\n?/g, "\n").split("\n");
  if (lines.length > REMEDIATION_LIMITS.maxPatchLines) {
    add("PATCH_TOO_LARGE", `Patch exceeds ${REMEDIATION_LIMITS.maxPatchLines} lines.`);
    return { valid: false, reasons };
  }
  if (UNSAFE_PATCH_CHARS_RE.test(patchDiff)) {
    add("CONTROL_CHARACTERS", "Patch contains control or bidirectional override characters.");
  }
  if (patchDiff.includes(REDACTION_PLACEHOLDER)) {
    add("REDACTION_MARKER", "Patch contains a redaction marker, not real code.");
  }
  if (lines.some((l) => UNSUPPORTED_HEADER_RE.test(l))) {
    add("UNSUPPORTED_HEADER", "Patch creates, deletes, renames or re-modes a file.");
  }

  const safety = verifyUnifiedPatchSafety(patchDiff, {
    // For a workspace (absolute) path the diff headers are relative, so compare by suffix below.
    expectedPath: pathCheck.absolute ? undefined : pathCheck.path,
    maxDeletedLines: REMEDIATION_LIMITS.maxDeletedLines,
  });
  for (const v of safety.violations) {
    // Models often miscount hunk lengths. That is a correctness problem, not a safety one, and
    // the verifier plus its retry-with-feedback handles it, so it must not short-circuit them.
    if (v.code !== "HUNK_COUNT_MISMATCH") add(v.code, v.message);
  }
  if (pathCheck.absolute) {
    for (const target of safety.paths) {
      const rel = target.replace(/\\/g, "/").replace(/^\.\//, "");
      if (!pathCheck.path.endsWith(`/${rel}`)) {
        add("TARGET_PATH_MISMATCH", `Patch targets "${target}", not the finding's file.`);
      }
    }
  }

  if (safety.paths.length > 1) {
    // `---` and `+++` name the same file once; more than one distinct path is a multi-file patch.
    const distinct = new Set(safety.paths.map((p) => p.replace(/^\.\//, "")));
    if (distinct.size > 1) add("MULTI_FILE_PATCH", "Patch touches more than one file.");
  }
  if (safety.hunkCount > REMEDIATION_LIMITS.maxHunks) {
    add("TOO_MANY_HUNKS", `Patch has more than ${REMEDIATION_LIMITS.maxHunks} hunks.`);
  }

  return { valid: reasons.length === 0, reasons };
}
