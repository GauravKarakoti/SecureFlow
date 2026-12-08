/**
 * `secureflow remediate <finding-id>` (#1709)
 *
 * Asks the SecureFlow API for an AI-generated remediation patch and shows it.
 * Suggest-only by default: nothing on disk changes unless `--apply` is passed.
 * Even then the patch is only handed to `git apply` (after a `--check`); generated
 * code is never executed, and a human is expected to review the printed diff first.
 *
 * Bounds enforced here, on top of the server-side guard: one file, a relative path
 * outside sensitive locations, a small number of changed lines, no secret-looking
 * content on added lines, and an existing target file inside the working directory.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import {
  generateRemediationPatch,
  type GenerateRemediationPatchOptions,
  type RemediationPatchResponse,
} from "./lib/api-client.js";
import { PatchBoundaryViolationError, PatchGuard } from "./lib/patch-guard.js";
import { maskSecrets } from "./secret-masker.js";

export const MAX_CHANGED_LINES = 60;
export const MAX_HUNKS = 5;

export interface RemediateArgs {
  findingId: string | undefined;
  apply: boolean;
  json: boolean;
  help: boolean;
  baseUrl: string | undefined;
  unknown: string[];
}

export interface RemediateDeps {
  generate?: (
    findingId: string,
    options: GenerateRemediationPatchOptions,
  ) => Promise<RemediationPatchResponse>;
  applyPatch?: (patchDiff: string, cwd: string) => void;
  cwd?: string;
  env?: Record<string, string | undefined>;
}

export interface RemediateResult {
  exitCode: number;
  output: string;
}

export function parseRemediateArgs(argv: string[]): RemediateArgs {
  const args: RemediateArgs = {
    findingId: undefined,
    apply: false,
    json: false,
    help: false,
    baseUrl: undefined,
    unknown: [],
  };
  const rest = argv[0] === "remediate" ? argv.slice(1) : argv;
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i]!;
    if (arg === "--apply") args.apply = true;
    else if (arg === "--json") args.json = true;
    else if (arg === "--help" || arg === "-h") args.help = true;
    else if (arg === "--base-url") args.baseUrl = rest[++i];
    else if (arg.startsWith("--base-url=")) args.baseUrl = arg.slice("--base-url=".length);
    else if (arg.startsWith("-")) args.unknown.push(arg);
    else if (args.findingId === undefined) args.findingId = arg;
    else args.unknown.push(arg);
  }
  return args;
}

export function remediateHelp(): string {
  return [
    "Usage: secureflow remediate <finding-id> [options]",
    "",
    "Request an AI-generated fix for a finding and print it as a unified diff.",
    "Suggest-only by default: no file is modified.",
    "",
    "Options:",
    "  --apply            Apply the reviewed patch to the working tree with `git apply`",
    "                     (explicit opt-in; the patch is checked first and never executed)",
    "  --base-url <url>   SecureFlow API base URL",
    "  --json             Print the result as JSON",
    "  -h, --help         Show this help",
    "",
    "Environment:",
    "  SECUREFLOW_API_TOKEN   Bearer token for the SecureFlow API",
    "",
    "Always review the diff before applying it.",
    "",
  ].join("\n");
}

export interface PatchReview {
  ok: boolean;
  reasons: string[];
  filePath?: string;
  hunks: number;
  added: number;
  removed: number;
}

function normalizeDiffPath(raw: string): string {
  // Drop a trailing tab-separated timestamp and the a/ or b/ prefix.
  const first = raw.split("\t")[0]!.trim();
  return first.replace(/^[ab]\//, "");
}

/**
 * Local acceptance check for a generated patch. Pure; touches no file.
 */
export function reviewRemediationPatch(
  patchDiff: string,
  guard: PatchGuard = new PatchGuard(),
): PatchReview {
  const review: PatchReview = { ok: false, reasons: [], hunks: 0, added: 0, removed: 0 };
  if (!patchDiff || !patchDiff.trim()) {
    review.reasons.push("The patch is empty.");
    return review;
  }
  const text = patchDiff.replace(/\r\n?/g, "\n");

  try {
    guard.validatePatchDiff("remediation", text);
  } catch (err) {
    review.reasons.push(err instanceof Error ? err.message : "Patch exceeds the size bounds.");
    return review;
  }

  if (/^(GIT binary patch|Binary files )/m.test(text)) {
    review.reasons.push("Binary patches are not allowed.");
  }
  if (
    /^(rename (from|to)|copy (from|to)|new file mode|deleted file mode|old mode|new mode) /m.test(
      text,
    )
  ) {
    review.reasons.push(
      "Renames, copies, mode changes and file creation or deletion are not allowed.",
    );
  }

  const oldPaths: string[] = [];
  const newPaths: string[] = [];
  const addedLines: string[] = [];
  // Walk the diff by the line counts in each hunk header so a "--- " or "+++ " line
  // inside a hunk body is content, while one outside a hunk starts another file.
  let oldLeft = 0;
  let newLeft = 0;
  for (const line of text.split(/\n/)) {
    if (oldLeft > 0 || newLeft > 0) {
      if (line.startsWith("+")) {
        review.added++;
        addedLines.push(line.slice(1));
        newLeft--;
        continue;
      }
      if (line.startsWith("-")) {
        review.removed++;
        oldLeft--;
        continue;
      }
      if (line.startsWith(" ") || line === "") {
        oldLeft--;
        newLeft--;
        continue;
      }
      if (line.startsWith("\\")) continue;
    }
    const hunk = /^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@/.exec(line);
    if (hunk) {
      review.hunks++;
      oldLeft = hunk[1] === undefined ? 1 : Number(hunk[1]);
      newLeft = hunk[2] === undefined ? 1 : Number(hunk[2]);
    } else if (line.startsWith("--- ")) oldPaths.push(normalizeDiffPath(line.slice(4)));
    else if (line.startsWith("+++ ")) newPaths.push(normalizeDiffPath(line.slice(4)));
  }
  if (oldLeft > 0 || newLeft > 0)
    review.reasons.push("The patch hunks are truncated or malformed.");

  if (oldPaths.length !== 1 || newPaths.length !== 1 || oldPaths[0] !== newPaths[0]) {
    review.reasons.push("The patch must modify exactly one file.");
  } else {
    const target = newPaths[0]!;
    if (target === "/dev/null" || path.isAbsolute(target) || /^[A-Za-z]:/.test(target)) {
      review.reasons.push("The patch target must be a relative path inside the repository.");
    } else {
      try {
        guard.validateResourcePath(target);
        review.filePath = target;
      } catch (err) {
        review.reasons.push(
          err instanceof PatchBoundaryViolationError
            ? err.message
            : "The patch target path is not allowed.",
        );
      }
    }
  }

  if (review.hunks === 0) review.reasons.push("The patch has no hunks.");
  if (review.hunks > MAX_HUNKS) review.reasons.push(`The patch has more than ${MAX_HUNKS} hunks.`);
  if (review.added + review.removed > MAX_CHANGED_LINES) {
    review.reasons.push(`The patch changes more than ${MAX_CHANGED_LINES} lines.`);
  }
  const addedText = addedLines.join("\n");
  if (addedText && maskSecrets(addedText) !== addedText) {
    review.reasons.push("The patch adds content that looks like a secret.");
  }

  review.ok = review.reasons.length === 0;
  return review;
}

/** Strip terminal control characters so a patch cannot rewrite the screen. */
function printable(text: string): string {
  // eslint-disable-next-line no-control-regex
  return text.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, "");
}

export function gitApplyPatch(patchDiff: string, cwd: string): void {
  const input = patchDiff.endsWith("\n") ? patchDiff : `${patchDiff}\n`;
  execFileSync("git", ["apply", "--check", "--whitespace=nowarn", "-"], {
    cwd,
    input,
    stdio: ["pipe", "pipe", "pipe"],
  });
  execFileSync("git", ["apply", "--whitespace=nowarn", "-"], {
    cwd,
    input,
    stdio: ["pipe", "pipe", "pipe"],
  });
}

function fail(args: RemediateArgs, message: string, extra: Record<string, unknown> = {}) {
  return {
    exitCode: 1,
    output: args.json
      ? JSON.stringify({ success: false, applied: false, error: message, ...extra }, null, 2)
      : `Error: ${message}\n`,
  };
}

export async function handleRemediateCommand(
  argv: string[],
  deps: RemediateDeps = {},
): Promise<RemediateResult> {
  const args = parseRemediateArgs(argv);
  if (args.help) return { exitCode: 0, output: remediateHelp() };
  if (args.unknown.length > 0) {
    return fail(args, `Unknown argument: ${args.unknown[0]}\n\n${remediateHelp()}`);
  }
  if (!args.findingId) {
    return fail(args, `A finding id is required.\n\n${remediateHelp()}`);
  }

  const env = deps.env ?? process.env;
  const cwd = deps.cwd ?? process.cwd();
  const generate = deps.generate ?? generateRemediationPatch;

  const options: GenerateRemediationPatchOptions = {};
  if (args.baseUrl) options.baseUrl = args.baseUrl;
  const token = env.SECUREFLOW_API_TOKEN?.trim();
  if (token) options.authToken = token;

  let response: RemediationPatchResponse;
  try {
    response = await generate(args.findingId, options);
  } catch (err) {
    return fail(args, err instanceof Error ? err.message : "Remediation request failed.");
  }
  if (!response.success) {
    return fail(args, response.error ?? "The API did not return a patch.", {
      code: response.code,
      retryable: response.retryable,
    });
  }

  const patchDiff = response.patch?.patchDiff ?? "";
  const review = reviewRemediationPatch(patchDiff);
  if (!review.ok) {
    return fail(args, `Patch rejected: ${review.reasons.join(" ")}`, { reasons: review.reasons });
  }

  let applied = false;
  if (args.apply) {
    const target = path.resolve(cwd, review.filePath!);
    const rel = path.relative(path.resolve(cwd), target);
    if (rel.startsWith("..") || path.isAbsolute(rel) || !fs.existsSync(target)) {
      return fail(args, `Cannot apply: ${review.filePath} is not an existing file inside ${cwd}.`);
    }
    try {
      (deps.applyPatch ?? gitApplyPatch)(patchDiff, cwd);
      applied = true;
    } catch (err) {
      const detail =
        err && typeof err === "object" && "stderr" in err
          ? String((err as { stderr?: unknown }).stderr ?? "").trim()
          : err instanceof Error
            ? err.message
            : "";
      return fail(args, `git apply failed; nothing was changed. ${printable(detail)}`.trim());
    }
  }

  if (args.json) {
    return {
      exitCode: 0,
      output: JSON.stringify(
        {
          success: true,
          applied,
          file: review.filePath,
          verified: response.verified ?? false,
          explanation: response.explanation,
          patchDiff,
        },
        null,
        2,
      ),
    };
  }

  const lines = [
    `Suggested fix for finding ${args.findingId} (${review.filePath}, +${review.added} -${review.removed})`,
    "",
    printable(patchDiff).trimEnd(),
    "",
  ];
  if (response.explanation) lines.push(printable(response.explanation), "");
  if (!response.verified) {
    lines.push("Note: this patch was not verified. Review it carefully.", "");
  }
  lines.push(
    applied
      ? "Applied to the working tree. Review it with `git diff` and run your tests before committing."
      : "Nothing was changed. Review the diff, then re-run with --apply to write it to the working tree.",
    "",
  );
  return { exitCode: 0, output: lines.join("\n") };
}
