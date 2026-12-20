/**
 * Deterministic Jupyter Notebook (.ipynb) Secret Scanner (#2833)
 *
 * Parses `.ipynb` JSON files, extracts code cells, markdown cells, and `text/plain`
 * (plus stream/error text) cell outputs, and runs SecureFlow's deterministic secret
 * detectors across each extracted block while reporting the exact cell index and line.
 *
 * Safety & Noise Controls:
 *  - Skips base64 / image outputs (`image/png`, `image/jpeg`, `image/svg+xml`, etc.)
 *  - Enforces configurable size caps on individual outputs (`DEFAULT_MAX_OUTPUT_BYTES`)
 *    and whole notebooks (`DEFAULT_MAX_NOTEBOOK_BYTES`)
 *  - Never crashes on malformed or oversized notebooks, returning them in `skippedNotebooks`
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint } from "@/lib/armor/fingerprint";
import {
  detectSecretsInAddedLines,
  isPlaceholder,
  maskSecretValue,
} from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { detectFileLanguage } from "@/lib/scanner/language-detector";
import type { Severity } from "@/lib/severity";

export const NOTEBOOK_RULE_IDS = {
  CELL_SECRET: "SEC_NOTEBOOK_CELL_SECRET",
  OUTPUT_SECRET: "SEC_NOTEBOOK_OUTPUT_SECRET",
} as const;

export type NotebookRuleId = (typeof NOTEBOOK_RULE_IDS)[keyof typeof NOTEBOOK_RULE_IDS];

export const DEFAULT_MAX_NOTEBOOK_BYTES = 2 * 1024 * 1024; // 2 MiB
export const DEFAULT_MAX_OUTPUT_BYTES = 64 * 1024; // 64 KiB

export interface NotebookRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
  maxNotebookBytes?: number;
  maxOutputBytes?: number;
}

export interface SkippedNotebookRecord {
  filename: string;
  reason: "malformed-notebook" | "oversized-notebook" | "oversized-output";
  detail: string;
}

export interface NotebookScanResult {
  findings: ScanFinding[];
  skippedNotebooks: SkippedNotebookRecord[];
}

interface ExtractedBlock {
  cellIndex: number;
  blockKind: "code" | "markdown" | "output";
  outputIndex?: number;
  text: string;
}

const SUPPLEMENTAL_OUTPUT_TOKEN_PATTERNS: readonly { name: string; pattern: RegExp }[] = [
  { name: "Stripe Secret Key", pattern: /\b(?:sk|rk)_(?:test|live)_[A-Za-z0-9]{12,}\b/g },
  { name: "Stripe Webhook Secret", pattern: /\bwhsec_[A-Za-z0-9]{16,}\b/g },
  {
    name: "OpenAI / Anthropic API Key",
    pattern: /\bsk-(?:proj-|ant-api\d*-)?[A-Za-z0-9_-]{20,}\b/g,
  },
  { name: "Google API Key", pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: "GitLab Personal Access Token", pattern: /\bglpat-[A-Za-z0-9_-]{16,}\b/g },
  { name: "npm Access Token", pattern: /\bnpm_[A-Za-z0-9]{16,}\b/g },
  { name: "Hugging Face User Access Token", pattern: /\bhf_[A-Za-z0-9]{24,}\b/g },
  { name: "Replicate API Token", pattern: /\br8_[A-Za-z0-9]{20,}\b/g },
  { name: "Perplexity API Key", pattern: /\bpplx-[A-Za-z0-9]{20,}\b/g },
  {
    name: "Cohere / Mistral / ElevenLabs API Key",
    pattern:
      /\b(?:COHERE_API_KEY|CO_API_KEY|MISTRAL_API_KEY|PERPLEXITY_API_KEY|REPLICATE_API_TOKEN|ELEVENLABS_API_KEY|ELEVEN_API_KEY|xi-api-key)["']?\s*[:=]\s*["']([A-Za-z0-9_-]{20,})["']/gi,
  },
];

/**
 * Checks whether a filename points to a Jupyter Notebook (`.ipynb`).
 */
export function isNotebookFile(filename: string): boolean {
  return Boolean(filename) && filename.trim().toLowerCase().endsWith(".ipynb");
}

function reconstructNotebookSource(file: FileChange): string | null {
  if (file.content && file.content.trim()) {
    return file.content;
  }
  if (!file.patch || !file.patch.trim()) return null;

  if (file.patch.includes("@@")) {
    try {
      const parsed = parseUnifiedPatch(file.patch);
      if (parsed.lines.length > 0) {
        return parsed.lines.map((l) => l.content).join("\n");
      }
    } catch {
      // Fall through to resilient reconstruction
    }
  }

  const rawLines = file.patch.replace(/\r\n/g, "\n").split("\n");
  const hasDiffPrefix = rawLines.some((l) => l.startsWith("+") || l.startsWith("-"));
  const lines: string[] = [];
  for (const raw of rawLines) {
    if (hasDiffPrefix && (raw.startsWith("+++") || raw.startsWith("---"))) continue;
    if (hasDiffPrefix && raw.startsWith("+")) {
      lines.push(raw.slice(1));
    } else if (hasDiffPrefix && raw.startsWith("-")) {
      continue;
    } else if (hasDiffPrefix && raw.startsWith(" ")) {
      lines.push(raw.slice(1));
    } else {
      lines.push(raw);
    }
  }
  return lines.join("\n");
}

function coerceNotebookText(value: unknown): string {
  if (typeof value === "string") return value;
  if (Array.isArray(value)) {
    return value.filter((item): item is string => typeof item === "string").join("");
  }
  return "";
}

function looksLikeBase64Blob(text: string): boolean {
  const compact = text.trim();
  if (compact.length < 256) return false;
  if (compact.startsWith("data:image/")) return true;
  if (!/\s/.test(compact) && /^[A-Za-z0-9+/=]{256,}$/.test(compact)) {
    return true;
  }
  return false;
}

function extractNotebookBlocks(
  doc: unknown,
  filename: string,
  maxOutputBytes: number,
  skipped: SkippedNotebookRecord[],
): ExtractedBlock[] | null {
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    return null;
  }
  const obj = doc as Record<string, unknown>;
  if (!Array.isArray(obj.cells)) {
    return null;
  }

  const blocks: ExtractedBlock[] = [];
  const cells = obj.cells as unknown[];

  for (let cellIndex = 0; cellIndex < cells.length; cellIndex++) {
    const rawCell = cells[cellIndex];
    if (!rawCell || typeof rawCell !== "object" || Array.isArray(rawCell)) continue;
    const cell = rawCell as Record<string, unknown>;
    const cellType = typeof cell.cell_type === "string" ? cell.cell_type : "";

    if (cellType === "code" || cellType === "markdown") {
      const sourceText = coerceNotebookText(cell.source);
      if (sourceText.trim()) {
        if (Buffer.byteLength(sourceText, "utf8") <= maxOutputBytes) {
          blocks.push({
            cellIndex,
            blockKind: cellType,
            text: sourceText,
          });
        } else {
          skipped.push({
            filename,
            reason: "oversized-output",
            detail: `Cell ${cellIndex} source exceeds ${maxOutputBytes} byte limit`,
          });
        }
      }
    }

    if (cellType === "code" && Array.isArray(cell.outputs)) {
      const outputs = cell.outputs as unknown[];
      for (let outputIndex = 0; outputIndex < outputs.length; outputIndex++) {
        const rawOutput = outputs[outputIndex];
        if (!rawOutput || typeof rawOutput !== "object" || Array.isArray(rawOutput)) continue;
        const output = rawOutput as Record<string, unknown>;
        const outputType = typeof output.output_type === "string" ? output.output_type : "";

        let outputText = "";
        if (outputType === "stream") {
          outputText = coerceNotebookText(output.text);
        } else if (outputType === "execute_result" || outputType === "display_data") {
          const data =
            output.data && typeof output.data === "object" && !Array.isArray(output.data)
              ? (output.data as Record<string, unknown>)
              : null;
          if (!data) continue;
          // Explicitly inspect ONLY `text/plain` — skip `image/*` and binary/HTML base64 blobs
          if (data["text/plain"] !== undefined) {
            outputText = coerceNotebookText(data["text/plain"]);
          } else {
            continue;
          }
        } else if (outputType === "error") {
          const parts: string[] = [];
          if (typeof output.evalue === "string") parts.push(output.evalue);
          if (Array.isArray(output.traceback)) {
            parts.push(
              output.traceback
                .filter((line): line is string => typeof line === "string")
                .join("\n"),
            );
          }
          outputText = parts.join("\n");
        }

        if (!outputText.trim()) continue;
        if (looksLikeBase64Blob(outputText)) continue;

        if (Buffer.byteLength(outputText, "utf8") > maxOutputBytes) {
          skipped.push({
            filename,
            reason: "oversized-output",
            detail: `Cell ${cellIndex} output ${outputIndex} exceeds ${maxOutputBytes} byte limit`,
          });
          continue;
        }

        blocks.push({
          cellIndex,
          blockKind: "output",
          outputIndex,
          text: outputText,
        });
      }
    }
  }

  return blocks;
}

function scanSupplementalTokens(
  filename: string,
  lines: Array<{ number: number; content: string }>,
  customPlaceholders: string[],
  repositoryId: string,
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  for (const line of lines) {
    const content = line.content;
    const matchedSecrets: string[] = [];

    for (const pat of SUPPLEMENTAL_OUTPUT_TOKEN_PATTERNS) {
      pat.pattern.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = pat.pattern.exec(content)) !== null) {
        const raw = m[0]!;
        if (isPlaceholder(raw, customPlaceholders)) continue;
        matchedSecrets.push(raw);
      }
    }

    if (matchedSecrets.length > 0) {
      let safeSnippet = content.trim();
      for (const secret of matchedSecrets) {
        safeSnippet = safeSnippet.split(secret).join(maskSecretValue(secret));
      }
      safeSnippet = maskFindingText(safeSnippet);

      const dynFp = computeDynamicFingerprint(repositoryId, filename, "Secret", safeSnippet);
      findings.push({
        type: "Secret",
        severity: "CRITICAL" as Severity,
        description: `Deterministic detection: API credential leaked in notebook.`,
        fileLocation: filename,
        codeSnippet: safeSnippet,
        lineStart: line.number,
        lineEnd: line.number,
        dynamicFingerprint: dynFp.fingerprint,
        signatureVersion: dynFp.signatureVersion,
        matchedSignatures: ["notebook-supplemental-token"],
        isZeroDay: false,
      });
    }
  }
  return findings;
}

/**
 * Inspects `.ipynb` files in `fileChanges` and returns both findings and skipped notebook records (#2833).
 */
export function inspectNotebooks(
  fileChanges: readonly FileChange[],
  options: NotebookRuleOptions = {},
): NotebookScanResult {
  if (options.enabled === false) {
    return { findings: [], skippedNotebooks: [] };
  }

  const disabledSet = new Set(options.disabledRules ?? []);
  if (disabledSet.has("notebook") || disabledSet.has("notebooks") || disabledSet.has("ipynb")) {
    return { findings: [], skippedNotebooks: [] };
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = [...(options.customPlaceholders ?? [])];
  const maxNotebookBytes = options.maxNotebookBytes ?? DEFAULT_MAX_NOTEBOOK_BYTES;
  const maxOutputBytes = options.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;

  const findings: ScanFinding[] = [];
  const skippedNotebooks: SkippedNotebookRecord[] = [];
  const seenKeys = new Set<string>();

  for (const file of fileChanges) {
    if (!isNotebookFile(file.filename)) continue;

    const rawText = reconstructNotebookSource(file);
    if (!rawText || !rawText.trim()) continue;

    if (Buffer.byteLength(rawText, "utf8") > maxNotebookBytes) {
      skippedNotebooks.push({
        filename: file.filename,
        reason: "oversized-notebook",
        detail: `Notebook exceeds ${maxNotebookBytes} byte safety limit`,
      });
      continue;
    }

    let parsedDoc: unknown = null;
    try {
      parsedDoc = JSON.parse(rawText);
    } catch {
      skippedNotebooks.push({
        filename: file.filename,
        reason: "malformed-notebook",
        detail: "Invalid .ipynb JSON structure",
      });
      continue;
    }

    const blocks = extractNotebookBlocks(
      parsedDoc,
      file.filename,
      maxOutputBytes,
      skippedNotebooks,
    );
    if (!blocks) {
      skippedNotebooks.push({
        filename: file.filename,
        reason: "malformed-notebook",
        detail: "Notebook JSON is missing a valid cells array",
      });
      continue;
    }

    const rawLines = rawText.replace(/\r\n/g, "\n").split("\n");
    const langInfo = detectFileLanguage(file.filename, rawText);

    for (const block of blocks) {
      const ruleId =
        block.blockKind === "output"
          ? NOTEBOOK_RULE_IDS.OUTPUT_SECRET
          : NOTEBOOK_RULE_IDS.CELL_SECRET;
      if (disabledSet.has(ruleId)) continue;

      const numberedLines = block.text
        .replace(/\r\n/g, "\n")
        .split("\n")
        .map((content, idx) => ({
          number: idx + 1,
          content,
        }));

      const coreFindings = detectSecretsInAddedLines(
        file.filename,
        numberedLines,
        customPlaceholders,
        repositoryId,
      );
      const extraFindings = scanSupplementalTokens(
        file.filename,
        numberedLines,
        customPlaceholders,
        repositoryId,
      );

      // Merge coreFindings + non-duplicate extraFindings on the same block line
      const mergedBlockFindings: ScanFinding[] = [...coreFindings];
      for (const ef of extraFindings) {
        if (!mergedBlockFindings.some((cf) => cf.lineStart === ef.lineStart)) {
          mergedBlockFindings.push(ef);
        }
      }

      const cellLocationLabel =
        block.blockKind === "output"
          ? `cell ${block.cellIndex} output ${block.outputIndex ?? 0}`
          : `cell ${block.cellIndex} (${block.blockKind})`;

      for (const base of mergedBlockFindings) {
        const localLineNum = base.lineStart ?? 1;
        const rawBlockLine = numberedLines[localLineNum - 1]?.content?.trim() ?? "";

        // Best-effort map back to raw .ipynb line index for diff anchoring
        let jsonLineNum = localLineNum;
        if (rawBlockLine) {
          const needle = rawBlockLine.slice(0, 60);
          const idx = rawLines.findIndex((rl) => rl.includes(needle));
          if (idx >= 0) {
            jsonLineNum = idx + 1;
          }
        }

        const dedupKey = `${file.filename}:${block.cellIndex}:${block.blockKind}:${localLineNum}:${base.codeSnippet}`;
        if (seenKeys.has(dedupKey)) continue;
        seenKeys.add(dedupKey);

        const safeSnippet = maskFindingText(base.codeSnippet);
        const remediation =
          block.blockKind === "output"
            ? `Clear saved cell outputs (\`jupyter nbconvert --clear-output --inplace\`), remove credentials from notebook cell ${block.cellIndex}, and rotate the exposed key.`
            : `Remove the hardcoded secret from notebook cell ${block.cellIndex}, load it via environment variables (e.g., \`os.environ\`), and rotate the exposed key.`;

        findings.push({
          ...base,
          type:
            block.blockKind === "output"
              ? `Notebook Output Secret (Cell ${block.cellIndex})`
              : `Notebook Cell Secret (Cell ${block.cellIndex})`,
          description: `[${ruleId}] Secret detected in ${file.filename} (${cellLocationLabel}, cell line ${localLineNum}, file line ${jsonLineNum}). ${remediation}`,
          remediation,
          lineStart: jsonLineNum,
          lineEnd: jsonLineNum,
          codeSnippet: safeSnippet,
          matchedSignatures: [...(base.matchedSignatures ?? []), ruleId],
          confidence: "HIGH",
          confidenceReason: `Deterministic secret match in ${cellLocationLabel} at line ${localLineNum}`,
          language: langInfo.language,
        });
      }
    }
  }

  return { findings, skippedNotebooks };
}

/**
 * Convenience wrapper returning deterministic notebook ScanFindings (#2833).
 */
export function runNotebookSecurityRules(
  fileChanges: readonly FileChange[],
  options: NotebookRuleOptions = {},
): ScanFinding[] {
  return inspectNotebooks(fileChanges, options).findings;
}
