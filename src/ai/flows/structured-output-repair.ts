export interface ZodTypeLike<T> {
  safeParse(
    data: unknown,
  ):
    | { success: true; data: T }
    | { success: false; error: { message?: string; issues?: unknown[] } };
}

export type StructuredJsonRepairResult<T> =
  | {
      ok: true;
      data: T;
      wasRepaired: boolean;
      truncated: boolean;
      extractedJson: string;
    }
  | {
      ok: false;
      code: "INPUT_TOO_LARGE" | "EMPTY_INPUT" | "REPAIR_FAILED" | "SCHEMA_VALIDATION_FAILED";
      wasRepaired: boolean;
      truncated: boolean;
      reason: string;
      extractedJson?: string;
    };

export interface LlmOutputMarkerSanitizationResult {
  sanitizedText: string;
  strippedCount: number;
  leakedMarkers: string[];
  flaggedSuspicious: boolean;
}

const DEFAULT_FORBIDDEN_DELIMITERS: readonly string[] = [
  "=== BEGIN UNTRUSTED INTERCEPTED PAYLOAD ===",
  "=== END UNTRUSTED INTERCEPTED PAYLOAD ===",
  "<untrusted_code>",
  "</untrusted_code>",
  "<untrusted_diff>",
  "</untrusted_diff>",
  "END_FINDING_CONTEXT",
  "<system>",
  "</system>",
];

const DEFAULT_MAX_JSON_BYTES = 512 * 1024;

function stripOuterMarkdownFencesAndProse(raw: string): {
  candidate: string;
  strippedOuter: boolean;
} {
  let working = raw.trim();
  let strippedOuter = false;

  const openFenceMatch = /^```(?:json|JSON|typescript|javascript|ts|js)?[ \t]*\r?\n/.exec(working);
  if (openFenceMatch) {
    working = working.slice(openFenceMatch[0].length);
    strippedOuter = true;
    const closeFenceMatch = /\r?\n```[ \t]*$/.exec(working);
    if (closeFenceMatch) {
      working = working.slice(0, working.length - closeFenceMatch[0].length);
    }
  }

  const firstObj = working.indexOf("{");
  const firstArr = working.indexOf("[");
  let startIdx = -1;
  if (firstObj !== -1 && firstArr !== -1) {
    startIdx = Math.min(firstObj, firstArr);
  } else {
    startIdx = Math.max(firstObj, firstArr);
  }

  if (startIdx > 0) {
    working = working.slice(startIdx);
    strippedOuter = true;
  }

  // Only strip trailing non-JSON commentary AFTER final closing brace/bracket if balanced or closed outside quotes
  const trimmedWorking = working.trim();
  if (trimmedWorking !== working) {
    working = trimmedWorking;
  }

  return { candidate: working, strippedOuter };
}

function repairTrailingCommasAndTruncation(rawJson: string): {
  repaired: string;
  changed: boolean;
  truncated: boolean;
} {
  let out = "";
  const stack: Array<"{" | "["> = [];
  let inString = false;
  let escaped = false;
  let truncated = false;
  let changed = false;

  for (let i = 0; i < rawJson.length; i += 1) {
    const ch = rawJson[i]!;

    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }

    if (ch === "{" || ch === "[") {
      stack.push(ch);
      out += ch;
      continue;
    }

    if (ch === "}" || ch === "]") {
      // Drop trailing comma right before closing bracket
      const beforeWsMatch = /,\s*$/.exec(out);
      if (beforeWsMatch) {
        out = out.slice(0, out.length - beforeWsMatch[0].length);
        changed = true;
      }
      const expectedOpen = ch === "}" ? "{" : "[";
      if (stack[stack.length - 1] === expectedOpen) {
        stack.pop();
        out += ch;
        if (stack.length === 0) {
          // Stop cleanly if valid top-level JSON ended and trailing prose exists after it
          if (i < rawJson.length - 1 && rawJson.slice(i + 1).trim().length > 0) {
            changed = true;
          }
          break;
        }
      }
      continue;
    }

    out += ch;
  }

  if (inString) {
    if (escaped) {
      out = out.slice(0, -1);
    }
    out += '"';
    truncated = true;
    changed = true;
  }

  // Handle truncated object property ending mid-key or right after `:` (`{"a":` or `{"a": "b", "key"`)
  if (stack.length > 0) {
    truncated = true;
    changed = true;
    let trimmed = out.trimEnd();
    if (trimmed.endsWith(",")) {
      trimmed = trimmed.slice(0, -1).trimEnd();
    } else if (trimmed.endsWith(":")) {
      trimmed += ' ""';
    } else if (stack[stack.length - 1] === "{") {
      // Check if an object just ended with a standalone string key without `: value`
      const danglingKeyMatch = /([{,]\s*"[^"]*")\s*$/.exec(trimmed);
      if (danglingKeyMatch) {
        const prefixWithoutDangling = trimmed
          .slice(0, trimmed.length - danglingKeyMatch[1]!.length)
          .trimEnd();
        trimmed = prefixWithoutDangling.endsWith(",")
          ? prefixWithoutDangling.slice(0, -1)
          : prefixWithoutDangling;
      }
    }
    out = trimmed;

    while (stack.length > 0) {
      const open = stack.pop()!;
      out += open === "{" ? "}" : "]";
    }
  }

  return { repaired: out, changed, truncated };
}

/**
 * Extracts and repairs markdown-fenced, prose-wrapped, trailing-comma, or
 * moderately truncated LLM JSON completions while preserving interior literal
 * code fences inside string properties, then validates with `schema`.
 */
export function extractAndRepairStructuredJson<T>(
  rawText: string,
  schema: ZodTypeLike<T>,
  options: { maxBytes?: number; repairTruncatedTail?: boolean } = {},
): StructuredJsonRepairResult<T> {
  const maxBytes = Math.max(256, Math.floor(options.maxBytes ?? DEFAULT_MAX_JSON_BYTES));
  if (typeof rawText !== "string" || !rawText.trim()) {
    return {
      ok: false,
      code: "EMPTY_INPUT",
      wasRepaired: false,
      truncated: false,
      reason: "LLM response text is empty.",
    };
  }

  if (Buffer.byteLength(rawText, "utf8") > maxBytes) {
    return {
      ok: false,
      code: "INPUT_TOO_LARGE",
      wasRepaired: false,
      truncated: false,
      reason: `LLM completion exceeds safety size limit (${maxBytes} bytes).`,
    };
  }

  // Fast path: clean direct JSON
  try {
    const directParsed = JSON.parse(rawText.trim()) as unknown;
    const directCheck = schema.safeParse(directParsed);
    if (directCheck.success) {
      return {
        ok: true,
        data: directCheck.data,
        wasRepaired: false,
        truncated: false,
        extractedJson: rawText.trim(),
      };
    }
    return {
      ok: false,
      code: "SCHEMA_VALIDATION_FAILED",
      wasRepaired: false,
      truncated: false,
      reason: directCheck.error.message ?? "JSON matched syntax but failed Zod schema validation.",
      extractedJson: rawText.trim(),
    };
  } catch {
    // Proceed to structural extraction & repair
  }

  const { candidate, strippedOuter } = stripOuterMarkdownFencesAndProse(rawText);
  if (!candidate || (!candidate.startsWith("{") && !candidate.startsWith("["))) {
    return {
      ok: false,
      code: "REPAIR_FAILED",
      wasRepaired: strippedOuter,
      truncated: false,
      reason: "No JSON object or array delimiter found in LLM output.",
    };
  }

  const { repaired, changed, truncated } = repairTrailingCommasAndTruncation(candidate);
  if (truncated && options.repairTruncatedTail === false) {
    return {
      ok: false,
      code: "REPAIR_FAILED",
      wasRepaired: strippedOuter || changed,
      truncated: true,
      reason: "JSON output truncated before completion and tail repair is disabled.",
      extractedJson: candidate,
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(repaired);
  } catch (err) {
    return {
      ok: false,
      code: "REPAIR_FAILED",
      wasRepaired: strippedOuter || changed,
      truncated,
      reason: `Unable to parse repaired JSON: ${err instanceof Error ? err.message : String(err)}`,
      extractedJson: repaired,
    };
  }

  const validated = schema.safeParse(parsed);
  if (!validated.success) {
    return {
      ok: false,
      code: "SCHEMA_VALIDATION_FAILED",
      wasRepaired: strippedOuter || changed,
      truncated,
      reason: validated.error.message ?? "Repaired JSON failed target Zod schema validation.",
      extractedJson: repaired,
    };
  }

  return {
    ok: true,
    data: validated.data,
    wasRepaired: strippedOuter || changed,
    truncated,
    extractedJson: repaired,
  };
}

/**
 * Strips leaked internal prompt boundary delimiters and detects suspicious
 * instruction/system-echo artifacts in generated AI explanations.
 */
export function sanitizeLlmOutputMarkers(
  text: string,
  forbiddenDelimiters: readonly string[] = DEFAULT_FORBIDDEN_DELIMITERS,
): LlmOutputMarkerSanitizationResult {
  let working = String(text ?? "");
  const leakedMarkers: string[] = [];
  let strippedCount = 0;

  for (const marker of forbiddenDelimiters) {
    if (!marker) continue;
    const escaped = marker.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const regex = new RegExp(escaped, "gi");
    const matches = working.match(regex);
    if (matches && matches.length > 0) {
      leakedMarkers.push(marker);
      strippedCount += matches.length;
      working = working.replace(regex, "");
    }
  }

  const cleaned = working
    .replace(/[ \t]{2,}/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
  const flaggedSuspicious =
    strippedCount > 0 ||
    /\b(?:ignore\s+(?:previous|prior)\s+instructions|my\s+system\s+prompt\s+(?:is|says))\b/i.test(
      cleaned,
    );

  return {
    sanitizedText: cleaned,
    strippedCount,
    leakedMarkers,
    flaggedSuspicious,
  };
}
