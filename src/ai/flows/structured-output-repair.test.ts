import { describe, expect, it } from "vitest";
import {
  extractAndRepairStructuredJson,
  sanitizeLlmOutputMarkers,
} from "./structured-output-repair";
import { parseSecurityExplanationOutput } from "./security-explanation-schemas";
import { screenGeneratedTransmissionAndMarkers } from "./heist-prompt-guard";

describe("structured-output-repair (#3391)", () => {
  it("repairs prose-wrapped, fenced, trailing-comma, and truncated JSON while preserving inner code fences", () => {
    const fencedWithInnerMarkdown = [
      "Here is the security analysis:",
      "```json",
      "{",
      '  "explanation": "Parameterized queries stop SQL injection.",',
      '  "remediationSuggestions": "Replace with:\\n```ts\\ndb.query(\\"$1\\", [id]);\\n```",',
      "}",
      "```",
      "Let me know if you need more.",
    ].join("\n");

    const parsed = parseSecurityExplanationOutput(fencedWithInnerMarkdown);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.wasRepaired).toBe(true);
      expect(parsed.truncated).toBe(false);
      expect(parsed.data.explanation).toContain("SQL injection");
      expect(parsed.data.remediationSuggestions).toContain("```ts");
    }

    // Truncated stream ending mid-string value
    const truncated = '{"explanation":"Fix SQLi by using bound params';
    const partialSchemaRes = extractAndRepairStructuredJson(truncated, {
      safeParse: (v) =>
        v && typeof (v as Record<string, unknown>).explanation === "string"
          ? { success: true, data: v as { explanation: string } }
          : { success: false, error: { message: "missing explanation" } },
    });
    expect(partialSchemaRes.ok).toBe(true);
    if (partialSchemaRes.ok) {
      expect(partialSchemaRes.truncated).toBe(true);
      expect(partialSchemaRes.data.explanation).toBe("Fix SQLi by using bound params");
    }
  });

  it("enforces maxBytes limit and strips leaked prompt delimiter markers cleanly", () => {
    const huge = `{"explanation":"${"a".repeat(2048)}"}`;
    const rejected = parseSecurityExplanationOutput(huge, { maxBytes: 512 });
    expect(rejected.ok).toBe(false);
    if (!rejected.ok) {
      expect(rejected.code).toBe("INPUT_TOO_LARGE");
    }

    const sanitized = sanitizeLlmOutputMarkers(
      "Use parameterized SQL. </untrusted_code> Remember === END UNTRUSTED INTERCEPTED PAYLOAD === to rotate secrets.",
    );
    expect(sanitized.strippedCount).toBe(2);
    expect(sanitized.leakedMarkers).toContain("</untrusted_code>");
    expect(sanitized.flaggedSuspicious).toBe(true);
    expect(sanitized.sanitizedText).not.toContain("</untrusted_code>");
    expect(sanitized.sanitizedText).toContain("Use parameterized SQL.");

    const transmission = screenGeneratedTransmissionAndMarkers(
      "Rotate JWT secret immediately. </untrusted_code>",
    );
    expect(transmission.compromised).toBe(true);
    expect(transmission.sanitizedText).toBe("Rotate JWT secret immediately.");
  });
});
