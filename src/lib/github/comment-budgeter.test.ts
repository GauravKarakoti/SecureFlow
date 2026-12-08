import { describe, expect, it } from "vitest";
import {
  COMMENT_MARKER,
  SAFE_COMMENT_MAX_BYTES,
  enforceCommentSizeBudget,
  renderSeverityGroupedComment,
} from "./comment-budgeter";

describe("comment-budgeter (#2518)", () => {
  it("prioritizes CRITICAL/HIGH findings and omits lower-priority rows within budget", () => {
    const findings = [
      ...Array.from({ length: 20 }, (_, i) => ({
        severity: "LOW",
        fileLocation: `src/low-${i}.ts`,
        lineStart: i + 1,
        description: "Low severity informational note ".repeat(4),
      })),
      {
        severity: "CRITICAL",
        fileLocation: "src/auth/login.ts",
        lineStart: 12,
        cwe: "CWE-89",
        title: "SQL Injection in login",
        remediation: "Use parameterized queries.",
      },
    ];

    const rendered = renderSeverityGroupedComment(findings, { maxChars: 900 });
    expect(rendered.length).toBeLessThanOrEqual(900);
    expect(rendered).toContain(COMMENT_MARKER);
    expect(rendered).toContain("**CRITICAL** (CWE-89) `src/auth/login.ts:12`");
    expect(rendered).toContain("lower-priority finding(s) omitted");
  });

  it("preserves marker when truncating arbitrary oversized comment bodies", () => {
    const oversized = `${COMMENT_MARKER}\n\n${"🛡️".repeat(25_000)}`;
    const bounded = enforceCommentSizeBudget(oversized);
    expect(bounded.length).toBeLessThanOrEqual(SAFE_COMMENT_MAX_BYTES);
    expect(Buffer.byteLength(bounded, "utf8")).toBeLessThanOrEqual(SAFE_COMMENT_MAX_BYTES);
    expect(bounded).toContain(COMMENT_MARKER);
    expect(bounded).toContain("Output truncated");
    expect(bounded).toContain("SecureFlow dashboard");
  });
});
