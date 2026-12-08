import { describe, expect, it, vi } from "vitest";
import {
  SECUREFLOW_COMMENT_MARKER,
  loadPreviouslyNotifiedCriticalFingerprints,
  renderCleanScanComment,
  renderCriticalAttentionNotice,
  renderScanReportSummary,
  renderScanReportWithBaseOwners,
  toBlockquote,
  toCodeSpan,
} from "./scan-report";

describe("rendering a sticky report with base CODEOWNERS", () => {
  const base = { owner: "example", repo: "project", baseRef: "base-sha" };
  const findings = [
    {
      severity: "LOW",
      type: "Example",
      fileLocation: "src/config.ts",
      explanation: "Example explanation",
    },
    { severity: "LOW", type: "Example", fileLocation: "src/generated/item.ts" },
  ];
  const input = { findings, totalFindings: 4, inlineCount: 2, commitSha: "head-sha" };
  const inline = ["src/api.ts", "src/api.ts"];

  it("adds owners per finding and counts findings posted inline", async () => {
    const getContent = vi.fn().mockResolvedValue({
      data: "*.ts @example/platform ops@example.test\n/src/generated/",
    });
    const body = await renderScanReportWithBaseOwners(
      { rest: { repos: { getContent } } },
      base,
      input,
      inline,
    );
    expect(body).toContain(
      "**By owner:** `@example/platform` (3), `ops@example.test` (3), Unowned (1)",
    );
    expect(body).toContain("`src/api.ts` (2) — `@example/platform`, `ops@example.test`");
    expect(body).toContain("`src/config.ts`\n**Owners:** `@example/platform`, `ops@example.test`");
    expect(body).toContain("`src/generated/item.ts`\n**Owners:** Unowned");
    expect(getContent).toHaveBeenCalledWith(expect.objectContaining({ ref: "base-sha" }));
  });

  it("renders the same ownership for findings moved to the sticky fallback", async () => {
    const client = {
      rest: { repos: { getContent: vi.fn().mockResolvedValue({ data: "*.ts @platform" }) } },
    };
    const all = [
      ...findings,
      ...inline.map((fileLocation) => ({ severity: "LOW", type: "Example", fileLocation })),
    ];
    const body = await renderScanReportWithBaseOwners(
      client,
      base,
      { ...input, findings: all },
      [],
    );
    expect(body).toContain("**By owner:** `@platform` (4)");
    expect(body.match(/\*\*Owners:\*\* `@platform`/g)).toHaveLength(4);
    expect(body).not.toContain("Owners of findings posted inline");
  });

  it("preserves the report byte for byte when base ownership is absent", async () => {
    const getContent = vi.fn().mockRejectedValue({ status: 404 });
    expect(
      await renderScanReportWithBaseOwners(
        { rest: { repos: { getContent } } },
        base,
        input,
        inline,
      ),
    ).toBe(renderScanReportSummary(input));
    expect(getContent).toHaveBeenCalledTimes(3);
  });

  it("preserves the original report when the optional ownership would be too long", async () => {
    const data = "* " + Array.from({ length: 5000 }, (_, index) => "@owner-" + index).join(" ");
    const client = { rest: { repos: { getContent: vi.fn().mockResolvedValue({ data }) } } };
    expect(await renderScanReportWithBaseOwners(client, base, input, inline)).toBe(
      renderScanReportSummary(input),
    );
  });
});

const finding = (overrides: Record<string, unknown> = {}) => ({
  severity: "HIGH",
  type: "SECRET",
  fileLocation: "src/config.ts",
  explanation: "Hardcoded key.",
  remediation: "Move it to an environment variable.",
  promptInjectionSuspected: false,
  ...overrides,
});

describe("toBlockquote", () => {
  it("quotes every line, including blank ones, so paragraphs stay inside the quote", () => {
    expect(toBlockquote("First paragraph.\n\nSecond paragraph.\nSame paragraph.")).toBe(
      "> First paragraph.\n>\n> Second paragraph.\n> Same paragraph.",
    );
  });

  it("normalises CRLF and trims surrounding blank lines", () => {
    expect(toBlockquote("\r\nOne.\r\n\r\nTwo.\r\n")).toBe("> One.\n>\n> Two.");
  });
});

describe("toCodeSpan", () => {
  it("uses a single backtick fence for ordinary paths", () => {
    expect(toCodeSpan("src/app.ts")).toBe("`src/app.ts`");
  });

  it("uses a longer fence than any backtick run in the value", () => {
    expect(toCodeSpan("src/a`b.ts")).toBe("``src/a`b.ts``");
    expect(toCodeSpan("x``y")).toBe("```x``y```");
  });

  it("pads a value that starts or ends with a backtick", () => {
    expect(toCodeSpan("`weird")).toBe("`` `weird ``");
  });
});

describe("renderScanReportSummary", () => {
  it("always includes the hidden marker at the top of the comment", () => {
    const body = renderScanReportSummary({
      findings: [finding()],
      totalFindings: 1,
      inlineCount: 0,
    });

    expect(body.startsWith(SECUREFLOW_COMMENT_MARKER)).toBe(true);
  });

  it("includes the scanned commit SHA when provided", () => {
    const body = renderScanReportSummary({
      findings: [finding()],
      totalFindings: 1,
      inlineCount: 0,
      commitSha: "abc1234567890abcdef",
    });

    expect(body).toContain(SECUREFLOW_COMMENT_MARKER);
    expect(body).toContain("Scanned commit: `abc1234567890abcdef`");
  });

  it("includes scan time when provided as string", () => {
    const body = renderScanReportSummary({
      findings: [finding()],
      totalFindings: 1,
      inlineCount: 0,
      scanTime: "2026-11-22T10:00:00.000Z",
    });

    expect(body).toContain(SECUREFLOW_COMMENT_MARKER);
    expect(body).toContain("Scan time: `2026-11-22T10:00:00.000Z`");
  });

  it("includes scan time when provided as Date", () => {
    const d = new Date("2026-11-22T14:30:00.000Z");
    const body = renderScanReportSummary({
      findings: [finding()],
      totalFindings: 1,
      inlineCount: 0,
      scanTime: d,
    });

    expect(body).toContain(SECUREFLOW_COMMENT_MARKER);
    expect(body).toContain("Scan time: `2026-11-22T14:30:00.000Z`");
  });

  it("includes both scanned commit SHA and scan time when both provided", () => {
    const body = renderScanReportSummary({
      findings: [finding()],
      totalFindings: 1,
      inlineCount: 0,
      commitSha: "sha777",
      scanTime: "2026-11-22T16:00:00.000Z",
    });

    expect(body).toContain(SECUREFLOW_COMMENT_MARKER);
    expect(body).toContain("Scanned commit: `sha777`");
    expect(body).toContain("Scan time: `2026-11-22T16:00:00.000Z`");
  });

  it("omits the scanned commit line when commitSha is not provided", () => {
    const body = renderScanReportSummary({
      findings: [finding()],
      totalFindings: 1,
      inlineCount: 0,
    });

    expect(body).not.toContain("Scanned commit:");
    expect(body).not.toContain("Scan time:");
  });

  it("keeps a multi-paragraph explanation inside its blockquote", () => {
    const body = renderScanReportSummary({
      findings: [finding({ explanation: "Line one.\n\nThis paragraph used to escape the quote." })],
      totalFindings: 1,
      inlineCount: 0,
    });

    expect(body).toContain("> Line one.\n>\n> This paragraph used to escape the quote.\n");
    expect(body).not.toMatch(/^This paragraph/m);
  });

  it("renders the heading, the file as a safe code span, and the remediation", () => {
    const body = renderScanReportSummary({
      findings: [finding({ fileLocation: "src/we`ird.ts" })],
      totalFindings: 1,
      inlineCount: 0,
    });

    expect(body).toContain("### 🛡️ SecureFlow AI Security Report");
    expect(body).toContain("Detected **1** potential issues");
    expect(body).toContain("**SECRET** in ``src/we`ird.ts``");
    expect(body).toContain("Move it to an environment variable.");
  });

  it("includes finding permalink link when finding id is provided", () => {
    const body = renderScanReportSummary({
      findings: [finding({ id: "finding-xyz" })],
      totalFindings: 1,
      inlineCount: 0,
    });

    expect(body).toContain("🔗 [View Finding Details](/dashboard/findings/finding-xyz)");
  });

  it("mentions inline annotations only when some findings were posted inline", () => {
    const withInline = renderScanReportSummary({
      findings: [finding()],
      totalFindings: 3,
      inlineCount: 2,
    });
    expect(withInline).toContain("📍 **2** finding(s) are annotated inline");

    const allInSummary = renderScanReportSummary({
      findings: [finding(), finding(), finding()],
      totalFindings: 3,
      inlineCount: 2,
    });
    expect(allInSummary).not.toContain("annotated inline");
  });

  it("includes the coverage notice and the injection warning when present", () => {
    const body = renderScanReportSummary({
      findings: [finding({ promptInjectionSuspected: true })],
      totalFindings: 1,
      inlineCount: 0,
      coverageNotice: "Only 300 of 400 files were analysed.",
    });

    expect(body).toContain("Only 300 of 400 files were analysed.");
    expect(body).toContain("AI explanation may be unreliable");
  });

  it("does not print 'undefined' for a finding with no explanation or remediation", () => {
    const body = renderScanReportSummary({
      findings: [finding({ explanation: null, remediation: undefined })],
      totalFindings: 1,
      inlineCount: 0,
    });
    expect(body).not.toContain("undefined");
    expect(body).not.toContain("null");
  });

  it("marks verified ready fixes in the remediation section and displays patch notes (#1977)", () => {
    const body = renderScanReportSummary({
      findings: [
        finding({
          remediation: "Use parameterized queries.",
          verifiedPatch: true,
          readyFix: true,
        }),
        finding({
          fileLocation: "src/unverified.ts",
          remediation: "Manual fix required.",
          verifiedPatch: false,
          patchNote: "Patch verification failed: context mismatch. No ready fix available.",
        }),
      ],
      totalFindings: 2,
      inlineCount: 0,
    });

    expect(body).toContain("🛠️ View Remediation Suggestions (Verified Ready Fix)");
    expect(body).toContain("Patch verification failed: context mismatch. No ready fix available.");
  });

  it("reports previously dismissed findings count in the summary (#1528)", () => {
    const body = renderScanReportSummary({
      findings: [finding()],
      totalFindings: 1,
      inlineCount: 0,
      previouslyDismissedCount: 1,
    });
    expect(body).toContain("1 previously dismissed");
  });

  it("renders expired ignore rules notice in the summary report", () => {
    const body = renderScanReportSummary({
      findings: [finding()],
      totalFindings: 1,
      inlineCount: 0,
      expiredIgnoreRules: [
        {
          pattern: "tests/fixtures/**",
          expires: "2026-11-01",
          reason: "Temporary test mocks",
        },
        {
          pattern: "legacy/old-auth.ts",
          expires: "2026-10-15",
        },
      ],
    });

    expect(body).toContain("### ⚠️ Expired Ignore Rules (2)");
    expect(body).toContain(
      "- ⚠️ ignore rule `tests/fixtures/**` expired on 2026-11-01 — reason: Temporary test mocks",
    );
    expect(body).toContain("- ⚠️ ignore rule `legacy/old-auth.ts` expired on 2026-10-15");
  });

  it("renders applied policy scopes section in the summary report (#1868)", () => {
    const body = renderScanReportSummary({
      findings: [finding()],
      totalFindings: 1,
      inlineCount: 0,
      appliedPolicyScopes: [
        {
          paths: ["terraform/**", "*.tf"],
          enable: ["Terraform Security"],
          fileCount: 3,
        },
        {
          paths: ["tests/**"],
          disable: ["Production Secrets"],
          fileCount: 1,
        },
      ],
    });

    expect(body).toContain("### 📁 Policy Scopes Applied (2)");
    expect(body).toContain("`terraform/**`, `*.tf`: Enabled **Terraform Security** (3 files)");
    expect(body).toContain("`tests/**`: Disabled **Production Secrets** (1 file)");
  });

  it("renders installation-wide rule suppression count in summary report (#1891)", () => {
    const body = renderScanReportSummary({
      findings: [finding()],
      totalFindings: 1,
      inlineCount: 0,
      ruleSuppressedCount: 4,
    });

    expect(body).toContain(
      "🛡️ **4** finding(s) were suppressed by installation suppression rule(s).",
    );
  });

  it("renders default skipped file count when files were skipped by default patterns (#1983)", () => {
    const bodySingle = renderScanReportSummary({
      findings: [finding()],
      totalFindings: 1,
      inlineCount: 0,
      defaultSkippedCount: 1,
    });
    expect(bodySingle).toContain("ℹ️ **1 file** skipped by default ignore patterns.");

    const bodyMultiple = renderScanReportSummary({
      findings: [finding()],
      totalFindings: 1,
      inlineCount: 0,
      defaultSkippedCount: 5,
    });
    expect(bodyMultiple).toContain("ℹ️ **5 files** skipped by default ignore patterns.");

    const bodyZero = renderScanReportSummary({
      findings: [finding()],
      totalFindings: 1,
      inlineCount: 0,
      defaultSkippedCount: 0,
    });
    expect(bodyZero).not.toContain("skipped by default ignore patterns");
  });

  it("includes deterministic-only monthly token budget notice in PR summary comment (#2135)", () => {
    const body = renderScanReportSummary({
      findings: [finding()],
      totalFindings: 1,
      inlineCount: 0,
      budgetNotice:
        "⚡ **Monthly LLM Token Budget Exhausted — Deterministic Rules Only**: Skipped AI inference.",
    });

    expect(body).toContain("Monthly LLM Token Budget Exhausted — Deterministic Rules Only");
  });

  it("warns about skipped or truncated files instead of claiming a clean scan (#2359)", () => {
    const body = renderCleanScanComment({
      analyzedFilesCount: 3,
      unscannedFiles: [
        { filename: "src/huge.ts", reason: "oversized" },
        { filename: "src/partial.ts", reason: "truncated" },
      ],
    });

    expect(body).not.toContain("Scan completed successfully");
    expect(body).toContain("Partial scan completed");
    expect(body).toContain("`src/huge.ts` (oversized)");
    expect(body).toContain("`src/partial.ts` (truncated)");
  });

  it("lists .secureflowignore-excluded files in both finding and clean PR comments (#2499)", () => {
    const withFindings = renderScanReportSummary({
      findings: [finding()],
      totalFindings: 1,
      inlineCount: 0,
      excludedFiles: ["fixtures/sample.ts", "vendor/legacy.js"],
    });
    expect(withFindings).toContain("2 files excluded");
    expect(withFindings).toContain(".secureflowignore");
    expect(withFindings).toContain("`fixtures/sample.ts`");
    expect(withFindings).toContain("`vendor/legacy.js`");

    const clean = renderCleanScanComment({
      analyzedFilesCount: 2,
      excludedFiles: ["generated/schema.ts"],
    });
    expect(clean).toContain("Scan completed successfully");
    expect(clean).toContain("1 file excluded");
    expect(clean).toContain("`generated/schema.ts`");
  });
});

describe("critical finding attention mentions (#2497)", () => {
  const base = { owner: "example", repo: "project", baseRef: "base-sha" };

  it("mentions PR author and affected CODEOWNERS when a CRITICAL finding exists", async () => {
    const getContent = vi.fn().mockResolvedValue({
      data: ["src/auth/* @example/sec-team @alice ops@example.test", "src/other/* @bob"].join("\n"),
    });

    const criticalFinding = finding({
      severity: "CRITICAL",
      fileLocation: "src/auth/login.ts",
      fingerprint: "fp-crit-1",
    });
    const lowFinding = finding({
      severity: "LOW",
      fileLocation: "src/other/helper.ts",
      fingerprint: "fp-low-1",
    });

    const body = await renderScanReportWithBaseOwners(
      { rest: { repos: { getContent } } },
      base,
      {
        findings: [lowFinding],
        allFindings: [criticalFinding, lowFinding],
        totalFindings: 2,
        inlineCount: 1,
        prAuthor: "alice",
      },
      ["src/auth/login.ts"],
    );

    expect(body).toContain("Critical Finding Alert");
    expect(body).toContain("@alice");
    expect(body).toContain("@example/sec-team");
    // Email entries are not converted to @mentions and unaffected file owners (@bob) are excluded.
    expect(body).not.toContain("@ops@example.test");
    expect(body).not.toContain("immediate attention — @alice, @example/sec-team, @bob");
    // Deduplicated @alice (PR author + CODEOWNERS match).
    const alertLine = body.split("\n").find((line) => line.includes("Critical Finding Alert"));
    expect(alertLine?.match(/@alice/g)).toHaveLength(1);
  });

  it("still mentions the PR author when CODEOWNERS is missing (404)", async () => {
    const getContent = vi.fn().mockRejectedValue({ status: 404 });

    const body = await renderScanReportWithBaseOwners(
      { rest: { repos: { getContent } } },
      base,
      {
        findings: [finding({ severity: "CRITICAL", fingerprint: "fp-crit-1" })],
        totalFindings: 1,
        inlineCount: 0,
        prAuthor: "pr-owner",
      },
      [],
    );

    expect(body).toContain("Critical Finding Alert");
    expect(body).toContain("@pr-owner");
  });

  it("omits mentions when no CRITICAL finding exists", async () => {
    const getContent = vi.fn().mockResolvedValue({
      data: "*.ts @example/sec-team @alice",
    });

    const body = await renderScanReportWithBaseOwners(
      { rest: { repos: { getContent } } },
      base,
      {
        findings: [
          finding({ severity: "HIGH", fingerprint: "fp-high-1" }),
          finding({ severity: "MEDIUM", fingerprint: "fp-med-1" }),
        ],
        totalFindings: 2,
        inlineCount: 0,
        prAuthor: "pr-owner",
      },
      [],
    );

    expect(body).not.toContain("Critical Finding Alert");
    expect(body).not.toContain("@pr-owner");
    expect(body).not.toContain("immediate attention");
  });

  it("does not repeat mentions on rescan of the same CRITICAL finding", () => {
    const criticalFinding = finding({
      severity: "CRITICAL",
      fileLocation: "src/auth/login.ts",
      fingerprint: "fp-crit-1",
    });

    const firstScanNotice = renderCriticalAttentionNotice({
      findings: [criticalFinding],
      prAuthor: "pr-owner",
      ownership: {
        byPath: new Map([["src/auth/login.ts", ["@sec-team"]]]),
        inlinePaths: [],
      },
      previouslyNotifiedCriticalFingerprints: new Set(),
    });
    expect(firstScanNotice).toContain("@pr-owner");
    expect(firstScanNotice).toContain("@sec-team");

    const rescanNotice = renderCriticalAttentionNotice({
      findings: [criticalFinding],
      prAuthor: "pr-owner",
      ownership: {
        byPath: new Map([["src/auth/login.ts", ["@sec-team"]]]),
        inlinePaths: [],
      },
      previouslyNotifiedCriticalFingerprints: new Set(["fp-crit-1"]),
    });
    expect(rescanNotice).toBe("");

    const newCriticalNotice = renderCriticalAttentionNotice({
      findings: [
        criticalFinding,
        finding({
          severity: "CRITICAL",
          fileLocation: "src/payments/charge.ts",
          fingerprint: "fp-crit-2",
        }),
      ],
      prAuthor: "pr-owner",
      ownership: {
        byPath: new Map([
          ["src/auth/login.ts", ["@sec-team"]],
          ["src/payments/charge.ts", ["@payments-team"]],
        ]),
        inlinePaths: [],
      },
      previouslyNotifiedCriticalFingerprints: new Set(["fp-crit-1"]),
    });
    expect(newCriticalNotice).toContain("@pr-owner");
    expect(newCriticalNotice).toContain("@payments-team");
    expect(newCriticalNotice).not.toContain("@sec-team");
  });

  it("loads previously reported CRITICAL finding fingerprints for a PR only when CRITICAL findings exist", async () => {
    const findMany = vi
      .fn()
      .mockResolvedValue([
        { fingerprint: "fp-crit-1" },
        { fingerprint: null },
        { fingerprint: "" },
      ]);

    const nonCriticalResult = await loadPreviouslyNotifiedCriticalFingerprints(
      { finding: { findMany } },
      12345,
      [finding({ severity: "HIGH", fingerprint: "fp-high-1" })],
    );
    expect(nonCriticalResult).toBeUndefined();
    expect(findMany).not.toHaveBeenCalled();

    const criticalResult = await loadPreviouslyNotifiedCriticalFingerprints(
      { finding: { findMany } },
      12345,
      [finding({ severity: "CRITICAL", fingerprint: "fp-crit-1" })],
    );
    expect(findMany).toHaveBeenCalledWith({
      where: {
        severity: "CRITICAL",
        scanResult: { pullRequest: { githubId: 12345n } },
      },
      select: { fingerprint: true },
    });
    expect(criticalResult).toEqual(new Set(["fp-crit-1"]));
  });
});

describe("sanitizing LLM-generated PR comment text (#2587)", () => {
  it("disarms @user/@org/team mentions, drops raw HTML and non-https links while preserving markdown lists and inline code", () => {
    const body = renderScanReportSummary({
      findings: [
        finding({
          type: "XSS @evil-ping <script>alert(1)</script>",
          explanation: [
            "Payload from diff pings @alice and @acme/security-team.",
            "<script>fetch('https://evil.test')</script><img src=x onerror=alert(1)>",
            "Bad link: [click](javascript:alert(1)) or [http](http://insecure.example.com)",
          ].join("\n"),
          remediation: [
            "- Replace `dangerouslySetInnerHTML` with escaped text",
            "- See [OWASP](https://owasp.org/XSS) or notify @bob and @org/reviewers",
            "</details><iframe src='https://evil.test'></iframe>",
          ].join("\n"),
          patchNote: "Do not ping @charlie or inject <img src=x onerror=alert(1)>.",
          helpUrl: "javascript:alert(1)",
        }),
      ],
      totalFindings: 1,
      inlineCount: 0,
    });

    expect(body).not.toContain("@alice");
    expect(body).not.toContain("@acme/security-team");
    expect(body).not.toContain("@bob");
    expect(body).not.toContain("@org/reviewers");
    expect(body).not.toContain("@charlie");
    expect(body).not.toContain("@evil-ping");
    expect(body).toContain("@\u200Balice");
    expect(body).toContain("@\u200Bacme/security-team");
    expect(body).not.toMatch(/<script/i);
    expect(body).not.toMatch(/<img/i);
    expect(body).not.toMatch(/<iframe/i);
    expect(body).not.toMatch(/javascript:/i);
    expect(body).not.toContain("http://insecure.example.com");
    expect(body).toContain("- Replace `dangerouslySetInnerHTML` with escaped text");
    expect(body).toContain("[OWASP](https://owasp.org/XSS)");
    // Wrapper <details> around remediation suggestions stays intact
    expect(body).toContain("<details>\n<summary><b>🛠️ View Remediation Suggestions</b></summary>");
    expect(body.match(/<\/details>/g)).toHaveLength(1);
  });
});
