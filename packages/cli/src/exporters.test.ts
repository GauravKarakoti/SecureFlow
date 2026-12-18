import fs from "node:fs";
import path from "node:path";
import { describe, it, expect } from "vitest";
import {
  escapeCsv,
  escapeHtml,
  escapeMarkdownTable,
  escapeXml,
  toMarkdownCodeSpan,
  CsvExporter,
  HtmlExporter,
  MarkdownExporter,
  SarifExporter,
  JunitExporter,
  validateJunitXml,
  getExporter,
} from "./exporters.js";
import { parseJunitGroupByArg } from "./lib/output-args.js";
import {
  blockingAiFindings,
  filterBySeverity,
  parseSeverityFilter,
  shouldFailScan,
  type FileScanResult,
  type Severity,
} from "./scanner.js";

const sampleResults: FileScanResult[] = [
  {
    path: "src/config/db.ts",
    violations: [
      {
        line: 15,
        text: 'console.log("DB Password:", process.env.DB_PASSWORD);',
        reason: "environment variable",
      },
      {
        line: 28,
        text: 'console.warn("API Token:", apiKeyToken);',
        reason: "secret-named identifier",
      },
    ],
  },
  {
    path: "src/utils/logger.ts",
    violations: [
      {
        line: 42,
        text: 'console.error("Auth:", customAuthSecret);',
        reason: "secret-named identifier",
      },
    ],
  },
  {
    path: "src/components/clean.ts",
    violations: [],
  },
];

const emptyResults: FileScanResult[] = [{ path: "src/safe.ts", violations: [] }];

// ---------------------------------------------------------------------------
// escapeCsv
// ---------------------------------------------------------------------------

describe("escapeCsv", () => {
  it("should return plain values unchanged", () => {
    expect(escapeCsv("hello")).toBe("hello");
  });

  it("should wrap and double-quote values containing commas", () => {
    expect(escapeCsv("hello, world")).toBe('"hello, world"');
  });

  it("should wrap and double internal quotes", () => {
    expect(escapeCsv('hello "secret"')).toBe('"hello ""secret"""');
  });

  it("should handle values with both commas and quotes", () => {
    expect(escapeCsv('hello, "secret"')).toBe('"hello, ""secret"""');
  });

  it("should wrap values containing newlines", () => {
    expect(escapeCsv("line1\nline2")).toBe('"line1\nline2"');
  });

  it("should wrap values containing carriage returns", () => {
    expect(escapeCsv("line1\rline2")).toBe('"line1\rline2"');
  });

  it.each(["=", "+", "-", "@", "\t", "\r"])(
    "should neutralise a value starting with the formula trigger %j",
    (trigger) => {
      const escaped = escapeCsv(`${trigger}HYPERLINK("http://evil.test")`);
      // Quoted because the payload contains double quotes; the apostrophe sits inside.
      expect(escaped.startsWith(`"'${trigger}`)).toBe(true);
    },
  );

  it("should neutralise a formula without other special characters", () => {
    expect(escapeCsv("=1+1")).toBe("'=1+1");
  });

  it("should not alter a trigger character that is not at the start", () => {
    expect(escapeCsv("a=b")).toBe("a=b");
  });
});

// ---------------------------------------------------------------------------
// escapeHtml
// ---------------------------------------------------------------------------

describe("escapeHtml", () => {
  it("should escape ampersands", () => {
    expect(escapeHtml("a & b")).toBe("a &amp; b");
  });

  it("should escape angle brackets", () => {
    expect(escapeHtml("<script>")).toBe("&lt;script&gt;");
  });

  it("should escape double quotes", () => {
    expect(escapeHtml('key="value"')).toBe("key=&quot;value&quot;");
  });

  it("should escape single quotes", () => {
    expect(escapeHtml("it's")).toBe("it&#39;s");
  });

  it("should escape a full XSS payload", () => {
    const input = '<script>alert("xss")</script>';
    const escaped = escapeHtml(input);
    expect(escaped).not.toContain("<script>");
    expect(escaped).toBe("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;");
  });

  it("should return safe strings unchanged", () => {
    expect(escapeHtml("hello world")).toBe("hello world");
  });
});

// ---------------------------------------------------------------------------
// CsvExporter
// ---------------------------------------------------------------------------

describe("CsvExporter", () => {
  it("should neutralise formula payloads in file paths and violation text", () => {
    const csv = new CsvExporter().export([
      {
        path: "=cmd|' /C calc'!A0.ts",
        violations: [{ line: 1, text: "@SUM(1+1)*cmd", reason: "environment variable" }],
      },
    ]);
    const row = csv.split("\n")[1];
    expect(row).toBe("'=cmd|' /C calc'!A0.ts,1,'@SUM(1+1)*cmd,environment variable");
  });

  it("should output correct CSV headers", () => {
    const csv = new CsvExporter().export(sampleResults);
    const firstLine = csv.split("\n")[0];
    expect(firstLine).toBe("File,Line,Violation,Reason");
  });

  it("should output correct rows for multiple violations", () => {
    const csv = new CsvExporter().export(sampleResults);
    const lines = csv.trimEnd().split("\n");
    // 1 header + 3 violations (clean file has 0)
    expect(lines).toHaveLength(4);
  });

  it("should include file path, line number, and reason in each row", () => {
    const csv = new CsvExporter().export(sampleResults);
    expect(csv).toContain("src/config/db.ts");
    expect(csv).toContain(",15,");
    expect(csv).toContain("environment variable");
    expect(csv).toContain("src/utils/logger.ts");
    expect(csv).toContain(",42,");
  });

  it("should produce headers only for empty results", () => {
    const csv = new CsvExporter().export(emptyResults);
    const lines = csv.trimEnd().split("\n");
    expect(lines).toHaveLength(1);
    expect(lines[0]).toBe("File,Line,Violation,Reason");
  });

  it("should correctly escape commas in violation text", () => {
    const results: FileScanResult[] = [
      {
        path: "src/test.ts",
        violations: [{ line: 1, text: "console.log(a, b);", reason: "secret-named identifier" }],
      },
    ];
    const csv = new CsvExporter().export(results);
    // The violation text contains a comma, so it must be quoted
    expect(csv).toContain('"console.log(a, b);"');
  });

  it("should correctly escape double quotes in violation text", () => {
    const results: FileScanResult[] = [
      {
        path: "src/test.ts",
        violations: [
          { line: 5, text: 'console.log("secret");', reason: "secret-named identifier" },
        ],
      },
    ];
    const csv = new CsvExporter().export(results);
    // Internal quotes must be doubled and value wrapped
    expect(csv).toContain('"console.log(""secret"");"');
  });

  it("should correctly escape newlines in values", () => {
    const results: FileScanResult[] = [
      {
        path: "src/test.ts",
        violations: [{ line: 3, text: "line1\nline2", reason: "environment variable" }],
      },
    ];
    const csv = new CsvExporter().export(results);
    expect(csv).toContain('"line1\nline2"');
  });
});

// ---------------------------------------------------------------------------
// HtmlExporter
// ---------------------------------------------------------------------------

describe("HtmlExporter", () => {
  it("should output a valid HTML document structure", () => {
    const html = new HtmlExporter().export(sampleResults);
    expect(html).toContain("<!DOCTYPE html>");
    expect(html).toContain("<html");
    expect(html).toContain("<head>");
    expect(html).toContain("<body>");
    expect(html).toContain("</html>");
  });

  it("should contain the report title", () => {
    const html = new HtmlExporter().export(sampleResults);
    expect(html).toContain("<title>SecureFlow Scan Report</title>");
  });

  it("should contain file paths, line numbers, and reasons", () => {
    const html = new HtmlExporter().export(sampleResults);
    expect(html).toContain("src/config/db.ts");
    expect(html).toContain("15");
    expect(html).toContain("environment variable");
    expect(html).toContain("src/utils/logger.ts");
    expect(html).toContain("42");
    expect(html).toContain("secret-named identifier");
  });

  it("should contain violation count in summary", () => {
    const html = new HtmlExporter().export(sampleResults);
    expect(html).toContain("3 violations found.");
  });

  it("should show 'No violations detected' for empty results", () => {
    const html = new HtmlExporter().export(emptyResults);
    expect(html).toContain("No violations detected.");
    expect(html).toContain("0 violations found.");
  });

  it("should HTML-escape source content to prevent XSS", () => {
    const xssResults: FileScanResult[] = [
      {
        path: "src/evil.ts",
        violations: [
          {
            line: 1,
            text: '<script>alert("xss")</script>',
            reason: "secret-named identifier",
          },
        ],
      },
    ];
    const html = new HtmlExporter().export(xssResults);
    expect(html).not.toContain("<script>alert");
    expect(html).toContain("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;");
  });

  it("should HTML-escape file paths", () => {
    const results: FileScanResult[] = [
      {
        path: "src/<inject>/config.ts",
        violations: [{ line: 1, text: "console.log(secret)", reason: "secret-named identifier" }],
      },
    ];
    const html = new HtmlExporter().export(results);
    expect(html).toContain("src/&lt;inject&gt;/config.ts");
    expect(html).not.toContain("src/<inject>/config.ts");
  });

  it("should render multiple violations correctly", () => {
    const html = new HtmlExporter().export(sampleResults);
    // Count the number of <tr> elements in tbody (excluding the header row)
    const dataRowMatches = html.match(/<tr>\s*\n\s*<td>/g);
    expect(dataRowMatches).toHaveLength(3);
  });
});

// ---------------------------------------------------------------------------
// escapeMarkdownTable
// ---------------------------------------------------------------------------

describe("escapeMarkdownTable", () => {
  it("should escape pipe characters", () => {
    expect(escapeMarkdownTable("foo|bar")).toBe("foo\\|bar");
  });

  it("should replace newlines with <br>", () => {
    expect(escapeMarkdownTable("line1\nline2")).toBe("line1<br>line2");
    expect(escapeMarkdownTable("line1\r\nline2")).toBe("line1<br>line2");
  });

  it("should escape backslashes", () => {
    expect(escapeMarkdownTable("C:\\path\\file.ts")).toBe("C:\\\\path\\\\file.ts");
  });

  it("should handle normal strings unchanged", () => {
    expect(escapeMarkdownTable("src/utils/logger.ts")).toBe("src/utils/logger.ts");
  });
});

// ---------------------------------------------------------------------------
// MarkdownExporter
// ---------------------------------------------------------------------------

describe("MarkdownExporter", () => {
  it("should render report title and table headers", () => {
    const md = new MarkdownExporter().export(sampleResults);
    expect(md).toContain("# 🛡️ SecureFlow Scan Report");
    expect(md).toContain("| Severity | Rule | File:Line | Violation | Reason |");
    expect(md).toContain("| --- | --- | --- | --- | --- |");
    expect(md).toContain("### Summary");
    expect(md).toContain("| Severity | Count |");
  });

  it("should contain violation details in markdown table format", () => {
    const md = new MarkdownExporter().export(sampleResults);
    expect(md).toContain(
      '| HIGH | console-secret-logging | src/config/db.ts:15 | `console.log("DB Password:", process.env.DB_PASSWORD);` | environment variable |',
    );
    expect(md).toContain(
      '| HIGH | console-secret-logging | src/utils/logger.ts:42 | `console.error("Auth:", customAuthSecret);` | secret-named identifier |',
    );
  });

  it("should render total violation count summary", () => {
    const md = new MarkdownExporter().export(sampleResults);
    expect(md).toContain("Found **3** violations.");
  });

  it("should render clean state when no violations are found", () => {
    const md = new MarkdownExporter().export(emptyResults);
    expect(md).toContain("✅ **No violations detected.**");
    expect(md).not.toContain("| Severity | Rule | File:Line | Violation | Reason |");
  });

  it("should escape pipe characters inside violation code blocks", () => {
    const pipeResults: FileScanResult[] = [
      {
        path: "src/pipe.ts",
        violations: [
          {
            line: 10,
            text: 'console.log("a|b");',
            reason: "secret-named identifier",
          },
        ],
      },
    ];
    const md = new MarkdownExporter().export(pipeResults);
    expect(md).toContain('`console.log("a\\|b");`');
  });
});

describe("toMarkdownCodeSpan", () => {
  it("keeps a backtick inside the span instead of closing it early", () => {
    const source = "console.log(`token: ${t}`)";
    const span = toMarkdownCodeSpan(source);

    expect(span).toBe("``console.log(`token: ${t}`)``");
    const fence = span.slice(0, span.length - span.replace(/^`+/, "").length);
    expect(fence.length).toBeGreaterThan(
      Math.max(...[...source.matchAll(/`+/g)].map((r) => r[0].length)),
    );
  });

  it("lengthens the fence past the longest run, not just past one backtick", () => {
    const source = "a```b";
    expect(toMarkdownCodeSpan(source)).toBe("````a```b````");
  });

  it("pads a value that starts or ends with a backtick", () => {
    expect(toMarkdownCodeSpan("`x")).toBe("`` `x ``");
  });

  it("leaves backslashes alone, because a code span is literal", () => {
    expect(toMarkdownCodeSpan("C:\\temp")).toContain("C:\\temp");
    expect(toMarkdownCodeSpan("C:\\temp")).not.toContain("C:\\\\temp");
  });

  it("still escapes the pipe, which GFM resolves before code spans", () => {
    expect(toMarkdownCodeSpan("a | b")).toContain("\\|");
  });

  it("collapses newlines rather than emitting a <br> that would render literally", () => {
    const span = toMarkdownCodeSpan("first\nsecond");
    expect(span).not.toContain("<br>");
    expect(span).not.toContain("\n");
    expect(span).toContain("first second");
  });
});

describe("MarkdownExporter code spans", () => {
  it("emits a row whose code span is closed by its own fence", () => {
    const results = [
      {
        path: "src/auth.ts",
        violations: [
          {
            line: 3,
            text: "console.log(`key: ${k}`)",
            reason: "logs a secret",
          },
        ],
      },
    ] as never;

    const row = new MarkdownExporter()
      .export(results)
      .split("\n")
      .find((l) => l.includes("src/auth.ts"));

    expect(row).toBeDefined();
    expect(row).toContain("``console.log(`key: ${k}`)``");
  });
});

// ---------------------------------------------------------------------------
// getExporter Factory
// ---------------------------------------------------------------------------

describe("getExporter", () => {
  it("should return CsvExporter for 'csv'", () => {
    expect(getExporter("csv")).toBeInstanceOf(CsvExporter);
  });

  it("should return MarkdownExporter for 'markdown' or 'md'", () => {
    expect(getExporter("markdown")).toBeInstanceOf(MarkdownExporter);
    expect(getExporter("md")).toBeInstanceOf(MarkdownExporter);
  });

  it("should return HtmlExporter for 'html'", () => {
    expect(getExporter("html")).toBeInstanceOf(HtmlExporter);
  });

  it("should return SarifExporter for 'sarif'", () => {
    expect(getExporter("sarif")).toBeInstanceOf(SarifExporter);
  });

  it("should match formats case-insensitively", () => {
    expect(getExporter("CSV")).toBeInstanceOf(CsvExporter);
    expect(getExporter("HTML")).toBeInstanceOf(HtmlExporter);
    expect(getExporter("SARIF")).toBeInstanceOf(SarifExporter);
  });

  it("should throw an error for unsupported formats", () => {
    expect(() => getExporter("pdf")).toThrow("Unsupported export format: pdf");
  });
});

describe("SarifExporter", () => {
  it("should export valid SARIF through formatSarifJson", () => {
    const sarif = JSON.parse(new SarifExporter().export(sampleResults));
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs).toHaveLength(1);
    expect(sarif.runs[0].results).toHaveLength(
      sampleResults.reduce((total, r) => total + r.violations.length, 0),
    );
  });
});

// ---------------------------------------------------------------------------
// parseSeverityFilter
// ---------------------------------------------------------------------------

describe("parseSeverityFilter", () => {
  it("should parse a single severity level", () => {
    const result = parseSeverityFilter("high");
    expect(result).toEqual(new Set(["HIGH"]));
  });

  it("should parse multiple comma-separated severity levels", () => {
    const result = parseSeverityFilter("high,critical");
    expect(result).toEqual(new Set(["HIGH", "CRITICAL"]));
  });

  it("should be case-insensitive", () => {
    expect(parseSeverityFilter("High")).toEqual(new Set(["HIGH"]));
    expect(parseSeverityFilter("CRITICAL,low")).toEqual(new Set(["CRITICAL", "LOW"]));
    expect(parseSeverityFilter("Medium")).toEqual(new Set(["MEDIUM"]));
  });

  it("should throw on invalid severity levels", () => {
    expect(() => parseSeverityFilter("invalid")).toThrow("Invalid severity level(s): INVALID");
  });

  it("should throw listing all invalid levels when multiple are bad", () => {
    expect(() => parseSeverityFilter("high,bogus,fake")).toThrow("BOGUS, FAKE");
  });

  it("should handle whitespace around values", () => {
    const result = parseSeverityFilter(" high , critical ");
    expect(result).toEqual(new Set(["HIGH", "CRITICAL"]));
  });
});

// ---------------------------------------------------------------------------
// filterBySeverity
// ---------------------------------------------------------------------------

describe("filterBySeverity", () => {
  const labeledResults: FileScanResult[] = [
    {
      path: "src/a.ts",
      violations: [
        {
          line: 1,
          text: "console.log(process.env.X)",
          reason: "environment variable",
          severity: "CRITICAL",
        },
        {
          line: 5,
          text: "console.log(token)",
          reason: "secret-named identifier",
          severity: "HIGH",
        },
      ],
    },
  ];

  it("should pass through violations without severity regardless of filter", () => {
    const filtered = filterBySeverity(sampleResults, new Set(["CRITICAL" as Severity]));
    const allViolations = filtered.flatMap((f) => f.violations);
    expect(allViolations).toHaveLength(3);
  });

  it("should filter labeled violations to a single severity", () => {
    const filtered = filterBySeverity(labeledResults, new Set(["CRITICAL" as Severity]));
    const allViolations = filtered.flatMap((f) => f.violations);
    expect(allViolations).toHaveLength(1);
    expect(allViolations[0]!.severity).toBe("CRITICAL");
  });

  it("should filter labeled violations to multiple severities", () => {
    const filtered = filterBySeverity(
      labeledResults,
      new Set(["HIGH" as Severity, "CRITICAL" as Severity]),
    );
    const allViolations = filtered.flatMap((f) => f.violations);
    expect(allViolations).toHaveLength(2);
  });

  it("should exclude labeled violations that do not match the filter", () => {
    const filtered = filterBySeverity(labeledResults, new Set(["LOW" as Severity]));
    const allViolations = filtered.flatMap((f) => f.violations);
    expect(allViolations).toHaveLength(0);
  });

  it("should handle a mix of labeled and unlabeled violations", () => {
    const mixed: FileScanResult[] = [
      {
        path: "src/mix.ts",
        violations: [
          { line: 1, text: "console.log(secret)", reason: "secret-named identifier" },
          {
            line: 2,
            text: "console.log(token)",
            reason: "secret-named identifier",
            severity: "HIGH",
          },
          {
            line: 3,
            text: "console.log(process.env.X)",
            reason: "environment variable",
            severity: "CRITICAL",
          },
        ],
      },
    ];
    const filtered = filterBySeverity(mixed, new Set(["CRITICAL" as Severity]));
    const allViolations = filtered.flatMap((f) => f.violations);
    // unlabeled (line 1) passes through + CRITICAL (line 3) matches
    expect(allViolations).toHaveLength(2);
    expect(allViolations.map((v) => v.line)).toEqual([1, 3]);
  });

  it("should preserve file entries even when all labeled violations are filtered out", () => {
    const filtered = filterBySeverity(labeledResults, new Set(["LOW" as Severity]));
    expect(filtered).toHaveLength(labeledResults.length);
  });
});

// ---------------------------------------------------------------------------
// AI finding severity filtering (mirrors index.ts wiring)
// ---------------------------------------------------------------------------

describe("AI finding severity filtering", () => {
  const aiFindings = [
    {
      type: "secret-exposure",
      severity: "CRITICAL" as const,
      description: "API key in log",
      fileLocation: "src/a.ts",
      lineStart: 1,
    },
    {
      type: "secret-exposure",
      severity: "HIGH" as const,
      description: "Token in log",
      fileLocation: "src/b.ts",
      lineStart: 5,
    },
    {
      type: "info-leak",
      severity: "MEDIUM" as const,
      description: "Debug info",
      fileLocation: "src/c.ts",
      lineStart: 10,
    },
    {
      type: "info-leak",
      severity: "LOW" as const,
      description: "Verbose log",
      fileLocation: "src/d.ts",
      lineStart: 20,
    },
  ];

  it("--severity=critical should keep only CRITICAL AI findings", () => {
    const filter = parseSeverityFilter("critical");
    const filtered = aiFindings.filter((f) => filter.has(f.severity));
    expect(filtered).toHaveLength(1);
    expect(filtered[0]!.severity).toBe("CRITICAL");
  });

  it("--severity=high,critical should keep HIGH and CRITICAL AI findings", () => {
    const filter = parseSeverityFilter("high,critical");
    const filtered = aiFindings.filter((f) => filter.has(f.severity));
    expect(filtered).toHaveLength(2);
    expect(filtered.map((f) => f.severity)).toEqual(["CRITICAL", "HIGH"]);
  });

  it("--severity filters display but does not affect exit-code input", () => {
    const filter = parseSeverityFilter("low");
    const displayed = aiFindings.filter((f) => filter.has(f.severity));
    expect(displayed).toHaveLength(1);
    expect(displayed[0]!.severity).toBe("LOW");

    // Exit-code logic uses unfiltered findings — shouldFailScan sees all 4
    expect(shouldFailScan(0, aiFindings, null)).toBe(true);
  });

  it("no filter should preserve all AI findings", () => {
    expect(aiFindings).toHaveLength(4);
    expect(shouldFailScan(0, aiFindings, null)).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// --severity + --fail-on combined interaction
// ---------------------------------------------------------------------------

describe("--severity and --fail-on combined", () => {
  const aiFindings: {
    severity: Severity;
    type: string;
    description: string;
    fileLocation: string;
    lineStart: number;
  }[] = [
    { severity: "CRITICAL", type: "a", description: "a", fileLocation: "a.ts", lineStart: 1 },
    { severity: "HIGH", type: "b", description: "b", fileLocation: "b.ts", lineStart: 2 },
    { severity: "MEDIUM", type: "c", description: "c", fileLocation: "c.ts", lineStart: 3 },
    { severity: "LOW", type: "d", description: "d", fileLocation: "d.ts", lineStart: 4 },
  ];

  it("--severity=critical does NOT hide HIGH findings from --fail-on=high", () => {
    // --severity=critical means the user only SEES critical in output
    const severityFilter = parseSeverityFilter("critical");
    const displayed = aiFindings.filter((f) => severityFilter.has(f.severity));
    expect(displayed).toHaveLength(1);

    // But --fail-on=high must still see ALL findings, including the HIGH one
    // that was filtered from display. Otherwise CI silently passes.
    expect(shouldFailScan(0, aiFindings, "HIGH")).toBe(true);
    expect(blockingAiFindings(aiFindings, "HIGH")).toHaveLength(2);
  });

  it("--severity=low --fail-on=high still blocks on the unseen HIGH finding", () => {
    const severityFilter = parseSeverityFilter("low");
    const displayed = aiFindings.filter((f) => severityFilter.has(f.severity));
    expect(displayed).toHaveLength(1);
    expect(displayed[0]!.severity).toBe("LOW");

    // The HIGH and CRITICAL findings are hidden from output but still block
    expect(shouldFailScan(0, aiFindings, "HIGH")).toBe(true);
  });

  it("--fail-on=NONE makes scan advisory regardless of --severity filter", () => {
    expect(shouldFailScan(0, aiFindings, "NONE")).toBe(false);
    expect(blockingAiFindings(aiFindings, "NONE")).toHaveLength(0);
  });

  it("--severity=critical --fail-on=critical blocks on the CRITICAL finding", () => {
    const severityFilter = parseSeverityFilter("critical");
    const displayed = aiFindings.filter((f) => severityFilter.has(f.severity));
    expect(displayed).toHaveLength(1);

    expect(shouldFailScan(0, aiFindings, "CRITICAL")).toBe(true);
    expect(blockingAiFindings(aiFindings, "CRITICAL")).toHaveLength(1);
  });

  describe("Native SARIF Exporter Integration (#1766)", () => {
    it("exports valid SARIF document adhering to OASIS 2.1.0 specifications", () => {
      const exporter = getExporter("sarif");
      expect(exporter).toBeInstanceOf(SarifExporter);

      const rawSarif = exporter.export(sampleResults);
      const doc = JSON.parse(rawSarif);

      expect(doc.version).toBe("2.1.0");
      expect(doc.$schema).toContain("sarif-2.1.0.json");
      expect(doc.runs).toHaveLength(1);
      expect(doc.runs[0].tool.driver.name).toBe("SecureFlow CLI");
      expect(doc.runs[0].results.length).toBeGreaterThanOrEqual(1);

      for (const res of doc.runs[0].results) {
        expect(res.ruleId).toBeDefined();
        expect(["error", "warning", "note"]).toContain(res.level);
        expect(res.message.text).toBeDefined();
        expect(res.locations[0].physicalLocation.artifactLocation.uri).toBeDefined();
        expect(res.locations[0].physicalLocation.region.startLine).toBeGreaterThanOrEqual(1);
      }
    });

    it("ensures uppercase and lowercase sarif format identifiers return SarifExporter", () => {
      expect(getExporter("sarif")).toBeInstanceOf(SarifExporter);
      expect(getExporter("SARIF")).toBeInstanceOf(SarifExporter);
    });
  });

  describe("escapeXml (#2021)", () => {
    it("escapes XML special characters & < > \" '", () => {
      expect(escapeXml(`a & b < c > d " e ' f`)).toBe("a &amp; b &lt; c &gt; d &quot; e &apos; f");
    });

    it("strips invalid XML 1.0 control characters", () => {
      expect(escapeXml("hello\x00\x08world\x0B\x0C!\x1F")).toBe("helloworld!");
      // Preserves \t (0x09), \n (0x0A), \r (0x0D)
      expect(escapeXml("line1\tline2\r\nline3")).toBe("line1\tline2\r\nline3");
    });
  });

  describe("JunitExporter (#2021)", () => {
    it("returns JunitExporter from getExporter with 'junit' or 'JUNIT'", () => {
      expect(getExporter("junit")).toBeInstanceOf(JunitExporter);
      expect(getExporter("JUNIT")).toBeInstanceOf(JunitExporter);
    });

    it("exports clean XML report when there are no violations", () => {
      const exporter = new JunitExporter();
      const xml = exporter.export(emptyResults);

      expect(xml).toContain('<?xml version="1.0" encoding="UTF-8"?>');
      expect(xml).toContain(
        '<testsuites name="SecureFlow Security Scan" tests="1" failures="0" errors="0" time="0.000">',
      );
      expect(xml).toContain(
        '<testsuite name="src/safe.ts" tests="1" failures="0" errors="0" time="0.000">',
      );
      expect(xml).toContain(
        '<testcase name="Security scan: no violations" classname="src/safe.ts" time="0.000" />',
      );
      expect(xml).toContain("</testsuite>");
      expect(xml).toContain("</testsuites>");
    });

    it("exports testcase failures for blocking findings by default (HIGH, CRITICAL)", () => {
      const exporter = new JunitExporter();
      const xml = exporter.export(sampleResults);

      expect(xml).toContain(
        '<testsuites name="SecureFlow Security Scan" tests="4" failures="3" errors="0" time="0.000">',
      );
      expect(xml).toContain(
        '<testsuite name="src/config/db.ts" tests="2" failures="2" errors="0" time="0.000">',
      );
      expect(xml).toContain(
        '<testsuite name="src/utils/logger.ts" tests="1" failures="1" errors="0" time="0.000">',
      );
      expect(xml).toContain(
        '<testsuite name="src/components/clean.ts" tests="1" failures="0" errors="0" time="0.000">',
      );

      expect(xml).toContain(
        '<failure message="environment variable (severity: HIGH)" type="HIGH">',
      );
      expect(xml).toContain("File: src/config/db.ts:15");
    });

    it("respects failOnThreshold (e.g. CRITICAL allows HIGH to pass with system-out)", () => {
      const exporter = new JunitExporter();
      const xml = exporter.export(sampleResults, { failOnThreshold: "CRITICAL" });

      // All sample violations are HIGH, so none block when failOnThreshold is CRITICAL
      expect(xml).toContain('failures="0"');
      expect(xml).toContain("<system-out>[ADVISORY] File: src/config/db.ts:15");
      expect(xml).not.toContain("<failure");
    });

    it("respects failOnThreshold=NONE where everything is advisory", () => {
      const exporter = new JunitExporter();
      const mixedResults: FileScanResult[] = [
        {
          path: "src/critical.ts",
          violations: [
            {
              line: 5,
              text: "console.log(rootKey)",
              reason: "private key exposure",
              severity: "CRITICAL",
            },
          ],
        },
      ];
      const xml = exporter.export(mixedResults, { failOnThreshold: "NONE" });

      expect(xml).toContain('failures="0"');
      expect(xml).toContain("<system-out>");
      expect(xml).not.toContain("<failure");
    });

    it("masks secrets in JUnit testcase failures and advisory details", () => {
      const exporter = new JunitExporter();
      const fakeAwsKey = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
      const fakeGhp = ["ghp", "123456789012345678901234567890123456"].join("_");
      const secretResults: FileScanResult[] = [
        {
          path: "src/secret.ts",
          violations: [
            {
              line: 12,
              text: `const apiKey = "${fakeAwsKey}"; console.log(apiKey);`,
              reason: "aws access key",
              severity: "HIGH",
            },
            {
              line: 20,
              text: `const token = "${fakeGhp}"; console.log(token);`,
              reason: "github token",
              severity: "HIGH",
            },
          ],
        },
      ];

      const xml = exporter.export(secretResults);
      expect(xml).not.toContain(fakeAwsKey);
      expect(xml).not.toContain(fakeGhp);
      expect(xml).toContain("[REDACTED]");
      expect(validateJunitXml(xml)).toEqual({ valid: true, errors: [] });
    });
  });

  describe("JunitExporter schema, policy grouping, skipped status, and golden file (#2648)", () => {
    it("matches the golden XML file byte-for-byte with policy grouping, escaped chars, masked secrets, failure, skipped, and passing suites", () => {
      const fakeAws = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
      const goldenInput: FileScanResult[] = [
        {
          path: "src/auth.ts",
          violations: [
            {
              line: 12,
              text: `logger.warn("entry <debug> &", "${fakeAws}");`,
              reason: `Raw credential & "token" <leak>`,
              severity: "CRITICAL",
              ruleId: "console-secret-logging",
            },
            {
              line: 25,
              text: "const hint = 'check <config>';",
              reason: "Minor debug trace 'hint'",
              severity: "LOW",
              ruleId: "console-secret-logging",
            },
          ],
        },
        {
          path: "src/clean.ts",
          violations: [],
        },
      ];

      const actual = new JunitExporter().export(goldenInput, {
        groupBy: "policy",
        policies: ["console-secret-logging", "no-eval"],
      });
      const goldenPath = path.resolve(__dirname, "__fixtures__/junit-report.golden.xml");
      const expected = fs.readFileSync(goldenPath, "utf-8").replace(/\r\n/g, "\n");

      expect(actual).toBe(expected);
      expect(validateJunitXml(actual)).toEqual({ valid: true, errors: [] });
    });

    it("maps severity thresholds to <failure> vs <skipped> and handles skipped files", () => {
      const results: FileScanResult[] = [
        {
          path: "src/mixed.ts",
          violations: [
            {
              line: 1,
              text: "critical",
              reason: "critical issue",
              severity: "CRITICAL",
              ruleId: "r-crit",
            },
            { line: 2, text: "high", reason: "high issue", severity: "HIGH", ruleId: "r-high" },
            {
              line: 3,
              text: "medium",
              reason: "medium issue",
              severity: "MEDIUM",
              ruleId: "r-med",
            },
          ],
        },
        {
          path: "vendor/ignored.min.js",
          violations: [],
          skipped: "matched .secureflowignore",
        },
      ];

      const exporter = new JunitExporter();
      const xmlCritical = exporter.export(results, { failOnThreshold: "CRITICAL" });
      expect(xmlCritical).toContain('failures="1"');
      expect(xmlCritical).toContain('skipped="3"');
      expect(xmlCritical).toContain('<skipped message="Advisory HIGH: high issue" />');
      expect(xmlCritical).toContain('<skipped message="matched .secureflowignore" />');
      expect(validateJunitXml(xmlCritical)).toEqual({ valid: true, errors: [] });

      const xmlLow = exporter.export(results, { failOnThreshold: "LOW" });
      expect(xmlLow).toContain('failures="3"');
      expect(xmlLow).toContain('skipped="1"');
      expect(validateJunitXml(xmlLow)).toEqual({ valid: true, errors: [] });
    });

    it("groups passing files into passing-files suite and includes aiFindings in policy mode", () => {
      const exporter = new JunitExporter();
      const fakeToken = ["ghp", "1234567890abcdef1234567890abcdef1234"].join("_");
      const xml = exporter.export([{ path: "src/ok.ts", violations: [] }], {
        groupBy: "policy",
        aiFindings: [
          {
            filePath: "src/ai.ts",
            lineNumber: 9,
            severity: "HIGH",
            policyId: "ai-secret-flow",
            description: `Leaked token ${fakeToken} <script>`,
            codeSnippet: `log("${fakeToken}")`,
          },
        ],
      });

      expect(xml).toContain(
        '<testsuite name="ai-secret-flow" tests="1" failures="1" errors="0" time="0.000">',
      );
      expect(xml).toContain(
        '<testsuite name="passing-files" tests="1" failures="0" errors="0" time="0.000">',
      );
      expect(xml).toContain(
        '<testcase name="Security scan: no violations" classname="src/ok.ts" time="0.000" />',
      );
      expect(xml).not.toContain(fakeToken);
      expect(xml).not.toContain("<script>");
      expect(xml).toContain("[REDACTED]");
      expect(validateJunitXml(xml)).toEqual({ valid: true, errors: [] });
    });

    it("masks secrets embedded inside violation reason as well as violation text", () => {
      const fakeSecret = ["AKIA", "ZZZZZZZZZZZZZZZZ"].join("");
      const xml = new JunitExporter().export([
        {
          path: "src/reason.ts",
          violations: [
            {
              line: 4,
              text: "console.log(key)",
              reason: `Detected ${fakeSecret} in output`,
              severity: "HIGH",
              ruleId: "rule-reason",
            },
          ],
        },
      ]);

      expect(xml).not.toContain(fakeSecret);
      expect(xml).toContain("[REDACTED]");
      expect(validateJunitXml(xml)).toEqual({ valid: true, errors: [] });
    });

    it("validateJunitXml detects schema violations", () => {
      expect(validateJunitXml("<invalid/>").valid).toBe(false);
      const badCounts =
        '<?xml version="1.0" encoding="UTF-8"?>\n' +
        '<testsuites tests="5" failures="0" errors="0" time="0.000">\n' +
        '  <testsuite name="a" tests="1" failures="0" errors="0" time="0.000">\n' +
        '    <testcase name="ok" classname="a" time="0.000" />\n' +
        "  </testsuite>\n" +
        "</testsuites>\n";
      const result = validateJunitXml(badCounts);
      expect(result.valid).toBe(false);
      expect(result.errors.some((e) => e.includes("does not match"))).toBe(true);
    });

    it("parseJunitGroupByArg parses --junit-group-by values safely", () => {
      expect(parseJunitGroupByArg(["node", "cli"])).toBe("file");
      expect(parseJunitGroupByArg(["node", "cli", "--junit-group-by", "policy"])).toBe("policy");
      expect(parseJunitGroupByArg(["node", "cli", "--junit-group-by=file"])).toBe("file");
      expect(() => parseJunitGroupByArg(["node", "cli", "--junit-group-by", "invalid"])).toThrow();
    });
  });

  describe("Secret Masking in Exporters (#2021)", () => {
    const fakeStripe = ["sk", "live", "999999999999999999999999"].join("_");
    const fakeSlack = ["https:", "", "hooks.slack.com", "services", "T000", "B000", "XXXXX"].join(
      "/",
    );
    const rawSecretResults: FileScanResult[] = [
      {
        path: "src/keys.ts",
        violations: [
          {
            line: 7,
            text: `console.log("Stripe:", "${fakeStripe}");`,
            reason: "stripe key",
            severity: "HIGH",
          },
          {
            line: 14,
            text: `console.log("Slack:", "${fakeSlack}");`,
            reason: "slack webhook",
            severity: "HIGH",
          },
        ],
      },
    ];

    it("masks secrets in Markdown export", () => {
      const md = new MarkdownExporter().export(rawSecretResults);
      expect(md).not.toContain(fakeStripe);
      expect(md).not.toContain(fakeSlack);
      expect(md).toContain("[REDACTED]");
    });

    it("masks secrets in CSV export", () => {
      const csv = new CsvExporter().export(rawSecretResults);
      expect(csv).not.toContain(fakeStripe);
      expect(csv).toContain("[REDACTED]");
    });

    it("masks secrets in HTML export", () => {
      const html = new HtmlExporter().export(rawSecretResults);
      expect(html).not.toContain(fakeStripe);
      expect(html).toContain("[REDACTED]");
    });
  });

  describe("Snapshot Tests for JUnit XML and Markdown formats (#2021)", () => {
    const snapshotFixture: FileScanResult[] = [
      {
        path: "src/auth/token.ts",
        violations: [
          {
            line: 10,
            text: 'console.log("Bearer token:", bearerToken);',
            reason: "secret-named identifier",
            severity: "HIGH",
            ruleId: "console-secret-logging",
          },
          {
            line: 25,
            text: 'console.error("Master key:", masterSecretKey);',
            reason: "master key exposed",
            severity: "CRITICAL",
            ruleId: "master-key-logging",
            custom: true,
          },
        ],
      },
      {
        path: "src/utils/sanitize.ts",
        violations: [],
      },
    ];

    it("matches snapshot for Markdown exporter", () => {
      const md = new MarkdownExporter().export(snapshotFixture);
      expect(md).toMatchSnapshot();
    });

    it("matches snapshot for JUnit exporter with default thresholds", () => {
      const junit = new JunitExporter().export(snapshotFixture);
      expect(junit).toMatchSnapshot();
    });

    it("matches snapshot for clean scan in both formats", () => {
      expect(new MarkdownExporter().export(emptyResults)).toMatchSnapshot();
      expect(new JunitExporter().export(emptyResults)).toMatchSnapshot();
    });
  });
});
