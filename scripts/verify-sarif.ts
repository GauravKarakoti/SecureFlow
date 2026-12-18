import { buildSarifDocument, MAX_RESULTS } from "../src/lib/github/code-scanning";
import { validateSarifAgainstOfficialSchema } from "../src/lib/github/sarif-schema";
import { generateSarifReport } from "../packages/cli/src/sarif";

function assertValid(name: string, doc: unknown, options?: { requireTruncated?: boolean }) {
  const res = validateSarifAgainstOfficialSchema(doc, {
    requireRuleMetadata: true,
    enforceGithubLocations: true,
  });

  if (!res.valid) {
    console.error(`❌ SARIF schema check failed for '${name}':`);
    for (const err of res.errors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }

  if (options?.requireTruncated) {
    const run = (doc as { runs: Array<{ properties?: Record<string, unknown> }> }).runs[0];
    if (!run?.properties?.truncated || !run?.properties?.truncationNote) {
      console.error(`❌ Expected truncation metadata for '${name}'`);
      process.exit(1);
    }
  }

  console.log(
    `✅ ${name}: valid SARIF 2.1.0 (${res.metrics.resultCount} results, ${res.metrics.ruleCount} rules, ${res.metrics.jsonBytes} JSON bytes, ${res.metrics.gzipBytes} gzip bytes)`,
  );
}

// 1. Server Code Scanning SARIF: empty, small, and huge truncated runs
assertValid("server-empty", buildSarifDocument([]));

assertValid(
  "server-small",
  buildSarifDocument([
    {
      type: "Vulnerability",
      severity: "HIGH",
      fileLocation: "./src\\routes\\auth.ts",
      lineStart: 14,
      lineEnd: 15,
      codeSnippet: "res.redirect(req.query.next);",
      cwe: "CWE-601",
      description: "Open Redirect detected.",
      fingerprint: "fp-redirect-1",
    },
    {
      type: "SECRET",
      severity: "CRITICAL",
      fileLocation: ".env.local",
      lineStart: 3,
      codeSnippet: "API_KEY=sk_live_secret_value_123456",
      description: "Hardcoded secret.",
      fingerprint: "fp-secret-1",
    },
  ]),
);

const hugeServerFindings = Array.from({ length: MAX_RESULTS + 250 }, (_, idx) => ({
  type: "VULNERABILITY",
  severity: idx < 5 ? "CRITICAL" : "LOW",
  fileLocation: `src/file-${idx}.ts`,
  lineStart: (idx % 200) + 1,
  description: `Finding #${idx}`,
  fingerprint: `fp-${idx}`,
}));

assertValid("server-truncated-large", buildSarifDocument(hugeServerFindings), {
  requireTruncated: true,
});

// 2. CLI SARIF: empty, small, and truncated runs
assertValid("cli-empty", generateSarifReport([]));

assertValid(
  "cli-small",
  generateSarifReport([
    {
      path: "./src\\logger.ts",
      violations: [
        {
          line: 10,
          text: 'console.log("secret:", process.env.API_SECRET);',
          reason: "environment variable",
          severity: "HIGH",
        },
      ],
    },
  ]),
);

const hugeCliResults = [
  {
    path: "src/huge.ts",
    violations: Array.from({ length: 600 }, (_, idx) => ({
      line: idx + 1,
      text: `console.log(token_${idx})`,
      reason: "secret-named identifier",
      severity: idx < 5 ? ("CRITICAL" as const) : ("LOW" as const),
    })),
  },
];

assertValid("cli-truncated-large", generateSarifReport(hugeCliResults, { maxResults: 500 }), {
  requireTruncated: true,
});
