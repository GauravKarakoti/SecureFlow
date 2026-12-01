import { it, expect } from "vitest";
import { parseSarifLog } from "./sarif-importer";

it("merges severity and metadata independently of duplicate run order", () => {
  const run = (tool: string, score: number, cwe: string) => ({
    tool: { driver: { name: tool, rules: [{ id: "rule", properties: { tags: [cwe] } }] } },
    results: [
      {
        ruleId: "rule",
        level: "error" as const,
        message: { text: tool },
        properties: { "security-severity": score },
        partialFingerprints: { primaryLocationLineHash: "same" },
        locations: [
          { physicalLocation: { artifactLocation: { uri: "a.ts" }, region: { startLine: 3 } } },
        ],
      },
    ],
  });
  const runs = [run("low", 2, "cwe-20"), run("high", 9.5, "cwe-89"), run("equal", 9.5, "cwe-22")];
  const forward = parseSarifLog({ version: "2.1.0", runs });
  const reverse = parseSarifLog({ version: "2.1.0", runs: [...runs].reverse() });
  expect(forward.findings).toEqual(reverse.findings);
  expect(forward.findings).toHaveLength(1);
  expect(forward.findings[0]).toMatchObject({
    severity: "CRITICAL",
    cweTags: ["CWE-20", "CWE-22", "CWE-89"],
    sourceTools: ["equal", "high", "low"],
  });
  expect(forward.deduplicatedCount).toBe(2);
});
