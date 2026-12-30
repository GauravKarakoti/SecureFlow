import { describe, expect, it } from "vitest";
import {
  detectSanitizerBypassVectors,
  propagateInterProceduralTaint,
  scoreInterProceduralTaintPath,
} from "./taint-sanitizer-guard";
import { analyzeAndRankDiffTaintFlows, analyzeDiffTaintFlows } from "./taint-precheck";
import { scoreTaintFinding } from "./taint-flow-scorer";

describe("inter-procedural taint-sink path scorer & sanitizer-bypass detector", () => {
  it("detects shell wrapper bypasses, weak HTML escapes, and blacklist sanitizers", () => {
    const shellWrapper = detectSanitizerBypassVectors('execFile("sh", ["-c", `cat ${cmd}`]);');
    expect(shellWrapper.bypassDetected).toBe(true);
    expect(shellWrapper.codes).toContain("SHELL_WRAPPER_BYPASS");

    const weakHtml = detectSanitizerBypassVectors("el.innerHTML = raw.replace('<', '&lt;');");
    expect(weakHtml.bypassDetected).toBe(true);
    expect(weakHtml.codes).toContain("INCOMPLETE_HTML_ESCAPE");

    const safeSanitizer = detectSanitizerBypassVectors("el.innerHTML = DOMPurify.sanitize(html);");
    expect(safeSanitizer.bypassDetected).toBe(false);
    expect(safeSanitizer.scorePenalty).toBe(0);
  });

  it("propagates taint across multi-hop helper wrappers and object destructuring", () => {
    const map = propagateInterProceduralTaint([
      "const { targetCmd, safeFlag } = req.body;",
      "const normalized = normalizeCommand(targetCmd);",
      "const finalArg = buildShellPayload(normalized);",
    ]);

    expect(map.taintedVars.has("targetCmd")).toBe(true);
    expect(map.taintedVars.has("normalized")).toBe(true);
    expect(map.taintedVars.has("finalArg")).toBe(true);
    expect(map.hopDepthByVar.get("finalArg")).toBeGreaterThanOrEqual(2);
  });

  it("flags sanitizer bypasses in analyzeDiffTaintFlows instead of suppressing them", () => {
    const findings = analyzeDiffTaintFlows([
      {
        filename: "src/app/api/tools/route.ts",
        patch: [
          "@@ -1,1 +1,6 @@",
          "+const { script } = req.body;",
          "+const wrapped = prepareScript(script);",
          "+execFile('sh', ['-c', `node ${wrapped}`]);",
          "+el.innerHTML = script.replace('<', '&lt;');",
        ].join("\n"),
      },
    ]);

    expect(findings.length).toBeGreaterThanOrEqual(2);
    expect(findings.some((f) => f.cwe === "CWE-78")).toBe(true);
    expect(findings.some((f) => f.cwe === "CWE-79")).toBe(true);
  });

  it("boosts taint scores when sanitizer bypass vectors are present", () => {
    const ranked = analyzeAndRankDiffTaintFlows([
      {
        filename: "src/app/api/exec/route.ts",
        patch: [
          "@@ -1,1 +1,3 @@",
          "+const { payload } = req.body;",
          "+execFile('sh', ['-c', payload]);",
        ].join("\n"),
      },
    ]);

    expect(ranked.length).toBeGreaterThanOrEqual(1);
    expect(ranked[0]!.taintScore.bypassDetected).toBe(true);
    expect(ranked[0]!.taintScore.score).toBeGreaterThanOrEqual(85);

    const directScore = scoreTaintFinding({
      type: "Vulnerability",
      severity: "HIGH",
      confidence: "MEDIUM",
      description: "Weak sanitizer",
      fileLocation: "src/ui/card.ts",
      codeSnippet: "el.innerHTML = x.replace('<', '&lt;');",
    });
    expect(directScore.bypassDetected).toBe(true);
    expect(directScore.bypassReasons?.length).toBeGreaterThan(0);

    const pathScore = scoreInterProceduralTaintPath({
      codeSnippet: "raw.replace(/select/gi, '')",
    });
    expect(pathScore.bypassDetected).toBe(true);
    expect(pathScore.scoreBoost).toBeGreaterThan(0);
  });
});
