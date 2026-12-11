import { describe, expect, it } from "vitest";
import { analyzeDiffTaintFlows } from "./taint-precheck";

describe("taint-precheck (#2623)", () => {
  it("detects source-to-sink command, SQL, and DOM XSS flows with CWE mappings", () => {
    const findings = analyzeDiffTaintFlows([
      {
        filename: "src/api/run.ts",
        patch: [
          "@@ -1,1 +1,5 @@",
          "+const cmd = req.query.cmd;",
          "+exec(`sh -c ${cmd}`);",
          "+db.query(`SELECT * FROM users WHERE name = '${req.body.name}'`);",
          "+el.innerHTML = req.query.html;",
        ].join("\n"),
      },
    ]);

    expect(findings.map((f) => f.cwe)).toEqual(["CWE-78", "CWE-89", "CWE-79"]);
    expect(findings.every((f) => f.confidence === "HIGH")).toBe(true);
  });

  it("suppresses findings guarded by DOMPurify or execFile sanitizers", () => {
    const findings = analyzeDiffTaintFlows([
      {
        filename: "src/api/safe.ts",
        patch: [
          "@@ -1,1 +1,3 @@",
          "+execFile('ls', [req.query.dir]);",
          "+el.innerHTML = DOMPurify.sanitize(req.query.html);",
        ].join("\n"),
      },
    ]);

    expect(findings).toEqual([]);
  });
});
