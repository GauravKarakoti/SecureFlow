import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { handleExplainCommand } from "../../../packages/cli/src/explain";
import { runPatternSecurityRules } from "./pattern-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";
import { SSTI_RULE_IDS, runSstiRules } from "./ssti-rules";

function readSstiFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedDiff(filename: string, content: string) {
  const lines = content.trimEnd().split("\n");
  return {
    filename,
    patch: [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((l) => `+${l}`)].join("\n"),
    content,
  };
}

describe("Server-Side Template Injection (SSTI) Rules (#3190)", () => {
  it("flags vulnerable Jinja2, EJS, Pug, and Handlebars fixtures with CWE-1336 and remediation while clearing safe fixtures", () => {
    const cases = [
      {
        vulnFixture: "ssti-jinja2.vulnerable.py",
        safeFixture: "ssti-jinja2.safe.py",
        filename: "app/routes.py",
        ruleId: SSTI_RULE_IDS.PYTHON_SSTI,
      },
      {
        vulnFixture: "ssti-ejs.vulnerable.ts",
        safeFixture: "ssti-ejs.safe.ts",
        filename: "src/views/ejs.ts",
        ruleId: SSTI_RULE_IDS.NODE_SSTI,
      },
      {
        vulnFixture: "ssti-pug.vulnerable.ts",
        safeFixture: "ssti-pug.safe.ts",
        filename: "src/views/pug.ts",
        ruleId: SSTI_RULE_IDS.NODE_SSTI,
      },
      {
        vulnFixture: "ssti-handlebars.vulnerable.ts",
        safeFixture: "ssti-handlebars.safe.ts",
        filename: "src/views/handlebars.ts",
        ruleId: SSTI_RULE_IDS.NODE_SSTI,
      },
    ];

    for (const c of cases) {
      const vulnFindings = runSstiRules([toAddedDiff(c.filename, readSstiFixture(c.vulnFixture))]);
      expect(vulnFindings, c.vulnFixture).toHaveLength(1);
      const finding = vulnFindings[0]!;
      expect(finding.cwe).toBe("CWE-1336");
      expect(finding.severity).toBe("HIGH");
      expect(finding.matchedSignatures).toContain(c.ruleId);
      expect(finding.remediation?.toLowerCase()).toContain("sandbox");

      expect(
        runSstiRules([toAddedDiff(c.filename, readSstiFixture(c.safeFixture))]),
        c.safeFixture,
      ).toEqual([]);
    }
  });

  it("covers Mako Template and Node eval-style template helpers with request input", () => {
    const makoCode = [
      "from mako.template import Template",
      "def render_mako(request):",
      '    body = request.form.get("tpl", "")',
      "    return Template(body).render()",
    ].join("\n");

    const makoFindings = runSstiRules([toAddedDiff("app/mako_view.py", makoCode)]);
    expect(makoFindings).toHaveLength(1);
    expect(makoFindings[0]!.cwe).toBe("CWE-1336");
    expect(makoFindings[0]!.description).toContain("Mako");

    const evalTemplateHelpers = [
      'import _ from "lodash";',
      "export function evalHelpers(req: any) {",
      "  const tplSource = req.body.tpl;",
      "  const fn = _.template(tplSource);",
      '  const dynamicFn = new Function("user", req.query.expr);',
      "  return fn({ user: 1 }) + dynamicFn('a');",
      "}",
    ].join("\n");

    const nodeFindings = runSstiRules([toAddedDiff("src/eval-tpl.ts", evalTemplateHelpers)]);
    expect(nodeFindings).toHaveLength(2);
    expect(nodeFindings.every((f) => f.cwe === "CWE-1336")).toBe(true);
  });

  it("wires into pattern-rules pipeline, exposes CLI explain metadata, respects disabledRules, and has zero safe-corpus hits", () => {
    const ejsFile = toAddedDiff("src/views/ejs.ts", readSstiFixture("ssti-ejs.vulnerable.ts"));

    const pipelineFindings = runPatternSecurityRules([ejsFile]);
    expect(
      pipelineFindings.some((f) => f.matchedSignatures?.includes(SSTI_RULE_IDS.NODE_SSTI)),
    ).toBe(true);

    expect(
      runPatternSecurityRules([ejsFile], {
        disabledRules: [SSTI_RULE_IDS.NODE_SSTI],
      }),
    ).toEqual([]);

    expect(runPatternSecurityRules([ejsFile], { enabled: false })).toEqual([]);
    expect(runSstiRules(buildSafeCorpusFileChanges())).toEqual([]);

    const explainDirect = handleExplainCommand(["SSTI-TEMPLATE-INJECTION"]);
    expect(explainDirect.exitCode).toBe(0);
    expect(explainDirect.output).toContain("CWE");
    expect(explainDirect.output).toContain("SandboxedEnvironment");

    const explainAlias = handleExplainCommand([SSTI_RULE_IDS.PYTHON_SSTI]);
    expect(explainAlias.exitCode).toBe(0);
    expect(explainAlias.output).toContain("SSTI-TEMPLATE-INJECTION");
  });
});
