import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { parseSecureFlowConfig } from "@/lib/scanner/gate-config";
import { runPatternSecurityRules } from "./pattern-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";
import { XXE_RULE_IDS, runXxeRules, scanSourceForXxe } from "./xxe-rules";

function readXxeFixture(name: string): string {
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

describe("XML External Entity (XXE) Prevention Rules (#3189)", () => {
  it("flags vulnerable Node, Python, and PHP fixtures with CWE-611 and safe-config remediation, while passing safe fixtures", () => {
    const cases = [
      {
        vulnFixture: "xxe-node.vulnerable.ts",
        safeFixture: "xxe-node.safe.ts",
        filename: "src/xml/node.ts",
        ruleId: XXE_RULE_IDS.NODE_XXE,
        expectedCount: 1,
        expectedRemediationSubstr: "processEntities: false",
      },
      {
        vulnFixture: "xxe-python.vulnerable.py",
        safeFixture: "xxe-python.safe.py",
        filename: "app/xml/py_parser.py",
        ruleId: XXE_RULE_IDS.PYTHON_XXE,
        expectedCount: 1,
        expectedRemediationSubstr: "defusedxml",
      },
      {
        vulnFixture: "xxe-php.vulnerable.php",
        safeFixture: "xxe-php.safe.php",
        filename: "src/xml/parse.php",
        ruleId: XXE_RULE_IDS.PHP_XXE,
        expectedCount: 2,
        expectedRemediationSubstr: "LIBXML_NONET",
      },
    ];

    for (const c of cases) {
      const structured = scanSourceForXxe(readXxeFixture(c.vulnFixture), c.filename);
      expect(structured, c.vulnFixture).toHaveLength(c.expectedCount);
      for (const item of structured) {
        expect(item.ruleId).toBe(c.ruleId);
        expect(item.cwe).toBe("CWE-611");
        expect(item.severity).toBe("HIGH");
        expect(item.line).toBeGreaterThan(0);
        expect(item.snippet.length).toBeGreaterThan(0);
        expect(item.remediation).toContain(c.expectedRemediationSubstr);
      }

      const safeFindings = runXxeRules([toAddedDiff(c.filename, readXxeFixture(c.safeFixture))]);
      expect(safeFindings, c.safeFixture).toEqual([]);
    }
  });

  it("covers fast-xml-parser, xml2js entity processing, lxml load_dtd, and stdlib xml.sax/minidom", () => {
    const jsParsers = [
      'import { XMLParser } from "fast-xml-parser";',
      'import xml2js from "xml2js";',
      "export function parse(req: any) {",
      "  const fxp = new XMLParser({ processEntities: true });",
      "  const parser = new xml2js.Parser({ resolveEntities: true });",
      "  return [fxp.parse(req.body), parser];",
      "}",
    ].join("\n");

    const jsFindings = runXxeRules([toAddedDiff("src/parsers.ts", jsParsers)]);
    expect(jsFindings).toHaveLength(2);
    expect(jsFindings.map((f) => f.lineStart)).toEqual([4, 5]);

    const pyParsers = [
      "import xml.sax",
      "from lxml import etree",
      "def parse_both(request):",
      "    p = etree.XMLParser(load_dtd=True)",
      "    xml.sax.parseString(request.data, object())",
      "    return p",
    ].join("\n");

    const pyFindings = runXxeRules([toAddedDiff("app/xml_utils.py", pyParsers)]);
    expect(pyFindings).toHaveLength(2);
    expect(pyFindings.map((f) => f.lineStart)).toEqual([4, 5]);
  });

  it("wires into pattern-rules.ts, respects disabledRules in .secureflow.json, and has zero safe-corpus hits", () => {
    const nodeFile = toAddedDiff("src/xml/node.ts", readXxeFixture("xxe-node.vulnerable.ts"));
    const phpFile = toAddedDiff("src/xml/parse.php", readXxeFixture("xxe-php.vulnerable.php"));

    const pipelineFindings = runPatternSecurityRules([nodeFile, phpFile]);
    expect(pipelineFindings.some((f) => f.matchedSignatures?.includes(XXE_RULE_IDS.NODE_XXE))).toBe(
      true,
    );
    expect(pipelineFindings.some((f) => f.matchedSignatures?.includes(XXE_RULE_IDS.PHP_XXE))).toBe(
      true,
    );

    const parsedCfg = parseSecureFlowConfig(
      JSON.stringify({ rules: { disabledRules: [XXE_RULE_IDS.NODE_XXE, XXE_RULE_IDS.PHP_XXE] } }),
    );
    expect(
      runPatternSecurityRules([nodeFile, phpFile], { disabledRules: parsedCfg.disabledRules }),
    ).toEqual([]);

    expect(runPatternSecurityRules([nodeFile], { enabled: false })).toEqual([]);
    expect(runXxeRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
