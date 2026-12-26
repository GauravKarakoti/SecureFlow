import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { parseSecureFlowConfig } from "@/lib/scanner/gate-config";
import { MASS_ASSIGNMENT_RULE_IDS, runMassAssignmentRules } from "./mass-assignment-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readMaFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

describe("Mass Assignment Rules (#3191)", () => {
  it("flags vulnerable Prisma, Mongoose, and Django fixtures reporting sink, source, CWE-915, and remediation while passing safe fixtures", () => {
    const cases = [
      {
        vulnFixture: "mass-assignment-prisma.vulnerable.ts",
        safeFixture: "mass-assignment-prisma.safe.ts",
        filename: "src/routes/user.ts",
        ruleId: MASS_ASSIGNMENT_RULE_IDS.NODE_MASS_ASSIGNMENT,
        expectedSink: "prisma.user.update",
        expectedSource: "...req.body",
      },
      {
        vulnFixture: "mass-assignment-mongoose.vulnerable.ts",
        safeFixture: "mass-assignment-mongoose.safe.ts",
        filename: "src/routes/profile.ts",
        ruleId: MASS_ASSIGNMENT_RULE_IDS.NODE_MASS_ASSIGNMENT,
        expectedSink: "User.findOneAndUpdate",
        expectedSource: "req.body",
      },
      {
        vulnFixture: "mass-assignment-django.vulnerable.py",
        safeFixture: "mass-assignment-django.safe.py",
        filename: "app/views.py",
        ruleId: MASS_ASSIGNMENT_RULE_IDS.PYTHON_MASS_ASSIGNMENT,
        expectedSink: "Account.objects.create",
        expectedSource: "**request.data",
      },
    ];

    for (const c of cases) {
      const vulnFindings = runMassAssignmentRules([
        { filename: c.filename, patch: "", content: readMaFixture(c.vulnFixture) },
      ]);
      expect(vulnFindings, c.vulnFixture).toHaveLength(1);
      const finding = vulnFindings[0]!;
      expect(finding.cwe).toBe("CWE-915");
      expect(finding.severity).toBe("HIGH");
      expect(finding.matchedSignatures).toContain(c.ruleId);
      expect(finding.description).toContain(c.expectedSink);
      expect(finding.description).toContain(c.expectedSource);
      expect(finding.remediation?.trim().length).toBeGreaterThan(20);

      expect(
        runMassAssignmentRules([
          { filename: c.filename, patch: "", content: readMaFixture(c.safeFixture) },
        ]),
        c.safeFixture,
      ).toEqual([]);
    }
  });

  it("covers spread, direct request.json(), Sequelize create/update, and FastAPI Model(**request.json)", () => {
    const jsCases = [
      "async function saveOrder(req: any) {",
      "  const payload = await req.json();",
      "  await Order.create(payload);",
      "  await User.update({ ...req.body }, { where: { id: req.params.id } });",
      "}",
    ].join("\n");

    const jsFindings = runMassAssignmentRules([
      { filename: "src/api/orders.ts", patch: "", content: jsCases },
    ]);
    expect(jsFindings).toHaveLength(2);
    expect(jsFindings[0]!.description).toContain("Order.create");
    expect(jsFindings[1]!.description).toContain("User.update");

    const pyCases = [
      "async def create_user(request):",
      "    body = await request.json()",
      "    user = User(**body)",
      "    return user",
    ].join("\n");

    const pyFindings = runMassAssignmentRules([
      { filename: "app/routes.py", patch: "", content: pyCases },
    ]);
    expect(pyFindings).toHaveLength(1);
    expect(pyFindings[0]!.description).toContain("User");
    expect(pyFindings[0]!.description).toContain("**body");
  });

  it("suppresses findings for pick(), Zod parse, and explicit DTOs, respects disabledRules, and has zero safe-corpus hits", () => {
    const safeExamples = [
      "import { z } from 'zod';",
      "import { pick } from 'lodash';",
      "const Schema = z.object({ name: z.string() });",
      "async function handler(req: any) {",
      "  await prisma.user.create({ data: Schema.parse(req.body) });",
      "  await User.create(pick(req.body, ['name', 'email']));",
      "  await Order.create({ total: Number(req.body.total), name: req.body.name });",
      "}",
    ].join("\n");

    expect(
      runMassAssignmentRules([{ filename: "src/safe.ts", patch: "", content: safeExamples }]),
    ).toEqual([]);

    const vulnPrisma = readMaFixture("mass-assignment-prisma.vulnerable.ts");
    const lines = vulnPrisma.trimEnd().split("\n");
    const patch = [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((l) => `+${l}`)].join("\n");

    expect(runMassAssignmentRules([{ filename: "src/user.ts", patch }])).toHaveLength(1);
    expect(
      runMassAssignmentRules([{ filename: "src/user.ts", patch }], {
        disabledRules: [MASS_ASSIGNMENT_RULE_IDS.NODE_MASS_ASSIGNMENT],
      }),
    ).toEqual([]);
    expect(
      runMassAssignmentRules([{ filename: "src/user.ts", patch }], { enabled: false }),
    ).toEqual([]);

    const cfg = parseSecureFlowConfig(JSON.stringify({ rules: { massAssignment: false } }));
    expect(cfg.massAssignmentRulesEnabled).toBe(false);

    expect(runMassAssignmentRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
