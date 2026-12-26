import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { parseSecureFlowConfig } from "@/lib/scanner/gate-config";
import { MISSING_AUTH_ROUTE_RULE_IDS, runMissingAuthRouteRules } from "./missing-auth-route-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readRouteFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

describe("Unauthenticated Mutating Route Rules (#3192)", () => {
  it("flags vulnerable Express, Next.js, and FastAPI fixtures as MEDIUM with route path & method, while passing protected fixtures", () => {
    const expressVuln = readRouteFixture("missing-auth-express.vulnerable.ts");
    const expressSafe = readRouteFixture("missing-auth-express.safe.ts");
    const nextVuln = readRouteFixture("missing-auth-nextjs.vulnerable.ts");
    const nextSafe = readRouteFixture("missing-auth-nextjs.safe.ts");
    const fastapiVuln = readRouteFixture("missing-auth-fastapi.vulnerable.py");
    const fastapiSafe = readRouteFixture("missing-auth-fastapi.safe.py");

    const expressFindings = runMissingAuthRouteRules([
      { filename: "src/routes/orders.ts", patch: "", content: expressVuln },
    ]);
    expect(expressFindings).toHaveLength(1);
    expect(expressFindings[0]!.severity).toBe("MEDIUM");
    expect(expressFindings[0]!.cwe).toBe("CWE-862");
    expect(expressFindings[0]!.description).toContain("POST /api/orders");
    expect(expressFindings[0]!.matchedSignatures).toContain(
      MISSING_AUTH_ROUTE_RULE_IDS.NODE_UNAUTHENTICATED_ROUTE,
    );
    expect(
      runMissingAuthRouteRules([
        { filename: "src/routes/orders.ts", patch: "", content: expressSafe },
      ]),
    ).toEqual([]);

    const nextFindings = runMissingAuthRouteRules([
      { filename: "src/app/api/orders/route.ts", patch: "", content: nextVuln },
    ]);
    expect(nextFindings).toHaveLength(1);
    expect(nextFindings[0]!.severity).toBe("MEDIUM");
    expect(nextFindings[0]!.description).toContain("DELETE /api/orders");
    expect(
      runMissingAuthRouteRules([
        { filename: "src/app/api/orders/route.ts", patch: "", content: nextSafe },
      ]),
    ).toEqual([]);

    const fastapiFindings = runMissingAuthRouteRules([
      { filename: "app/routes/items.py", patch: "", content: fastapiVuln },
    ]);
    expect(fastapiFindings).toHaveLength(1);
    expect(fastapiFindings[0]!.severity).toBe("MEDIUM");
    expect(fastapiFindings[0]!.description).toContain("POST /items");
    expect(fastapiFindings[0]!.matchedSignatures).toContain(
      MISSING_AUTH_ROUTE_RULE_IDS.PYTHON_UNAUTHENTICATED_ROUTE,
    );
    expect(
      runMissingAuthRouteRules([
        { filename: "app/routes/items.py", patch: "", content: fastapiSafe },
      ]),
    ).toEqual([]);
  });

  it("covers Fastify and Flask mutating routes and ignores read-only GET routes and HTTP client calls", () => {
    const fastifyCode = [
      'import Fastify from "fastify";',
      "const fastify = Fastify();",
      'fastify.get("/api/health", async () => ({ ok: true }));',
      'fastify.put("/api/profile", async (req, reply) => reply.send({ updated: true }));',
      'axios.post("/external/webhook", { ok: true });',
    ].join("\n");

    const fastifyFindings = runMissingAuthRouteRules([
      { filename: "src/server.ts", patch: "", content: fastifyCode },
    ]);
    expect(fastifyFindings).toHaveLength(1);
    expect(fastifyFindings[0]!.description).toContain("PUT /api/profile");
    expect(fastifyFindings[0]!.lineStart).toBe(4);

    const flaskVuln = [
      "from flask import Flask, request",
      "app = Flask(__name__)",
      '@app.route("/admin/users", methods=["POST"])',
      "def create_user():",
      "    return {'created': True}",
    ].join("\n");

    const flaskProtected = [
      "from flask import Flask",
      "from flask_login import login_required",
      "app = Flask(__name__)",
      '@app.post("/admin/users")',
      "@login_required",
      "def create_user():",
      "    return {'created': True}",
    ].join("\n");

    const flaskFindings = runMissingAuthRouteRules([
      { filename: "app/views.py", patch: "", content: flaskVuln },
    ]);
    expect(flaskFindings).toHaveLength(1);
    expect(flaskFindings[0]!.description).toContain("POST /admin/users");

    expect(
      runMissingAuthRouteRules([{ filename: "app/views.py", patch: "", content: flaskProtected }]),
    ).toEqual([]);
  });

  it("supports custom .secureflow.json authHelpers, skips @public allowlist comments, and has zero safe-corpus hits", () => {
    const customAuthExpress = [
      'import express from "express";',
      "const router = express.Router();",
      'router.patch("/api/billing", ensureOrgBillingMember, (req, res) => res.json({ ok: true }));',
    ].join("\n");

    // Without custom helper configured -> flagged
    expect(
      runMissingAuthRouteRules([
        { filename: "src/billing.ts", patch: "", content: customAuthExpress },
      ]),
    ).toHaveLength(1);

    // Parse `.secureflow.json` custom `authHelpers` config and verify it suppresses the finding
    const parsedCfg = parseSecureFlowConfig(
      JSON.stringify({
        rules: {
          missingAuthRoute: {
            enabled: true,
            authHelpers: ["ensureOrgBillingMember"],
          },
        },
      }),
    );
    expect(parsedCfg.missingAuthRouteHelpers).toEqual(["ensureOrgBillingMember"]);
    expect(
      runMissingAuthRouteRules(
        [{ filename: "src/billing.ts", patch: "", content: customAuthExpress }],
        { authHelpers: parsedCfg.missingAuthRouteHelpers },
      ),
    ).toEqual([]);

    // Explicit @public allowlist comment skips unprotected route
    const publicAllowlisted = [
      'import express from "express";',
      "const router = express.Router();",
      "// @public: public waitlist signup endpoint",
      'router.post("/api/waitlist", (req, res) => res.status(201).json({ ok: true }));',
    ].join("\n");

    const publicNext = [
      "// public-route: Stripe webhook signature verified inline",
      "export async function POST(req: Request) { return Response.json({ ok: true }); }",
    ].join("\n");

    expect(
      runMissingAuthRouteRules([
        { filename: "src/waitlist.ts", patch: "", content: publicAllowlisted },
        { filename: "src/app/api/stripe/route.ts", patch: "", content: publicNext },
      ]),
    ).toEqual([]);

    expect(runMissingAuthRouteRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
