import { describe, expect, it, vi } from "vitest";
import {
  DEFAULT_GATE_CONFIG,
  DEFAULT_RISK_GATE_BLOCK_SCORE,
  DEFAULT_RISK_GATE_REVIEW_SCORE,
  formatGateSummaryLine,
  isDefaultGate,
  parseSecureFlowConfig,
} from "@/lib/scanner/gate-config";
import type { ScanFinding } from "./scanner";

vi.mock("@/lib/prisma", () => ({
  default: { scanResult: { aggregate: vi.fn() } },
}));

const { ArmorIQPolicyEngine } = await import("./iq");

describe("Risk-score gate mode (#3265)", () => {
  const engine = new ArmorIQPolicyEngine();

  it("defaults to severity mode when mode is omitted", () => {
    const gate = parseSecureFlowConfig(JSON.stringify({ gate: { blockOn: "CRITICAL" } }));
    expect(gate.mode).toBeUndefined();
    expect(isDefaultGate(gate)).toBe(true);

    // Unauthenticated HIGH route has riskScore=90, but default mode is severity (HIGH -> REVIEW REQUIRED)
    const highRoute: ScanFinding = {
      type: "SQL Injection",
      severity: "HIGH",
      description: "SQL injection in route handler",
      fileLocation: "src/app/api/users/route.ts",
      codeSnippet: "export async function POST(req: Request) { return db.query(req); }",
    };
    expect(engine.evaluateFindings([highRoute], DEFAULT_GATE_CONFIG)).toBe("REVIEW REQUIRED");
  });

  it("blocks on exposed HIGH routes and passes test findings when mode is risk_score", () => {
    const riskGate = parseSecureFlowConfig(
      JSON.stringify({
        gate: {
          mode: "risk_score",
          blockScore: 80,
          reviewScore: 50,
        },
      }),
    );

    expect(riskGate.mode).toBe("risk_score");
    expect(riskGate.blockScore).toBe(80);
    expect(riskGate.reviewScore).toBe(50);
    expect(isDefaultGate(riskGate)).toBe(false);
    expect(formatGateSummaryLine(riskGate)).toContain("risk score mode");

    const publicHighRoute: ScanFinding = {
      type: "SQL Injection",
      severity: "HIGH",
      description: "SQL injection",
      fileLocation: "src/app/api/users/route.ts",
      codeSnippet: "export async function POST(req: Request) { return db.query(req); }",
    }; // score = 90 >= 80 -> BLOCKED

    const publicMedRoute: ScanFinding = {
      type: "XSS",
      severity: "MEDIUM",
      description: "XSS in route",
      fileLocation: "src/routes/search.ts",
      codeSnippet: "router.get('/search', (req, res) => res.send(req.query.q));",
    }; // score = 70 >= 50 -> REVIEW REQUIRED

    const criticalInTest: ScanFinding = {
      type: "Hardcoded Secret",
      severity: "CRITICAL",
      description: "Fixture secret",
      fileLocation: "tests/fixtures/auth.test.ts",
      codeSnippet: "const secret = 'test-key';",
    }; // score = 80 - 25 = 55 (< 80, >= 50) -> REVIEW REQUIRED instead of BLOCKED

    const highInTest: ScanFinding = {
      type: "SQL Injection",
      severity: "HIGH",
      description: "SQLi in test fixture",
      fileLocation: "tests/fixtures/query.test.ts",
      codeSnippet: "db.query(testInput);",
    }; // score = 60 - 25 = 35 (< 50) -> PASS

    expect(engine.evaluateFindings([publicHighRoute], riskGate)).toBe("BLOCKED");
    expect(engine.evaluateFindings([publicMedRoute], riskGate)).toBe("REVIEW REQUIRED");
    expect(engine.evaluateFindings([criticalInTest], riskGate)).toBe("REVIEW REQUIRED");
    expect(engine.evaluateFindings([highInTest], riskGate)).toBe("PASS");
  });

  it("supports path rules, type overrides, and NONE thresholds in risk_score mode", () => {
    const gate = parseSecureFlowConfig(
      JSON.stringify({
        gate: {
          mode: "risk-score",
          blockScore: DEFAULT_RISK_GATE_BLOCK_SCORE,
          reviewScore: DEFAULT_RISK_GATE_REVIEW_SCORE,
          overrides: [{ type: "Secret", blockScore: 55 }],
          paths: [{ glob: "tests/**", blockScore: "NONE", reviewScore: "NONE" }],
        },
      }),
    );

    const secretInProd: ScanFinding = {
      type: "Secret",
      severity: "HIGH",
      description: "Token",
      fileLocation: "src/lib/client.ts",
      codeSnippet: "const tok = 'abc';",
    }; // score 60 >= override blockScore 55
    expect(engine.evaluateFindings([secretInProd], gate)).toBe("BLOCKED");

    const criticalInTests: ScanFinding = {
      type: "Secret",
      severity: "CRITICAL",
      description: "Fixture token",
      fileLocation: "tests/setup.ts",
      codeSnippet: "const tok = 'test';",
    }; // path override sets NONE -> PASS
    expect(engine.evaluateFindings([criticalInTests], gate)).toBe("PASS");
  });

  it("falls back safely on invalid mode or score and skips UNVERIFIED / shadow findings", () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    const invalid = parseSecureFlowConfig(
      JSON.stringify({
        gate: {
          mode: "bogus",
          blockScore: 999,
          reviewScore: -5,
        },
      }),
    );
    expect(invalid.mode).toBeUndefined();
    expect(invalid.blockScore).toBeUndefined();
    expect(invalid.reviewScore).toBeUndefined();
    warnSpy.mockRestore();

    const riskGate = parseSecureFlowConfig(JSON.stringify({ gate: { mode: "risk_score" } }));
    const shadowHigh: ScanFinding = {
      type: "SQLi",
      severity: "CRITICAL",
      description: "Shadow",
      fileLocation: "src/app/api/shadow/route.ts",
      codeSnippet: "export async function POST() {}",
      isShadow: true,
      riskScore: 100,
    };
    const unverifiedHigh: ScanFinding = {
      type: "SQLi",
      severity: "CRITICAL",
      description: "Unverified",
      fileLocation: "src/app/api/unverified/route.ts",
      codeSnippet: "export async function POST() {}",
      verificationStatus: "UNVERIFIED",
      riskScore: 100,
    };
    expect(engine.evaluateFindings([shadowHigh, unverifiedHigh], riskGate)).toBe("PASS");
  });
});
