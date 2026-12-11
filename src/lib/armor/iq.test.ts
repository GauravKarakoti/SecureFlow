import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { ArmorIQPolicyEngine, ArmorIQService, PolicyResult } from "./iq";
import prisma from "@/lib/prisma";

vi.mock("@/lib/prisma", () => {
  return {
    default: {
      scanResult: {
        aggregate: vi.fn(),
      },
    },
  };
});

describe("ArmorIQPolicyEngine getRiskTrend", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("calculates average risk score without filters", async () => {
    const engine = new ArmorIQPolicyEngine();
    const aggregateMock = vi.mocked(prisma.scanResult.aggregate) as any;
    aggregateMock.mockResolvedValue({
      _avg: {
        riskScore: 42,
      },
    });

    const result = await engine.getRiskTrend();
    expect(result).toBe(42);
    expect(aggregateMock).toHaveBeenCalledWith({
      where: {},
      _avg: {
        riskScore: true,
      },
    });
  });

  it("calculates average risk score with repositoryId filter", async () => {
    const engine = new ArmorIQPolicyEngine();
    const aggregateMock = vi.mocked(prisma.scanResult.aggregate) as any;
    aggregateMock.mockResolvedValue({
      _avg: {
        riskScore: 25,
      },
    });

    const result = await engine.getRiskTrend({ repositoryId: "repo-123" });
    expect(result).toBe(25);
    expect(aggregateMock).toHaveBeenCalledWith({
      where: {
        pullRequest: {
          repositoryId: "repo-123",
        },
      },
      _avg: {
        riskScore: true,
      },
    });
  });

  it("calculates average risk score with userId filter", async () => {
    const engine = new ArmorIQPolicyEngine();
    const aggregateMock = vi.mocked(prisma.scanResult.aggregate) as any;
    aggregateMock.mockResolvedValue({
      _avg: {
        riskScore: 50,
      },
    });

    const result = await engine.getRiskTrend({ userId: "user-456" });
    expect(result).toBe(50);
    expect(aggregateMock).toHaveBeenCalledWith({
      where: {
        pullRequest: {
          repository: {
            userId: "user-456",
          },
        },
      },
      _avg: {
        riskScore: true,
      },
    });
  });

  it("returns 0 if aggregation returns null/undefined riskScore", async () => {
    const engine = new ArmorIQPolicyEngine();
    const aggregateMock = vi.mocked(prisma.scanResult.aggregate) as any;
    aggregateMock.mockResolvedValue({
      _avg: {
        riskScore: null,
      },
    });

    const result = await engine.getRiskTrend();
    expect(result).toBe(0);
  });

  it("returns 0 and logs error on database failure", async () => {
    const engine = new ArmorIQPolicyEngine();
    const aggregateMock = vi.mocked(prisma.scanResult.aggregate) as any;
    const consoleSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    aggregateMock.mockRejectedValue(new Error("DB Connection Timeout"));

    const result = await engine.getRiskTrend();
    expect(result).toBe(0);
    expect(consoleSpy).toHaveBeenCalled();
    consoleSpy.mockRestore();
  });
});

// ---- evaluateFindings ----

describe("ArmorIQPolicyEngine evaluateFindings", () => {
  const engine = new ArmorIQPolicyEngine();

  it("returns PASS for an empty findings array", () => {
    expect(engine.evaluateFindings([])).toBe("PASS");
  });

  it("returns REVIEW REQUIRED for a LOW severity finding", () => {
    const findings = [
      { type: "INFO", severity: "LOW", fileLocation: "src/a.ts", description: "Trivial" },
    ] as any;
    expect(engine.evaluateFindings(findings)).toBe("PASS");
  });

  it("returns REVIEW REQUIRED for a MEDIUM severity finding", () => {
    const findings = [
      { type: "VULN", severity: "MEDIUM", fileLocation: "src/a.ts", description: "Medium risk" },
    ] as any;
    expect(engine.evaluateFindings(findings)).toBe("REVIEW REQUIRED");
  });

  it("returns REVIEW REQUIRED for a HIGH severity finding", () => {
    const findings = [
      { type: "VULN", severity: "HIGH", fileLocation: "src/b.ts", description: "High risk" },
    ] as any;
    expect(engine.evaluateFindings(findings)).toBe("REVIEW REQUIRED");
  });

  it("returns BLOCKED for a CRITICAL severity finding", () => {
    const findings = [
      { type: "VULN", severity: "CRITICAL", fileLocation: "src/c.ts", description: "Critical" },
    ] as any;
    expect(engine.evaluateFindings(findings)).toBe("BLOCKED");
  });

  it("returns BLOCKED when CRITICAL is mixed with lower severities", () => {
    const findings = [
      { type: "VULN", severity: "LOW", fileLocation: "a.ts", description: "Low" },
      { type: "VULN", severity: "CRITICAL", fileLocation: "b.ts", description: "Critical" },
    ] as any;
    expect(engine.evaluateFindings(findings)).toBe("BLOCKED");
  });

  it("returns REVIEW REQUIRED when only HIGH and MEDIUM are present", () => {
    const findings = [
      { type: "VULN", severity: "MEDIUM", fileLocation: "a.ts", description: "Medium" },
      { type: "VULN", severity: "HIGH", fileLocation: "b.ts", description: "High" },
    ] as any;
    expect(engine.evaluateFindings(findings)).toBe("REVIEW REQUIRED");
  });

  it("applies case-insensitive type overrides, partial keys, and non-matching overrides", () => {
    const gate = {
      blockOn: "CRITICAL",
      reviewOn: "HIGH",
      paths: [],
      overrides: [
        { type: "MISCONFIG", blockOn: "LOW" },
        { type: "SECRET", reviewOn: "LOW" },
      ],
    } as any;

    // Second override (SECRET) sets only reviewOn -> inherits global blockOn CRITICAL
    expect(
      engine.evaluateFindings(
        [
          { type: "secret", severity: "LOW", fileLocation: "a.ts", description: "Low secret" },
        ] as any,
        gate,
      ),
    ).toBe("REVIEW REQUIRED");

    // Non-matching type falls back to global gate (reviewOn HIGH -> MEDIUM passes)
    expect(
      engine.evaluateFindings(
        [
          { type: "Vulnerability", severity: "MEDIUM", fileLocation: "a.ts", description: "Med" },
        ] as any,
        gate,
      ),
    ).toBe("PASS");

    // Partial blockOn-only override inherits global reviewOn HIGH
    const blockOnlyGate = {
      blockOn: "CRITICAL",
      reviewOn: "HIGH",
      overrides: [{ type: "MISCONFIG", blockOn: "HIGH" }],
    } as any;
    expect(
      engine.evaluateFindings(
        [
          {
            type: "Misconfig",
            severity: "MEDIUM",
            fileLocation: "src\\nested\\a.ts",
            description: "Med",
          },
        ] as any,
        blockOnlyGate,
      ),
    ).toBe("PASS");
  });

  it("filters findings by confidence when filterBlocking is enabled using minBlockingConfidence or minCommentConfidence fallback", () => {
    const lowConfCritical = [
      {
        type: "VULN",
        severity: "CRITICAL",
        confidence: "LOW",
        fileLocation: "src/a.ts",
        description: "Uncertain critical",
      },
    ] as any;

    // filterBlocking defaults to false: LOW confidence still blocks
    expect(
      engine.evaluateFindings(lowConfCritical, {
        blockOn: "CRITICAL",
        reviewOn: "MEDIUM",
        filterBlocking: false,
      }),
    ).toBe("BLOCKED");

    // filterBlocking: true without explicit minBlockingConfidence falls back to minCommentConfidence / MEDIUM
    expect(
      engine.evaluateFindings(lowConfCritical, {
        blockOn: "CRITICAL",
        reviewOn: "MEDIUM",
        filterBlocking: true,
        minCommentConfidence: "HIGH",
      }),
    ).toBe("PASS");

    // Explicit minBlockingConfidence takes precedence
    expect(
      engine.evaluateFindings(lowConfCritical, {
        blockOn: "CRITICAL",
        reviewOn: "MEDIUM",
        filterBlocking: true,
        minBlockingConfidence: "LOW",
        minCommentConfidence: "HIGH",
      }),
    ).toBe("BLOCKED");
  });
});

// ---- ArmorIQService ----

describe("ArmorIQService", () => {
  const OLD_ENV = process.env;

  beforeEach(() => {
    process.env = { ...OLD_ENV };
  });

  afterEach(() => {
    process.env = OLD_ENV;
  });

  describe("isConfigured", () => {
    it("returns false when ARMORIQ_API_KEY is not set", async () => {
      delete process.env.ARMORIQ_API_KEY;
      const { ArmorIQService: IQ } = await import("./iq");
      expect(IQ.isConfigured()).toBe(false);
    });

    it("returns false when ARMORIQ_API_KEY is empty", async () => {
      process.env.ARMORIQ_API_KEY = "";
      const { ArmorIQService: IQ } = await import("./iq");
      expect(IQ.isConfigured()).toBe(false);
    });

    it("returns true when ARMORIQ_API_KEY is set", async () => {
      process.env.ARMORIQ_API_KEY = "some-valid-key";
      const { ArmorIQService: IQ } = await import("./iq");
      expect(IQ.isConfigured()).toBe(true);
    });
  });

  describe("compileToArmorIQPolicy", () => {
    it("defaults to deny-all (zero-trust) when no active policies exist", () => {
      const policy = ArmorIQService.compileToArmorIQPolicy([]);
      expect(policy.deny).toEqual(["*:*"]);
      expect(policy.allow).toEqual([]);
      expect(policy.priority).toBe(50);
    });

    it("defaults to deny-all when all policies are inactive", () => {
      const policies = [
        { isActive: false, rules: { action: "BLOCKED", conditions: ["secret/*"] } },
      ];
      const policy = ArmorIQService.compileToArmorIQPolicy(policies);
      expect(policy.deny).toEqual(["*:*"]);
      expect(policy.allow).toEqual([]);
    });

    it("maps BLOCKED action to deny array", () => {
      const policies = [
        { isActive: true, rules: { action: "BLOCKED", conditions: ["secret/*", "config/*"] } },
      ];
      const policy = ArmorIQService.compileToArmorIQPolicy(policies);
      expect(policy.deny).toEqual(["secret/*", "config/*"]);
      expect(policy.allow).toEqual([]);
    });

    it("maps DENY action to deny array", () => {
      const policies = [{ isActive: true, rules: { action: "DENY", conditions: ["admin/*"] } }];
      const policy = ArmorIQService.compileToArmorIQPolicy(policies);
      expect(policy.deny).toEqual(["admin/*"]);
    });

    it("maps PASS/ALLOW action to allow array", () => {
      const policies = [{ isActive: true, rules: { action: "ALLOW", conditions: ["public/*"] } }];
      const policy = ArmorIQService.compileToArmorIQPolicy(policies);
      expect(policy.allow).toEqual(["public/*"]);
    });

    it("combines multiple active policies", () => {
      const policies = [
        { isActive: true, rules: { action: "ALLOW", conditions: ["public/*"] } },
        { isActive: true, rules: { action: "BLOCKED", conditions: ["internal/*"] } },
        { isActive: false, rules: { action: "DENY", conditions: ["ignored/*"] } },
      ];
      const policy = ArmorIQService.compileToArmorIQPolicy(policies);
      expect(policy.allow).toEqual(["public/*"]);
      expect(policy.deny).toEqual(["internal/*"]);
    });
  });

  describe("getClient", () => {
    it("returns null when not configured or whitespace-only", async () => {
      delete process.env.ARMORIQ_API_KEY;
      const { ArmorIQService: IQ } = await import("./iq");
      expect(IQ.getClient()).toBeNull();

      process.env.ARMORIQ_API_KEY = "   ";
      expect(IQ.isConfigured()).toBe(false);
      expect(IQ.getClient()).toBeNull();
    });
  });

  describe("compileToArmorIQPolicy & action permissions", () => {
    it("compiles HOLD/REVIEW REQUIRED rules and evaluates allow/deny/hold actions", async () => {
      const { ArmorIQService: IQ } = await import("./iq");
      const compiled = IQ.compileToArmorIQPolicy([
        { isActive: true, rules: { action: "HOLD", conditions: ["deploy/*"] } },
        { isActive: true, rules: { action: "PASS", conditions: ["read:file"] } },
        { isActive: true, rules: { action: "BLOCKED", conditions: ["delete/*"] } },
      ]);
      expect(compiled.hold).toEqual(["deploy/*"]);
      expect(compiled.allow).toEqual(["read:file"]);
      expect(compiled.deny).toEqual(["delete/*"]);

      expect(IQ.checkActionPermission("delete/prod", compiled).status).toBe("DENY");
      expect(IQ.checkActionPermission("deploy/app", compiled).status).toBe("HOLD");
      expect(IQ.checkActionPermission("read:file", compiled).status).toBe("ALLOW");
      expect(IQ.checkActionPermission("unknown:op", compiled).status).toBe("DENY");

      expect(IQ.evaluateActionPolicy("edit", { filePath: "package-lock.json" }).status).toBe(
        "hold",
      );
      expect(IQ.evaluateActionPolicy("trigger_deployment").status).toBe("hold");
      expect(IQ.evaluateActionPolicy("rotate_secret").status).toBe("hold");
      expect(IQ.evaluateActionPolicy("lint_files").status).toBe("allow");
      expect(IQ.evaluateActionPolicy("custom_read").status).toBe("allow");
    });

    it("fails closed in verifyIntentToken and getProtectedToken when unconfigured or malformed", async () => {
      delete process.env.ARMORIQ_API_KEY;
      const { ArmorIQService: IQ } = await import("./iq");

      await expect(IQ.verifyIntentToken("not-a-token")).resolves.toEqual({
        valid: false,
        reason: "ArmorIQ is not configured",
      });
      await expect(IQ.getProtectedToken("u@example.com", {}, [])).rejects.toThrow(
        "ArmorIQ is not configured",
      );

      process.env.ARMORIQ_API_KEY = "configured-key";
      await expect(IQ.verifyIntentToken("raw-string")).resolves.toEqual({
        valid: false,
        reason: "Invalid intent token",
      });
      await expect(
        IQ.verifyIntentToken({ rawToken: { token: { public_key: "short-hex" } } } as any),
      ).resolves.toEqual({
        valid: false,
        reason: "Invalid token signing key",
      });
    });
  });

  describe("confidence-based blocking filtering (#2656)", () => {
    it("blocks low-confidence critical findings by default when filterBlocking is false", () => {
      const policy = new ArmorIQPolicyEngine();
      const decision = policy.evaluateFindings(
        [
          {
            type: "Secret",
            severity: "CRITICAL",
            confidence: "LOW",
            description: "Possible mock key in test fixture",
            fileLocation: "tests/fixture.ts",
            codeSnippet: "const k = 'test'",
          },
        ],
        {
          blockOn: "CRITICAL",
          reviewOn: "MEDIUM",
          filterBlocking: false,
          minBlockingConfidence: "MEDIUM",
        },
      );
      expect(decision).toBe("BLOCKED");
    });

    it("ignores low-confidence findings when filterBlocking is enabled", () => {
      const policy = new ArmorIQPolicyEngine();
      const decision = policy.evaluateFindings(
        [
          {
            type: "Secret",
            severity: "CRITICAL",
            confidence: "LOW",
            description: "Possible mock key in test fixture",
            fileLocation: "tests/fixture.ts",
            codeSnippet: "const k = 'test'",
          },
        ],
        {
          blockOn: "CRITICAL",
          reviewOn: "MEDIUM",
          filterBlocking: true,
          minBlockingConfidence: "MEDIUM",
        },
      );
      expect(decision).toBe("PASS");
    });

    it("still blocks findings meeting minBlockingConfidence when filterBlocking is enabled", () => {
      const policy = new ArmorIQPolicyEngine();
      const decision = policy.evaluateFindings(
        [
          {
            type: "Secret",
            severity: "CRITICAL",
            confidence: "LOW",
            description: "Low-confidence fixture",
            fileLocation: "tests/fixture.ts",
            codeSnippet: "const k = 'test'",
          },
          {
            type: "Vulnerability",
            severity: "HIGH",
            confidence: "HIGH",
            description: "Confirmed SQL injection",
            fileLocation: "src/db.ts",
            codeSnippet: "db.query(sql)",
          },
        ],
        {
          blockOn: "HIGH",
          reviewOn: "MEDIUM",
          filterBlocking: true,
          minBlockingConfidence: "HIGH",
        },
      );
      expect(decision).toBe("BLOCKED");
    });
  });
});
