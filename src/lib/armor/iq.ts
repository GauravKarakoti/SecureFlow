import { ArmorIQClient, IntentToken } from "@armoriq/sdk";
import { compileIgnorePatterns, type ScanFinding } from "./scanner";
import prisma from "@/lib/prisma";
import { z } from "zod";
import { isAtLeast, parseSeverity, type Severity } from "@/lib/severity";
import type {
  GateConfig,
  GateExpressionAction,
  GateExpressionRule,
  GateLevel,
  GatePathRule,
} from "@/lib/scanner/gate-config";
import { DEFAULT_GATE_CONFIG } from "@/lib/scanner/gate-config";
import {
  evaluateGateExpressionAst,
  GateExpressionTimeoutError,
  parseGateExpression,
  type GateExpressionContext,
} from "@/lib/scanner/gate-expression";
import { resolveFindingRiskAssessment } from "@/lib/scanner/finding-risk-score";
import { ArmorIQUnavailableError, withArmorIQBreaker } from "./armoriq-breaker";
import { isConfidenceAtLeast } from "@/lib/confidence";
import { isShadowFinding, normalizeEnforcementMode } from "@/lib/policies/enforcement-mode";
import {
  evaluatePolicyQuorum,
  type PolicyQuorumDiagnostics,
  type PolicyQuorumOptions,
} from "./policy-quorum";
export { evaluatePolicyQuorum, resolveQuorumVotes } from "./policy-quorum";

const armorIQConfigSchema = z.object({
  apiKey: z.string().default(""),
  userId: z.string().default("fallback-user"),
  agentId: z.string().default("fallback-agent"),
});

function getArmorIQConfig() {
  return armorIQConfigSchema.parse({
    apiKey: process.env.ARMORIQ_API_KEY || undefined,
    userId: process.env.USER_ID || undefined,
    agentId: process.env.AGENT_ID || undefined,
  });
}

export type PolicyResult = "PASS" | "REVIEW REQUIRED" | "BLOCKED";

/** Optional pull request context passed to expression-based gate evaluation (#3261). */
export interface GateEvaluationContext {
  author?: string;
  labels?: readonly string[];
  branch?: string;
}

/** Recorded match for an evaluated gate expression (#3261). */
export interface GateExpressionMatch {
  id?: string;
  name?: string;
  action: GateExpressionAction;
  expression: string;
  description?: string;
  findingPath?: string;
  findingRule?: string;
  findingSeverity?: string;
}

/** Detailed gate evaluation verdict plus expression explanation for Check Runs (#3261). */
export interface GateEvaluationDetails {
  decision: PolicyResult;
  matchedExpressions: GateExpressionMatch[];
  runtimeErrors: string[];
  explanation?: string;
}

function formatExpressionRuleLabel(
  rule: Pick<GateExpressionRule, "id" | "name" | "expression">,
): string {
  if (rule.name) return `\`${rule.name}\` (\`${rule.expression}\`)`;
  if (rule.id) return `\`${rule.id}\` (\`${rule.expression}\`)`;
  return `\`${rule.expression}\``;
}

function buildExpressionContext(
  finding: ScanFinding,
  context?: GateEvaluationContext,
): GateExpressionContext {
  const parsedSev = parseSeverity(finding.severity);
  const severity = (parsedSev ?? String(finding.severity ?? "MEDIUM")).toUpperCase();
  const rawRule = (finding as { ruleId?: string; type?: string }).ruleId || finding.type || "";
  const labels = Array.isArray(context?.labels) ? context.labels.map((l) => String(l)) : [];

  return {
    severity,
    rule: String(rawRule).trim(),
    path: normalizeGatePath(finding.fileLocation),
    author: typeof context?.author === "string" ? context.author.trim() : "",
    labels,
    branch: typeof context?.branch === "string" ? context.branch.trim() : "",
  };
}

// ---- path-scoped gate rules (#1557) ----

/**
 * Normalises a finding's file path before it is matched against `gate.paths` globs:
 * backslashes become `/`, a trailing `:line` or `:line:col` suffix is dropped, and a
 * leading `./` or `/` is removed, so `./infra/a.tf`, `/infra/a.tf` and `infra/a.tf:12`
 * all match the same rule as `infra/a.tf`.
 */
export function normalizeGatePath(fileLocation: unknown): string {
  if (typeof fileLocation !== "string") return "";
  let path = fileLocation.trim().replace(/\\/g, "/");
  path = path.replace(/:\d+(?::\d+)?$/, "");
  while (path.startsWith("./")) path = path.slice(2);
  return path.replace(/^\/+/, "");
}

interface CompiledPathRule {
  rule: GatePathRule;
  regex: RegExp;
}

/**
 * Compiles each rule's glob with the scanner's own `compileIgnorePatterns`, so it matches
 * the way `.secureflowignore` does. A glob that cannot be compiled is skipped, never thrown.
 */
function compilePathRules(rules: GatePathRule[] | undefined): CompiledPathRule[] {
  const compiled: CompiledPathRule[] = [];
  for (const rule of rules ?? []) {
    try {
      const [regex] = compileIgnorePatterns([rule.glob]);
      if (regex) compiled.push({ rule, regex });
    } catch {
      // A bad rule must never fail a scan.
    }
  }
  return compiled;
}

/** For one key, the first matching rule (in file order) that sets it wins. */
function pathRuleLevel<K extends "blockOn" | "reviewOn" | "blockScore" | "reviewScore">(
  compiled: CompiledPathRule[],
  path: string,
  key: K,
): GatePathRule[K] | undefined {
  for (const { rule, regex } of compiled) {
    const value = rule[key];
    if (value !== undefined && regex.test(path)) return value;
  }
  return undefined;
}

export class ArmorIQPolicyEngine {
  /**
   * Decide whether a pull request is blocked, needs review, or passes.
   *
   * Comparison goes through `@/lib/severity` instead of `===` on the raw value.
   * The exact-match version silently passed any finding whose severity was not
   * spelled in canonical uppercase: `Finding.severity` is an unconstrained
   * `String` in the schema, so a row reading `"critical"` failed the
   * `=== 'CRITICAL'` test, fell through both branches, and the pull request was
   * decided `PASS` with a critical vulnerability in it.
   *
   * A severity that cannot be interpreted at all is routed to REVIEW REQUIRED
   * rather than BLOCKED or PASS — we know the scanner reported something, we
   * just cannot rank it, so a human should look.
   */
  /**
   * Decide whether a pull request is blocked, needs review, or passes.
   *
   * Accepts an optional GateConfig parameter (loaded from .secureflow.json on the base branch).
   * Missing gate config falls back to DEFAULT_GATE_CONFIG (blockOn: CRITICAL, reviewOn: MEDIUM).
   *
   * Rules:
   * 1. BLOCKED if any active finding is at or above effective blockOn.
   * 2. Otherwise REVIEW REQUIRED if any finding is at or above effective reviewOn,
   *    or has an uninterpretable severity.
   * 3. Otherwise PASS.
   * Setting a level to NONE turns off that gate level.
   */
  evaluateFindings(
    findings: ScanFinding[],
    gate?: GateConfig | null,
    context?: GateEvaluationContext,
  ): PolicyResult {
    return this.evaluateFindingsWithDetails(findings, gate, context).decision;
  }

  /**
   * Evaluates findings against gate severity thresholds, path rules, overrides,
   * and optional sandboxed CEL-style gate expressions (#3261), returning both
   * the PolicyResult decision and a human-readable Check Run explanation.
   */
  evaluateFindingsWithDetails(
    findings: ScanFinding[],
    gate?: GateConfig | null,
    context?: GateEvaluationContext,
  ): GateEvaluationDetails {
    const config = gate ?? DEFAULT_GATE_CONFIG;
    // #1924: Do not let confidence change the blocking decision unless the repository explicitly opts in.
    const eligibleFindings = config.filterBlocking
      ? findings.filter((f) =>
          isConfidenceAtLeast(
            f.confidence,
            config.minBlockingConfidence ?? config.minCommentConfidence ?? "MEDIUM",
          ),
        )
      : findings;

    const globalBlock = config.blockOn;
    const globalReview = config.reviewOn;
    const overrides = config.overrides ?? [];
    const expressionRules = config.expressions ?? [];

    const compiledPathRules = compilePathRules(config.paths);

    // Pre-compile any expressions that lack a cached AST (for programmatic GateConfig objects).
    const compiledExpressions: Array<{
      rule: GateExpressionRule;
      ast: ReturnType<typeof parseGateExpression> extends infer R
        ? R extends { ok: true; ast: infer A }
          ? A
          : never
        : never;
    }> = [];
    const runtimeErrors: string[] = [];

    for (const rule of expressionRules) {
      if (rule.ast) {
        compiledExpressions.push({ rule, ast: rule.ast });
        continue;
      }
      const parsed = parseGateExpression(rule.expression);
      if (parsed.ok) {
        compiledExpressions.push({ rule, ast: parsed.ast });
      } else {
        runtimeErrors.push(
          `Gate expression compile error at line ${parsed.error.line}, column ${parsed.error.column}: ${parsed.error.message}`,
        );
      }
    }

    // #1557: for each key, a matching path rule wins, then a matching type override,
    // then the global value. A key a level leaves unset falls through to the next one.
    const getFindingGate = (
      finding: ScanFinding,
    ): {
      blockOn: GateLevel;
      reviewOn: GateLevel;
      blockScore: number | null;
      reviewScore: number | null;
    } => {
      const path = compiledPathRules.length > 0 ? normalizeGatePath(finding.fileLocation) : "";

      let typeBlock: GateLevel | undefined;
      let typeReview: GateLevel | undefined;
      let typeBlockScore: number | null | undefined;
      let typeReviewScore: number | null | undefined;
      if (overrides.length > 0 && finding.type) {
        const typeNormalized = finding.type.trim().toUpperCase();
        const match = overrides.find((o) => o.type.trim().toUpperCase() === typeNormalized);
        typeBlock = match?.blockOn;
        typeReview = match?.reviewOn;
        typeBlockScore = match?.blockScore;
        typeReviewScore = match?.reviewScore;
      }

      const globalBlockScore =
        config.blockScore !== undefined ? config.blockScore : DEFAULT_RISK_GATE_BLOCK_SCORE;
      const globalReviewScore =
        config.reviewScore !== undefined ? config.reviewScore : DEFAULT_RISK_GATE_REVIEW_SCORE;

      const resolvedBlockScore = pathRuleLevel(compiledPathRules, path, "blockScore");
      const resolvedReviewScore = pathRuleLevel(compiledPathRules, path, "reviewScore");

      return {
        blockOn: pathRuleLevel(compiledPathRules, path, "blockOn") ?? typeBlock ?? globalBlock,
        reviewOn: pathRuleLevel(compiledPathRules, path, "reviewOn") ?? typeReview ?? globalReview,
        blockScore:
          resolvedBlockScore !== undefined
            ? resolvedBlockScore
            : typeBlockScore !== undefined
              ? typeBlockScore
              : globalBlockScore,
        reviewScore:
          resolvedReviewScore !== undefined
            ? resolvedReviewScore
            : typeReviewScore !== undefined
              ? typeReviewScore
              : globalReviewScore,
      };
    };

    const matchedExpressions: GateExpressionMatch[] = [];
    let expressionBlocked = false;
    let expressionReview = false;
    let thresholdBlocked = false;
    let thresholdReview = false;
    let allowMatchCount = 0;

    if (config.mode === "risk_score") {
      for (const finding of eligibleFindings) {
        if (finding.verificationStatus === "UNVERIFIED" || isShadowFinding(finding)) {
          continue;
        }
        const { blockScore } = getFindingGate(finding);
        if (blockScore !== null) {
          const score = resolveFindingRiskAssessment(finding).score;
          if (score >= blockScore) {
            return "BLOCKED";
          }
        }
      }

      for (const finding of eligibleFindings) {
        if (finding.verificationStatus === "UNVERIFIED" || isShadowFinding(finding)) {
          continue;
        }
        const { reviewScore } = getFindingGate(finding);
        if (reviewScore !== null) {
          const score = resolveFindingRiskAssessment(finding).score;
          if (score >= reviewScore) {
            return "REVIEW REQUIRED";
          }
        }
      }

      return "PASS";
    }

    // Check BLOCKED condition across eligible findings
    for (const finding of eligibleFindings) {
      // #2007: Rejected findings are marked UNVERIFIED and do not block.
      if (finding.verificationStatus === "UNVERIFIED") {
        continue;
      }
      // #3201: Shadow-mode policy findings are visible but never block or change conclusions.
      if (isShadowFinding(finding)) {
        continue;
      }

      let findingHandledByExpression = false;
      if (compiledExpressions.length > 0) {
        const exprCtx = buildExpressionContext(finding, context);
        for (const { rule, ast } of compiledExpressions) {
          try {
            if (evaluateGateExpressionAst(ast, exprCtx)) {
              matchedExpressions.push({
                ...(rule.id ? { id: rule.id } : {}),
                ...(rule.name ? { name: rule.name } : {}),
                action: rule.action,
                expression: rule.expression,
                ...(rule.description ? { description: rule.description } : {}),
                findingPath: exprCtx.path,
                findingRule: exprCtx.rule,
                findingSeverity: exprCtx.severity,
              });
              if (rule.action === "BLOCK") {
                expressionBlocked = true;
              } else if (rule.action === "REVIEW") {
                expressionReview = true;
              } else if (rule.action === "ALLOW") {
                allowMatchCount += 1;
              }
              findingHandledByExpression = true;
              break;
            }
          } catch (err) {
            const msg =
              err instanceof GateExpressionTimeoutError
                ? err.message
                : `Gate expression evaluation failed: ${err instanceof Error ? err.message : String(err)}`;
            runtimeErrors.push(msg);
            // Fail safe to human review if an expression aborts at runtime.
            expressionReview = true;
          }
        }
      }

      if (findingHandledByExpression) {
        continue;
      }

      const { blockOn, reviewOn } = getFindingGate(finding);
      if (blockOn !== "NONE" && isAtLeast(finding.severity, blockOn as Severity)) {
        thresholdBlocked = true;
      }

      const parsed = parseSeverity(finding.severity);
      if (parsed === null) {
        thresholdReview = true;
      } else if (reviewOn !== "NONE" && isAtLeast(finding.severity, reviewOn as Severity)) {
        thresholdReview = true;
      }
    }

    let decision: PolicyResult = "PASS";
    if (expressionBlocked || thresholdBlocked) {
      decision = "BLOCKED";
    } else if (expressionReview || thresholdReview || runtimeErrors.length > 0) {
      decision = "REVIEW REQUIRED";
    }

    let explanation: string | undefined;
    if (expressionRules.length > 0 || runtimeErrors.length > 0) {
      const lines: string[] = [];
      const seenLabels = new Set<string>();
      const collectLabels = (action: GateExpressionAction): string[] => {
        const out: string[] = [];
        for (const match of matchedExpressions) {
          if (match.action !== action) continue;
          const label = formatExpressionRuleLabel(match);
          const key = `${action}:${label}`;
          if (!seenLabels.has(key)) {
            seenLabels.add(key);
            const where = match.findingPath ? ` on \`${match.findingPath}\`` : "";
            out.push(`${label}${where}`);
          }
        }
        return out;
      };

      if (decision === "BLOCKED") {
        const blockLabels = collectLabels("BLOCK");
        if (blockLabels.length > 0) {
          lines.push(`**Blocked by gate expression:** ${blockLabels.join(", ")}.`);
        } else {
          lines.push(
            `**Blocked by severity gate** (configured threshold \`${globalBlock}+\`); no \`ALLOW\` gate expression exempted all blocking findings.`,
          );
        }
      } else if (decision === "REVIEW REQUIRED") {
        const reviewLabels = collectLabels("REVIEW");
        if (reviewLabels.length > 0) {
          lines.push(`**Review required by gate expression:** ${reviewLabels.join(", ")}.`);
        } else if (runtimeErrors.length > 0) {
          lines.push(
            `**Review required:** gate expression evaluation hit a runtime limit (${runtimeErrors[0]}).`,
          );
        } else {
          lines.push(
            `**Review required by severity gate** (configured threshold \`${globalReview}+\`).`,
          );
        }
      } else {
        const allowLabels = collectLabels("ALLOW");
        if (allowLabels.length > 0) {
          lines.push(
            `**Allowed by gate expression:** ${allowLabels.join(", ")} (exempted ${allowMatchCount} finding${allowMatchCount === 1 ? "" : "s"}).`,
          );
        } else {
          lines.push(
            "**Allowed by gate policy:** evaluated gate expressions did not block this pull request.",
          );
        }
      }

      if (runtimeErrors.length > 0 && decision !== "REVIEW REQUIRED") {
        lines.push(`Gate expression warning: ${runtimeErrors[0]}`);
      }

      explanation = lines.join("\n");
    }

    return {
      decision,
      matchedExpressions,
      runtimeErrors,
      ...(explanation ? { explanation } : {}),
    };
  }

  evaluateWithQuorumDiagnostics(
    findings: ScanFinding[],
    gate?: GateConfig | null,
    quorumOptions?: PolicyQuorumOptions,
  ): { policyDecision: PolicyResult; quorum: PolicyQuorumDiagnostics } {
    const policyDecision = this.evaluateFindings(findings, gate);
    const quorum = evaluatePolicyQuorum(findings, quorumOptions);
    return { policyDecision, quorum };
  }

  async getRiskTrend(filters?: { userId?: string; repositoryId?: string }): Promise<number> {
    try {
      const where: any = {};

      if (filters) {
        if (filters.repositoryId) {
          where.pullRequest = {
            repositoryId: filters.repositoryId,
          };
        } else if (filters.userId) {
          where.pullRequest = {
            repository: {
              userId: filters.userId,
            },
          };
        }
      }

      const aggregation = await prisma.scanResult.aggregate({
        where,
        _avg: {
          riskScore: true,
        },
      });
      return aggregation._avg.riskScore ?? 0;
    } catch (error) {
      console.error("Error fetching risk trend:", error);
      return 0;
    }
  }
}

export const iq = new ArmorIQPolicyEngine();

export class ArmorIQService {
  private static client: ArmorIQClient | null = null;

  /**
   * True when an ArmorIQ API key is configured (ARMORIQ_API_KEY).
   * The cloud client can only be constructed when this is true.
   */
  static isConfigured(): boolean {
    return getArmorIQConfig().apiKey.trim().length > 0;
  }

  /**
   * Singleton accessor for ArmorIQClient.
   * Returns null when ARMORIQ_API_KEY is not set, so callers can degrade
   * gracefully instead of crashing. The SDK itself throws if given an empty key.
   * Set ARMORIQ_API_KEY (get one at https://dev.armoriq.ai) to activate.
   */
  static getClient(): ArmorIQClient | null {
    if (!ArmorIQService.isConfigured()) {
      return null;
    }
    const config = getArmorIQConfig();
    if (!ArmorIQService.client) {
      ArmorIQService.client = new ArmorIQClient({
        apiKey: config.apiKey,
        userId: config.userId,
        agentId: config.agentId,
      });
    }
    return ArmorIQService.client;
  }

  /**
   * Compiles local database policies into the programmatic ArmorIQ Policy format.
   * This bridges your custom UI with the ArmorIQ proxy guardrails.
   */
  static compileToArmorIQPolicy(dbPolicies: any[]): Record<string, any> {
    const activePolicies = dbPolicies.filter(
      (p) => p.isActive && normalizeEnforcementMode(p.enforcementMode) !== "SHADOW",
    );

    const compiledPolicy = {
      allow: [] as string[],
      deny: [] as string[],
      hold: [] as string[],
      priority: 50, // Default priority
    };

    for (const policy of activePolicies) {
      const rulesMeta = (policy.rules as any) || {};
      const action = rulesMeta.action || "REVIEW REQUIRED";
      const conditions = rulesMeta.conditions || [];

      // Map database logic to ArmorIQ glob patterns (e.g., "data-mcp/*")
      if (action === "BLOCKED" || action === "DENY") {
        compiledPolicy.deny.push(...conditions);
      } else if (action === "PASS" || action === "ALLOW") {
        compiledPolicy.allow.push(...conditions);
      } else if (
        action === "HOLD" ||
        action === "REVIEW REQUIRED" ||
        action === "HOLD FOR APPROVAL"
      ) {
        compiledPolicy.hold.push(...conditions);
      }
    }

    // Default deny if no explicit allows are set, to adhere to zero-trust
    if (
      compiledPolicy.allow.length === 0 &&
      compiledPolicy.deny.length === 0 &&
      compiledPolicy.hold.length === 0
    ) {
      compiledPolicy.deny.push("*:*");
    }

    return compiledPolicy;
  }

  /**
   * Complete token verification and cryptographic validation via ArmorIQ SDK client.
   */
  static async verifyIntentToken(
    token: string | IntentToken,
  ): Promise<{ valid: boolean; reason?: string; payload?: any; unavailable?: boolean }> {
    const client = this.getClient();

    if (!client) {
      return { valid: false, reason: "ArmorIQ is not configured" };
    }

    if (typeof token === "string" || !token.rawToken?.token) {
      return { valid: false, reason: "Invalid intent token" };
    }

    try {
      const tokenData = token.rawToken.token;
      const tokenPublicKey = tokenData.public_key;

      if (typeof tokenPublicKey !== "string" || !/^[0-9a-fA-F]{64}$/.test(tokenPublicKey)) {
        return { valid: false, reason: "Invalid token signing key" };
      }

      // One breaker execution covers both SDK calls. Wrapping them separately let the
      // successful key fetch reset the failure count, so a failing verifyToken never tripped it.
      return await withArmorIQBreaker(async () => {
        const trustedKey = await client.ensureIapPublicKey();

        if (!trustedKey || trustedKey.asymmetricKeyType !== "ed25519") {
          return {
            valid: false,
            reason: "Trusted ArmorIQ issuer key unavailable",
          };
        }

        const trustedDer = trustedKey.export({
          format: "der",
          type: "spki",
        });
        const trustedRawKey = trustedDer.subarray(-32);
        const suppliedRawKey = Buffer.from(tokenPublicKey, "hex");

        if (!trustedRawKey.equals(suppliedRawKey)) {
          return {
            valid: false,
            reason: "Token signing key is not trusted",
          };
        }

        const isValid = await client.verifyToken(token);

        return {
          valid: Boolean(isValid),
          reason: isValid ? undefined : "Cryptographic proof validation failed",
        };
      });
    } catch (error: unknown) {
      // Fail closed: an unreachable ArmorIQ never validates a token.
      return {
        valid: false,
        ...(error instanceof ArmorIQUnavailableError ? { unavailable: true } : {}),
        reason: error instanceof Error ? error.message : "Token verification failed",
      };
    }
  }

  /**
   * Evaluates action against programmatic zero-trust policies.
   */
  static checkActionPermission(
    action: string,
    compiledPolicy: Record<string, any>,
  ): { allowed: boolean; status: "ALLOW" | "DENY" | "HOLD"; reason: string } {
    const allowList = compiledPolicy.allow || [];
    const denyList = compiledPolicy.deny || [];
    const holdList = compiledPolicy.hold || [];

    const isMatch = (patterns: string[], target: string) =>
      patterns.some((pattern) => {
        if (pattern === "*:*" || pattern === "*") return true;
        if (pattern.endsWith("/*")) {
          return target.startsWith(pattern.slice(0, -2));
        }
        return pattern.toLowerCase() === target.toLowerCase();
      });

    if (isMatch(denyList, action)) {
      return {
        allowed: false,
        status: "DENY",
        reason: `Action '${action}' explicitly denied by ArmorIQ policy`,
      };
    }

    if (isMatch(holdList, action)) {
      return {
        allowed: false,
        status: "HOLD",
        reason: `Action '${action}' held for maintainer approval`,
      };
    }

    if (isMatch(allowList, action)) {
      return {
        allowed: true,
        status: "ALLOW",
        reason: `Action '${action}' permitted by ArmorIQ policy`,
      };
    }

    // Default zero-trust fallback
    return {
      allowed: false,
      status: "DENY",
      reason: `Action '${action}' rejected by default zero-trust policy`,
    };
  }

  /**
   * Evaluates an agent action against compiled ArmorIQ policy.
   * Routine actions (e.g., formatting) are allowed; high-risk actions (modifying lockfiles, deployments) are held.
   */
  static evaluateActionPolicy(
    actionName: string,
    params: Record<string, any> = {},
  ): { status: "allow" | "deny" | "hold"; reason: string; requiresHumanApproval: boolean } {
    const actionLower = actionName.toLowerCase();
    const targetFile = String(params.filePath || params.file || "").toLowerCase();

    // High-risk actions requiring human maintainer hold-for-approval
    const isLockfileModification =
      targetFile.includes("package-lock.json") ||
      targetFile.includes("pnpm-lock.yaml") ||
      targetFile.includes("yarn.lock") ||
      targetFile.includes("cargo.lock") ||
      targetFile.includes("gemfile.lock");

    const isDirectDeployment =
      actionLower.includes("deploy") ||
      actionLower.includes("publish") ||
      actionLower.includes("release") ||
      actionLower.includes("trigger_deployment");

    const isCredentialChange =
      actionLower.includes("secret") ||
      actionLower.includes("credential") ||
      targetFile.includes(".env");

    if (isLockfileModification) {
      return {
        status: "hold",
        reason:
          "Modifying dependency lockfiles requires human maintainer review and approval to prevent supply chain poisoning.",
        requiresHumanApproval: true,
      };
    }

    if (isDirectDeployment) {
      return {
        status: "hold",
        reason:
          "Direct deployment actions are high-risk CI/CD operations requiring maintainer approval.",
        requiresHumanApproval: true,
      };
    }

    if (isCredentialChange) {
      return {
        status: "hold",
        reason: "Actions touching secrets or credentials require manual approval.",
        requiresHumanApproval: true,
      };
    }

    // Routine actions allowed (e.g. formatting, linting, docs, test)
    if (
      actionLower.includes("format") ||
      actionLower.includes("prettier") ||
      actionLower.includes("lint") ||
      actionLower.includes("scan")
    ) {
      return {
        status: "allow",
        reason: "Routine code maintenance and inspection allowed automatically.",
        requiresHumanApproval: false,
      };
    }

    return {
      status: "allow",
      reason: "Action permitted under standard automated developer permissions.",
      requiresHumanApproval: false,
    };
  }

  /**
   * Helper to quickly get a token using the compiled programmatic policy.
   */
  static async getProtectedToken(
    userEmail: string,
    planCapture: any,
    dbPolicies: any[],
  ): Promise<IntentToken> {
    const client = this.getClient();
    if (!client) {
      throw new Error(
        "ArmorIQ is not configured. Set ARMORIQ_API_KEY (get one at https://dev.armoriq.ai) to mint intent tokens.",
      );
    }
    const scope = client.forUser(userEmail);
    const policy = this.compileToArmorIQPolicy(dbPolicies);

    // Binds the programmatic policy to the token during minting
    return await withArmorIQBreaker(() => client.getIntentToken(planCapture, policy, 3600));
  }
}
