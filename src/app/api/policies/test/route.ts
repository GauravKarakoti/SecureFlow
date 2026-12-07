/**
 * POST /api/policies/test
 *
 * Runs an isolated policy test with a user-provided code snippet without
 * saving any findings to the database or posting comments to GitHub.
 *
 * Guarantees:
 *  - Authentication required: 401 for unauthenticated users.
 *  - Rate limited per IP & user using TIERS.POLICY_TEST.
 *  - Input bounds: snippet max 64 KB, policy description max 2000 chars.
 *  - Prompt injection pre-filtering: runs evaluatePromptSafety before scanning.
 *  - Zero side effects: findings are returned in the response only.
 */

import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import {
  withRateLimit,
  TIERS,
  buildRateLimitHeaders,
  secondsUntilReset,
} from "@/lib/middleware/rate-limit";
import { checkRateLimitDetailed } from "@/lib/redis";
import { evaluatePromptSafety } from "@/ai/flows/heist-prompt-guard";
import { scanner, type FileChange, type ScannerPolicy } from "@/lib/armor/scanner";
import { can } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { maskFindingText } from "@/lib/armor/secret-masking";
import { resolveCwe } from "@/lib/cwe";

export const MAX_SNIPPET_LENGTH = 64 * 1024; // 64 KB
export const MAX_POLICY_DESC_LENGTH = 2000;
export const MAX_POLICY_NAME_LENGTH = 200;
export const MAX_FILENAME_LENGTH = 255;
export const MAX_REQUEST_BYTES = 128 * 1024; // 128 KB raw request payload cap

const ALLOWED_POLICY_SEVERITIES = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);

function sanitizeSnippetFilename(raw: unknown): string {
  if (typeof raw !== "string") return "snippet.ts";
  const cleaned = raw
    .replace(/[\r\n\0\u0000-\u001f\u007f]/g, "")
    .replace(/\\/g, "/")
    .split("/")
    .filter((segment) => segment.length > 0 && segment !== "." && segment !== "..")
    .join("/")
    .trim()
    .slice(0, MAX_FILENAME_LENGTH);
  return cleaned || "snippet.ts";
}

interface TestPolicyBody {
  snippet?: string;
  policyDescription?: string;
  policyName?: string;
  policySeverity?: string;
  filename?: string;
}

async function handler(req: NextRequest) {
  // 1. Authentication & permission check
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, null, "policies:edit")) {
    return NextResponse.json(
      { error: "Forbidden: Insufficient permissions to test policies" },
      { status: 403 },
    );
  }

  // 2. User-scoped rate limit
  const userRateKey = `rate-limit:policy:test:user:${userId}`;
  const userLimit = await checkRateLimitDetailed(
    userRateKey,
    TIERS.POLICY_TEST.limit,
    TIERS.POLICY_TEST.windowSeconds,
    {
      fallbackStrategy: TIERS.POLICY_TEST.fallbackStrategy,
      timeoutMs: TIERS.POLICY_TEST.timeoutMs,
    },
  );

  const rateLimitHeaders = buildRateLimitHeaders(userLimit);

  if (!userLimit.allowed) {
    return NextResponse.json(
      { error: "Rate limit exceeded. Please wait before testing another policy." },
      {
        status: 429,
        headers: {
          "Cache-Control": "no-store",
          ...rateLimitHeaders,
          "Retry-After": String(secondsUntilReset(userLimit.resetAt)),
        },
      },
    );
  }

  // 3. Raw payload byte guard & JSON body validation
  const contentLengthHeader = req.headers?.get?.("content-length");
  if (contentLengthHeader) {
    const contentLength = Number(contentLengthHeader);
    if (Number.isFinite(contentLength) && contentLength > MAX_REQUEST_BYTES) {
      return NextResponse.json(
        { error: `Request payload exceeds maximum size of ${MAX_REQUEST_BYTES} bytes` },
        { status: 413, headers: { "Cache-Control": "no-store", ...rateLimitHeaders } },
      );
    }
  }

  let body: TestPolicyBody;
  try {
    let parsed: unknown;
    if (typeof req.text === "function") {
      const rawBody = await req.text();
      if (Buffer.byteLength(rawBody, "utf8") > MAX_REQUEST_BYTES) {
        return NextResponse.json(
          { error: `Request payload exceeds maximum size of ${MAX_REQUEST_BYTES} bytes` },
          { status: 413, headers: { "Cache-Control": "no-store", ...rateLimitHeaders } },
        );
      }
      parsed = rawBody ? JSON.parse(rawBody) : null;
    } else {
      parsed = await req.json();
    }

    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return NextResponse.json(
        { error: "Invalid JSON body" },
        { status: 400, headers: { "Cache-Control": "no-store", ...rateLimitHeaders } },
      );
    }
    body = parsed as TestPolicyBody;
  } catch {
    return NextResponse.json(
      { error: "Invalid JSON body" },
      { status: 400, headers: { "Cache-Control": "no-store", ...rateLimitHeaders } },
    );
  }

  const { snippet, policyDescription, policyName, policySeverity, filename } = body;

  if (typeof snippet !== "string" || !snippet.trim()) {
    return NextResponse.json(
      { error: "Code snippet is required" },
      { status: 400, headers: { "Cache-Control": "no-store", ...rateLimitHeaders } },
    );
  }

  if (typeof policyDescription !== "string" || !policyDescription.trim()) {
    return NextResponse.json(
      { error: "Policy description is required" },
      { status: 400, headers: { "Cache-Control": "no-store", ...rateLimitHeaders } },
    );
  }

  if (snippet.length > MAX_SNIPPET_LENGTH) {
    return NextResponse.json(
      { error: `Snippet exceeds maximum length of ${MAX_SNIPPET_LENGTH} characters` },
      { status: 400, headers: { "Cache-Control": "no-store", ...rateLimitHeaders } },
    );
  }

  if (policyDescription.length > MAX_POLICY_DESC_LENGTH) {
    return NextResponse.json(
      {
        error: `Policy description exceeds maximum length of ${MAX_POLICY_DESC_LENGTH} characters`,
      },
      { status: 400, headers: { "Cache-Control": "no-store", ...rateLimitHeaders } },
    );
  }

  const normalizedPolicyName =
    typeof policyName === "string" ? policyName.replace(/[\r\n\0]/g, " ").trim() : "";
  if (normalizedPolicyName.length > MAX_POLICY_NAME_LENGTH) {
    return NextResponse.json(
      {
        error: `Policy name exceeds maximum length of ${MAX_POLICY_NAME_LENGTH} characters`,
      },
      { status: 400, headers: { "Cache-Control": "no-store", ...rateLimitHeaders } },
    );
  }

  const normalizedSeverity =
    typeof policySeverity === "string" &&
    ALLOWED_POLICY_SEVERITIES.has(policySeverity.trim().toUpperCase())
      ? policySeverity.trim().toUpperCase()
      : undefined;

  const normalizedSnippet = snippet.replace(/\r\n?/g, "\n");

  // 4. Prompt injection pre-filtering on policy description, snippet, and optional name
  const safetyChecks = [
    evaluatePromptSafety(policyDescription),
    evaluatePromptSafety(normalizedSnippet),
    ...(normalizedPolicyName ? [evaluatePromptSafety(normalizedPolicyName)] : []),
  ];
  const [descSafety, snippetSafety, nameSafety] = await Promise.all(safetyChecks);

  if (!descSafety.isSafe) {
    return NextResponse.json(
      { error: "Policy description contains disallowed prompt injection patterns or instructions" },
      { status: 400, headers: { "Cache-Control": "no-store", ...rateLimitHeaders } },
    );
  }

  if (!snippetSafety.isSafe) {
    return NextResponse.json(
      { error: "Code snippet contains disallowed prompt injection instructions" },
      { status: 400, headers: { "Cache-Control": "no-store", ...rateLimitHeaders } },
    );
  }

  if (nameSafety && !nameSafety.isSafe) {
    return NextResponse.json(
      { error: "Policy name contains disallowed prompt injection instructions" },
      { status: 400, headers: { "Cache-Control": "no-store", ...rateLimitHeaders } },
    );
  }

  // 5. Construct synthesized diff for the scanner
  const targetFile = sanitizeSnippetFilename(filename);
  const patchLines = normalizedSnippet.split("\n");
  const simulatedPatch = `@@ -0,0 +1,${patchLines.length} @@\n${patchLines.map((line) => `+${line}`).join("\n")}`;

  const files: FileChange[] = [
    {
      filename: targetFile,
      patch: simulatedPatch,
    },
  ];

  const activePolicy: ScannerPolicy = {
    description: normalizedPolicyName
      ? `${normalizedPolicyName}: ${policyDescription.trim()}`
      : policyDescription.trim(),
    ...(normalizedPolicyName ? { name: normalizedPolicyName } : {}),
    ...(normalizedSeverity ? { severity: normalizedSeverity } : {}),
  };

  // 6. Run the scanner in-memory with ONLY this policy (no database writes, no GitHub calls)
  try {
    const rawFindings = await scanner.scanPullRequest(files, [activePolicy], [], []);

    const findings = rawFindings.map((f: any) => {
      const maskedDescription = maskFindingText(f.description || "");
      const maskedExplanation = maskFindingText(f.explanation || f.description || "");
      return {
        type: f.type,
        severity: f.severity,
        confidence: f.confidence ?? null,
        confidenceReason: f.confidenceReason ? maskFindingText(f.confidenceReason) : null,
        description: maskedDescription,
        explanation: maskedExplanation,
        remediation: f.remediation ? maskFindingText(f.remediation) : null,
        codeSnippet: f.codeSnippet ? maskFindingText(f.codeSnippet) : null,
        cwe:
          resolveCwe({
            cwe: f.cwe,
            type: f.type,
            policy: normalizedPolicyName ?? policyDescription.trim(),
            description: f.description,
            explanation: f.explanation,
            codeSnippet: f.codeSnippet,
            fileLocation: f.fileLocation,
          }) ?? null,
        fileLocation: f.fileLocation,
        lineStart: f.lineStart,
        lineEnd: f.lineEnd,
      };
    });

    return NextResponse.json(
      {
        success: true,
        persisted: false,
        githubPosted: false,
        findingsCount: findings.length,
        findings,
      },
      { status: 200, headers: { "Cache-Control": "no-store", ...rateLimitHeaders } },
    );
  } catch (err) {
    console.error("[PolicyTest] Scan failed:", err);
    return NextResponse.json(
      { error: "Policy test scan failed. Please check the policy phrasing and try again." },
      { status: 500, headers: { "Cache-Control": "no-store", ...rateLimitHeaders } },
    );
  }
}

export const POST = withRateLimit(handler, {
  ...TIERS.POLICY_TEST,
  keyPrefix: "policies:test",
});

export const dynamic = "force-dynamic";
