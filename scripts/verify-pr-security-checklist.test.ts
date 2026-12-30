import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import {
  COMMENT_MARKER,
  DEFAULT_CONFIG_PATH,
  evaluatePrSecurityChecklist,
  formatSecurityChecklistComment,
  loadSecurityChecklistConfig,
  matchChangedFilesToRules,
  matchGlob,
  parsePrSecurityChecklist,
  runCli,
  upsertPrChecklistComment,
} from "./verify-pr-security-checklist.mjs";

const TEMPLATE_PATH = path.resolve(__dirname, "..", ".github", "PULL_REQUEST_TEMPLATE.md");

describe("PR Threat Model & Security Checklist verification (#2922)", () => {
  const config = loadSecurityChecklistConfig(DEFAULT_CONFIG_PATH);

  it("loads path-to-checklist rules from one config file matching PULL_REQUEST_TEMPLATE.md", () => {
    const template = fs.readFileSync(TEMPLATE_PATH, "utf8");
    expect(config.rules.map((r: { id: string }) => r.id)).toEqual(
      expect.arrayContaining(["webhook", "queue", "redaction", "trust-anchors", "ssrf", "rbac"]),
    );

    const parsedTemplate = parsePrSecurityChecklist(template, config);
    expect(parsedTemplate.hasSection).toBe(true);
    for (const rule of config.rules) {
      const hasMatch = parsedTemplate.items.some((item) => item.text.includes(rule.checklistItem));
      expect(hasMatch).toBe(true);
    }
  });

  it("matches globs accurately across single, nested, and ignored paths", () => {
    expect(matchGlob("src/lib/webhooks/redeliver.ts", "src/lib/webhooks/**")).toBe(true);
    expect(matchGlob("src/app/api/github/webhook/route.ts", "src/app/api/**")).toBe(true);
    expect(matchGlob("src/lib/armor/secret-masking.ts", "src/lib/armor/secret-masking.ts")).toBe(
      true,
    );
    expect(matchGlob("src/components/ui/button.tsx", "src/lib/webhooks/**")).toBe(false);

    const matchedDocsAndTestsOnly = matchChangedFilesToRules(
      [
        "docs/architecture.md",
        "src/lib/webhooks/redeliver.test.ts",
        "src/components/findings/FindingsTable.tsx",
        "README.md",
      ],
      config,
    );
    expect(matchedDocsAndTestsOnly).toEqual([]);
  });

  it("does not affect PRs that only touch non-sensitive paths", () => {
    const evalResult = evaluatePrSecurityChecklist({
      changedFiles: ["src/components/landing/Hero.tsx", "docs/troubleshooting.md"],
      prBody: "",
      config,
    });

    expect(evalResult.required).toBe(false);
    expect(evalResult.passed).toBe(true);
    expect(evalResult.matchedRules).toEqual([]);
  });

  it("maps sensitive paths for webhook, queue, redaction, ssrf, and rbac rules cleanly", () => {
    const matched = matchChangedFilesToRules(
      [
        "src/app/api/webhooks/route.ts",
        "src/lib/queue/worker.ts",
        "src/lib/armor/secret-masking.ts",
        "src/lib/integrations/slack.ts",
        "src/lib/auth/session.ts",
      ],
      config,
    );

    expect(matched.map((m) => m.rule.id)).toEqual([
      "webhook",
      "queue",
      "redaction",
      "ssrf",
      "rbac",
    ]);
  });

  it("fails when the Threat Model & Security Checklist section or mapped boxes are missing or unchecked", () => {
    const template = fs.readFileSync(TEMPLATE_PATH, "utf8");

    // 1. Missing section altogether
    const noSection = evaluatePrSecurityChecklist({
      changedFiles: ["src/lib/webhooks/verify.ts"],
      prBody: "## Description\nUpdated webhook verifier.",
      config,
    });
    expect(noSection.required).toBe(true);
    expect(noSection.passed).toBe(false);
    expect(noSection.hasSection).toBe(false);
    expect(noSection.missingItems).toHaveLength(1);
    const missingMsg = formatSecurityChecklistComment(noSection);
    expect(missingMsg).toContain(
      "Alters ingress routes, API endpoints, webhook signature verification, or rate limits",
    );
    expect(missingMsg).toContain("src/lib/webhooks/verify.ts");

    // 2. Template left untouched (all unchecked)
    const allUnchecked = evaluatePrSecurityChecklist({
      changedFiles: ["src/lib/queue/worker.ts", "src/lib/security/ssrf.ts"],
      prBody: template,
      config,
    });
    expect(allUnchecked.required).toBe(true);
    expect(allUnchecked.passed).toBe(false);
    expect(allUnchecked.hasSection).toBe(true);
    expect(allUnchecked.uncheckedItems.map((u) => u.rule.id)).toEqual(["queue", "ssrf"]);
    const uncheckedMsg = formatSecurityChecklistComment(allUnchecked);
    expect(uncheckedMsg).toContain(
      "Changes background queues, worker locks, retry semantics, or concurrency boundaries",
    );
    expect(uncheckedMsg).toContain(
      "Modifies outbound webhook dispatch, DNS pinning, IP blocklists, or SSRF defenses",
    );

    // 3. Partially checked (one checked, one still unchecked)
    const partialBody = template.replace(
      "- [ ] Changes background queues, worker locks, retry semantics, or concurrency boundaries",
      "- [x] Changes background queues, worker locks, retry semantics, or concurrency boundaries",
    );
    const partial = evaluatePrSecurityChecklist({
      changedFiles: ["src/lib/queue/worker.ts", "src/lib/auth/rbac.ts"],
      prBody: partialBody,
      config,
    });
    expect(partial.passed).toBe(false);
    expect(partial.completedItems.map((c) => c.rule.id)).toEqual(["queue"]);
    expect(partial.uncheckedItems.map((u) => u.rule.id)).toEqual(["rbac"]);
  });

  it("passes when every triggered checklist box is checked even if unrelated boxes stay unchecked", () => {
    const template = fs.readFileSync(TEMPLATE_PATH, "utf8");
    const checkedBody = template
      .replace(
        "- [ ] Alters ingress routes, API endpoints, webhook signature verification, or rate limits",
        "- [x] Alters ingress routes, API endpoints, webhook signature verification, or rate limits",
      )
      .replace(
        "- [ ] Touches secret pre-screening, redaction masking, or prompt construction for LLM providers",
        "- [X] Touches secret pre-screening, redaction masking, or prompt construction for LLM providers",
      );

    const res = evaluatePrSecurityChecklist({
      changedFiles: ["src/app/api/scan/route.ts", "packages/cli/src/secret-masker.ts"],
      prBody: checkedBody,
      config,
    });

    expect(res.required).toBe(true);
    expect(res.passed).toBe(true);
    expect(res.missingItems).toEqual([]);
    expect(res.uncheckedItems).toEqual([]);
    expect(res.completedItems.map((c) => c.rule.id)).toEqual(["webhook", "redaction"]);
  });

  it("handles forked PRs without requiring secrets or write tokens and updates existing comments on same-repo PRs", async () => {
    const failingEval = evaluatePrSecurityChecklist({
      changedFiles: ["src/lib/queue/worker.ts"],
      prBody: "",
      config,
      isFork: true,
    });
    const commentBody = formatSecurityChecklistComment(failingEval);

    // Forked PR must skip write comment API cleanly without calling fetch
    const fetchSpy = vi.fn();
    const forkOutcome = await upsertPrChecklistComment({
      repository: "acme/SecureFlow",
      prNumber: "42",
      token: "",
      isFork: true,
      evaluation: failingEval,
      commentBody,
      fetchImpl: fetchSpy as unknown as typeof fetch,
    });
    expect(forkOutcome.action).toBe("skipped_fork");
    expect(fetchSpy).not.toHaveBeenCalled();

    // Non-fork with read-only 403 token still degrades safely
    const readOnlyFetch = vi.fn(async () => new Response("Forbidden", { status: 403 }));
    const readonlyOutcome = await upsertPrChecklistComment({
      repository: "acme/SecureFlow",
      prNumber: "42",
      token: "ghs_readonly",
      isFork: false,
      evaluation: { ...failingEval, isFork: false },
      commentBody,
      fetchImpl: readOnlyFetch as unknown as typeof fetch,
    });
    expect(readonlyOutcome.action).toBe("skipped_readonly_token");

    // Non-fork failing creates comment; subsequent passing updates existing marker comment
    const calls: Array<{ url: string; method: string }> = [];
    const rwFetch = vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method || "GET";
      calls.push({ url: String(url), method });
      if (method === "GET") {
        return new Response(JSON.stringify([{ id: 901, body: `${COMMENT_MARKER}\nold warning` }]), {
          status: 200,
        });
      }
      return new Response(JSON.stringify({ id: 901 }), { status: 200 });
    });

    const passEval = evaluatePrSecurityChecklist({
      changedFiles: ["src/lib/queue/worker.ts"],
      prBody: `## Threat Model & Security Checklist\n- [x] Changes background queues, worker locks, retry semantics, or concurrency boundaries\n`,
      config,
    });
    const updateOutcome = await upsertPrChecklistComment({
      repository: "acme/SecureFlow",
      prNumber: "42",
      token: "ghs_write",
      isFork: false,
      evaluation: passEval,
      commentBody: formatSecurityChecklistComment(passEval),
      fetchImpl: rwFetch as unknown as typeof fetch,
    });
    expect(updateOutcome).toEqual({ action: "updated", commentId: 901 });
    expect(calls).toEqual([
      {
        url: "https://api.github.com/repos/acme/SecureFlow/issues/42/comments?per_page=100",
        method: "GET",
      },
      { url: "https://api.github.com/repos/acme/SecureFlow/issues/comments/901", method: "PATCH" },
    ]);
  });

  it("writes GITHUB_STEP_SUMMARY and exits non-zero on failure / zero on pass or unaffected PR via runCli", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-sec-checklist-"));
    const summaryPath = path.join(tmpDir, "step-summary.md");
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});

    try {
      const failCode = await runCli({
        NODE_ENV: "test",
        CHANGED_FILES: "src/lib/webhooks/signature.ts",
        PR_BODY: "## Description\nNo checklist yet",
        PR_IS_FORK: "true",
        GITHUB_STEP_SUMMARY: summaryPath,
      });
      expect(failCode).toBe(1);
      const writtenSummary = fs.readFileSync(summaryPath, "utf8");
      expect(writtenSummary).toContain("Threat Model & Security Checklist Incomplete");
      expect(writtenSummary).toContain(
        "Alters ingress routes, API endpoints, webhook signature verification, or rate limits",
      );

      const passCode = await runCli({
        NODE_ENV: "test",
        CHANGED_FILES: "docs/README.md",
        PR_BODY: "",
        GITHUB_STEP_SUMMARY: summaryPath,
      });
      expect(passCode).toBe(0);
    } finally {
      errSpy.mockRestore();
      logSpy.mockRestore();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
