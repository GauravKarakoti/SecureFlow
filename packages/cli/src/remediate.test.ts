import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import {
  handleRemediateCommand,
  parseRemediateArgs,
  reviewRemediationPatch,
  gitApplyPatch,
  MAX_CHANGED_LINES,
} from "./remediate.js";
import type { RemediationPatchResponse } from "./lib/api-client.js";

const GOOD_DIFF = [
  "--- a/src/app.js",
  "+++ b/src/app.js",
  "@@ -1,3 +1,3 @@",
  " const a = 1;",
  "-const q = `SELECT * FROM t WHERE id = ${id}`;",
  "+const q = db.prepare('SELECT * FROM t WHERE id = ?');",
  " module.exports = a;",
  "",
].join("\n");

function ok(patchDiff: string, extra: Partial<RemediationPatchResponse> = {}) {
  return {
    success: true,
    patch: { id: "p1", findingId: "f1", patchDiff, status: "GENERATED" },
    explanation: "Use a parameterized query.",
    ...extra,
  } as RemediationPatchResponse;
}

describe("parseRemediateArgs", () => {
  it("defaults to suggest-only", () => {
    const args = parseRemediateArgs(["remediate", "f1"]);
    expect(args.findingId).toBe("f1");
    expect(args.apply).toBe(false);
  });

  it("only applies with the explicit flag", () => {
    expect(parseRemediateArgs(["remediate", "f1", "--apply"]).apply).toBe(true);
    expect(parseRemediateArgs(["remediate", "--base-url=http://x", "f1"]).baseUrl).toBe("http://x");
  });

  it("collects unknown flags", () => {
    expect(parseRemediateArgs(["remediate", "f1", "--force"]).unknown).toEqual(["--force"]);
  });
});

describe("reviewRemediationPatch", () => {
  it("accepts a small single-file patch", () => {
    const review = reviewRemediationPatch(GOOD_DIFF);
    expect(review).toMatchObject({
      ok: true,
      filePath: "src/app.js",
      hunks: 1,
      added: 1,
      removed: 1,
    });
  });

  it("rejects empty patches", () => {
    expect(reviewRemediationPatch("  ").ok).toBe(false);
  });

  it("rejects a second file hidden after the first hunk", () => {
    const diff =
      GOOD_DIFF +
      ["--- a/src/other.js", "+++ b/src/other.js", "@@ -1 +1 @@", "-a", "+b", ""].join("\n");
    const review = reviewRemediationPatch(diff);
    expect(review.ok).toBe(false);
    expect(review.reasons.join(" ")).toMatch(/exactly one file/);
  });

  it("treats a dashed line inside a hunk as content, not a new file", () => {
    const diff = [
      "--- a/x.sql",
      "+++ b/x.sql",
      "@@ -1,2 +1,2 @@",
      "--- comment",
      "+-- comment",
      " keep",
      "",
    ].join("\n");
    const review = reviewRemediationPatch(diff);
    expect(review.ok).toBe(true);
    expect(review.removed).toBe(1);
    expect(review.added).toBe(1);
  });

  it.each([
    [".env", "--- a/.env\n+++ b/.env"],
    ["traversal", "--- a/../etc/passwd\n+++ b/../etc/passwd"],
    ["absolute", "--- /etc/passwd\n+++ /etc/passwd"],
    ["git dir", "--- a/.git/config\n+++ b/.git/config"],
    ["node_modules", "--- a/node_modules/x/i.js\n+++ b/node_modules/x/i.js"],
  ])("rejects sensitive or escaping target: %s", (_name, headers) => {
    const review = reviewRemediationPatch(`${headers}\n@@ -1 +1 @@\n-a\n+b\n`);
    expect(review.ok).toBe(false);
  });

  it("rejects file creation, deletion, renames and mode changes", () => {
    const base = "--- a/x.js\n+++ b/x.js\n@@ -1 +1 @@\n-a\n+b\n";
    for (const head of [
      "new file mode 100644",
      "deleted file mode 100644",
      "rename from x.js",
      "old mode 100755",
    ]) {
      expect(reviewRemediationPatch(`diff --git a/x.js b/x.js\n${head}\n${base}`).ok).toBe(false);
    }
    expect(reviewRemediationPatch("--- /dev/null\n+++ b/new.js\n@@ -0,0 +1 @@\n+a\n").ok).toBe(
      false,
    );
  });

  it("rejects binary patches", () => {
    expect(reviewRemediationPatch("GIT binary patch\nliteral 10\n").ok).toBe(false);
  });

  it("rejects truncated hunks", () => {
    const review = reviewRemediationPatch("--- a/x.js\n+++ b/x.js\n@@ -1,5 +1,5 @@\n-a\n+b\n");
    expect(review.ok).toBe(false);
    expect(review.reasons.join(" ")).toMatch(/truncated/);
  });

  it("rejects patches over the changed-line bound", () => {
    const n = MAX_CHANGED_LINES + 1;
    const body = Array.from({ length: n }, (_, i) => `+line ${i}`);
    const diff = ["--- a/x.js", "+++ b/x.js", `@@ -0,0 +1,${n} @@`, ...body, ""].join("\n");
    const review = reviewRemediationPatch(diff);
    expect(review.ok).toBe(false);
    expect(review.reasons.join(" ")).toMatch(/more than/);
  });

  it("rejects patches that add a secret-looking value", () => {
    const diff =
      "--- a/x.js\n+++ b/x.js\n@@ -1 +1 @@\n-const k = process.env.K;\n+const k = 'AKIAIOSFODNN7EXAMPLE';\n";
    const review = reviewRemediationPatch(diff);
    expect(review.ok).toBe(false);
    expect(review.reasons.join(" ")).toMatch(/secret/);
  });
});

describe("handleRemediateCommand", () => {
  let dir: string;
  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-remediate-"));
    fs.mkdirSync(path.join(dir, "src"));
    fs.writeFileSync(path.join(dir, "src", "app.js"), "const a = 1;\n");
  });
  afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

  it("prints help without calling the API", async () => {
    const generate = vi.fn();
    const res = await handleRemediateCommand(["remediate", "--help"], { generate });
    expect(res.exitCode).toBe(0);
    expect(res.output).toContain("Suggest-only by default");
    expect(generate).not.toHaveBeenCalled();
  });

  it("requires a finding id and rejects unknown flags", async () => {
    const generate = vi.fn();
    expect((await handleRemediateCommand(["remediate"], { generate })).exitCode).toBe(1);
    expect(
      (await handleRemediateCommand(["remediate", "f1", "--yolo"], { generate })).exitCode,
    ).toBe(1);
    expect(generate).not.toHaveBeenCalled();
  });

  it("is suggest-only by default: shows the diff and never applies", async () => {
    const generate = vi.fn().mockResolvedValue(ok(GOOD_DIFF));
    const applyPatch = vi.fn();
    const res = await handleRemediateCommand(["remediate", "f1"], {
      generate,
      applyPatch,
      cwd: dir,
      env: {},
    });
    expect(res.exitCode).toBe(0);
    expect(res.output).toContain("db.prepare");
    expect(res.output).toContain("Nothing was changed");
    expect(res.output).toContain("not verified");
    expect(applyPatch).not.toHaveBeenCalled();
  });

  it("passes the token from the environment, never from argv", async () => {
    const generate = vi.fn().mockResolvedValue(ok(GOOD_DIFF));
    await handleRemediateCommand(["remediate", "f1", "--base-url", "http://api.test"], {
      generate,
      cwd: dir,
      env: { SECUREFLOW_API_TOKEN: " tok " },
    });
    expect(generate).toHaveBeenCalledWith("f1", { baseUrl: "http://api.test", authToken: "tok" });
  });

  it("applies only with --apply, after review", async () => {
    const generate = vi.fn().mockResolvedValue(ok(GOOD_DIFF, { verified: true }));
    const applyPatch = vi.fn();
    const res = await handleRemediateCommand(["remediate", "f1", "--apply"], {
      generate,
      applyPatch,
      cwd: dir,
      env: {},
    });
    expect(res.exitCode).toBe(0);
    expect(applyPatch).toHaveBeenCalledWith(GOOD_DIFF, dir);
    expect(res.output).toContain("Applied to the working tree");
    expect(res.output).not.toContain("not verified");
  });

  it("does not apply a rejected patch even with --apply", async () => {
    const generate = vi.fn().mockResolvedValue(ok("--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n-a\n+b\n"));
    const applyPatch = vi.fn();
    const res = await handleRemediateCommand(["remediate", "f1", "--apply"], {
      generate,
      applyPatch,
      cwd: dir,
      env: {},
    });
    expect(res.exitCode).toBe(1);
    expect(res.output).toContain("Patch rejected");
    expect(applyPatch).not.toHaveBeenCalled();
  });

  it("refuses to apply when the target file does not exist locally", async () => {
    const diff = GOOD_DIFF.replaceAll("src/app.js", "src/missing.js");
    const applyPatch = vi.fn();
    const res = await handleRemediateCommand(["remediate", "f1", "--apply"], {
      generate: vi.fn().mockResolvedValue(ok(diff)),
      applyPatch,
      cwd: dir,
      env: {},
    });
    expect(res.exitCode).toBe(1);
    expect(applyPatch).not.toHaveBeenCalled();
  });

  it("reports git apply failures as nothing changed", async () => {
    const res = await handleRemediateCommand(["remediate", "f1", "--apply"], {
      generate: vi.fn().mockResolvedValue(ok(GOOD_DIFF)),
      applyPatch: () => {
        throw new Error("patch does not apply");
      },
      cwd: dir,
      env: {},
    });
    expect(res.exitCode).toBe(1);
    expect(res.output).toContain("nothing was changed");
  });

  it("surfaces API failures and thrown errors", async () => {
    const failed = await handleRemediateCommand(["remediate", "f1"], {
      generate: vi
        .fn()
        .mockResolvedValue({
          success: false,
          error: "rate limited",
          code: "AI_RATE_LIMITED",
          retryable: true,
        }),
      cwd: dir,
      env: {},
    });
    expect(failed.exitCode).toBe(1);
    expect(failed.output).toContain("rate limited");
    const thrown = await handleRemediateCommand(["remediate", "f1", "--json"], {
      generate: vi.fn().mockRejectedValue(new Error("timed out")),
      cwd: dir,
      env: {},
    });
    expect(JSON.parse(thrown.output)).toMatchObject({
      success: false,
      applied: false,
      error: "timed out",
    });
  });

  it("strips terminal control characters from printed output", async () => {
    const diff = GOOD_DIFF.replace("db.prepare", "db.\u001b[2Jprepare");
    const res = await handleRemediateCommand(["remediate", "f1"], {
      generate: vi.fn().mockResolvedValue(ok(diff)),
      cwd: dir,
      env: {},
    });
    expect(res.output).not.toContain("\u001b");
  });

  it("emits JSON with applied=false by default", async () => {
    const res = await handleRemediateCommand(["remediate", "f1", "--json"], {
      generate: vi.fn().mockResolvedValue(ok(GOOD_DIFF)),
      cwd: dir,
      env: {},
    });
    expect(JSON.parse(res.output)).toMatchObject({
      success: true,
      applied: false,
      file: "src/app.js",
    });
  });
});

describe("gitApplyPatch (real git, temp repo)", () => {
  it("applies a clean patch and leaves the tree untouched when --check fails", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sf-gitapply-"));
    try {
      execFileSync("git", ["init", "-q"], { cwd: dir });
      fs.mkdirSync(path.join(dir, "src"));
      const file = path.join(dir, "src", "app.js");
      const original =
        "const a = 1;\nconst q = `SELECT * FROM t WHERE id = ${id}`;\nmodule.exports = a;\n";
      fs.writeFileSync(file, original);
      gitApplyPatch(GOOD_DIFF, dir);
      expect(fs.readFileSync(file, "utf8")).toContain("db.prepare");

      fs.writeFileSync(file, "totally different\n");
      expect(() => gitApplyPatch(GOOD_DIFF, dir)).toThrow();
      expect(fs.readFileSync(file, "utf8")).toBe("totally different\n");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
