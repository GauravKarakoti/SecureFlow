import { describe, expect, it } from "vitest";
import { validatePatchTargetPath } from "./transactional-patch-guard";
import { applyPatchWithPathGuard } from "./patch-applier";
import { verifyAndApplyMultiFileTransactionally } from "./multi-hunk-verifier";

describe("transactional-patch-guard", () => {
  it("blocks path traversal, null bytes, and protected .git/.env targets", () => {
    expect(validatePatchTargetPath("/repo", "../../etc/passwd")).toEqual({
      valid: false,
      reason: "PATH_TRAVERSAL_BLOCKED",
    });
    expect(validatePatchTargetPath("/repo", "/abs/path.ts")).toEqual({
      valid: false,
      reason: "PATH_TRAVERSAL_BLOCKED",
    });
    expect(validatePatchTargetPath("/repo", ".git/hooks/pre-commit")).toEqual({
      valid: false,
      reason: "PROTECTED_PATH_BLOCKED",
    });
    expect(validatePatchTargetPath("/repo", "config/.env")).toEqual({
      valid: false,
      reason: "PROTECTED_PATH_BLOCKED",
    });
    expect(validatePatchTargetPath("/repo", "src/a.ts\0.png")).toEqual({
      valid: false,
      reason: "NULL_BYTE_DETECTED",
    });
    expect(validatePatchTargetPath("/repo", "src/lib/safe.ts")).toEqual({
      valid: true,
      normalizedRelativePath: "src/lib/safe.ts",
    });
  });

  it("wires applyPatchWithPathGuard into patch-applier", () => {
    const blocked = applyPatchWithPathGuard(
      "/repo",
      "../secret.txt",
      "abc\n",
      "--- a/secret.txt\n+++ b/secret.txt\n@@ -1 +1 @@\n-abc\n+def\n",
    );
    expect(blocked.success).toBe(false);
    expect(blocked.blockedReason).toBe("PATH_TRAVERSAL_BLOCKED");

    const ok = applyPatchWithPathGuard(
      "/repo",
      "src/app.ts",
      "const a = 1;\n",
      "--- a/src/app.ts\n+++ b/src/app.ts\n@@ -1 +1 @@\n-const a = 1;\n+const a = 2;\n",
    );
    expect(ok.success).toBe(true);
    expect(ok.patchedContent).toBe("const a = 2;\n");
  });

  it("rolls back all multi-file mutations when any file fails verification", () => {
    const files = {
      "src/a.ts": "const x = 1;\n",
      "src/b.ts": "const y = 1;\n",
    };

    const rolledBack = verifyAndApplyMultiFileTransactionally("/repo", files, [
      {
        filePath: "src/a.ts",
        patch: "--- a/src/a.ts\n+++ b/src/a.ts\n@@ -1 +1 @@\n-const x = 1;\n+const x = 2;\n",
      },
      {
        filePath: "src/b.ts",
        patch: "--- a/src/b.ts\n+++ b/src/b.ts\n@@ -1 +1 @@\n-const WRONG = 99;\n+const y = 2;\n",
      },
    ]);

    expect(rolledBack.committed).toBe(false);
    expect(rolledBack.rolledBack).toBe(true);
    expect(rolledBack.failedFilePath).toBe("src/b.ts");
    expect(rolledBack.updatedFiles).toEqual(files);

    const committed = verifyAndApplyMultiFileTransactionally("/repo", files, [
      {
        filePath: "src/a.ts",
        patch: "--- a/src/a.ts\n+++ b/src/a.ts\n@@ -1 +1 @@\n-const x = 1;\n+const x = 2;\n",
      },
      {
        filePath: "src/b.ts",
        patch: "--- a/src/b.ts\n+++ b/src/b.ts\n@@ -1 +1 @@\n-const y = 1;\n+const y = 2;\n",
      },
    ]);
    expect(committed.committed).toBe(true);
    expect(committed.rolledBack).toBe(false);
    expect(committed.updatedFiles["src/a.ts"]).toBe("const x = 2;\n");
    expect(committed.updatedFiles["src/b.ts"]).toBe("const y = 2;\n");
  });
});
