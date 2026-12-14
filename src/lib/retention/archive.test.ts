import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { gunzipSync } from "node:zlib";
import { describe, it, expect, afterEach } from "vitest";
import {
  resolveRetentionArchiveDir,
  sanitizeArchiveValue,
  writeRetentionArchiveFile,
} from "./archive";
import { REDACTION_PLACEHOLDER } from "@/lib/armor/secret-masking";

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "secureflow-archive-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((dir) => fs.rm(dir, { recursive: true, force: true })));
});

describe("retention archive utilities (#2734)", () => {
  it("keeps archiving disabled (null) by default when unset or blank", () => {
    expect(resolveRetentionArchiveDir(undefined, {})).toBeNull();
    expect(resolveRetentionArchiveDir(undefined, { RETENTION_ARCHIVE_DIR: "" })).toBeNull();
    expect(resolveRetentionArchiveDir(undefined, { RETENTION_ARCHIVE_DIR: "   " })).toBeNull();
    expect(resolveRetentionArchiveDir(null, { RETENTION_ARCHIVE_DIR: "/tmp/a" })).toBeNull();
    expect(
      resolveRetentionArchiveDir(undefined, { RETENTION_ARCHIVE_DIR: " /var/archives " }),
    ).toBe("/var/archives");
  });

  it("masks secrets across strings, nested metadata, and credential keys", () => {
    const ghSecret = ["ghp", "1234567890abcdefghijklmnopqrstuvwxyz"].join("_");
    const awsKey = ["AKIA", "IOSFODNN7EXAMPLE"].join("");

    const masked = sanitizeArchiveValue({
      id: "f-1",
      codeSnippet: `const token = "${ghSecret}";`,
      explanation: `Found key ${awsKey}`,
      metadata: {
        webhookSecret: "short-secret",
        nested: {
          note: `Authorization: Bearer ${ghSecret}`,
        },
      },
      createdAt: new Date("2026-01-01T00:00:00.000Z"),
    }) as Record<string, any>;

    expect(masked.codeSnippet).toContain(REDACTION_PLACEHOLDER);
    expect(masked.codeSnippet).not.toContain(ghSecret);
    expect(masked.explanation).toContain(REDACTION_PLACEHOLDER);
    expect(masked.explanation).not.toContain(awsKey);
    expect(masked.metadata.webhookSecret).toBe(REDACTION_PLACEHOLDER);
    expect(masked.metadata.nested.note).not.toContain(ghSecret);
    expect(masked.createdAt).toBe("2026-01-01T00:00:00.000Z");
  });

  it("writes a valid gzipped JSONL file and propagates real write errors without leaving temp files", async () => {
    const dir = await makeTempDir();
    const ghSecret = ["ghp", "1234567890abcdefghijklmnopqrstuvwxyz"].join("_");

    const written = await writeRetentionArchiveFile({
      archiveDir: dir,
      filePrefix: "retention-archive",
      archivedAt: new Date("2026-08-16T12:00:00.000Z"),
      batchIndex: 1,
      records: [
        {
          recordType: "finding",
          retentionCutoff: "2026-05-18T12:00:00.000Z",
          data: {
            id: "f-1",
            type: "Secret",
            severity: "CRITICAL",
            fileLocation: "src/secret.ts",
            codeSnippet: `const gh = "${ghSecret}";`,
          },
        },
        {
          recordType: "auditLog",
          retentionCutoff: "2026-05-18T12:00:00.000Z",
          data: {
            id: "a-1",
            action: "SECRET_ROTATED",
            metadata: { token: "raw-token-value" },
          },
        },
      ],
    });

    expect(written).not.toBeNull();
    expect(written!.filePath.endsWith(".jsonl.gz")).toBe(true);
    expect(written!.recordCount).toBe(2);

    const gz = await fs.readFile(written!.filePath);
    const jsonl = gunzipSync(gz).toString("utf8");
    expect(jsonl).not.toContain(ghSecret);
    expect(jsonl).not.toContain("raw-token-value");

    const lines = jsonl
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line));
    expect(lines).toHaveLength(2);
    expect(lines[0]).toMatchObject({ recordType: "finding", data: { id: "f-1" } });
    expect(lines[1]).toMatchObject({ recordType: "auditLog", data: { id: "a-1" } });

    // Pointing archiveDir to a regular file triggers a real filesystem mkdir/ENOTDIR failure.
    await expect(
      writeRetentionArchiveFile({
        archiveDir: written!.filePath,
        filePrefix: "retention-archive",
        records: [
          {
            recordType: "finding",
            retentionCutoff: "2026-05-18T12:00:00.000Z",
            data: { id: "f-2" },
          },
        ],
      }),
    ).rejects.toThrow();
  });
});
