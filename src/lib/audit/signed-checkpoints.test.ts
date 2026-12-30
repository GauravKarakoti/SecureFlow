import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AUDIT_LOG_GENESIS_HASH, computeAuditEntryHash } from "./hash-utils";
import {
  generateAuditCheckpointKeyPair,
  loadAuditCheckpointSignerFromEnv,
  signAuditChainCheckpoint,
  verifySignedChainCheckpoint,
  type AuditPublicKeyEntry,
} from "./signed-checkpoints";
import { verifyOfflineAuditExport, type ExportedAuditEntry } from "./offline-verifier";
import { publishAuditCheckpoint, runAuditCheckpointSweep } from "./checkpoint-job";
import { runOfflineVerifyCliFromFiles } from "../../../scripts/verify-audit-export";

function buildValidChainedExport(count: number): ExportedAuditEntry[] {
  const entries: ExportedAuditEntry[] = [];
  let previousHash = AUDIT_LOG_GENESIS_HASH;
  const baseMs = Date.UTC(2026, 10, 1, 12, 0, 0);

  for (let i = 0; i < count; i++) {
    const timestamp = new Date(baseMs + i * 60_000).toISOString();
    const action = i % 2 === 0 ? "SCAN_COMPLETED" : "POLICY_UPDATED";
    const resource = `acme/repo#${i + 1}`;
    const decision = i % 2 === 0 ? "PASS" : "BLOCKED";
    const userId = `user-${(i % 2) + 1}`;
    const metadata = { seq: i + 1, severity: "HIGH" };

    const entryHash = computeAuditEntryHash({
      previousHash,
      timestamp,
      action,
      resource,
      decision,
      userId,
      metadata,
    });

    entries.push({
      id: `aud-${i + 1}`,
      userId,
      actor: userId,
      action,
      resource,
      decision,
      metadata,
      timestamp,
      previousHash,
      entryHash,
    });

    previousHash = entryHash;
  }

  return entries;
}

const tempDirs: string[] = [];

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fs.rm(dir, { recursive: true, force: true });
  }
});

describe("Signed Audit Chain Checkpoints & Offline Verifier (#3260)", () => {
  it("verifies valid exports anchored by checkpoints signed across rotated keys", () => {
    const keyV1 = generateAuditCheckpointKeyPair("audit-2026-q3");
    const keyV2 = generateAuditCheckpointKeyPair("audit-2026-q4");

    const entries = buildValidChainedExport(5);

    const cp1 = signAuditChainCheckpoint({
      checkpointId: "chk-1",
      chainHead: entries[1]!.entryHash!,
      entryCount: 2,
      timestamp: "2026-11-01T12:05:00.000Z",
      signer: keyV1,
    });

    const cp2 = signAuditChainCheckpoint({
      checkpointId: "chk-2",
      chainHead: entries[4]!.entryHash!,
      previousChainHead: cp1.chainHead,
      entryCount: 5,
      timestamp: "2026-11-01T12:10:00.000Z",
      signer: keyV2,
    });

    const publicKeys: AuditPublicKeyEntry[] = [
      { keyId: keyV1.keyId, publicKeyPem: keyV1.publicKeyPem, status: "retired" },
      { keyId: keyV2.keyId, publicKeyPem: keyV2.publicKeyPem, status: "active" },
    ];

    const res = verifyOfflineAuditExport({
      entries,
      checkpoints: [cp1, cp2],
      publicKeys,
    });

    expect(res.valid).toBe(true);
    expect(res.verifiedEntries).toBe(5);
    expect(res.verifiedCheckpoints).toBe(2);
    expect(res.latestChainHead).toBe(entries[4]!.entryHash);
    expect(res.keyIdsUsed).toEqual(["audit-2026-q3", "audit-2026-q4"]);
  });

  it("detects entry modification even without database access", () => {
    const key = generateAuditCheckpointKeyPair("audit-v1");
    const entries = buildValidChainedExport(4);
    const cp = signAuditChainCheckpoint({
      chainHead: entries[3]!.entryHash!,
      entryCount: 4,
      signer: key,
    });

    const tampered = entries.map((e, idx) =>
      idx === 1 ? { ...e, decision: "PASS", metadata: { seq: 2, severity: "LOW" } } : e,
    );

    const res = verifyOfflineAuditExport({
      entries: tampered,
      checkpoints: [cp],
      publicKeys: [{ keyId: key.keyId, publicKeyPem: key.publicKeyPem, status: "active" }],
    });

    expect(res.valid).toBe(false);
    expect(res.failureCode).toBe("MODIFIED_ENTRY");
    expect(res.failedEntryId).toBe("aud-2");
    expect(res.failedEntryIndex).toBe(1);
  });

  it("detects full database hash-chain rewrite against externally signed checkpoint", () => {
    const key = generateAuditCheckpointKeyPair("audit-v1");
    const originalEntries = buildValidChainedExport(4);
    const externalCheckpoint = signAuditChainCheckpoint({
      checkpointId: "chk-external",
      chainHead: originalEntries[3]!.entryHash!,
      entryCount: 4,
      signer: key,
    });

    // Attacker with DB write access alters entry #2 and rewrites hashes for #2..#4 from genesis
    const rewritten: ExportedAuditEntry[] = [];
    let prev = AUDIT_LOG_GENESIS_HASH;
    for (let i = 0; i < originalEntries.length; i++) {
      const src = originalEntries[i]!;
      const action = i === 1 ? "TAMPERED_ADMIN_ACTION" : src.action;
      const hash = computeAuditEntryHash({
        previousHash: prev,
        timestamp: src.timestamp,
        action,
        resource: src.resource,
        decision: src.decision,
        userId: src.userId,
        metadata: src.metadata,
      });
      rewritten.push({ ...src, action, previousHash: prev, entryHash: hash });
      prev = hash;
    }

    const res = verifyOfflineAuditExport({
      entries: rewritten,
      checkpoints: [externalCheckpoint],
      publicKeys: [{ keyId: key.keyId, publicKeyPem: key.publicKeyPem, status: "active" }],
    });

    expect(res.valid).toBe(false);
    expect(res.failureCode).toBe("CHECKPOINT_HEAD_MISMATCH");
    expect(res.failedCheckpointId).toBe("chk-external");
  });

  it("detects leading, middle, and trailing deleted entries", () => {
    const key = generateAuditCheckpointKeyPair("audit-v1");
    const entries = buildValidChainedExport(4);
    const cp = signAuditChainCheckpoint({
      chainHead: entries[3]!.entryHash!,
      entryCount: 4,
      signer: key,
    });
    const publicKeys: AuditPublicKeyEntry[] = [
      { keyId: key.keyId, publicKeyPem: key.publicKeyPem, status: "active" },
    ];

    // Delete first entry
    const missingStart = verifyOfflineAuditExport({
      entries: entries.slice(1),
      checkpoints: [cp],
      publicKeys,
    });
    expect(missingStart.valid).toBe(false);
    expect(missingStart.failureCode).toBe("DELETED_ENTRIES");

    // Delete middle entry
    const missingMiddle = verifyOfflineAuditExport({
      entries: [entries[0]!, entries[1]!, entries[3]!],
      checkpoints: [cp],
      publicKeys,
    });
    expect(missingMiddle.valid).toBe(false);
    expect(missingMiddle.failureCode).toBe("DELETED_ENTRIES");
    expect(missingMiddle.failedEntryId).toBe("aud-4");

    // Delete trailing entry (below checkpoint entryCount)
    const missingEnd = verifyOfflineAuditExport({
      entries: entries.slice(0, 3),
      checkpoints: [cp],
      publicKeys,
    });
    expect(missingEnd.valid).toBe(false);
    expect(missingEnd.failureCode).toBe("DELETED_ENTRIES");
  });

  it("detects reordered entries including adjacent swaps", () => {
    const key = generateAuditCheckpointKeyPair("audit-v1");
    const entries = buildValidChainedExport(4);
    const cp = signAuditChainCheckpoint({
      chainHead: entries[3]!.entryHash!,
      entryCount: 4,
      signer: key,
    });

    const swapped = [entries[0]!, entries[2]!, entries[1]!, entries[3]!];
    const res = verifyOfflineAuditExport({
      entries: swapped,
      checkpoints: [cp],
      publicKeys: [{ keyId: key.keyId, publicKeyPem: key.publicKeyPem, status: "active" }],
    });

    expect(res.valid).toBe(false);
    expect(res.failureCode).toBe("REORDERED_ENTRIES");
  });

  it("rejects forged checkpoint signatures, unknown keys, revoked keys, and checkpoint regressions", () => {
    const key = generateAuditCheckpointKeyPair("audit-v1");
    const otherKey = generateAuditCheckpointKeyPair("audit-other");
    const entries = buildValidChainedExport(3);

    const cp = signAuditChainCheckpoint({
      checkpointId: "chk-valid",
      chainHead: entries[2]!.entryHash!,
      entryCount: 3,
      signer: key,
    });

    // Tampered checkpoint field with original signature
    const forgedSig = verifyOfflineAuditExport({
      entries,
      checkpoints: [{ ...cp, entryCount: 2 }],
      publicKeys: [{ keyId: key.keyId, publicKeyPem: key.publicKeyPem, status: "active" }],
    });
    expect(forgedSig.valid).toBe(false);
    expect(forgedSig.failureCode).toBe("INVALID_CHECKPOINT_SIGNATURE");

    // Unknown keyId
    const unknownKey = verifyOfflineAuditExport({
      entries,
      checkpoints: [cp],
      publicKeys: [
        { keyId: otherKey.keyId, publicKeyPem: otherKey.publicKeyPem, status: "active" },
      ],
    });
    expect(unknownKey.valid).toBe(false);
    expect(unknownKey.failureCode).toBe("UNKNOWN_SIGNING_KEY");

    // Revoked keyId
    const revokedKey = verifyOfflineAuditExport({
      entries,
      checkpoints: [cp],
      publicKeys: [{ keyId: key.keyId, publicKeyPem: key.publicKeyPem, status: "revoked" }],
    });
    expect(revokedKey.valid).toBe(false);
    expect(revokedKey.failureCode).toBe("REVOKED_SIGNING_KEY");

    // Regression across checkpoints (two validly signed checkpoints where count regresses)
    const cpEarlier = signAuditChainCheckpoint({
      checkpointId: "chk-earlier",
      chainHead: entries[0]!.entryHash!,
      entryCount: 1,
      timestamp: "2026-11-01T13:00:00.000Z",
      signer: key,
    });
    const regression = verifyOfflineAuditExport({
      entries,
      checkpoints: [cp, cpEarlier],
      publicKeys: [{ keyId: key.keyId, publicKeyPem: key.publicKeyPem, status: "active" }],
    });
    expect(regression.valid).toBe(false);
    expect(regression.failureCode).toBe("CHECKPOINT_REGRESSION");
  });

  it("loads rotating signer config, publishes externally to store/GitHub Release, and verifies via offline CLI", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "sf-audit-chk-"));
    tempDirs.push(tmpDir);

    const key1 = generateAuditCheckpointKeyPair("audit-2026-11");
    const key2 = generateAuditCheckpointKeyPair("audit-2026-12");

    const loaded = loadAuditCheckpointSignerFromEnv({
      AUDIT_CHECKPOINT_SIGNING_KEYS: JSON.stringify([
        { keyId: key1.keyId, privateKeyPem: key1.privateKeyPem, status: "retired" },
        {
          keyId: key2.keyId,
          privateKeyPem: key2.privateKeyPem,
          publicKeyPem: key2.publicKeyPem,
          status: "active",
        },
      ]),
    });
    expect(loaded?.keyId).toBe("audit-2026-12");

    const entries = buildValidChainedExport(3);
    const mockDb = {
      auditLog: {
        count: vi.fn().mockResolvedValue(3),
        findFirst: vi
          .fn()
          .mockResolvedValueOnce({
            entryHash: entries[2]!.entryHash,
            timestamp: new Date(entries[2]!.timestamp),
          })
          .mockResolvedValueOnce({
            timestamp: new Date(entries[0]!.timestamp),
          }),
      },
    };

    const fetchMock = vi
      .fn()
      // GitHub release lookup -> 404
      .mockResolvedValueOnce(new Response(null, { status: 404 }))
      // GitHub release create -> 201
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            upload_url: "https://uploads.github.com/repos/acme/sec/releases/1/assets{?name,label}",
          }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        ),
      )
      // Asset upload -> 201
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            browser_download_url:
              "https://github.com/acme/sec/releases/download/audit-checkpoints/chk.json",
          }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        ),
      );

    const { checkpoint, published } = await runAuditCheckpointSweep({
      dbClient: mockDb,
      signer: loaded!,
      sinks: {
        storeDir: tmpDir,
        githubRepo: "acme/sec",
        githubTag: "audit-checkpoints",
        githubToken: "ghs_test_token",
      },
      fetchFn: fetchMock as unknown as typeof fetch,
    });

    expect(checkpoint.entryCount).toBe(3);
    expect(checkpoint.chainHead).toBe(entries[2]!.entryHash);
    expect(checkpoint.keyId).toBe("audit-2026-12");
    expect(published.storeFiles?.length).toBe(3);
    expect(published.githubAssetUrl).toContain("releases/download/audit-checkpoints");
    expect(
      verifySignedChainCheckpoint(checkpoint, [
        { keyId: key2.keyId, publicKeyPem: key2.publicKeyPem, status: "active" },
      ]).valid,
    ).toBe(true);

    // Export entries to NDJSON file and run database-free CLI verifier
    const exportPath = path.join(tmpDir, "export.ndjson");
    await fs.writeFile(exportPath, entries.map((e) => JSON.stringify(e)).join("\n") + "\n", "utf8");

    const cliRes = await runOfflineVerifyCliFromFiles({
      exportPath,
      checkpointsPath: path.join(tmpDir, "checkpoints.jsonl"),
      publicKeysPath: path.join(tmpDir, "public-keys.json"),
    });
    expect(cliRes.valid).toBe(true);
    expect(cliRes.verifiedEntries).toBe(3);
    expect(cliRes.verifiedCheckpoints).toBe(1);
    expect(cliRes.latestChainHead).toBe(entries[2]!.entryHash);

    // Tamper export file directly on disk and re-run CLI verifier
    const tamperedPath = path.join(tmpDir, "export-tampered.json");
    await fs.writeFile(
      tamperedPath,
      JSON.stringify([entries[0], entries[2], entries[1]], null, 2),
      "utf8",
    );
    const cliTampered = await runOfflineVerifyCliFromFiles({
      exportPath: tamperedPath,
      checkpointsPath: path.join(tmpDir, "checkpoints.jsonl"),
      publicKeysPath: path.join(tmpDir, "public-keys.json"),
    });
    expect(cliTampered.valid).toBe(false);
    expect(cliTampered.failureCode).toBe("REORDERED_ENTRIES");
  });

  it("publishes signed checkpoints to an external HTTP store with bearer auth", async () => {
    const key = generateAuditCheckpointKeyPair("audit-ext");
    const entries = buildValidChainedExport(2);
    const cp = signAuditChainCheckpoint({
      chainHead: entries[1]!.entryHash!,
      entryCount: 2,
      signer: key,
    });

    const fetchMock = vi.fn().mockResolvedValueOnce(new Response(null, { status: 202 }));
    const published = await publishAuditCheckpoint(
      cp,
      {
        externalUrl: "https://witness.example.com/checkpoints",
        externalBearerToken: "ext-token-123",
      },
      { fetchFn: fetchMock as unknown as typeof fetch },
    );

    expect(published.externalStatus).toBe(202);
    expect(fetchMock).toHaveBeenCalledWith(
      "https://witness.example.com/checkpoints",
      expect.objectContaining({
        method: "POST",
        headers: expect.objectContaining({
          Authorization: "Bearer ext-token-123",
          "Content-Type": "application/json",
        }),
      }),
    );
  });
});
