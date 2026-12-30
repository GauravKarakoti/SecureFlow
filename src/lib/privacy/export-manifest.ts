/**
 * Streaming GDPR data-portability export assembler with secret-field stripping
 * and per-section SHA-256 manifest (#2791).
 */
import crypto from "node:crypto";
import {
  verifyPrivacyExportCompleteness,
  type ExportCompletenessResult,
} from "./gdpr-session-verifier";
import {
  verifyExportManifestAgainstErasurePolicy,
  type ErasureTombstoneRegistry,
  type VerifyExportManifestPolicyResult,
} from "./tombstone-completeness-guard";

export interface ExportSectionDigest {
  section: string;
  itemCount: number;
  sha256: string;
}

export interface PrivacyExportManifest {
  algorithm: "sha256";
  sections: ExportSectionDigest[];
  archiveSha256: string;
}

const SENSITIVE_FIELD_NAMES = new Set([
  "passwordHash",
  "secretDigest",
  "accessToken",
  "refreshToken",
  "webhookSecret",
  "privateKey",
  "keyHash",
]);

export function stripSensitiveExportFields<T>(value: T): T {
  if (Array.isArray(value)) {
    return value.map((item) => stripSensitiveExportFields(item)) as unknown as T;
  }
  if (value && typeof value === "object" && !(value instanceof Date)) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_FIELD_NAMES.has(k)) continue;
      out[k] = stripSensitiveExportFields(v);
    }
    return out as T;
  }
  return value;
}

function sha256Hex(payload: string): string {
  return crypto.createHash("sha256").update(payload, "utf8").digest("hex");
}

export function buildPrivacyExportManifest(
  archive: Record<string, unknown>,
): PrivacyExportManifest {
  const sectionNames = Object.keys(archive).sort((a, b) => a.localeCompare(b));
  const sections: ExportSectionDigest[] = sectionNames.map((section) => {
    const val = archive[section];
    const itemCount = Array.isArray(val) ? val.length : val ? 1 : 0;
    return {
      section,
      itemCount,
      sha256: sha256Hex(JSON.stringify(val ?? null)),
    };
  });

  const archiveSha256 = sha256Hex(
    sections.map((s) => `${s.section}:${s.sha256}`).join("|"),
  );

  return {
    algorithm: "sha256",
    sections,
    archiveSha256,
  };
}

export function createPrivacyExportStream(
  archive: Record<string, unknown>,
  chunkSizeBytes = 16_384,
): ReadableStream<Uint8Array> {
  const sanitized = stripSensitiveExportFields(archive);
  const manifest = buildPrivacyExportManifest(sanitized);
  const payload = JSON.stringify({ ...sanitized, manifest }, null, 2);
  const encoder = new TextEncoder();
  const bytes = encoder.encode(payload);
  const size = Math.max(256, Math.floor(chunkSizeBytes));

  let offset = 0;
  return new ReadableStream<Uint8Array>({
    pull(controller) {
      if (offset >= bytes.byteLength) {
        controller.close();
        return;
      }
      const next = bytes.subarray(offset, Math.min(bytes.byteLength, offset + size));
      offset += next.byteLength;
      controller.enqueue(next);
    },
  });
}

/**
 * Verifies that a GDPR privacy export manifest covers all required data
 * domains with valid SHA-256 digests prior to download release.
 */
export function verifyGdprExportManifest(
  manifest: PrivacyExportManifest,
  requiredDomains?: readonly string[],
): ExportCompletenessResult {
  return verifyPrivacyExportCompleteness(manifest, requiredDomains);
}

export function verifyExportManifestWithTombstonePolicy(
  manifest: PrivacyExportManifest,
  options?: {
    installationId?: string;
    repositoryIds?: readonly string[];
    tombstoneRegistry?: ErasureTombstoneRegistry;
    nowMs?: number;
  },
): VerifyExportManifestPolicyResult {
  return verifyExportManifestAgainstErasurePolicy(manifest, options);
}
