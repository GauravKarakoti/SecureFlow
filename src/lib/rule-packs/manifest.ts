import crypto from "node:crypto";
import { z } from "zod";

export const RULE_PACK_SCHEMA_VERSION = "1.0" as const;

export const rulePackPermissionsSchema = z
  .object({
    readFiles: z.boolean().default(true),
    readPatch: z.boolean().default(true),
    readContent: z.boolean().default(false),
    emitAnnotations: z.boolean().default(true),
    network: z.boolean().default(false),
    filesystem: z.boolean().default(false),
    env: z.boolean().default(false),
    timeoutMs: z.number().int().positive().max(10_000).optional(),
    maxMemoryMb: z.number().int().positive().max(512).optional(),
  })
  .strict();

export type RulePackPermissions = z.infer<typeof rulePackPermissionsSchema>;

export const rulePackSignatureSchema = z
  .object({
    algorithm: z.enum(["ed25519", "hmac-sha256"]),
    keyId: z.string().min(1).max(64).optional(),
    value: z.string().min(16).max(4096),
  })
  .strict();

export type RulePackSignature = z.infer<typeof rulePackSignatureSchema>;

export const rulePackMetadataSchema = z
  .object({
    id: z
      .string()
      .min(2)
      .max(64)
      .regex(/^[a-z0-9][a-z0-9-_]*$/),
    name: z.string().min(2).max(120),
    version: z
      .string()
      .regex(/^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$/, "Version must be strict semver (x.y.z)"),
    author: z.string().min(1).max(100),
    description: z.string().min(1).max(500),
    signature: rulePackSignatureSchema.optional(),
  })
  .strict();

export const rulePackRuleSchema = z
  .object({
    id: z
      .string()
      .min(2)
      .max(80)
      .regex(/^[A-Z0-9][A-Z0-9_-]*$/),
    name: z.string().min(2).max(140),
    severity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW"]),
    cwe: z.string().max(32).optional(),
    languages: z.array(z.string().min(1).max(32)).max(20).optional(),
    remediation: z.string().min(1).max(1000).optional(),
    evaluate: z.string().min(1).max(32_000),
  })
  .strict();

export const rulePackTestCaseSchema = z
  .object({
    name: z.string().min(1).max(160),
    files: z
      .array(
        z
          .object({
            filename: z.string().min(1).max(300),
            patch: z.string().max(100_000),
            content: z.string().max(200_000).optional(),
          })
          .strict(),
      )
      .min(1)
      .max(25),
    expectedCount: z.number().int().min(0).max(500),
    expectedRuleIds: z.array(z.string()).optional(),
  })
  .strict();

export const rulePackSchema = z
  .object({
    schemaVersion: z.literal(RULE_PACK_SCHEMA_VERSION),
    metadata: rulePackMetadataSchema,
    permissions: rulePackPermissionsSchema,
    rules: z.array(rulePackRuleSchema).min(1).max(50),
    tests: z.array(rulePackTestCaseSchema).min(1).max(100),
  })
  .strict();

export type RulePack = z.infer<typeof rulePackSchema>;
export type RulePackRule = z.infer<typeof rulePackRuleSchema>;
export type RulePackTestCase = z.infer<typeof rulePackTestCaseSchema>;

export interface HostRulePackPolicy {
  lockedMode?: boolean;
  pinnedVersions?: Readonly<Record<string, string>>;
  trustedPublicKeys?: Readonly<Record<string, string>>;
  hmacSecrets?: Readonly<Record<string, string>>;
  allowReadContent?: boolean;
  maxTimeoutMs?: number;
  maxMemoryMb?: number;
  crlEntries?: readonly CrlEntry[];
  requireKeyId?: boolean;
  minSignedAtMs?: number;
}

export type PackVerificationFailureCode =
  | "INVALID_MANIFEST"
  | "PERMISSION_DENIED"
  | "VERSION_PIN_REQUIRED"
  | "VERSION_MISMATCH"
  | "SIGNATURE_REQUIRED"
  | "UNTRUSTED_KEY"
  | "INVALID_SIGNATURE"
  | "KEY_REVOKED"
  | "PACK_VERSION_YANKED";

export type RulePackVerifyResult =
  | {
      ok: true;
      pack: RulePack;
      grantedPermissions: RulePackPermissions;
      digest: string;
    }
  | {
      ok: false;
      packId: string;
      version?: string;
      code: PackVerificationFailureCode;
      error: string;
    };

export const DEFAULT_PACK_TIMEOUT_MS = 1_000;
export const DEFAULT_PACK_MEMORY_MB = 64;

function sortKeysRecursively(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortKeysRecursively);
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const val = (value as Record<string, unknown>)[key];
      if (val !== undefined) {
        out[key] = sortKeysRecursively(val);
      }
    }
    return out;
  }
  return value;
}

/**
 * Produces a deterministic canonical JSON payload excluding `metadata.signature`
 * so pack signing and verification are invariant to key ordering or whitespace.
 */
export function buildRulePackSigningPayload(pack: RulePack): string {
  const unsigned = {
    schemaVersion: pack.schemaVersion,
    metadata: {
      id: pack.metadata.id,
      name: pack.metadata.name,
      version: pack.metadata.version,
      author: pack.metadata.author,
      description: pack.metadata.description,
    },
    permissions: pack.permissions,
    rules: pack.rules,
    tests: pack.tests,
  };
  return JSON.stringify(sortKeysRecursively(unsigned));
}

export function computeRulePackDigest(pack: RulePack): string {
  return crypto
    .createHash("sha256")
    .update(buildRulePackSigningPayload(pack), "utf8")
    .digest("hex");
}

/**
 * Signs a RulePack using Ed25519 private key PEM or HMAC-SHA256 secret and
 * returns a copy with `metadata.signature` populated.
 */
export function signRulePack(
  pack: RulePack,
  signing: {
    algorithm: "ed25519" | "hmac-sha256";
    keyId?: string;
    secretOrPrivateKey: string;
  },
): RulePack {
  const payload = buildRulePackSigningPayload(pack);
  const signatureValue =
    signing.algorithm === "ed25519"
      ? crypto
          .sign(null, Buffer.from(payload, "utf8"), signing.secretOrPrivateKey)
          .toString("base64")
      : crypto
          .createHmac("sha256", signing.secretOrPrivateKey)
          .update(payload, "utf8")
          .digest("hex");

  return {
    ...pack,
    metadata: {
      ...pack.metadata,
      signature: {
        algorithm: signing.algorithm,
        ...(signing.keyId ? { keyId: signing.keyId } : {}),
        value: signatureValue,
      },
    },
  };
}

/**
 * Parses a rule pack manifest, enforces host permission boundaries (network,
 * filesystem, env are always forbidden), and verifies version pinning and
 * cryptographic signatures (mandatory when `lockedMode: true`).
 */
export function verifyRulePackManifest(
  rawPack: unknown,
  policy: HostRulePackPolicy = {},
): RulePackVerifyResult {
  const parsed = rulePackSchema.safeParse(rawPack);
  const rawMeta =
    rawPack &&
    typeof rawPack === "object" &&
    "metadata" in rawPack &&
    rawPack.metadata &&
    typeof rawPack.metadata === "object"
      ? (rawPack.metadata as Record<string, unknown>)
      : undefined;
  const rawId = typeof rawMeta?.id === "string" ? rawMeta.id : "unknown-pack";
  const rawVersion = typeof rawMeta?.version === "string" ? rawMeta.version : undefined;

  if (!parsed.success) {
    return {
      ok: false,
      packId: rawId,
      version: rawVersion,
      code: "INVALID_MANIFEST",
      error: `Invalid rule pack manifest: ${parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ")}`,
    };
  }

  const pack = parsed.data;
  const perms = pack.permissions;

  if (perms.network || perms.filesystem || perms.env) {
    const forbidden = [
      perms.network ? "network" : null,
      perms.filesystem ? "filesystem" : null,
      perms.env ? "env" : null,
    ].filter(Boolean);
    return {
      ok: false,
      packId: pack.metadata.id,
      version: pack.metadata.version,
      code: "PERMISSION_DENIED",
      error: `Rule pack '${pack.metadata.id}' requested forbidden capability(ies): ${forbidden.join(", ")}.`,
    };
  }

  const pinnedVersion = policy.pinnedVersions?.[pack.metadata.id];
  if (policy.lockedMode) {
    if (!pinnedVersion) {
      return {
        ok: false,
        packId: pack.metadata.id,
        version: pack.metadata.version,
        code: "VERSION_PIN_REQUIRED",
        error: `Locked mode requires explicit version pinning for rule pack '${pack.metadata.id}'.`,
      };
    }
  }
  if (pinnedVersion && pinnedVersion !== pack.metadata.version) {
    return {
      ok: false,
      packId: pack.metadata.id,
      version: pack.metadata.version,
      code: "VERSION_MISMATCH",
      error: `Rule pack '${pack.metadata.id}' version ${pack.metadata.version} does not match pinned version ${pinnedVersion}.`,
    };
  }

  const sig = pack.metadata.signature;
  if (policy.lockedMode && !sig) {
    return {
      ok: false,
      packId: pack.metadata.id,
      version: pack.metadata.version,
      code: "SIGNATURE_REQUIRED",
      error: `Locked mode requires a valid signature on rule pack '${pack.metadata.id}'.`,
    };
  }

  if (sig) {
    const crlCheck = verifyRulePackAgainstCrl(
      {
        keyId: sig.keyId,
        packId: pack.metadata.id,
        version: pack.metadata.version,
        algorithm: sig.algorithm,
        requireKeyId: policy.requireKeyId,
        minIssuedAtMs: policy.minSignedAtMs,
      },
      policy.crlEntries ?? [],
    );
    if (!crlCheck.valid) {
      return {
        ok: false,
        packId: pack.metadata.id,
        version: pack.metadata.version,
        code:
          crlCheck.code === "PACK_VERSION_YANKED"
            ? "PACK_VERSION_YANKED"
            : crlCheck.code === "KEY_ID_REQUIRED"
              ? "UNTRUSTED_KEY"
              : "KEY_REVOKED",
        error: crlCheck.reason ?? "Rule pack failed CRL revocation validation.",
      };
    }

    const keyLookup = sig.keyId || pack.metadata.id;
    const payload = buildRulePackSigningPayload(pack);

    if (sig.algorithm === "ed25519") {
      const publicKey = policy.trustedPublicKeys?.[keyLookup] ?? policy.trustedPublicKeys?.default;
      if (!publicKey) {
        return {
          ok: false,
          packId: pack.metadata.id,
          version: pack.metadata.version,
          code: "UNTRUSTED_KEY",
          error: `No trusted Ed25519 public key configured for '${keyLookup}'.`,
        };
      }
      let verified = false;
      try {
        verified = crypto.verify(
          null,
          Buffer.from(payload, "utf8"),
          publicKey,
          Buffer.from(sig.value, "base64"),
        );
      } catch {
        verified = false;
      }
      if (!verified) {
        return {
          ok: false,
          packId: pack.metadata.id,
          version: pack.metadata.version,
          code: "INVALID_SIGNATURE",
          error: `Ed25519 signature verification failed for rule pack '${pack.metadata.id}@${pack.metadata.version}'.`,
        };
      }
    } else {
      const secret = policy.hmacSecrets?.[keyLookup] ?? policy.hmacSecrets?.default;
      if (!secret) {
        return {
          ok: false,
          packId: pack.metadata.id,
          version: pack.metadata.version,
          code: "UNTRUSTED_KEY",
          error: `No trusted HMAC signing secret configured for '${keyLookup}'.`,
        };
      }
      const expectedHex = crypto.createHmac("sha256", secret).update(payload, "utf8").digest("hex");
      const providedBuf = Buffer.from(sig.value.toLowerCase(), "utf8");
      const expectedBuf = Buffer.from(expectedHex.toLowerCase(), "utf8");
      if (
        providedBuf.length !== expectedBuf.length ||
        !crypto.timingSafeEqual(providedBuf, expectedBuf)
      ) {
        return {
          ok: false,
          packId: pack.metadata.id,
          version: pack.metadata.version,
          code: "INVALID_SIGNATURE",
          error: `HMAC-SHA256 signature verification failed for rule pack '${pack.metadata.id}@${pack.metadata.version}'.`,
        };
      }
    }
  }

  const hostTimeoutCap = policy.maxTimeoutMs ?? DEFAULT_PACK_TIMEOUT_MS;
  const hostMemoryCap = policy.maxMemoryMb ?? DEFAULT_PACK_MEMORY_MB;

  const grantedPermissions: RulePackPermissions = {
    readFiles: perms.readFiles,
    readPatch: perms.readPatch,
    readContent: Boolean(perms.readContent && policy.allowReadContent),
    emitAnnotations: perms.emitAnnotations,
    network: false,
    filesystem: false,
    env: false,
    timeoutMs: Math.min(perms.timeoutMs ?? hostTimeoutCap, hostTimeoutCap),
    maxMemoryMb: Math.min(perms.maxMemoryMb ?? hostMemoryCap, hostMemoryCap),
  };

  return {
    ok: true,
    pack,
    grantedPermissions,
    digest: computeRulePackDigest(pack),
  };
}

import {
  diffRulePackCapabilities,
  verifyRulePackAgainstCrl,
  type CapabilityUpgradeDiff,
  type CrlEntry,
} from "./capability-crl-guard";

export function diffRulePackVersionCapabilities(
  previousPack: Pick<RulePack, "metadata" | "permissions">,
  nextPack: Pick<RulePack, "metadata" | "permissions">,
): CapabilityUpgradeDiff {
  return diffRulePackCapabilities(
    previousPack.permissions,
    nextPack.permissions,
    previousPack.metadata.version,
    nextPack.metadata.version,
  );
}
