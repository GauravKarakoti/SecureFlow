/**
 * Secret rotation confirmation (#2466)
 *
 * A secret that disappears from a pull request is not necessarily a secret that
 * was rotated: the credential may still be valid. Auto-resolve therefore only
 * records "removed from code". This module holds the pieces that separate that
 * state from "a person confirmed the credential was rotated or revoked":
 *
 *   - `getRotationState` derives the label shown in the UI (never stored).
 *   - `redactRotationNote` strips secret-like values from the note before it is
 *     stored or logged.
 *   - `reopenReintroducedSecrets` reopens a resolved SECRET finding (and clears
 *     the confirmation) when the same fingerprint is detected again. Both scan
 *     paths (queue worker and scan engine) call it.
 *
 * Nothing here calls a provider API: SecureFlow does not test whether a
 * credential is live. The confirmation is a human attestation with an audit
 * trail.
 */

import prisma from "@/lib/prisma";
import { maskSecretValue, sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { invalidateCachedUserFilters } from "@/lib/audit/user-filter-cache";
import { scrubCredentials } from "@/lib/redaction";
import { normalizeFindingTypeEnum } from "@/lib/finding-taxonomy";
import {
  scoreSecretRotationUrgency,
  type SecretRotationUrgencyInput,
  type SecretRotationUrgencyScore,
} from "./rotation-urgency";

export const MIN_ROTATION_NOTE_LENGTH = 5;
export const MAX_ROTATION_NOTE_LENGTH = 500;

export type RotationState = "pending" | "confirmed" | null;

export interface RotationStateInput {
  type?: string | null;
  status?: string | null;
  rotationConfirmedAt?: Date | string | null;
}

/**
 * Rotation label for a finding.
 *
 * Only a RESOLVED finding of type SECRET has one: `pending` until somebody
 * confirms, `confirmed` afterwards. Every other finding, including a dismissed
 * secret, has none.
 */
export function getRotationState(input: RotationStateInput): RotationState {
  if (input.type !== "SECRET" || input.status !== "RESOLVED") return null;
  return input.rotationConfirmedAt ? "confirmed" : "pending";
}

/**
 * Remove secret-like values from a free-text note. Applied before the note is
 * stored and before it reaches the audit log.
 */
export function redactRotationNote(note: string): string {
  const scrubbed = maskSecretValue(scrubCredentials(note));
  return scrubbed.length > MAX_ROTATION_NOTE_LENGTH
    ? scrubbed.slice(0, MAX_ROTATION_NOTE_LENGTH)
    : scrubbed;
}

/** Fields that clear a confirmation. Spread into a triage update that leaves RESOLVED. */
export const CLEAR_ROTATION_FIELDS = {
  rotationConfirmedAt: null,
  rotationConfirmedById: null,
  rotationNote: null,
} as const;

/**
 * Update fields that clear the rotation confirmation whenever a triage status
 * is written that is not RESOLVED. A confirmation only describes a resolved
 * secret, so it must not survive a move back to Open or a dismissal.
 */
export function rotationFieldsForStatus(status: string): Partial<typeof CLEAR_ROTATION_FIELDS> {
  return status === "RESOLVED" ? {} : { ...CLEAR_ROTATION_FIELDS };
}

export interface ReopenSecretsOptions {
  repositoryId: string;
  /** Findings detected in the current scan. */
  currentFindings: Array<{ fingerprint?: string; type?: string }>;
  userId?: string;
  repoFullName?: string;
  /** Injected db client for testing. */
  db?: typeof prisma;
}

export interface ReopenSecretsResult {
  reopenedCount: number;
  reopenedFingerprints: string[];
}

/**
 * Reopen resolved SECRET findings whose fingerprint was detected again.
 *
 * The secret is back in the code, so any earlier "removed" or "rotated" claim
 * no longer holds: the triage row returns to OPEN and the confirmation is
 * cleared. Findings of other types, and findings that are not RESOLVED
 * (including dismissed ones), are left exactly as they were.
 */
export async function reopenReintroducedSecrets(
  options: ReopenSecretsOptions,
): Promise<ReopenSecretsResult> {
  const { repositoryId, currentFindings, userId, repoFullName = "", db = prisma } = options;
  const empty: ReopenSecretsResult = { reopenedCount: 0, reopenedFingerprints: [] };

  if (!repositoryId) return empty;

  const secretFingerprints = [
    ...new Set(
      currentFindings
        .filter(
          (f) =>
            typeof f.fingerprint === "string" &&
            f.fingerprint &&
            normalizeFindingTypeEnum(f.type) === "SECRET",
        )
        .map((f) => f.fingerprint as string),
    ),
  ];
  if (secretFingerprints.length === 0) return empty;

  const resolved = (await db.findingTriage.findMany({
    where: {
      repositoryId,
      fingerprint: { in: secretFingerprints },
      status: "RESOLVED",
    },
    select: { fingerprint: true, rotationConfirmedAt: true },
  })) as Array<{ fingerprint: string; rotationConfirmedAt: Date | null }>;

  const reopenedFingerprints: string[] = [];
  for (const row of resolved) {
    // Guarded on status so a concurrent triage change is not overwritten.
    const { count } = await db.findingTriage.updateMany({
      where: { repositoryId, fingerprint: row.fingerprint, status: "RESOLVED" },
      data: {
        status: "OPEN",
        resolvedAt: null,
        resolvedCommitSha: null,
        note: "Secret detected again after it was resolved",
        ...CLEAR_ROTATION_FIELDS,
      },
    });
    if (count === 0) continue;
    reopenedFingerprints.push(row.fingerprint);

    if (userId) {
      await db.auditLog.create({
        data: sanitizeAuditLogInput({
          userId,
          action: "Secret Reintroduced",
          resource: `${repoFullName || repositoryId}:${row.fingerprint.slice(0, 12)}`,
          decision: "OPEN",
          metadata: {
            repositoryId,
            fingerprint: row.fingerprint,
            previousStatus: "RESOLVED",
            rotationWasConfirmed: Boolean(row.rotationConfirmedAt),
            rotationConfirmationCleared: true,
          },
        }),
      });
    }
  }

  if (userId && reopenedFingerprints.length > 0) {
    invalidateCachedUserFilters(userId);
  }

  return { reopenedCount: reopenedFingerprints.length, reopenedFingerprints };
}

/**
 * Ranks unrotated secret findings by urgency score descending, keeping
 * already-rotated secrets at the bottom.
 */
export function prioritizeSecretRotations(
  inputs: readonly SecretRotationUrgencyInput[],
): SecretRotationUrgencyScore[] {
  return inputs
    .map(scoreSecretRotationUrgency)
    .sort((a, b) => b.urgencyScore - a.urgencyScore || a.id.localeCompare(b.id));
}
