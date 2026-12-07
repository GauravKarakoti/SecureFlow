"use server";

import prisma from "@/lib/prisma";
import { auth } from "@/auth";
import { revalidatePath } from "next/cache";
import { sanitizeAuditLogInput } from "@/lib/audit/minimization";
import { invalidateCachedUserFilters } from "@/lib/audit/user-filter-cache";
import { can } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { MIN_ROTATION_NOTE_LENGTH, redactRotationNote } from "@/lib/findings/secret-rotation";

export interface ConfirmSecretRotationInput {
  repositoryId: string;
  fingerprint: string;
  note: string;
}

export interface ConfirmSecretRotationResult {
  ok: boolean;
  error?: string;
}

/**
 * Record that the credential behind a resolved SECRET finding was rotated or
 * revoked (#2466). SecureFlow does not check the credential: this is a person's
 * attestation, stored with who, when and a redacted note, and audit logged.
 *
 * Refused, with nothing changed, when the caller is not signed in, lacks the
 * triage permission, does not own the repository, the finding is not a SECRET,
 * is not RESOLVED, or the rotation was already confirmed.
 */
export async function confirmSecretRotation(
  input: ConfirmSecretRotationInput,
): Promise<ConfirmSecretRotationResult> {
  const session = await auth();
  if (!session?.user?.id) {
    return { ok: false, error: "Not authenticated" };
  }
  const userId = session.user.id;

  const repositoryId = input?.repositoryId;
  const fingerprint = input?.fingerprint;
  if (!repositoryId || !fingerprint) {
    return { ok: false, error: "Missing finding reference" };
  }

  const rawNote = typeof input.note === "string" ? input.note.trim() : "";
  if (rawNote.length < MIN_ROTATION_NOTE_LENGTH) {
    return {
      ok: false,
      error: `Note must be at least ${MIN_ROTATION_NOTE_LENGTH} characters`,
    };
  }

  const effectiveUser = await resolveUserWithOrgRole(session.user);
  if (!can(effectiveUser, repositoryId, "findings:restore")) {
    return { ok: false, error: "Permission denied: your role does not allow triaging findings" };
  }

  const repo = await prisma.repository.findFirst({
    where: { id: repositoryId, userId },
    select: { id: true, fullName: true },
  });
  if (!repo) {
    return { ok: false, error: "Repository not found" };
  }

  const secretFinding = await prisma.finding.findFirst({
    where: {
      fingerprint,
      type: "SECRET",
      scanResult: { pullRequest: { repositoryId } },
    },
    select: { id: true },
  });
  if (!secretFinding) {
    return { ok: false, error: "Rotation can only be confirmed for a secret finding" };
  }

  const triage = await prisma.findingTriage.findUnique({
    where: { repositoryId_fingerprint: { repositoryId, fingerprint } },
    select: { status: true, rotationConfirmedAt: true },
  });
  if (!triage || triage.status !== "RESOLVED") {
    return { ok: false, error: "Only a resolved finding can be confirmed as rotated" };
  }
  if (triage.rotationConfirmedAt) {
    return { ok: false, error: "Rotation is already confirmed" };
  }

  const note = redactRotationNote(rawNote);
  const confirmedAt = new Date();

  // Guarded on the state we just read, so a concurrent reopen or confirmation
  // changes nothing.
  const { count } = await prisma.findingTriage.updateMany({
    where: { repositoryId, fingerprint, status: "RESOLVED", rotationConfirmedAt: null },
    data: {
      rotationConfirmedAt: confirmedAt,
      rotationConfirmedById: userId,
      rotationNote: note,
    },
  });
  if (count === 0) {
    return { ok: false, error: "The finding changed; reload and try again" };
  }

  await prisma.auditLog.create({
    data: sanitizeAuditLogInput({
      userId,
      action: "Secret Rotation Confirmed",
      resource: `${repo.fullName}:${fingerprint.slice(0, 12)}`,
      decision: "ROTATION_CONFIRMED",
      metadata: {
        repositoryId,
        fingerprint,
        note,
        confirmedAt: confirmedAt.toISOString(),
      },
    }),
  });

  invalidateCachedUserFilters(userId);
  revalidatePath("/dashboard/findings");
  revalidatePath("/dashboard");

  return { ok: true };
}
