"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { KeyRound, ShieldCheck } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/hooks/use-toast";
import { confirmSecretRotation } from "@/lib/actions/secret-rotation";
import {
  MAX_ROTATION_NOTE_LENGTH,
  MIN_ROTATION_NOTE_LENGTH,
  type RotationState,
} from "@/lib/findings/secret-rotation.shared";

interface RotationConfirmationProps {
  repositoryId: string;
  fingerprint: string;
  state: Exclude<RotationState, null>;
  canTriage: boolean;
  confirmedAt?: string | null;
  confirmedBy?: string | null;
  note?: string | null;
}

/**
 * Detail-view control for #2466: a resolved secret is "Rotation pending" until
 * a triager confirms the credential was rotated or revoked.
 */
export function RotationConfirmation({
  repositoryId,
  fingerprint,
  state,
  canTriage,
  confirmedAt,
  confirmedBy,
  note,
}: RotationConfirmationProps) {
  const router = useRouter();
  const { toast } = useToast();
  const [isPending, startTransition] = useTransition();
  const [draft, setDraft] = useState("");
  const tooShort = draft.trim().length < MIN_ROTATION_NOTE_LENGTH;

  const submit = () => {
    startTransition(async () => {
      try {
        const res = await confirmSecretRotation({ repositoryId, fingerprint, note: draft });
        if (!res.ok) {
          toast({
            variant: "destructive",
            title: "Couldn't confirm rotation",
            description: res.error ?? "Please try again.",
          });
          return;
        }
        toast({ title: "Rotation confirmed" });
        setDraft("");
        router.refresh();
      } catch {
        toast({
          variant: "destructive",
          title: "Couldn't confirm rotation",
          description: "An unexpected error occurred. Please try again.",
        });
      }
    });
  };

  return (
    <div
      className="space-y-3 rounded-xl border border-white/5 bg-white/5 p-4"
      data-testid="rotation-confirmation"
    >
      <div className="flex items-center justify-between gap-2">
        <h4 className="text-xs font-bold uppercase tracking-widest text-muted-foreground">
          Secret rotation
        </h4>
        {state === "confirmed" ? (
          <Badge
            variant="outline"
            role="status"
            className="gap-1 border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
          >
            <ShieldCheck className="w-3 h-3" aria-hidden="true" />
            Rotation confirmed
          </Badge>
        ) : (
          <Badge
            variant="outline"
            role="status"
            className="gap-1 border-amber-500/30 bg-amber-500/10 text-amber-300"
          >
            <KeyRound className="w-3 h-3" aria-hidden="true" />
            Rotation pending
          </Badge>
        )}
      </div>

      {state === "confirmed" ? (
        <div className="space-y-1 text-xs text-muted-foreground">
          <p>
            Confirmed
            {confirmedBy ? ` by ${confirmedBy}` : ""}
            {confirmedAt ? ` on ${new Date(confirmedAt).toLocaleString()}` : ""}.
          </p>
          {note && <p className="whitespace-pre-wrap break-words">{note}</p>}
        </div>
      ) : (
        <>
          <p className="text-xs text-muted-foreground">
            The secret is no longer in the code, but that does not mean the credential was revoked.
            Confirm once it has been rotated.
          </p>
          {canTriage ? (
            <>
              <Textarea
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                maxLength={MAX_ROTATION_NOTE_LENGTH}
                placeholder="How was it rotated? (at least 5 characters, do not paste the secret)"
                aria-label="Rotation note"
                className="min-h-16 text-xs"
                data-testid="rotation-note"
              />
              <Button
                size="sm"
                onClick={submit}
                disabled={isPending || tooShort}
                data-testid="confirm-rotation-button"
              >
                {isPending ? "Confirming…" : "Confirm rotation"}
              </Button>
            </>
          ) : (
            <p className="text-xs text-amber-300">
              Read-only view: You need Triager or Admin permissions to confirm rotation.
            </p>
          )}
        </>
      )}
    </div>
  );
}
