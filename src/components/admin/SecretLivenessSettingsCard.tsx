"use client";

import React, { useState, useTransition } from "react";
import { toast } from "sonner";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { KeyRound, Save } from "lucide-react";
import { updateSecretLivenessVerification } from "@/lib/actions/installation-settings";
import { REQUIRED_LIVENESS_ACKNOWLEDGEMENT_PHRASE } from "@/lib/security/secret-liveness";

interface SecretLivenessSettingsCardProps {
  installationId?: string;
  initialEnabled?: boolean;
  initialAcknowledgedAt?: string | null;
  initialAcknowledgedText?: string | null;
}

export function SecretLivenessSettingsCard({
  installationId = "default",
  initialEnabled = false,
  initialAcknowledgedAt = null,
  initialAcknowledgedText = null,
}: SecretLivenessSettingsCardProps) {
  const [enabled, setEnabled] = useState(initialEnabled);
  const [ackText, setAckText] = useState(initialAcknowledgedText ?? "");
  const [acknowledgedAt, setAcknowledgedAt] = useState<string | null>(initialAcknowledgedAt);
  const [isPending, startTransition] = useTransition();

  const handleSave = () => {
    startTransition(async () => {
      try {
        const res = await updateSecretLivenessVerification({
          installationId,
          enabled,
          acknowledgementText: ackText,
        });
        if (!res.ok) {
          toast.error(res.error || "Acknowledgement is required to enable secret liveness checks");
          return;
        }
        setAcknowledgedAt(res.settings?.secretLivenessAcknowledgedAt ?? null);
        toast.success(
          enabled
            ? "Enabled read-only secret liveness verification for this installation."
            : "Disabled secret liveness verification.",
        );
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "Failed to update verification setting");
      }
    });
  };

  return (
    <Card className="lg:col-span-2">
      <CardHeader className="pb-3">
        <div className="flex items-center justify-between flex-wrap gap-2">
          <CardTitle className="text-base flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-primary" />
            Secret Key Liveness Verification (Opt-In)
          </CardTitle>
          <Badge variant={enabled ? "default" : "secondary"} className="text-[11px] font-mono">
            {enabled ? "ENABLED" : "DISABLED BY DEFAULT"}
          </Badge>
        </div>
        <CardDescription>
          When opted in, detected credentials for allowlisted providers (GitHub, Stripe, Slack, npm,
          OpenAI, Hugging Face) undergo minimal, read-only, rate-limited checks to classify{" "}
          <code>active</code>, <code>inactive</code>, or <code>unknown</code> status. Secrets are
          never logged or stored and results are cached briefly by SHA-256 hash.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex items-center justify-between p-3 rounded-lg border border-border">
          <div className="space-y-0.5">
            <Label htmlFor="secret-liveness-toggle" className="text-sm font-medium">
              Enable Read-Only Provider Liveness Checks
            </Label>
            <p className="text-xs text-muted-foreground">
              Downgrades revoked/inactive keys to LOW severity and flags active keys as CRITICAL.
            </p>
          </div>
          <Switch
            id="secret-liveness-toggle"
            checked={enabled}
            onCheckedChange={setEnabled}
            data-testid="secret-liveness-toggle"
          />
        </div>

        <div className="space-y-1.5">
          <Label htmlFor="secret-liveness-ack" className="text-xs font-mono">
            Operator Acknowledgement (type <code>{REQUIRED_LIVENESS_ACKNOWLEDGEMENT_PHRASE}</code>)
          </Label>
          <Input
            id="secret-liveness-ack"
            value={ackText}
            onChange={(e) => setAckText(e.target.value)}
            placeholder={REQUIRED_LIVENESS_ACKNOWLEDGEMENT_PHRASE}
            className="font-mono text-xs"
            data-testid="secret-liveness-ack-input"
          />
          {acknowledgedAt && (
            <p className="text-[11px] font-mono text-muted-foreground">
              Acknowledged at: {acknowledgedAt}
            </p>
          )}
        </div>

        <div className="flex justify-end">
          <Button
            type="button"
            size="sm"
            onClick={handleSave}
            disabled={isPending}
            className="gap-1.5"
            data-testid="save-secret-liveness-btn"
          >
            <Save className="w-3.5 h-3.5" />
            {isPending ? "Saving..." : "Save Liveness Verification Setting"}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
