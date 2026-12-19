"use client";

import { useState, useTransition } from "react";
import { toast } from "sonner";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { CheckCircle2, Plus, Send, Siren, Trash2, XCircle } from "lucide-react";
import {
  createIncidentAlertChannel,
  deleteIncidentAlertChannel,
  testIncidentAlertChannel,
  toggleIncidentAlertChannel,
  type IncidentAlertChannelView,
} from "@/lib/actions/incident-alert-channels";

const PROVIDER_LABELS: Record<IncidentAlertChannelView["provider"], string> = {
  pagerduty: "PagerDuty",
  opsgenie: "Opsgenie",
};

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;

interface IncidentAlertChannelsCardProps {
  initialChannels?: IncidentAlertChannelView[];
  canEdit?: boolean;
}

export default function IncidentAlertChannelsCard({
  initialChannels = [],
  canEdit = true,
}: IncidentAlertChannelsCardProps) {
  const [channels, setChannels] = useState<IncidentAlertChannelView[]>(initialChannels);
  const [provider, setProvider] = useState<"pagerduty" | "opsgenie">("pagerduty");
  const [region, setRegion] = useState<"us" | "eu">("us");
  const [apiKey, setApiKey] = useState("");
  const [name, setName] = useState("");
  const [minSeverity, setMinSeverity] = useState<(typeof SEVERITIES)[number]>("CRITICAL");
  const [organizationLogin, setOrganizationLogin] = useState("");
  const [isPending, startTransition] = useTransition();
  const [testingId, setTestingId] = useState<string | null>(null);

  const handleAdd = () => {
    if (!canEdit) return;
    if (!apiKey.trim()) {
      toast.error(
        provider === "pagerduty"
          ? "Please enter a PagerDuty Events API v2 routing key."
          : "Please enter an Opsgenie API key.",
      );
      return;
    }

    startTransition(async () => {
      try {
        const res = await createIncidentAlertChannel({
          provider,
          apiKey: apiKey.trim(),
          region,
          name: name.trim() || undefined,
          minSeverity,
          organizationLogin: organizationLogin.trim() || null,
        });

        if (!res.success || !res.channel) {
          toast.error(res.error || "Failed to add on-call destination.");
          return;
        }

        setChannels((prev) => [res.channel!, ...prev]);
        setApiKey("");
        setName("");
        setOrganizationLogin("");
        toast.success(`Added ${PROVIDER_LABELS[res.channel.provider]} incident destination.`);
      } catch (err: unknown) {
        toast.error(err instanceof Error ? err.message : "Failed to add on-call destination.");
      }
    });
  };

  const handleToggle = (channelId: string, enabled: boolean) => {
    if (!canEdit) return;
    setChannels((prev) => prev.map((c) => (c.id === channelId ? { ...c, enabled } : c)));
    startTransition(async () => {
      try {
        const res = await toggleIncidentAlertChannel(channelId, enabled);
        if (!res.success) {
          setChannels((prev) =>
            prev.map((c) => (c.id === channelId ? { ...c, enabled: !enabled } : c)),
          );
          toast.error(res.error || "Failed to update destination.");
        }
      } catch (err: unknown) {
        setChannels((prev) =>
          prev.map((c) => (c.id === channelId ? { ...c, enabled: !enabled } : c)),
        );
        toast.error(err instanceof Error ? err.message : "Failed to update destination.");
      }
    });
  };

  const handleDelete = (channelId: string) => {
    if (!canEdit) return;
    startTransition(async () => {
      try {
        const res = await deleteIncidentAlertChannel(channelId);
        if (res.success) {
          setChannels((prev) => prev.filter((c) => c.id !== channelId));
          toast.success("On-call destination removed.");
        } else {
          toast.error(res.error || "Failed to delete destination.");
        }
      } catch (err: unknown) {
        toast.error(err instanceof Error ? err.message : "Failed to delete destination.");
      }
    });
  };

  const handleTest = (channelId: string) => {
    if (!canEdit) return;
    setTestingId(channelId);
    startTransition(async () => {
      try {
        const res = await testIncidentAlertChannel(channelId);
        if (res.success) {
          setChannels((prev) =>
            prev.map((c) =>
              c.id === channelId
                ? { ...c, lastStatus: "SUCCESS", lastError: null, lastSentAt: new Date() }
                : c,
            ),
          );
          toast.success("Test incident alert sent successfully!");
        } else {
          setChannels((prev) =>
            prev.map((c) =>
              c.id === channelId
                ? {
                    ...c,
                    lastStatus: "FAILURE",
                    lastError: res.error || "Delivery failed",
                    lastSentAt: new Date(),
                  }
                : c,
            ),
          );
          toast.error(res.error || "Failed to deliver test incident alert.");
        }
      } catch (err: unknown) {
        toast.error(err instanceof Error ? err.message : "Failed to deliver test incident alert.");
      } finally {
        setTestingId(null);
      }
    });
  };

  return (
    <Card className="glass-card" data-testid="incident-alert-channels-card">
      <CardHeader>
        <div className="flex items-center gap-3">
          <div className="p-2 bg-rose-500/10 rounded-lg">
            <Siren className="w-5 h-5 text-rose-400" />
          </div>
          <div>
            <CardTitle>On-Call Incident Escalation (PagerDuty & Opsgenie)</CardTitle>
            <CardDescription>
              Route critical or high-severity findings directly to PagerDuty (Events API v2) or
              Opsgenie. Alerts are deduplicated per finding, omit secret values, and automatically
              resolve when findings are fixed or dismissed.
            </CardDescription>
          </div>
        </div>
      </CardHeader>
      <CardContent className="space-y-5">
        {canEdit && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 rounded-lg border border-border/70 bg-muted/20 p-4">
            <div className="space-y-1.5">
              <label
                htmlFor="incident-provider"
                className="text-xs font-medium text-muted-foreground uppercase tracking-wider"
              >
                Incident Provider
              </label>
              <select
                id="incident-provider"
                aria-label="Incident provider"
                value={provider}
                onChange={(e) => setProvider(e.target.value as "pagerduty" | "opsgenie")}
                className="h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-xs focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
              >
                <option value="pagerduty">PagerDuty (Events API v2)</option>
                <option value="opsgenie">Opsgenie (Alert API v2)</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="incident-region"
                className="text-xs font-medium text-muted-foreground uppercase tracking-wider"
              >
                API Region
              </label>
              <select
                id="incident-region"
                aria-label="Incident API region"
                value={region}
                onChange={(e) => setRegion(e.target.value as "us" | "eu")}
                className="h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-xs focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
              >
                <option value="us">US (Default)</option>
                <option value="eu">EU</option>
              </select>
            </div>

            <div className="space-y-1.5 md:col-span-2">
              <label
                htmlFor="incident-api-key"
                className="text-xs font-medium text-muted-foreground uppercase tracking-wider"
              >
                {provider === "pagerduty"
                  ? "PagerDuty Routing Key (Integration Key)"
                  : "Opsgenie API Key (GenieKey)"}
              </label>
              <Input
                id="incident-api-key"
                type="password"
                placeholder={
                  provider === "pagerduty"
                    ? "Enter 32-char PagerDuty Events API v2 routing key"
                    : "Enter Opsgenie GenieKey integration API key"
                }
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                className="font-mono text-sm"
                autoComplete="off"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="incident-name"
                className="text-xs font-medium text-muted-foreground uppercase tracking-wider"
              >
                Destination Name (Optional)
              </label>
              <Input
                id="incident-name"
                type="text"
                placeholder="e.g. AppSec Primary On-Call"
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="text-sm"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <label
                  htmlFor="incident-min-severity"
                  className="text-xs font-medium text-muted-foreground uppercase tracking-wider"
                >
                  Minimum Severity
                </label>
                <select
                  id="incident-min-severity"
                  aria-label="Incident minimum severity"
                  value={minSeverity}
                  onChange={(e) => setMinSeverity(e.target.value as (typeof SEVERITIES)[number])}
                  className="h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-xs focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                >
                  {SEVERITIES.map((sev) => (
                    <option key={sev} value={sev}>
                      {sev}
                    </option>
                  ))}
                </select>
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="incident-org"
                  className="text-xs font-medium text-muted-foreground uppercase tracking-wider"
                >
                  Org / Owner (Optional)
                </label>
                <Input
                  id="incident-org"
                  type="text"
                  placeholder="All repos"
                  value={organizationLogin}
                  onChange={(e) => setOrganizationLogin(e.target.value)}
                  className="text-sm"
                />
              </div>
            </div>

            <div className="md:col-span-2 flex justify-end">
              <Button
                onClick={handleAdd}
                disabled={isPending}
                className="gap-2"
                data-testid="add-incident-destination"
              >
                <Plus className="w-4 h-4" />
                {isPending ? "Saving..." : "Add On-Call Destination"}
              </Button>
            </div>
          </div>
        )}

        {channels.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No PagerDuty or Opsgenie destinations configured yet. Add one above to route critical
            findings into your on-call workflow.
          </p>
        ) : (
          <div className="space-y-3">
            {channels.map((channel) => (
              <div
                key={channel.id}
                className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-lg border border-border p-3.5"
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="font-medium text-sm">{channel.name}</span>
                    <Badge variant="outline" className="text-[10px] font-mono">
                      {PROVIDER_LABELS[channel.provider]}
                    </Badge>
                    <Badge variant="secondary" className="text-[10px] font-mono">
                      Min: {channel.minSeverity}
                    </Badge>
                    {channel.organizationLogin && (
                      <Badge variant="outline" className="text-[10px] font-mono">
                        Org: {channel.organizationLogin}
                      </Badge>
                    )}
                    {channel.lastStatus === "SUCCESS" && (
                      <span className="inline-flex items-center gap-1 text-[11px] text-emerald-400">
                        <CheckCircle2 className="w-3 h-3" /> Delivered
                      </span>
                    )}
                    {channel.lastStatus === "FAILURE" && (
                      <span
                        className="inline-flex items-center gap-1 text-[11px] text-red-400"
                        title={channel.lastError || "Delivery failed"}
                      >
                        <XCircle className="w-3 h-3" /> Failed
                      </span>
                    )}
                  </div>
                  <p className="text-xs font-mono text-muted-foreground truncate">
                    {channel.maskedDestination}
                  </p>
                  {channel.lastStatus === "FAILURE" && channel.lastError && (
                    <p
                      className="text-xs text-red-400 break-words"
                      data-testid={`incident-error-${channel.id}`}
                    >
                      {channel.lastError}
                    </p>
                  )}
                </div>

                {canEdit && (
                  <div className="flex items-center gap-2 shrink-0">
                    <Switch
                      checked={channel.enabled}
                      onCheckedChange={(checked) => handleToggle(channel.id, checked)}
                      disabled={isPending}
                      aria-label={`Toggle ${channel.name}`}
                    />
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => handleTest(channel.id)}
                      disabled={isPending && testingId === channel.id}
                      className="gap-1.5 text-xs"
                      data-testid={`test-incident-${channel.id}`}
                    >
                      <Send className="w-3.5 h-3.5" />
                      {testingId === channel.id ? "Testing..." : "Test alert"}
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => handleDelete(channel.id)}
                      disabled={isPending}
                      aria-label={`Delete ${channel.name}`}
                      className="text-muted-foreground hover:text-destructive"
                    >
                      <Trash2 className="w-4 h-4" />
                    </Button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
