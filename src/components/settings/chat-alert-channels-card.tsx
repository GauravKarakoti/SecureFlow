"use client";

import { useState, useTransition } from "react";
import { toast } from "sonner";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { BellRing, CheckCircle2, Plus, Send, Trash2, XCircle } from "lucide-react";
import {
  createChatAlertChannel,
  deleteChatAlertChannel,
  testChatAlertChannel,
  toggleChatAlertChannel,
  type ChatAlertChannelView,
} from "@/lib/actions/chat-alert-channels";

const PROVIDER_LABELS: Record<ChatAlertChannelView["provider"], string> = {
  slack: "Slack",
  discord: "Discord",
  teams: "Microsoft Teams",
};

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;

interface ChatAlertChannelsCardProps {
  initialChannels?: ChatAlertChannelView[];
}

export default function ChatAlertChannelsCard({
  initialChannels = [],
}: ChatAlertChannelsCardProps) {
  const [channels, setChannels] = useState<ChatAlertChannelView[]>(initialChannels);
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [minSeverity, setMinSeverity] = useState<(typeof SEVERITIES)[number]>("HIGH");
  const [organizationLogin, setOrganizationLogin] = useState("");
  const [isPending, startTransition] = useTransition();
  const [testingId, setTestingId] = useState<string | null>(null);

  const handleAdd = () => {
    if (!url.trim()) {
      toast.error("Please enter a Slack, Discord, or Microsoft Teams webhook URL.");
      return;
    }

    startTransition(async () => {
      try {
        const res = await createChatAlertChannel({
          name: name.trim() || undefined,
          url: url.trim(),
          minSeverity,
          organizationLogin: organizationLogin.trim() || null,
        });

        if (!res.success || !res.channel) {
          toast.error(res.error || "Failed to add chat alert channel.");
          return;
        }

        setChannels((prev) => [res.channel!, ...prev]);
        setName("");
        setUrl("");
        setOrganizationLogin("");
        toast.success(`Added ${PROVIDER_LABELS[res.channel.provider]} alert channel.`);
      } catch (err: unknown) {
        toast.error(err instanceof Error ? err.message : "Failed to add chat alert channel.");
      }
    });
  };

  const handleToggle = (channelId: string, enabled: boolean) => {
    setChannels((prev) => prev.map((c) => (c.id === channelId ? { ...c, enabled } : c)));
    startTransition(async () => {
      try {
        const res = await toggleChatAlertChannel(channelId, enabled);
        if (!res.success) {
          setChannels((prev) =>
            prev.map((c) => (c.id === channelId ? { ...c, enabled: !enabled } : c)),
          );
          toast.error(res.error || "Failed to update channel.");
        }
      } catch (err: unknown) {
        setChannels((prev) =>
          prev.map((c) => (c.id === channelId ? { ...c, enabled: !enabled } : c)),
        );
        toast.error(err instanceof Error ? err.message : "Failed to update channel.");
      }
    });
  };

  const handleDelete = (channelId: string) => {
    startTransition(async () => {
      try {
        const res = await deleteChatAlertChannel(channelId);
        if (res.success) {
          setChannels((prev) => prev.filter((c) => c.id !== channelId));
          toast.success("Chat alert channel removed.");
        } else {
          toast.error(res.error || "Failed to delete channel.");
        }
      } catch (err: unknown) {
        toast.error(err instanceof Error ? err.message : "Failed to delete channel.");
      }
    });
  };

  const handleSendTest = (channelId: string) => {
    setTestingId(channelId);
    startTransition(async () => {
      try {
        const res = await testChatAlertChannel(channelId);
        if (res.success) {
          setChannels((prev) =>
            prev.map((c) =>
              c.id === channelId
                ? { ...c, lastStatus: "SUCCESS", lastError: null, lastSentAt: new Date() }
                : c,
            ),
          );
          toast.success("Test message delivered successfully!");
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
          toast.error(res.error || "Failed to send test message.");
        }
      } catch (err: unknown) {
        toast.error(err instanceof Error ? err.message : "Failed to send test message.");
      } finally {
        setTestingId(null);
      }
    });
  };

  return (
    <Card className="glass-card">
      <CardHeader>
        <div className="flex items-center gap-3">
          <div className="p-2 bg-amber-500/10 rounded-lg">
            <BellRing className="w-5 h-5 text-amber-400" />
          </div>
          <div>
            <CardTitle>Real-Time Chat Alert Channels</CardTitle>
            <CardDescription>
              Configure multiple Slack, Discord, or Microsoft Teams incoming webhooks with
              per-channel minimum severity thresholds. Webhook URLs are encrypted at rest and masked
              in the UI.
            </CardDescription>
          </div>
        </div>
      </CardHeader>
      <CardContent className="space-y-5">
        {/* Add New Channel Form */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 rounded-lg border border-border/70 bg-muted/20 p-4">
          <div className="space-y-1.5 md:col-span-2">
            <label
              htmlFor="chat-channel-url"
              className="text-xs font-medium text-muted-foreground uppercase tracking-wider"
            >
              Incoming Webhook URL (Slack, Discord, or Microsoft Teams)
            </label>
            <Input
              id="chat-channel-url"
              type="url"
              placeholder="https://hooks.slack.com/services/... or https://discord.com/api/webhooks/..."
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              className="font-mono text-sm"
              autoComplete="off"
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="chat-channel-name"
              className="text-xs font-medium text-muted-foreground uppercase tracking-wider"
            >
              Channel Name (Optional)
            </label>
            <Input
              id="chat-channel-name"
              type="text"
              placeholder="e.g. #security-alerts"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="text-sm"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <label
                htmlFor="chat-channel-severity"
                className="text-xs font-medium text-muted-foreground uppercase tracking-wider"
              >
                Minimum Severity
              </label>
              <select
                id="chat-channel-severity"
                aria-label="Minimum severity"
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
                htmlFor="chat-channel-org"
                className="text-xs font-medium text-muted-foreground uppercase tracking-wider"
              >
                Org / Owner (Optional)
              </label>
              <Input
                id="chat-channel-org"
                type="text"
                placeholder="All repos"
                value={organizationLogin}
                onChange={(e) => setOrganizationLogin(e.target.value)}
                className="text-sm"
              />
            </div>
          </div>

          <div className="md:col-span-2 flex justify-end">
            <Button onClick={handleAdd} disabled={isPending} className="gap-2">
              <Plus className="w-4 h-4" />
              {isPending ? "Saving..." : "Add Alert Channel"}
            </Button>
          </div>
        </div>

        {/* Configured Channels List */}
        {channels.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No multi-channel webhooks configured yet. Add one above to receive compact scan alerts
            in Slack, Discord, or Microsoft Teams.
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
                    {channel.maskedUrl}
                  </p>
                </div>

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
                    onClick={() => handleSendTest(channel.id)}
                    disabled={isPending && testingId === channel.id}
                    className="gap-1.5 text-xs"
                  >
                    <Send className="w-3.5 h-3.5" />
                    {testingId === channel.id ? "Sending..." : "Send test message"}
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
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
