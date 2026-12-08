"use client";

import React, { useState, useTransition, useSyncExternalStore } from "react";
import Link from "next/link";
import { toast } from "sonner";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import {
  CheckCircle2,
  Circle,
  ExternalLink,
  ArrowRight,
  RefreshCw,
  Send,
  X,
  Sparkles,
  AlertCircle,
} from "lucide-react";
import {
  dismissOnboardingChecklist,
  sendTestWebhookEvent,
  type OnboardingStatus,
} from "@/lib/actions/onboarding";

export const ONBOARDING_DISMISS_KEY = "secureflow:onboarding:dismissed";

const emptySubscribe = () => () => {};

function subscribeToStorage(callback: () => void) {
  if (typeof window === "undefined") return () => {};
  window.addEventListener("storage", callback);
  return () => window.removeEventListener("storage", callback);
}

function getDismissedSnapshot(): boolean {
  try {
    return window.localStorage.getItem(ONBOARDING_DISMISS_KEY) === "true";
  } catch {
    return false;
  }
}

function getServerDismissedSnapshot(): boolean {
  return false;
}

export interface OnboardingChecklistProps {
  status: OnboardingStatus;
  githubAppUrl?: string;
  onSyncRepositories?: () => Promise<void>;
  isSyncing?: boolean;
  className?: string;
}

export default function OnboardingChecklist({
  status,
  githubAppUrl = "/setup",
  onSyncRepositories,
  isSyncing = false,
  className = "",
}: OnboardingChecklistProps) {
  const isMounted = useSyncExternalStore(
    emptySubscribe,
    () => true,
    () => false,
  );

  const [dismissedLocally, setDismissedLocally] = useState<boolean>(false);

  const isStoredDismissed = useSyncExternalStore(
    subscribeToStorage,
    getDismissedSnapshot,
    getServerDismissedSnapshot,
  );

  const isDismissed = dismissedLocally || isStoredDismissed;

  const [localWebhookReceived, setLocalWebhookReceived] = useState<boolean>(status.webhookReceived);
  const [isSendingTest, startSendTestTransition] = useTransition();
  const [testResult, setTestResult] = useState<{
    success?: boolean;
    message?: string;
    error?: string;
  } | null>(null);

  const handleDismiss = () => {
    setDismissedLocally(true);
    try {
      if (typeof window !== "undefined" && window.localStorage) {
        window.localStorage.setItem(ONBOARDING_DISMISS_KEY, "true");
      }
    } catch {
      // Ignore localStorage access issues
    }
    if (typeof dismissOnboardingChecklist === "function") {
      void dismissOnboardingChecklist().catch(() => {
        // Non-fatal: localStorage fallback remains active
      });
    }
    toast.info("Onboarding checklist dismissed.");
  };

  const handleSendTest = () => {
    setTestResult(null);
    startSendTestTransition(async () => {
      try {
        const result = await sendTestWebhookEvent();
        if (result.success) {
          setLocalWebhookReceived(true);
          setTestResult({
            success: true,
            message:
              result.message ||
              "Webhook delivery received and HMAC signature verified successfully!",
          });
          toast.success("Webhook test delivery verified successfully!");
        } else {
          setTestResult({
            success: false,
            error: result.error || "Failed to verify webhook delivery.",
          });
          toast.error(result.error || "Webhook test delivery failed.");
        }
      } catch (err: unknown) {
        const errMsg =
          err instanceof Error ? err.message : "Failed to dispatch test webhook event.";
        setTestResult({
          success: false,
          error: errMsg,
        });
        toast.error(errMsg);
      }
    });
  };

  // Check items state
  const isAppInstalled = status.appInstalled;
  const isRepoConnected = status.repoConnected;
  const isWebhookReceived = localWebhookReceived;
  const isPolicyEnabled = status.policyEnabled;
  const isFirstScanCompleted = status.firstScanCompleted;

  const allStepsComplete =
    isAppInstalled &&
    isRepoConnected &&
    isWebhookReceived &&
    isPolicyEnabled &&
    isFirstScanCompleted;

  // Hide automatically when every step is complete, or when permanently dismissed
  if (allStepsComplete || status.dismissed || (isMounted && isDismissed)) {
    return null;
  }

  const checklistItems = [
    {
      id: "app-installed",
      title: "GitHub App installed",
      description:
        "Install the SecureFlow GitHub App on your personal account or organization to enable scanning.",
      isComplete: isAppInstalled,
      fixHref: githubAppUrl,
      fixLabel: "Install App",
      action: !isAppInstalled ? (
        <div className="flex flex-wrap items-center gap-2">
          <Link href={githubAppUrl}>
            <Button
              size="sm"
              variant="default"
              className="text-xs font-bold uppercase min-h-[44px] h-10 gap-1.5 cursor-pointer"
            >
              Install App
              <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
            </Button>
          </Link>
          <Link
            href="/docs#getting-started"
            className="text-xs text-muted-foreground hover:text-foreground underline font-medium"
          >
            Docs
          </Link>
        </div>
      ) : null,
    },
    {
      id: "repo-connected",
      title: "At least one repository connected",
      description:
        "Grant repository access and sync repositories so SecureFlow can audit pull requests.",
      isComplete: isRepoConnected,
      fixHref: "/dashboard/repositories",
      fixLabel: "Repositories",
      action: !isRepoConnected ? (
        <div className="flex flex-wrap items-center gap-2">
          {onSyncRepositories && (
            <Button
              size="sm"
              variant="outline"
              onClick={onSyncRepositories}
              disabled={isSyncing}
              className="text-xs font-bold uppercase min-h-[44px] h-10 gap-1.5 cursor-pointer"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${isSyncing ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              {isSyncing ? "Syncing..." : "Sync Repositories"}
            </Button>
          )}
          <Link href="/dashboard/repositories?connect=true">
            <Button
              size="sm"
              variant="outline"
              className="text-xs font-bold uppercase min-h-[44px] h-10 gap-1.5 cursor-pointer"
            >
              Select Repositories
              <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
            </Button>
          </Link>
        </div>
      ) : null,
    },
    {
      id: "webhook-received",
      title: "Webhook delivery received",
      description:
        "Confirm GitHub webhooks are reaching your SecureFlow deployment and HMAC signatures match.",
      isComplete: isWebhookReceived,
      fixHref: "/admin/webhooks",
      fixLabel: "Webhook Deliveries",
      action: (
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant={isWebhookReceived ? "ghost" : "outline"}
            onClick={handleSendTestEvent}
            disabled={isSendingTest}
            className="text-xs font-bold uppercase min-h-[44px] h-10 gap-1.5 cursor-pointer"
          >
            <Send
              className={`w-3.5 h-3.5 ${isSendingTest ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            {isSendingTest ? "Testing..." : "Send Test Event"}
          </Button>
          <Link
            href="/admin/webhooks"
            className="text-xs text-muted-foreground hover:text-foreground underline font-medium"
          >
            Deliveries
          </Link>
          {!isWebhookReceived && (
            <Link
              href="/docs#getting-started"
              className="text-xs text-muted-foreground hover:text-foreground underline font-medium"
            >
              Docs
            </Link>
          )}
        </div>
      ),
    },
    {
      id: "policy-enabled",
      title: "At least one policy enabled",
      description:
        "Activate security guardrails (e.g. Block Critical Secrets, Require Review) for pull requests.",
      isComplete: isPolicyEnabled,
      fixHref: "/dashboard/policies",
      fixLabel: "Defense Strategy",
      action: !isPolicyEnabled ? (
        <div className="flex flex-wrap items-center gap-2">
          <Link href="/dashboard/policies">
            <Button
              size="sm"
              variant="outline"
              className="text-xs font-bold uppercase min-h-[44px] h-10 gap-1.5 cursor-pointer"
            >
              Configure Policies
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </Button>
          </Link>
          <Link
            href="/docs#security-overview"
            className="text-xs text-muted-foreground hover:text-foreground underline font-medium"
          >
            Docs
          </Link>
        </div>
      ) : null,
    },
    {
      id: "first-scan",
      title: "First scan completed",
      description:
        "Open or synchronize a pull request in any connected repository to run your first automated scan.",
      isComplete: isFirstScanCompleted,
      fixHref: "/dashboard/findings",
      fixLabel: "Findings",
      action: !isFirstScanCompleted ? (
        <div className="flex flex-wrap items-center gap-2">
          <Link href="/dashboard/findings">
            <Button
              size="sm"
              variant="outline"
              className="text-xs font-bold uppercase min-h-[44px] h-10 gap-1.5 cursor-pointer"
            >
              View Scans
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </Button>
          </Link>
          <Link
            href="/docs#scanning"
            className="text-xs text-muted-foreground hover:text-foreground underline font-medium"
          >
            PR Guide
          </Link>
        </div>
      ) : null,
    },
  ];

  function handleSendTestEvent() {
    handleSendTest();
  }

  const completedCount = checklistItems.filter((i) => i.isComplete).length;
  const progressPercent = Math.round((completedCount / checklistItems.length) * 100);

  return (
    <Card
      className={`glass-card border-primary/30 bg-gradient-to-br from-primary/10 via-background to-background relative overflow-hidden ${className}`}
      data-testid="onboarding-checklist"
    >
      <CardHeader className="pb-3">
        <div className="flex items-start justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2">
              <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-primary/20 text-primary text-[11px] font-bold font-mono tracking-wider uppercase">
                <Sparkles className="w-3 h-3" aria-hidden="true" /> Quick Setup
              </span>
              <Badge variant="outline" className="text-xs font-mono">
                {completedCount} of {checklistItems.length} Complete
              </Badge>
              <Link
                href="/setup"
                className="text-xs text-primary hover:underline font-medium inline-flex items-center gap-1"
              >
                Check setup
              </Link>
            </div>
            <CardTitle className="text-xl font-headline font-bold">
              Get Started with SecureFlow
            </CardTitle>
            <CardDescription className="text-xs text-muted-foreground">
              Complete these steps to verify your GitHub integration, webhook pipeline, and security
              guardrails.
            </CardDescription>
          </div>

          <Button
            size="icon"
            variant="ghost"
            onClick={handleDismiss}
            aria-label="Dismiss checklist"
            className="min-h-[44px] min-w-[44px] text-muted-foreground hover:text-foreground shrink-0"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </Button>
        </div>

        {/* Progress Bar */}
        <div className="pt-2">
          <Progress
            value={progressPercent}
            aria-label={`Onboarding setup progress: ${completedCount} of ${checklistItems.length} complete`}
            className="h-1.5 bg-primary/20"
          />
        </div>
      </CardHeader>

      <CardContent className="space-y-4 pt-1">
        {/* Permissions warning banner (#2101) */}
        {(status.permissionsValid === false ||
          (status.extraPermissions && status.extraPermissions.length > 0)) && (
          <div
            className={`p-3 rounded-lg border text-xs flex items-start gap-2.5 transition-all ${
              status.permissionsValid === false
                ? "bg-rose-500/10 border-rose-500/30 text-rose-900 dark:text-rose-200"
                : "bg-amber-500/10 border-amber-500/30 text-amber-900 dark:text-amber-200"
            }`}
            data-testid="checklist-permissions-warning"
          >
            <AlertCircle
              className={`w-4 h-4 shrink-0 mt-0.5 ${
                status.permissionsValid === false
                  ? "text-rose-700 dark:text-rose-400"
                  : "text-amber-700 dark:text-amber-400"
              }`}
              aria-hidden="true"
            />
            <div className="space-y-1 flex-1">
              <div className="flex items-center justify-between gap-2">
                <p
                  className={`font-semibold ${
                    status.permissionsValid === false
                      ? "text-rose-950 dark:text-rose-200"
                      : "text-amber-950 dark:text-amber-200"
                  }`}
                >
                  {status.permissionsValid === false
                    ? "GitHub App Permissions Incomplete"
                    : "GitHub App Excess Permissions Detected"}
                </p>
                <Link
                  href="/admin"
                  className="text-[11px] underline text-primary hover:text-primary/80 font-medium"
                >
                  Admin Settings
                </Link>
              </div>
              {status.missingPermissions && status.missingPermissions.length > 0 && (
                <p
                  className="text-[11px] leading-relaxed text-rose-800 dark:text-rose-300"
                  data-testid="missing-permissions-text"
                >
                  Missing: {status.missingPermissions.join(", ")}
                </p>
              )}
              {status.extraPermissions && status.extraPermissions.length > 0 && (
                <p
                  className="text-[11px] leading-relaxed text-amber-800 dark:text-amber-300"
                  data-testid="extra-permissions-text"
                >
                  Excess granted: {status.extraPermissions.join(", ")}
                </p>
              )}
            </div>
          </div>
        )}

        {/* Test event result banner */}
        {testResult && (
          <div
            className={`p-3 rounded-lg border text-xs flex items-start gap-2.5 transition-all ${
              testResult.success
                ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-900 dark:text-emerald-200"
                : "bg-red-500/10 border-red-500/30 text-red-900 dark:text-red-200"
            }`}
            data-testid="test-event-result"
          >
            {testResult.success ? (
              <CheckCircle2
                className="w-4 h-4 shrink-0 mt-0.5 text-emerald-700 dark:text-emerald-400"
                aria-hidden="true"
              />
            ) : (
              <AlertCircle
                className="w-4 h-4 shrink-0 mt-0.5 text-red-700 dark:text-red-400"
                aria-hidden="true"
              />
            )}
            <div className="space-y-1 flex-1">
              <p className="font-semibold">
                {testResult.success ? "Test Event Verified" : "Test Event Failed"}
              </p>
              <p className="text-[11px] leading-relaxed opacity-90">
                {testResult.message || testResult.error}
              </p>
            </div>
          </div>
        )}

        {/* Checklist rows */}
        <div className="divide-y divide-border/40">
          {checklistItems.map((item) => (
            <div
              key={item.id}
              className="py-3 first:pt-0 last:pb-0 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              data-testid={`checklist-item-${item.id}`}
            >
              <div className="flex items-start gap-3 min-w-0">
                <div className="mt-0.5 shrink-0">
                  {item.isComplete ? (
                    <CheckCircle2
                      className="w-5 h-5 text-emerald-400"
                      aria-label={`${item.title} completed`}
                    />
                  ) : (
                    <Circle
                      className="w-5 h-5 text-muted-foreground"
                      aria-label={`${item.title} pending`}
                    />
                  )}
                </div>
                <div className="space-y-0.5">
                  <div className="flex items-center gap-2">
                    <p
                      className={`text-sm font-semibold ${
                        item.isComplete
                          ? "text-foreground line-through opacity-75"
                          : "text-foreground"
                      }`}
                    >
                      {item.title}
                    </p>
                    {item.isComplete ? (
                      <span className="text-[10px] font-bold text-emerald-400 uppercase tracking-wide">
                        ✓ Done
                      </span>
                    ) : (
                      <span className="text-[10px] font-bold text-amber-400 uppercase tracking-wide">
                        Pending
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-muted-foreground">{item.description}</p>
                </div>
              </div>

              <div className="flex items-center gap-2 sm:self-center shrink-0">
                {item.action}
                {item.isComplete && (
                  <Link
                    href={item.fixHref}
                    className="text-xs text-muted-foreground hover:text-foreground underline font-medium"
                  >
                    View
                  </Link>
                )}
              </div>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}
