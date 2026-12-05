"use client";

import React, { useState } from "react";
import Link from "next/link";
import {
  CheckCircle2,
  XCircle,
  AlertTriangle,
  ExternalLink,
  RefreshCw,
  ShieldCheck,
  Webhook,
  KeyRound,
  Key,
  ArrowLeft,
  Clock,
  GitBranch,
  Info,
} from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  REQUIRED_SETUP_PERMISSIONS,
  REQUIRED_SETUP_EVENTS,
  type EnvVarCheckResult,
  type LastWebhookInfo,
  type SetupCheckReport,
  type RequirementStatus,
} from "@/lib/github/setup-check-types";

export interface SetupDiagnosticsClientProps {
  initialEnvVars: EnvVarCheckResult[];
  initialLastWebhook: LastWebhookInfo;
  githubAppUrl?: string | null;
  defaultAppSettingsUrl?: string;
  defaultInstallationSettingsUrl?: string;
}

function StatusBadge({ status, testId }: { status: RequirementStatus; testId?: string }) {
  if (status === "OK") {
    return (
      <Badge
        data-testid={testId}
        variant="outline"
        className="border-emerald-500/40 bg-emerald-500/10 text-emerald-400 font-mono text-xs gap-1"
      >
        <CheckCircle2 className="w-3.5 h-3.5" />
        OK
      </Badge>
    );
  }
  return (
    <Badge
      data-testid={testId}
      variant="destructive"
      className="bg-rose-500/15 text-rose-300 border border-rose-500/40 font-mono text-xs gap-1"
    >
      <XCircle className="w-3.5 h-3.5" />
      Missing
    </Badge>
  );
}

export default function SetupDiagnosticsClient({
  initialEnvVars,
  initialLastWebhook,
  githubAppUrl,
  defaultAppSettingsUrl = "https://github.com/settings/apps",
  defaultInstallationSettingsUrl = "https://github.com/settings/installations",
}: SetupDiagnosticsClientProps) {
  const [report, setReport] = useState<SetupCheckReport | null>(null);
  const [isChecking, setIsChecking] = useState(false);
  const [requestError, setRequestError] = useState<string | null>(null);

  const envVars = report?.envVars ?? initialEnvVars;
  const lastWebhook = report?.lastWebhook ?? initialLastWebhook;
  const envOkCount = envVars.filter((v) => v.status === "OK").length;

  const handleCheckSetup = async () => {
    setIsChecking(true);
    setRequestError(null);
    try {
      const response = await fetch("/api/setup/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });

      let data: any = null;
      try {
        data = await response.json();
      } catch {
        data = null;
      }

      if (!response.ok) {
        const message =
          data?.error ||
          (response.status === 429
            ? "Too many setup check requests. Please wait a moment before retrying."
            : response.status === 401
              ? "Your session has expired. Please sign in again."
              : `Setup check failed with HTTP ${response.status}.`);
        setRequestError(message);
        return;
      }

      setReport(data as SetupCheckReport);
    } catch (err) {
      const msg =
        err instanceof Error ? err.message : "Network error while checking GitHub App setup.";
      setRequestError(msg);
    } finally {
      setIsChecking(false);
    }
  };

  const installHref = githubAppUrl || defaultInstallationSettingsUrl;
  const appSettingsHref = report?.settingsUrls?.appSettingsUrl || defaultAppSettingsUrl;
  const installationSettingsHref =
    report?.settingsUrls?.installationSettingsUrl || defaultInstallationSettingsUrl;

  return (
    <div className="min-h-screen bg-background text-foreground p-4 sm:p-6 lg:p-10">
      <div className="max-w-5xl mx-auto space-y-8">
        {/* Top Header */}
        <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
          <div className="space-y-2">
            <Link
              href="/dashboard"
              className="inline-flex items-center gap-1.5 text-xs font-mono uppercase tracking-wider text-muted-foreground hover:text-primary transition-colors"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              Back to Dashboard
            </Link>
            <div className="flex items-center gap-2">
              <span className="text-xs font-bold uppercase tracking-widest text-primary font-mono">
                GitHub App Integration
              </span>
            </div>
            <h1 className="font-headline text-3xl sm:text-4xl font-extrabold tracking-tight">
              GitHub App Setup &amp; Diagnostics
            </h1>
            <p className="text-sm text-muted-foreground max-w-2xl">
              Verify GitHub App repository permissions, subscribed webhook events, server
              environment variables, and incoming webhook activity before scans silently fail.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <a href={installHref} target="_blank" rel="noopener noreferrer">
              <Button variant="outline" size="sm" className="gap-1.5 font-mono text-xs">
                <GitBranch className="w-3.5 h-3.5" />
                Install / Configure App
                <ExternalLink className="w-3 h-3" />
              </Button>
            </a>
            <Button
              type="button"
              data-testid="check-setup-button"
              onClick={handleCheckSetup}
              disabled={isChecking}
              className="bg-primary text-background hover:bg-primary/90 font-bold uppercase tracking-wide gap-2 cursor-pointer"
            >
              <RefreshCw className={`w-4 h-4 ${isChecking ? "animate-spin" : ""}`} />
              {isChecking ? "Checking setup..." : "Check setup"}
            </Button>
          </div>
        </div>

        {/* Request / API / Rate-Limit Error Banner */}
        {(requestError ||
          (report?.error && !report.githubApiChecked) ||
          report?.error?.code === "NO_INSTALLATION") && (
          <div
            data-testid="setup-error-banner"
            role="alert"
            className={`rounded-xl border p-4 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 ${
              report?.error?.rateLimited
                ? "border-amber-500/40 bg-amber-500/10 text-amber-200"
                : report?.error?.code === "NO_INSTALLATION"
                  ? "border-amber-500/40 bg-amber-500/10 text-amber-200"
                  : "border-rose-500/40 bg-rose-500/10 text-rose-200"
            }`}
          >
            <div className="flex items-start gap-3">
              <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5" />
              <div className="space-y-1">
                <p className="text-sm font-semibold">
                  {requestError
                    ? "Setup Check Request Failed"
                    : report?.error?.rateLimited
                      ? "GitHub API Rate Limit Reached"
                      : report?.error?.code === "NO_INSTALLATION"
                        ? "No GitHub App Installation Detected"
                        : "GitHub API Setup Check Failed"}
                </p>
                <p className="text-xs opacity-90">{requestError || report?.error?.message}</p>
                {report?.error?.resetAt && (
                  <p className="text-[11px] font-mono opacity-80">
                    Rate limit resets at {report.error.resetAt}
                  </p>
                )}
              </div>
            </div>
            <a
              href={report?.error?.code === "NO_INSTALLATION" ? installHref : appSettingsHref}
              target="_blank"
              rel="noopener noreferrer"
              className="text-xs font-medium underline inline-flex items-center gap-1 shrink-0"
            >
              {report?.error?.code === "NO_INSTALLATION"
                ? "Install GitHub App"
                : "GitHub App Settings"}
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
          </div>
        )}

        {/* Overall Verification Summary Banner */}
        {report && report.githubApiChecked && report.hasInstallation && (
          <div
            data-testid="setup-summary-banner"
            className={`rounded-xl border p-4 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 ${
              report.status === "complete"
                ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-100"
                : "border-amber-500/40 bg-amber-500/10 text-amber-100"
            }`}
          >
            <div className="flex items-start gap-3">
              {report.status === "complete" ? (
                <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
              ) : (
                <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
              )}
              <div className="space-y-1">
                <p className="text-sm font-semibold">
                  {report.status === "complete"
                    ? "Setup Complete — Ready to Scan Pull Requests"
                    : "Setup Incomplete — Action Required"}
                </p>
                <p className="text-xs opacity-90">
                  Installation{" "}
                  <span className="font-mono font-semibold">
                    #{report.installation?.id ?? "unknown"}
                  </span>
                  {report.installation?.accountLogin
                    ? ` (@${report.installation.accountLogin})`
                    : ""}{" "}
                  &bull; Permissions {report.summary.permissionsOk}/
                  {report.summary.permissionsTotal} &bull; Events {report.summary.eventsOk}/
                  {report.summary.eventsTotal} &bull; Env {report.summary.envOk}/
                  {report.summary.envTotal}
                </p>
                {report.summary.checksPermissionMissing && (
                  <p
                    data-testid="checks-missing-callout"
                    className="text-xs font-semibold text-rose-300 mt-1"
                  >
                    Missing Checks (read &amp; write) permission: SecureFlow cannot create or update
                    GitHub Check Runs on pull requests until granted.
                  </p>
                )}
              </div>
            </div>
            <div className="flex items-center gap-3 shrink-0">
              <a
                href={installationSettingsHref}
                target="_blank"
                rel="noopener noreferrer"
                className="text-xs underline inline-flex items-center gap-1"
              >
                Installation Settings <ExternalLink className="w-3 h-3" />
              </a>
              <a
                href={appSettingsHref}
                target="_blank"
                rel="noopener noreferrer"
                className="text-xs underline inline-flex items-center gap-1"
              >
                App Settings <ExternalLink className="w-3 h-3" />
              </a>
            </div>
          </div>
        )}

        {/* Last Webhook Received */}
        <Card className="glass-card" data-testid="last-webhook-card">
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-base font-bold">
              <Clock className="w-4 h-4 text-primary" />
              Last Webhook Received
            </CardTitle>
            <CardDescription>
              Most recent verified webhook delivery recorded for this GitHub App installation.
            </CardDescription>
          </CardHeader>
          <CardContent>
            {lastWebhook.receivedAt ? (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-foreground/10 bg-foreground/[0.02] p-3">
                <div className="space-y-0.5">
                  <p className="text-sm font-mono font-semibold" data-testid="last-webhook-time">
                    {lastWebhook.receivedAt}
                  </p>
                  <p className="text-xs text-muted-foreground">
                    Local time: {new Date(lastWebhook.receivedAt).toLocaleString()}
                    {lastWebhook.repository ? ` • Repository: ${lastWebhook.repository}` : ""}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  {lastWebhook.eventType && (
                    <Badge variant="outline" className="font-mono text-xs">
                      {lastWebhook.eventType}
                    </Badge>
                  )}
                  {lastWebhook.outcome && (
                    <Badge variant="secondary" className="font-mono text-xs uppercase">
                      {lastWebhook.outcome}
                    </Badge>
                  )}
                </div>
              </div>
            ) : (
              <div className="flex items-center gap-2 text-xs text-muted-foreground rounded-lg border border-dashed border-foreground/15 p-3">
                <Info className="w-4 h-4 shrink-0" />
                <span data-testid="last-webhook-empty">
                  No webhook deliveries recorded yet for this installation.
                </span>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Repository Permissions & Subscribed Webhook Events */}
        <div className="grid gap-6 lg:grid-cols-2">
          {/* Repository Permissions */}
          <Card className="glass-card" data-testid="permissions-check-card">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base font-bold">
                <KeyRound className="w-4 h-4 text-primary" />
                Repository Permissions
              </CardTitle>
              <CardDescription>
                Required permissions granted on the GitHub App installation.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {report
                ? report.permissions.map((perm) => (
                    <div
                      key={perm.key}
                      data-testid={`perm-row-${perm.key}`}
                      className="rounded-lg border border-foreground/10 bg-foreground/[0.02] p-3 space-y-1.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div>
                          <span className="text-sm font-semibold">{perm.label}</span>{" "}
                          <span className="text-xs font-mono text-muted-foreground">
                            ({perm.key}: {perm.requiredLabel})
                          </span>
                        </div>
                        <StatusBadge status={perm.status} testId={`perm-status-${perm.key}`} />
                      </div>
                      <p className="text-xs text-muted-foreground">{perm.detail}</p>
                      {perm.status === "Missing" && (
                        <a
                          href={perm.fixUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          data-testid={`perm-fix-${perm.key}`}
                          className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
                        >
                          Fix in GitHub Settings
                          <ExternalLink className="w-3 h-3" />
                        </a>
                      )}
                    </div>
                  ))
                : REQUIRED_SETUP_PERMISSIONS.map((perm) => (
                    <div
                      key={perm.key}
                      data-testid={`perm-row-${perm.key}`}
                      className="rounded-lg border border-foreground/10 bg-foreground/[0.02] p-3 space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div>
                          <span className="text-sm font-semibold">{perm.label}</span>{" "}
                          <span className="text-xs font-mono text-muted-foreground">
                            ({perm.key}: {perm.requiredLabel})
                          </span>
                        </div>
                        <Badge
                          variant="outline"
                          className="font-mono text-xs text-muted-foreground"
                        >
                          Not checked
                        </Badge>
                      </div>
                      <p className="text-xs text-muted-foreground">{perm.description}</p>
                    </div>
                  ))}
            </CardContent>
          </Card>

          {/* Webhook Events */}
          <Card className="glass-card" data-testid="events-check-card">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base font-bold">
                <Webhook className="w-4 h-4 text-primary" />
                Subscribed Webhook Events
              </CardTitle>
              <CardDescription>
                Required GitHub App webhook events that trigger scans and repo syncs.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {report
                ? report.events.map((evt) => (
                    <div
                      key={evt.event}
                      data-testid={`event-row-${evt.event}`}
                      className="rounded-lg border border-foreground/10 bg-foreground/[0.02] p-3 space-y-1.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div>
                          <span className="text-sm font-semibold">{evt.label}</span>{" "}
                          <span className="text-xs font-mono text-muted-foreground">
                            ({evt.event})
                          </span>
                        </div>
                        <StatusBadge status={evt.status} testId={`event-status-${evt.event}`} />
                      </div>
                      <p className="text-xs text-muted-foreground">{evt.detail}</p>
                      {evt.status === "Missing" && (
                        <a
                          href={evt.fixUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          data-testid={`event-fix-${evt.event}`}
                          className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
                        >
                          Fix in GitHub Settings
                          <ExternalLink className="w-3 h-3" />
                        </a>
                      )}
                    </div>
                  ))
                : REQUIRED_SETUP_EVENTS.map((evt) => (
                    <div
                      key={evt.event}
                      data-testid={`event-row-${evt.event}`}
                      className="rounded-lg border border-foreground/10 bg-foreground/[0.02] p-3 space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div>
                          <span className="text-sm font-semibold">{evt.label}</span>{" "}
                          <span className="text-xs font-mono text-muted-foreground">
                            ({evt.event})
                          </span>
                        </div>
                        <Badge
                          variant="outline"
                          className="font-mono text-xs text-muted-foreground"
                        >
                          Not checked
                        </Badge>
                      </div>
                      <p className="text-xs text-muted-foreground">{evt.description}</p>
                    </div>
                  ))}
            </CardContent>
          </Card>
        </div>

        {/* Required Environment Variables */}
        <Card className="glass-card" data-testid="env-check-card">
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <div>
                <CardTitle className="flex items-center gap-2 text-base font-bold">
                  <Key className="w-4 h-4 text-primary" />
                  Server Environment Variables
                </CardTitle>
                <CardDescription>
                  Presence verification only — secret values and private keys are never exposed to
                  the browser.
                </CardDescription>
              </div>
              <Badge variant="outline" className="font-mono text-xs">
                {envOkCount}/{envVars.length} Configured
              </Badge>
            </div>
          </CardHeader>
          <CardContent>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {envVars.map((item) => (
                <div
                  key={item.key}
                  data-testid={`env-row-${item.key}`}
                  className="rounded-lg border border-foreground/10 bg-foreground/[0.02] p-3 space-y-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-mono font-bold truncate" title={item.key}>
                      {item.key}
                    </span>
                    <StatusBadge status={item.status} testId={`env-status-${item.key}`} />
                  </div>
                  <p className="text-xs text-muted-foreground">{item.label}</p>
                  <p className="text-[11px] text-muted-foreground/80">{item.detail}</p>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
