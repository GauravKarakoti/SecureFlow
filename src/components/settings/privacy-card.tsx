"use client";

import React, { useState } from "react";
import Link from "next/link";
import { toast } from "sonner";
import { Download, Trash2, ShieldAlert, Database, ExternalLink, RefreshCw } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";

export interface PrivacyCardProps {
  accountName: string;
  onAccountDeleted?: () => void;
}

export default function PrivacyCard({ accountName, onAccountDeleted }: PrivacyCardProps) {
  const [isExporting, setIsExporting] = useState(false);
  const [confirmText, setConfirmText] = useState("");
  const [isDeleting, setIsDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const normalizedExpected = accountName.trim();
  const canDelete =
    normalizedExpected.length > 0 && confirmText.trim() === normalizedExpected && !isDeleting;

  const handleDownloadData = async () => {
    setIsExporting(true);
    try {
      const response = await fetch("/api/privacy/export", {
        method: "GET",
        headers: { Accept: "application/json" },
      });

      if (!response.ok) {
        let message = "Failed to download account data archive.";
        try {
          const errJson = await response.json();
          if (errJson?.error) message = errJson.error;
        } catch {
          // ignore
        }
        toast.error(message);
        return;
      }

      const text = await response.text();
      const disposition = response.headers.get("Content-Disposition") || "";
      const filenameMatch = /filename="([^"]+)"/.exec(disposition);
      const filename =
        filenameMatch?.[1] ||
        `secureflow-privacy-export-${new Date().toISOString().slice(0, 10)}.json`;

      const blob = new Blob([text], { type: "application/json;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);

      toast.success("Downloaded your personal SecureFlow data archive.");
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to download account data.";
      toast.error(msg);
    } finally {
      setIsExporting(false);
    }
  };

  const handleDeleteAccount = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canDelete) return;

    setIsDeleting(true);
    setDeleteError(null);
    try {
      const response = await fetch("/api/privacy/account", {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ confirmation: confirmText.trim() }),
      });

      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        const msg = payload?.error || "Failed to delete account.";
        setDeleteError(msg);
        toast.error(msg);
        return;
      }

      toast.success("Your account and personal data have been erased.");
      if (onAccountDeleted) {
        onAccountDeleted();
      } else if (typeof window !== "undefined" && typeof window.location?.assign === "function") {
        window.location.assign("/login?deleted=1");
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to delete account.";
      setDeleteError(msg);
      toast.error(msg);
    } finally {
      setIsDeleting(false);
    }
  };

  return (
    <Card className="glass-card border-border/80" data-testid="privacy-settings-card">
      <CardHeader>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="space-y-1">
            <CardTitle className="flex items-center gap-2 text-lg font-bold">
              <Database className="w-5 h-5 text-primary" />
              Privacy &amp; Data Control
            </CardTitle>
            <CardDescription>
              Inspect what metadata SecureFlow stores, export a JSON copy of your records, or
              permanently erase your account.
            </CardDescription>
          </div>
          <Link
            href="/privacy"
            className="text-xs text-primary hover:underline inline-flex items-center gap-1 font-medium"
          >
            Privacy Policy
            <ExternalLink className="w-3 h-3" />
          </Link>
        </div>
      </CardHeader>

      <CardContent className="space-y-6">
        {/* What SecureFlow Stores + JSON Export */}
        <div className="rounded-xl border border-foreground/10 bg-foreground/[0.02] p-4 space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="space-y-1">
              <h3 className="text-sm font-semibold">Download My Data (JSON Archive)</h3>
              <p className="text-xs text-muted-foreground max-w-2xl">
                Exports your account profile, connected repositories, masked findings and scan
                verdicts, policy toggles/versions, and audit log entries. Full repository source
                files and secret credentials are never stored or included.
              </p>
            </div>
            <Button
              type="button"
              variant="outline"
              onClick={handleDownloadData}
              disabled={isExporting}
              data-testid="download-my-data-button"
              className="gap-2 font-mono text-xs shrink-0 cursor-pointer"
            >
              {isExporting ? (
                <RefreshCw className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Download className="w-3.5 h-3.5" />
              )}
              {isExporting ? "Preparing archive..." : "Download my data"}
            </Button>
          </div>

          <div className="flex flex-wrap gap-2 pt-1">
            {["Account", "Repositories", "Findings (masked)", "Policies", "Audit Entries"].map(
              (item) => (
                <Badge key={item} variant="secondary" className="text-[11px] font-mono">
                  {item}
                </Badge>
              ),
            )}
          </div>
        </div>

        {/* Delete My Account Danger Zone */}
        <form
          onSubmit={handleDeleteAccount}
          className="rounded-xl border border-rose-500/30 bg-rose-500/[0.06] p-4 space-y-4"
        >
          <div className="flex items-start gap-3">
            <ShieldAlert className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <h3 className="text-sm font-semibold text-rose-200">Delete My Account</h3>
              <p className="text-xs text-rose-200/80 leading-relaxed">
                Permanently removes your user record, OAuth links, active sessions, API tokens,
                connected repositories, findings, policies, and personal installation connection,
                and anonymizes retained audit logs. Existing sessions become invalid immediately.
              </p>
            </div>
          </div>

          <div className="space-y-2">
            <label
              htmlFor="delete-account-confirmation"
              className="block text-xs font-medium text-rose-200"
            >
              Type{" "}
              <code
                data-testid="delete-account-expected-name"
                className="px-1.5 py-0.5 rounded bg-background/60 border border-rose-500/30 font-mono font-bold text-rose-100"
              >
                {normalizedExpected || "account-name"}
              </code>{" "}
              to confirm permanent deletion:
            </label>
            <div className="flex flex-col sm:flex-row gap-3">
              <Input
                id="delete-account-confirmation"
                data-testid="delete-account-confirm-input"
                type="text"
                value={confirmText}
                onChange={(e) => setConfirmText(e.target.value)}
                placeholder={normalizedExpected || "Type account name"}
                autoComplete="off"
                className="font-mono text-xs bg-background/60 border-rose-500/30"
              />
              <Button
                type="submit"
                variant="destructive"
                disabled={!canDelete}
                data-testid="delete-account-button"
                className="gap-2 font-mono text-xs shrink-0 cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
                {isDeleting ? "Deleting..." : "Delete my account"}
              </Button>
            </div>
          </div>

          {deleteError && (
            <p
              data-testid="delete-account-error"
              className="text-xs text-rose-300 font-medium"
              role="alert"
            >
              {deleteError}
            </p>
          )}
        </form>
      </CardContent>
    </Card>
  );
}
