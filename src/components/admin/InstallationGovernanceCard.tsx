"use client";

import React, { useState } from "react";
import { toast } from "sonner";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Download, Trash2, ShieldCheck, AlertTriangle } from "lucide-react";
import type { SignedInstallationErasureReceipt } from "@/lib/privacy/installation-erasure";

interface InstallationGovernanceCardProps {
  defaultInstallationId?: string;
}

export function InstallationGovernanceCard({
  defaultInstallationId = "default",
}: InstallationGovernanceCardProps) {
  const [installationId, setInstallationId] = useState(defaultInstallationId);
  const [exportConfirmation, setExportConfirmation] = useState("");
  const [eraseConfirmation, setEraseConfirmation] = useState("");
  const [exporting, setExporting] = useState(false);
  const [erasing, setErasing] = useState(false);
  const [lastExportSha, setLastExportSha] = useState<string | null>(null);
  const [receipt, setReceipt] = useState<SignedInstallationErasureReceipt | null>(null);

  const trimmedId = installationId.trim() || "default";
  const expectedExportPhrase = `EXPORT ${trimmedId}`;
  const expectedErasePhrase = `ERASE ${trimmedId}`;

  const triggerDownload = (filename: string, contents: string) => {
    const blob = new Blob([contents], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleExport = async () => {
    setExporting(true);
    try {
      const res = await fetch(`/api/admin/installations/${encodeURIComponent(trimmedId)}/export`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ confirmation: exportConfirmation }),
      });
      if (!res.ok) {
        const errBody = await res.json().catch(() => ({}));
        toast.error(errBody?.error || "Failed to export installation data");
        return;
      }
      const rawJson = await res.text();
      const shaHeader = res.headers.get("X-Export-Archive-Sha256");
      setLastExportSha(shaHeader);
      setExportConfirmation("");
      triggerDownload(`secureflow-installation-${trimmedId}-export.json`, rawJson);
      toast.success(`Exported data archive for installation "${trimmedId}".`);
    } catch {
      toast.error("Failed to export installation data archive.");
    } finally {
      setExporting(false);
    }
  };

  const handleErase = async () => {
    setErasing(true);
    try {
      const res = await fetch(`/api/admin/installations/${encodeURIComponent(trimmedId)}/erase`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ confirmation: eraseConfirmation }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data?.receipt) {
        toast.error(data?.error || "Failed to erase installation data");
        return;
      }
      setReceipt(data.receipt as SignedInstallationErasureReceipt);
      setEraseConfirmation("");
      toast.success(
        `Erased installation "${trimmedId}" and issued signed receipt ${data.receipt.receiptId}.`,
      );
    } catch {
      toast.error("Failed to erase installation data.");
    } finally {
      setErasing(false);
    }
  };

  return (
    <Card className="lg:col-span-2 border-red-500/20">
      <CardHeader className="pb-3">
        <div className="flex items-center justify-between flex-wrap gap-2">
          <CardTitle className="text-base flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-primary" />
            Installation Offboarding: Data Export & Verified Erasure
          </CardTitle>
          <Badge variant="outline" className="text-[11px] font-mono">
            Signed HMAC-SHA256 Receipt
          </Badge>
        </div>
        <CardDescription>
          Export a redacted installation archive or permanently erase tenant-scoped database rows,
          caches, queued jobs, and backup index records. Immutable audit chains remain intact for
          tamper verification.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        <div className="space-y-1.5 max-w-md">
          <Label htmlFor="governance-installation-id" className="text-xs font-mono">
            Target Installation ID
          </Label>
          <Input
            id="governance-installation-id"
            value={installationId}
            onChange={(e) => setInstallationId(e.target.value)}
            placeholder="default"
            className="font-mono text-xs"
          />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="rounded-lg border border-border p-4 space-y-3">
            <div className="text-sm font-semibold">1. Export Installation Archive</div>
            <p className="text-xs text-muted-foreground">
              Downloads a redacted JSON archive with SHA-256 manifest before erasure. Audited as{" "}
              <code>INSTALLATION_DATA_EXPORTED</code>.
            </p>
            <div className="space-y-1.5">
              <Label htmlFor="export-confirmation-input" className="text-xs font-mono">
                Type <code>{expectedExportPhrase}</code> to confirm
              </Label>
              <Input
                id="export-confirmation-input"
                value={exportConfirmation}
                onChange={(e) => setExportConfirmation(e.target.value)}
                placeholder={expectedExportPhrase}
                className="font-mono text-xs"
                data-testid="export-confirmation-input"
              />
            </div>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={exporting || exportConfirmation.trim() !== expectedExportPhrase}
              onClick={handleExport}
              className="gap-1.5"
              data-testid="export-installation-btn"
            >
              <Download className="w-3.5 h-3.5" />
              {exporting ? "Exporting..." : "Export Archive"}
            </Button>
            {lastExportSha && (
              <div className="text-[11px] font-mono text-muted-foreground break-all">
                Last Archive SHA-256: {lastExportSha}
              </div>
            )}
          </div>

          <div className="rounded-lg border border-red-500/30 bg-red-500/5 p-4 space-y-3">
            <div className="text-sm font-semibold text-red-700 dark:text-red-400 flex items-center gap-1.5">
              <AlertTriangle className="w-4 h-4" />
              2. Permanently Erase Installation Data
            </div>
            <p className="text-xs text-muted-foreground">
              Deletes tenant repositories, scans, findings, queues, Redis/DB caches, and backup
              index records, then issues a signed receipt. Audited as{" "}
              <code>INSTALLATION_DATA_ERASED</code>.
            </p>
            <div className="space-y-1.5">
              <Label htmlFor="erase-confirmation-input" className="text-xs font-mono">
                Type <code>{expectedErasePhrase}</code> to confirm
              </Label>
              <Input
                id="erase-confirmation-input"
                value={eraseConfirmation}
                onChange={(e) => setEraseConfirmation(e.target.value)}
                placeholder={expectedErasePhrase}
                className="font-mono text-xs"
                data-testid="erase-confirmation-input"
              />
            </div>
            <Button
              type="button"
              size="sm"
              variant="destructive"
              disabled={erasing || eraseConfirmation.trim() !== expectedErasePhrase}
              onClick={handleErase}
              className="gap-1.5"
              data-testid="erase-installation-btn"
            >
              <Trash2 className="w-3.5 h-3.5" />
              {erasing ? "Erasing..." : "Erase Data & Issue Receipt"}
            </Button>
          </div>
        </div>

        {receipt && (
          <div
            className="rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-4 space-y-2 text-xs"
            data-testid="erasure-receipt-panel"
          >
            <div className="flex items-center justify-between flex-wrap gap-2">
              <span className="font-semibold font-mono">Deletion Receipt: {receipt.receiptId}</span>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() =>
                  triggerDownload(
                    `secureflow-erasure-receipt-${receipt.receiptId}.json`,
                    JSON.stringify(receipt, null, 2),
                  )
                }
                className="gap-1.5 h-7 text-xs"
              >
                <Download className="w-3 h-3" />
                Download Receipt
              </Button>
            </div>
            <div className="font-mono text-[11px] text-muted-foreground space-y-1 break-all">
              <div>Deleted At: {receipt.deletedAt}</div>
              <div>Total Erased Records: {receipt.totalErased}</div>
              <div>Content SHA-256: {receipt.contentSha256}</div>
              <div>
                HMAC Signature ({receipt.signatureAlgorithm}): {receipt.signature}
              </div>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
