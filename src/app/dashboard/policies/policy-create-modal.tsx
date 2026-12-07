"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Plus, ShieldPlus, Loader2, AlertCircle } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { createPolicy, type CreatePolicyResult } from "./actions";
import { useToast } from "@/hooks/use-toast";

interface PolicyCreateModalProps {
  canCreate?: boolean;
  createAction?: (input: unknown) => Promise<CreatePolicyResult>;
}

export function PolicyCreateModal({
  canCreate = true,
  createAction = createPolicy,
}: PolicyCreateModalProps) {
  const router = useRouter();
  const { toast } = useToast();

  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [severity, setSeverity] = useState("HIGH");
  const [action, setAction] = useState("REVIEW REQUIRED");
  const [rulesText, setRulesText] = useState("");
  const [helpUrl, setHelpUrl] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  if (!canCreate) return null;

  const resetForm = () => {
    setName("");
    setDescription("");
    setSeverity("HIGH");
    setAction("REVIEW REQUIRED");
    setRulesText("");
    setHelpUrl("");
    setEnabled(true);
    setErrorMessage(null);
  };

  const handleOpenChange = (nextOpen: boolean) => {
    setOpen(nextOpen);
    if (!nextOpen) {
      setErrorMessage(null);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);

    const trimmedName = name.trim();
    const trimmedDesc = description.trim();
    const trimmedHelpUrl = helpUrl.trim();

    if (!trimmedName) {
      setErrorMessage("Policy name cannot be empty");
      return;
    }

    if (!trimmedDesc) {
      setErrorMessage("Policy description cannot be empty");
      return;
    }

    if (trimmedHelpUrl && !trimmedHelpUrl.startsWith("https://")) {
      setErrorMessage("Policy helpUrl must use https:// protocol");
      return;
    }

    const rules = rulesText
      .split(/[\n,]/)
      .map((r) => r.trim())
      .filter(Boolean);

    setIsSubmitting(true);
    try {
      const res = await createAction({
        name: trimmedName,
        description: trimmedDesc,
        severity,
        action,
        rules,
        enabled,
        helpUrl: trimmedHelpUrl || undefined,
      });

      if (!res?.ok) {
        const msg = res?.error || "Failed to create policy. Please try again.";
        setErrorMessage(msg);
        toast({
          variant: "destructive",
          title: "Policy creation failed",
          description: msg,
        });
        return;
      }

      toast({
        title: "Policy created",
        description: `Created "${trimmedName}" (version ${res.versionNumber ?? 1}).`,
      });
      resetForm();
      setOpen(false);
      router.refresh();
    } catch (err: any) {
      const msg = err?.message || "Failed to create policy. Please try again.";
      setErrorMessage(msg);
      toast({
        variant: "destructive",
        title: "Policy creation failed",
        description: msg,
      });
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <>
      <Button
        variant="default"
        size="sm"
        onClick={() => setOpen(true)}
        data-testid="create-policy-button"
        className="gap-2 min-h-[44px]"
      >
        <Plus className="w-4 h-4" />
        New Policy
      </Button>

      <Dialog open={open} onOpenChange={handleOpenChange}>
        <DialogContent
          data-testid="create-policy-dialog"
          className="w-[calc(100vw-2rem)] max-w-xl max-h-[90vh] overflow-y-auto bg-zinc-950 border border-white/10 text-white p-6"
        >
          <DialogHeader className="pb-2 border-b border-white/10">
            <DialogTitle className="flex items-center gap-2 text-lg">
              <ShieldPlus className="w-5 h-5 text-primary" />
              Create Custom Policy
            </DialogTitle>
            <DialogDescription className="text-zinc-400">
              Define a custom security rule to enforce during pull request scans.
            </DialogDescription>
          </DialogHeader>

          <form onSubmit={handleSubmit} noValidate className="space-y-4 pt-3">
            {errorMessage && (
              <div
                role="alert"
                data-testid="create-policy-error"
                className="flex items-start gap-2 rounded-md border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-300"
              >
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-red-400" />
                <span>{errorMessage}</span>
              </div>
            )}

            <div className="space-y-1.5">
              <label htmlFor="create-policy-name" className="text-xs font-semibold text-zinc-300">
                Policy Name
              </label>
              <input
                id="create-policy-name"
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Block Dynamic Code Execution"
                data-testid="create-policy-name"
                aria-label="Policy name"
                className="w-full bg-zinc-900 border border-white/10 rounded-md px-3 py-2 text-sm text-white placeholder:text-zinc-500 focus:outline-none focus:ring-1 focus:ring-primary"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="create-policy-description"
                className="text-xs font-semibold text-zinc-300"
              >
                Description
              </label>
              <textarea
                id="create-policy-description"
                rows={3}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Describe the vulnerability or security rule this policy enforces..."
                data-testid="create-policy-description"
                aria-label="Policy description"
                className="w-full bg-zinc-900 border border-white/10 rounded-md px-3 py-2 text-sm text-white placeholder:text-zinc-500 focus:outline-none focus:ring-1 focus:ring-primary"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <label
                  htmlFor="create-policy-severity"
                  className="text-xs font-semibold text-zinc-300"
                >
                  Severity
                </label>
                <select
                  id="create-policy-severity"
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value)}
                  data-testid="create-policy-severity"
                  aria-label="Policy severity"
                  className="w-full bg-zinc-900 border border-white/10 rounded-md px-3 py-2 text-sm text-white focus:outline-none focus:ring-1 focus:ring-primary"
                >
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="LOW">LOW</option>
                  <option value="INFO">INFO</option>
                </select>
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="create-policy-action"
                  className="text-xs font-semibold text-zinc-300"
                >
                  Enforcement Action
                </label>
                <select
                  id="create-policy-action"
                  value={action}
                  onChange={(e) => setAction(e.target.value)}
                  data-testid="create-policy-action"
                  aria-label="Policy action"
                  className="w-full bg-zinc-900 border border-white/10 rounded-md px-3 py-2 text-sm text-white focus:outline-none focus:ring-1 focus:ring-primary"
                >
                  <option value="REVIEW REQUIRED">REVIEW REQUIRED</option>
                  <option value="BLOCK">BLOCK</option>
                  <option value="DENY">DENY</option>
                  <option value="WARN">WARN</option>
                </select>
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="create-policy-rules" className="text-xs font-semibold text-zinc-300">
                Rule Conditions (optional, one per line or comma-separated)
              </label>
              <textarea
                id="create-policy-rules"
                rows={2}
                value={rulesText}
                onChange={(e) => setRulesText(e.target.value)}
                placeholder="code/eval/*, security/unsafe-exec"
                data-testid="create-policy-rules"
                aria-label="Rule conditions"
                className="w-full bg-zinc-900 border border-white/10 rounded-md px-3 py-2 text-xs font-mono text-white placeholder:text-zinc-500 focus:outline-none focus:ring-1 focus:ring-primary"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="create-policy-help-url"
                className="text-xs font-semibold text-zinc-300"
              >
                Documentation URL (optional, https://)
              </label>
              <input
                id="create-policy-help-url"
                type="url"
                value={helpUrl}
                onChange={(e) => setHelpUrl(e.target.value)}
                placeholder="https://docs.example.com/policies/eval"
                data-testid="create-policy-help-url"
                aria-label="Documentation URL"
                className="w-full bg-zinc-900 border border-white/10 rounded-md px-3 py-2 text-sm text-white placeholder:text-zinc-500 focus:outline-none focus:ring-1 focus:ring-primary"
              />
            </div>

            <label className="flex items-center gap-2 text-xs text-zinc-300 cursor-pointer select-none">
              <input
                id="create-policy-enabled"
                type="checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
                data-testid="create-policy-enabled"
                className="rounded border-white/20 bg-zinc-900"
              />
              Enable this policy immediately
            </label>

            <DialogFooter className="pt-2 border-t border-white/10 gap-2">
              <Button
                type="button"
                variant="outline"
                onClick={() => handleOpenChange(false)}
                disabled={isSubmitting}
                className="border-white/10 hover:bg-white/5"
              >
                Cancel
              </Button>
              <Button
                type="submit"
                disabled={isSubmitting}
                data-testid="submit-create-policy"
                className="gap-2"
              >
                {isSubmitting && <Loader2 className="w-4 h-4 animate-spin" />}
                Create Policy
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  );
}
