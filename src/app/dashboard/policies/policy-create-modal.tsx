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
import {
  POLICY_DESCRIPTION_MAX_LENGTH,
  POLICY_HELP_URL_MAX_LENGTH,
  POLICY_NAME_MAX_LENGTH,
  type PolicyFieldErrors,
} from "@/lib/policies/versioning";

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
  const [fieldErrors, setFieldErrors] = useState<PolicyFieldErrors>({});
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
    setFieldErrors({});
  };

  const handleOpenChange = (nextOpen: boolean) => {
    setOpen(nextOpen);
    if (!nextOpen) {
      setErrorMessage(null);
      setFieldErrors({});
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);
    setFieldErrors({});

    const trimmedName = name.trim();
    const trimmedDesc = description.trim();
    const trimmedHelpUrl = helpUrl.trim();
    const nextFieldErrors: PolicyFieldErrors = {};

    if (!trimmedName) {
      nextFieldErrors.name = "Policy name cannot be empty";
    } else if (trimmedName.length > POLICY_NAME_MAX_LENGTH) {
      nextFieldErrors.name = `Policy name cannot exceed ${POLICY_NAME_MAX_LENGTH} characters`;
    }

    if (!trimmedDesc) {
      nextFieldErrors.description = "Policy description cannot be empty";
    } else if (trimmedDesc.length > POLICY_DESCRIPTION_MAX_LENGTH) {
      nextFieldErrors.description = `Policy description cannot exceed ${POLICY_DESCRIPTION_MAX_LENGTH} characters`;
    }

    if (trimmedHelpUrl) {
      if (trimmedHelpUrl.length > POLICY_HELP_URL_MAX_LENGTH) {
        nextFieldErrors.helpUrl = `Policy helpUrl cannot exceed ${POLICY_HELP_URL_MAX_LENGTH} characters`;
      } else if (!trimmedHelpUrl.startsWith("https://")) {
        nextFieldErrors.helpUrl = "Policy helpUrl must use https:// protocol";
      }
    }

    const firstFieldError =
      nextFieldErrors.name ?? nextFieldErrors.description ?? nextFieldErrors.helpUrl;
    if (firstFieldError) {
      setFieldErrors(nextFieldErrors);
      setErrorMessage(firstFieldError);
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
        const serverFieldErrors: PolicyFieldErrors = { ...(res?.fieldErrors ?? {}) };
        if (!serverFieldErrors.name && /already exists/i.test(msg)) {
          serverFieldErrors.name = msg;
        }
        setFieldErrors(serverFieldErrors);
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
              <div className="flex items-center justify-between gap-2">
                <label htmlFor="create-policy-name" className="text-xs font-semibold text-zinc-300">
                  Policy Name
                </label>
                <span
                  className={`text-[11px] ${
                    name.trim().length > POLICY_NAME_MAX_LENGTH ? "text-red-400" : "text-zinc-500"
                  }`}
                >
                  {name.trim().length} / {POLICY_NAME_MAX_LENGTH}
                </span>
              </div>
              <input
                id="create-policy-name"
                type="text"
                value={name}
                onChange={(e) => {
                  setName(e.target.value);
                  if (fieldErrors.name) {
                    setFieldErrors((prev) => ({ ...prev, name: undefined }));
                  }
                }}
                placeholder="e.g. Block Dynamic Code Execution"
                data-testid="create-policy-name"
                aria-label="Policy name"
                aria-invalid={Boolean(fieldErrors.name)}
                aria-describedby={fieldErrors.name ? "create-policy-name-error" : undefined}
                className={`w-full bg-zinc-900 border rounded-md px-3 py-2 text-sm text-white placeholder:text-zinc-500 focus:outline-none focus:ring-1 ${
                  fieldErrors.name
                    ? "border-red-500/70 focus:ring-red-500"
                    : "border-white/10 focus:ring-primary"
                }`}
              />
              {fieldErrors.name && (
                <p
                  id="create-policy-name-error"
                  data-testid="create-policy-name-error"
                  className="text-xs text-red-400"
                >
                  {fieldErrors.name}
                </p>
              )}
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <label
                  htmlFor="create-policy-description"
                  className="text-xs font-semibold text-zinc-300"
                >
                  Description
                </label>
                <span
                  className={`text-[11px] ${
                    description.trim().length > POLICY_DESCRIPTION_MAX_LENGTH
                      ? "text-red-400"
                      : "text-zinc-500"
                  }`}
                >
                  {description.trim().length} / {POLICY_DESCRIPTION_MAX_LENGTH}
                </span>
              </div>
              <textarea
                id="create-policy-description"
                rows={3}
                value={description}
                onChange={(e) => {
                  setDescription(e.target.value);
                  if (fieldErrors.description) {
                    setFieldErrors((prev) => ({ ...prev, description: undefined }));
                  }
                }}
                placeholder="Describe the vulnerability or security rule this policy enforces..."
                data-testid="create-policy-description"
                aria-label="Policy description"
                aria-invalid={Boolean(fieldErrors.description)}
                aria-describedby={
                  fieldErrors.description ? "create-policy-description-error" : undefined
                }
                className={`w-full bg-zinc-900 border rounded-md px-3 py-2 text-sm text-white placeholder:text-zinc-500 focus:outline-none focus:ring-1 ${
                  fieldErrors.description
                    ? "border-red-500/70 focus:ring-red-500"
                    : "border-white/10 focus:ring-primary"
                }`}
              />
              {fieldErrors.description && (
                <p
                  id="create-policy-description-error"
                  data-testid="create-policy-description-error"
                  className="text-xs text-red-400"
                >
                  {fieldErrors.description}
                </p>
              )}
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
                onChange={(e) => {
                  setHelpUrl(e.target.value);
                  if (fieldErrors.helpUrl) {
                    setFieldErrors((prev) => ({ ...prev, helpUrl: undefined }));
                  }
                }}
                placeholder="https://docs.example.com/policies/eval"
                data-testid="create-policy-help-url"
                aria-label="Documentation URL"
                aria-invalid={Boolean(fieldErrors.helpUrl)}
                aria-describedby={fieldErrors.helpUrl ? "create-policy-help-url-error" : undefined}
                className={`w-full bg-zinc-900 border rounded-md px-3 py-2 text-sm text-white placeholder:text-zinc-500 focus:outline-none focus:ring-1 ${
                  fieldErrors.helpUrl
                    ? "border-red-500/70 focus:ring-red-500"
                    : "border-white/10 focus:ring-primary"
                }`}
              />
              {fieldErrors.helpUrl && (
                <p
                  id="create-policy-help-url-error"
                  data-testid="create-policy-help-url-error"
                  className="text-xs text-red-400"
                >
                  {fieldErrors.helpUrl}
                </p>
              )}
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
