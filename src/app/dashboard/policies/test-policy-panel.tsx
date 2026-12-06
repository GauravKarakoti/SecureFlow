"use client";

import { useId, useState } from "react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Input } from "@/components/ui/input";
import { SeverityBadge } from "@/components/ui/severity-badge";
import { Play, CheckCircle2, AlertTriangle, ShieldAlert } from "lucide-react";
import { toast } from "sonner";

const MAX_SNIPPET_CHARS = 64 * 1024;
const MAX_POLICY_DESC_CHARS = 2000;

export interface PolicyOption {
  id: string;
  name: string;
  description: string;
  isBuiltIn?: boolean;
}

interface TestFinding {
  type: string;
  severity: string;
  description: string;
  explanation?: string;
  fileLocation: string;
  lineStart?: number;
  lineEnd?: number;
}

export function TestPolicyPanel({
  policies = [],
  canTest = true,
}: {
  policies?: PolicyOption[];
  canTest?: boolean;
}) {
  const selectId = useId();
  const descriptionId = useId();
  const snippetId = useId();
  const filenameId = useId();

  const [selectedPolicyId, setSelectedPolicyId] = useState<string>(policies[0]?.id || "custom");
  const [customDescription, setCustomDescription] = useState<string>(
    policies[0]?.description || "",
  );
  const [snippet, setSnippet] = useState<string>("");
  const [filename, setFilename] = useState<string>("example.ts");
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [tested, setTested] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [findings, setFindings] = useState<TestFinding[]>([]);

  const snippetOverLimit = snippet.length > MAX_SNIPPET_CHARS;
  const descriptionOverLimit = customDescription.length > MAX_POLICY_DESC_CHARS;
  const hasCategorizedPolicies = policies.some((p) => p.isBuiltIn !== undefined);
  const customPolicies = hasCategorizedPolicies ? policies.filter((p) => !p.isBuiltIn) : [];
  const builtInPolicies = hasCategorizedPolicies ? policies.filter((p) => p.isBuiltIn) : [];

  const handlePolicyChange = (id: string) => {
    setSelectedPolicyId(id);
    setErrorMessage(null);
    if (id === "custom") {
      setCustomDescription("");
    } else {
      const match = policies.find((p) => p.id === id);
      if (match) {
        setCustomDescription(match.description);
      }
    }
  };

  const handleRunTest = async () => {
    if (!canTest) return;
    if (!customDescription.trim()) {
      const msg = "Please provide or select a policy description to test.";
      setErrorMessage(msg);
      toast.error(msg);
      return;
    }
    if (!snippet.trim()) {
      const msg = "Please paste a code snippet to test against.";
      setErrorMessage(msg);
      toast.error(msg);
      return;
    }
    if (descriptionOverLimit) {
      const msg = `Policy description exceeds maximum length of ${MAX_POLICY_DESC_CHARS} characters.`;
      setErrorMessage(msg);
      toast.error(msg);
      return;
    }
    if (snippetOverLimit) {
      const msg = `Code snippet exceeds maximum length of ${MAX_SNIPPET_CHARS} characters.`;
      setErrorMessage(msg);
      toast.error(msg);
      return;
    }

    setIsLoading(true);
    setTested(false);
    setErrorMessage(null);
    setFindings([]);

    try {
      const res = await fetch("/api/policies/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          policyDescription: customDescription.trim(),
          snippet: snippet.trim(),
          filename: filename.trim() || "example.ts",
        }),
      });

      const data = await res.json();

      if (!res.ok) {
        const msg = data.error || "Failed to test policy";
        setErrorMessage(msg);
        toast.error(msg);
        return;
      }

      setFindings(data.findings || []);
      setTested(true);
      if ((data.findings || []).length > 0) {
        toast.warning(`Matched ${data.findings.length} finding(s) with policy.`);
      } else {
        toast.success("No violations found. Policy passed clean against snippet.");
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Error running policy test";
      setErrorMessage(msg);
      toast.error(msg);
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <Card className="glass-card border-primary/30 bg-primary/5">
      <CardHeader>
        <div className="flex items-center gap-2">
          <ShieldAlert className="w-5 h-5 text-primary" />
          <CardTitle className="text-xl">Test Policy (Playground)</CardTitle>
        </div>
        <CardDescription>
          Paste a sample code snippet to verify whether your policy matches vulnerabilities or
          causes false positives before deploying it. Runs in-memory without saving anything or
          posting to GitHub.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {policies.length > 0 && (
          <div className="space-y-2">
            <label htmlFor={selectId} className="text-sm font-medium">
              Select Policy or Template
            </label>
            <select
              id={selectId}
              className="w-full min-h-[44px] bg-background border border-border rounded-md px-3 py-2 text-sm text-foreground focus:outline-none focus:ring-1 focus:ring-primary"
              value={selectedPolicyId}
              onChange={(e) => handlePolicyChange(e.target.value)}
              aria-label="Select policy to test"
            >
              {hasCategorizedPolicies ? (
                <>
                  {customPolicies.length > 0 && (
                    <optgroup label="Custom Policies">
                      {customPolicies.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.name}
                        </option>
                      ))}
                    </optgroup>
                  )}
                  {builtInPolicies.length > 0 && (
                    <optgroup label="Built-in Policies">
                      {builtInPolicies.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.name}
                        </option>
                      ))}
                    </optgroup>
                  )}
                </>
              ) : (
                policies.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))
              )}
              <option value="custom">Custom Policy Phrasing...</option>
            </select>
          </div>
        )}

        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <label htmlFor={descriptionId} className="text-sm font-medium">
              Policy Rule / Description to Test
            </label>
            <span
              className={`text-xs ${descriptionOverLimit ? "text-destructive font-medium" : "text-muted-foreground"}`}
            >
              {customDescription.length} / {MAX_POLICY_DESC_CHARS} chars
            </span>
          </div>
          <Input
            id={descriptionId}
            placeholder="e.g. Flag hardcoded AWS access keys or unescaped HTML interpolation"
            value={customDescription}
            onChange={(e) => setCustomDescription(e.target.value)}
            disabled={isLoading}
            className="min-h-[44px]"
            aria-label="Policy rule description"
            aria-invalid={descriptionOverLimit}
          />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div className="md:col-span-3 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <label htmlFor={snippetId} className="text-sm font-medium">
                Sample Code Snippet
              </label>
              <span
                className={`text-xs ${snippetOverLimit ? "text-destructive font-medium" : "text-muted-foreground"}`}
              >
                {snippet.length.toLocaleString()} / {MAX_SNIPPET_CHARS.toLocaleString()} chars
              </span>
            </div>
            <Textarea
              id={snippetId}
              placeholder="// Paste sample code here to test policy match..."
              value={snippet}
              onChange={(e) => setSnippet(e.target.value)}
              rows={6}
              disabled={isLoading}
              className="font-mono text-xs"
              aria-label="Code snippet"
              aria-invalid={snippetOverLimit}
            />
          </div>
          <div className="space-y-2">
            <label htmlFor={filenameId} className="text-sm font-medium">
              Target Filename
            </label>
            <Input
              id={filenameId}
              placeholder="example.ts"
              value={filename}
              onChange={(e) => setFilename(e.target.value)}
              disabled={isLoading}
              className="font-mono text-xs min-h-[44px]"
              aria-label="Target filename"
            />
            <p className="text-xs text-muted-foreground">
              Useful if testing rules scoped by file type (e.g. <code>.env</code> or{" "}
              <code>.sql</code>).
            </p>
          </div>
        </div>

        <div className="flex flex-wrap justify-between items-center gap-3 pt-2">
          <Button
            onClick={handleRunTest}
            disabled={!canTest || isLoading || !customDescription.trim() || !snippet.trim()}
            className="gap-2 min-h-[44px]"
          >
            <Play className="w-4 h-4" aria-hidden="true" />
            {isLoading ? "Running Test Scanner..." : "Test Policy"}
          </Button>
          <span className="text-xs text-muted-foreground">
            {canTest
              ? "Isolated in-memory scan • Zero database writes"
              : "Read-only role • Admin or Owner access required to run policy tests"}
          </span>
        </div>

        {errorMessage && (
          <div
            role="alert"
            className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 flex items-start gap-2.5 text-sm text-destructive"
          >
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
            <span>{errorMessage}</span>
          </div>
        )}

        {/* Results Area */}
        {tested && (
          <div className="mt-4 pt-4 border-t border-border space-y-3" aria-live="polite">
            <h4 className="text-sm font-semibold tracking-tight">Test Results</h4>
            {findings.length === 0 ? (
              <div className="rounded-lg border border-emerald-600/30 bg-emerald-500/10 p-4 flex items-center gap-3">
                <CheckCircle2
                  className="w-5 h-5 text-emerald-700 dark:text-emerald-400 shrink-0"
                  aria-hidden="true"
                />
                <div className="text-sm text-emerald-800 dark:text-emerald-300">
                  <p className="font-medium">No findings detected</p>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    The snippet passed this policy cleanly without generating any security findings.
                  </p>
                </div>
              </div>
            ) : (
              <div className="space-y-2">
                {findings.map((f, i) => {
                  const lineSuffix = f.lineStart
                    ? f.lineEnd && f.lineEnd !== f.lineStart
                      ? `:${f.lineStart}-${f.lineEnd}`
                      : `:${f.lineStart}`
                    : "";
                  return (
                    <div
                      key={i}
                      className="rounded-lg border border-destructive/30 bg-destructive/10 p-4 space-y-1.5 text-sm"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={f.severity} showCanonical />
                        <span className="font-medium text-foreground">{f.type}</span>
                        <span className="text-xs text-muted-foreground font-mono">
                          in {f.fileLocation}
                          {lineSuffix}
                        </span>
                      </div>
                      <p className="text-xs text-foreground/90 pt-0.5">
                        {f.explanation || f.description}
                      </p>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
