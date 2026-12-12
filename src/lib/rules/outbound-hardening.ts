/**
 * Deterministic outbound HTTP TLS-bypass & unencrypted-transport analyzer (#2742).
 */
import { computeDynamicFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch, addedLines } from "@/lib/armor/diff";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export type OutboundHardeningKind = "tls-verification-disabled" | "plaintext-http-url";

export interface OutboundHardeningMatch {
  kind: OutboundHardeningKind;
  cwe: "CWE-295" | "CWE-319";
  severity: "CRITICAL" | "HIGH";
  lineNumber: number;
  snippet: string;
  message: string;
}

const TLS_BYPASS_RE =
  /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"]|\brejectUnauthorized\s*:\s*false\b|\binsecureSkipVerify\s*:\s*true\b/i;

const PLAINTEXT_HTTP_RE =
  /['"`]http:\/\/(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?::\d+)?(?:\/|['"`]))[^'"`\s]+['"`]/i;

export function analyzeOutboundHardeningLine(
  line: string,
  lineNumber: number,
): OutboundHardeningMatch[] {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("*")) {
    return [];
  }

  const matches: OutboundHardeningMatch[] = [];

  if (TLS_BYPASS_RE.test(line)) {
    matches.push({
      kind: "tls-verification-disabled",
      cwe: "CWE-295",
      severity: "CRITICAL",
      lineNumber,
      snippet: trimmed,
      message:
        "TLS certificate verification is disabled (rejectUnauthorized: false / NODE_TLS_REJECT_UNAUTHORIZED=0 / insecureSkipVerify).",
    });
  }

  if (PLAINTEXT_HTTP_RE.test(line)) {
    matches.push({
      kind: "plaintext-http-url",
      cwe: "CWE-319",
      severity: "HIGH",
      lineNumber,
      snippet: trimmed,
      message:
        "Unencrypted external http:// URL detected. Use https:// for outbound network transport.",
    });
  }

  return matches;
}

export function analyzeOutboundHardeningPatch(
  patch: string,
): OutboundHardeningMatch[] {
  const hunks = parseUnifiedPatch(patch);
  const added = addedLines(hunks);
  const results: OutboundHardeningMatch[] = [];

  for (const line of added) {
    results.push(...analyzeOutboundHardeningLine(line.content, line.number));
  }
  return results;
}

export function runOutboundHardeningRules(
  files: FileChange[],
  repositoryId = "default-repo",
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const seen = new Set<string>();

  for (const file of files) {
    if (!file.patch) continue;
    const matches = analyzeOutboundHardeningPatch(file.patch);
    for (const m of matches) {
      const key = `${file.filename}:${m.lineNumber}:${m.kind}`;
      if (seen.has(key)) continue;
      seen.add(key);

      const dyn = computeDynamicFingerprint(
        repositoryId,
        file.filename,
        "Outbound Security",
        m.snippet,
      );

      findings.push({
        type: "Outbound Security",
        severity: m.severity,
        confidence: "HIGH",
        confidenceReason: `Deterministic outbound TLS/transport rule (${m.kind})`,
        description: `[${m.kind}] (${m.cwe}) ${m.message}`,
        fileLocation: file.filename,
        lineStart: m.lineNumber,
        lineEnd: m.lineNumber,
        codeSnippet: m.snippet,
        remediation:
          "Enforce TLS certificate validation and use https:// endpoints for all external outbound requests.",
        matchedSignatures: [m.kind, m.cwe],
        cwe: m.cwe,
        fingerprint: dyn.fingerprint,
        dynamicFingerprint: dyn.fingerprint,
        signatureVersion: dyn.signatureVersion,
      });
    }
  }

  return findings;
}
