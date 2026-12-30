import { createHash } from "node:crypto";

export const CYCLONEDX_VEX_JUSTIFICATIONS = [
  "code_not_present",
  "code_not_reachable",
  "requires_configuration",
  "requires_dependency",
  "requires_environment",
  "protected_by_compiler",
  "protected_at_runtime",
  "protected_at_perimeter",
  "protected_by_mitigating_control",
] as const;

export type CycloneDxVexJustification = (typeof CYCLONEDX_VEX_JUSTIFICATIONS)[number];

const OPENVEX_TO_CYCLONEDX_JUSTIFICATION: Record<string, CycloneDxVexJustification> = {
  component_not_present: "code_not_present",
  vulnerable_code_not_present: "code_not_present",
  vulnerable_code_not_in_execute_path: "code_not_reachable",
  vulnerable_code_cannot_be_controlled_by_adversary: "protected_at_perimeter",
  inline_mitigations_already_exist: "protected_by_mitigating_control",
};

const CYCLONEDX_JUSTIFICATION_SET = new Set<string>(CYCLONEDX_VEX_JUSTIFICATIONS);

/**
 * Normalizes SARIF artifact URIs into deterministic forward-slash relative paths,
 * collapsing Windows separators, leading `./`, and duplicate slashes.
 */
export function normalizeArtifactUri(rawUri: string | null | undefined): string {
  if (!rawUri || typeof rawUri !== "string") return "unknown";
  let cleaned = rawUri.trim().replace(/\\/g, "/");
  cleaned = cleaned.replace(/^\/+/, "").replace(/^\.\//, "");
  cleaned = cleaned.replace(/\/{2,}/g, "/");
  // Prevent upward traversal prefixes like ../foo from producing non-portable URIs
  const parts = cleaned.split("/").filter((seg) => seg !== "" && seg !== ".");
  const safeParts: string[] = [];
  for (const part of parts) {
    if (part === "..") {
      if (safeParts.length > 0) safeParts.pop();
    } else {
      safeParts.push(part);
    }
  }
  return safeParts.length > 0 ? safeParts.join("/") : "unknown";
}

/**
 * Normalizes source snippets across CRLF/LF line endings and trailing whitespace
 * so SARIF line fingerprints stay deterministic across OS environments.
 */
export function normalizeSnippetForFingerprint(raw: string): string {
  return raw
    .replace(/\r\n?/g, "\n")
    .split("\n")
    .map((line) => line.replace(/[ \t]+$/g, ""))
    .join("\n")
    .trim();
}

/**
 * Computes canonical SARIF v2.1.0 `partialFingerprints` with OS-independent line
 * ending normalization and deterministic location bindings.
 */
export function computeDeterministicSarifFingerprints(input: {
  ruleId: string;
  uri: string;
  lineStart: number;
  codeSnippet?: string | null;
  explanation?: string | null;
  explicitFingerprint?: string | null;
}): {
  primaryFingerprint: string;
  lineHash: string;
  partialFingerprints: Record<string, string>;
} {
  const normalizedUri = normalizeArtifactUri(input.uri);
  const rawBasis =
    input.codeSnippet ||
    input.explanation ||
    `${input.ruleId}:${normalizedUri}:${input.lineStart}`;
  const canonicalBasis = normalizeSnippetForFingerprint(rawBasis);

  const lineHash = createHash("sha256").update(canonicalBasis, "utf8").digest("hex");
  const locationHash = createHash("sha256")
    .update(`${input.ruleId}|${normalizedUri}|${input.lineStart}`, "utf8")
    .digest("hex")
    .slice(0, 24);

  const primaryFingerprint = input.explicitFingerprint?.trim() || lineHash;

  return {
    primaryFingerprint,
    lineHash,
    partialFingerprints: {
      "secureflow/finding/v1": primaryFingerprint,
      "checksum/v1": primaryFingerprint,
      primaryLocationLineHash: lineHash,
      "secureflow/location/v1": locationHash,
    },
  };
}

export interface VexJustificationNormalizationResult {
  valid: boolean;
  canonicalJustification?: CycloneDxVexJustification;
  mappedFromOpenVex: boolean;
  warning?: string;
}

/**
 * Normalizes and validates CycloneDX 1.5 VEX analysis justification values
 * (translating OpenVEX justification keywords when needed).
 */
export function normalizeVexJustification(
  rawJustification: string | undefined | null,
  state: "not_affected" | "resolved" | "exploitable" | "in_triage",
): VexJustificationNormalizationResult {
  const trimmed = rawJustification?.trim();
  if (!trimmed) {
    if (state === "not_affected") {
      return {
        valid: false,
        mappedFromOpenVex: false,
        warning: 'CycloneDX VEX state "not_affected" requires a justification or detail.',
      };
    }
    return { valid: true, mappedFromOpenVex: false };
  }

  const normalizedKey = trimmed.toLowerCase();
  if (CYCLONEDX_JUSTIFICATION_SET.has(normalizedKey)) {
    if (state !== "not_affected") {
      return {
        valid: false,
        mappedFromOpenVex: false,
        warning: `Justification "${normalizedKey}" is only applicable when state is "not_affected" (got "${state}").`,
      };
    }
    return {
      valid: true,
      canonicalJustification: normalizedKey as CycloneDxVexJustification,
      mappedFromOpenVex: false,
    };
  }

  const mapped = OPENVEX_TO_CYCLONEDX_JUSTIFICATION[normalizedKey];
  if (mapped) {
    if (state !== "not_affected") {
      return {
        valid: false,
        mappedFromOpenVex: true,
        warning: `Justification "${trimmed}" is only applicable when state is "not_affected" (got "${state}").`,
      };
    }
    return {
      valid: true,
      canonicalJustification: mapped,
      mappedFromOpenVex: true,
    };
  }

  return {
    valid: false,
    mappedFromOpenVex: false,
    warning: `Unrecognized CycloneDX VEX justification "${trimmed}".`,
  };
}

export interface CycloneDxVexAuditIssue {
  vulnerabilityId: string;
  severity: "ERROR" | "WARNING";
  message: string;
}

/**
 * Audits all vulnerability entries in a CycloneDX 1.5 VEX document for valid state,
 * justification enums, and non-empty `affects` component refs.
 */
export function auditCycloneDxVexEntries(
  vulnerabilities: ReadonlyArray<{
    id: string;
    analysis: {
      state: "not_affected" | "resolved" | "exploitable" | "in_triage";
      justification?: string;
      detail?: string;
    };
    affects: ReadonlyArray<{ ref: string }>;
  }>,
): { valid: boolean; issues: CycloneDxVexAuditIssue[] } {
  const issues: CycloneDxVexAuditIssue[] = [];

  for (const vuln of vulnerabilities) {
    if (!vuln.id || !vuln.id.trim()) {
      issues.push({
        vulnerabilityId: "(missing)",
        severity: "ERROR",
        message: "Vulnerability entry is missing a non-empty CVE/advisory id.",
      });
    }

    if (!vuln.affects || vuln.affects.length === 0) {
      issues.push({
        vulnerabilityId: vuln.id,
        severity: "ERROR",
        message: `Vulnerability "${vuln.id}" must reference at least one affected product.`,
      });
    }

    if (vuln.analysis.state === "not_affected") {
      const check = normalizeVexJustification(vuln.analysis.justification, "not_affected");
      if (!check.valid && !vuln.analysis.detail?.trim()) {
        issues.push({
          vulnerabilityId: vuln.id,
          severity: "ERROR",
          message:
            check.warning ??
            `Vulnerability "${vuln.id}" with state "not_affected" lacks valid justification/detail.`,
        });
      } else if (!check.valid && vuln.analysis.justification) {
        issues.push({
          vulnerabilityId: vuln.id,
          severity: "ERROR",
          message: check.warning ?? "Invalid CycloneDX VEX justification.",
        });
      }
    } else if (vuln.analysis.justification) {
      const check = normalizeVexJustification(vuln.analysis.justification, vuln.analysis.state);
      if (!check.valid) {
        issues.push({
          vulnerabilityId: vuln.id,
          severity: "WARNING",
          message: check.warning ?? "Justification provided for non-not_affected state.",
        });
      }
    }
  }

  return {
    valid: issues.every((i) => i.severity !== "ERROR"),
    issues,
  };
}
