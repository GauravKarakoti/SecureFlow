/**
 * Deterministic sensitive-file and secret-artifact path classifier (#2739).
 */
import { computeDynamicFingerprint } from "@/lib/armor/fingerprint";
import type { ScanFinding } from "@/lib/armor/scanner";
import { isRemovedFileChange, type RuleFileChange } from "./rule-contracts";

export type SensitiveArtifactCategory =
  | "env-file"
  | "private-key-or-cert"
  | "cloud-or-k8s-config"
  | "package-registry-auth"
  | "terraform-state";

export interface SensitiveFileClassification {
  category: SensitiveArtifactCategory;
  cwe: "CWE-312" | "CWE-538";
  severity: "CRITICAL" | "HIGH";
  description: string;
}

const SAFE_EXAMPLE_RE = /\.(?:example|sample|template|dist|schema)(?:\.[^.]+)?$/i;

const RULES: Array<{
  pattern: RegExp;
  classification: SensitiveFileClassification;
}> = [
  {
    pattern: /(?:^|\/)\.env(?:\.[^/]+)?$/i,
    classification: {
      category: "env-file",
      cwe: "CWE-312",
      severity: "CRITICAL",
      description:
        "Environment variable file committed to repository. Secrets should be injected via secret managers rather than .env files.",
    },
  },
  {
    pattern:
      /(?:^|\/)(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)(?:\.pem)?$|\.(?:pem|p12|pfx|key|jks|keystore)$/i,
    classification: {
      category: "private-key-or-cert",
      cwe: "CWE-312",
      severity: "CRITICAL",
      description: "Private key or certificate keystore file committed to version control.",
    },
  },
  {
    pattern:
      /(?:^|\/)(?:kubeconfig|\.kube\/config|\.aws\/credentials|credentials\.json|service-account\.json)$/i,
    classification: {
      category: "cloud-or-k8s-config",
      cwe: "CWE-538",
      severity: "CRITICAL",
      description: "Cloud or Kubernetes credential configuration file committed to repository.",
    },
  },
  {
    pattern: /(?:^|\/)(?:\.npmrc|\.pypirc|\.netrc|\.dockercfg|\.docker\/config\.json)$/i,
    classification: {
      category: "package-registry-auth",
      cwe: "CWE-538",
      severity: "HIGH",
      description: "Package/container registry authentication file committed to repository.",
    },
  },
  {
    pattern: /\.tfstate(?:\.backup)?$/i,
    classification: {
      category: "terraform-state",
      cwe: "CWE-312",
      severity: "CRITICAL",
      description:
        "Terraform state file committed to repository (often contains plaintext credentials and secrets).",
    },
  },
];

export function classifySensitiveArtifactPath(
  filename: string,
): SensitiveFileClassification | null {
  const normalized = filename.replace(/\\/g, "/").trim();
  if (!normalized || SAFE_EXAMPLE_RE.test(normalized)) {
    return null;
  }

  for (const rule of RULES) {
    if (rule.pattern.test(normalized)) {
      return rule.classification;
    }
  }
  return null;
}

export function runSensitiveFileHardeningRules(
  files: readonly RuleFileChange[],
  repositoryId = "repo",
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const seen = new Set<string>();

  for (const file of files) {
    if (isRemovedFileChange(file)) continue;
    const match = classifySensitiveArtifactPath(file.filename);
    if (!match || seen.has(file.filename)) continue;
    seen.add(file.filename);

    const dyn = computeDynamicFingerprint(
      repositoryId,
      file.filename,
      "Sensitive File Exposure",
      file.filename,
    );

    findings.push({
      type: "Sensitive File Exposure",
      severity: match.severity,
      description: `[${match.category}] (${match.cwe}) ${match.description}`,
      fileLocation: file.filename,
      lineStart: 1,
      lineEnd: 1,
      codeSnippet: file.filename,
      remediation:
        "Remove the sensitive artifact from git history, rotate any exposed credentials, and add the path pattern to .gitignore.",
      dynamicFingerprint: dyn.fingerprint,
      fingerprint: dyn.fingerprint,
      matchedSignatures: [match.category, match.cwe],
      confidence: "HIGH",
      confidenceReason: `Sensitive artifact path classification (${match.category})`,
    });
  }

  return findings;
}
