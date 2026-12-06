import type { VulnerabilityMatch } from "@/types/sbom";

export type VexStatus = "not_affected" | "fixed" | "affected" | "under_investigation";

export type VexJustification =
  | "component_not_present"
  | "vulnerable_code_not_present"
  | "vulnerable_code_not_in_execute_path"
  | "vulnerable_code_cannot_be_controlled_by_adversary"
  | "inline_mitigations_already_exist";

export interface VexStatement {
  vulnerabilityId: string;
  purl: string;
  status: VexStatus;
  justification?: VexJustification | string;
  impactStatement?: string;
  timestamp?: string;
}

export interface VexDecisionRecord {
  cveId: string;
  purl: string;
  status: VexStatus;
  suppressed: boolean;
  justification?: string;
  impactStatement?: string;
  timestamp?: string;
}

export interface VexEvaluationResult {
  activeVulnerabilities: VulnerabilityMatch[];
  suppressedVulnerabilities: Array<{
    vulnerability: VulnerabilityMatch;
    decision: VexDecisionRecord;
  }>;
  underInvestigationCount: number;
  auditTrail: VexDecisionRecord[];
}

const VALID_STATUSES = new Set<VexStatus>([
  "not_affected",
  "fixed",
  "affected",
  "under_investigation",
]);

function normalizeEcosystem(ecosystem: string): string {
  const lower = ecosystem.trim().toLowerCase();
  if (lower === "pip" || lower === "python") return "pypi";
  return lower;
}

export function buildDependencyPurl(dep: {
  ecosystem: string;
  name: string;
  version?: string;
}): string {
  const eco = normalizeEcosystem(dep.ecosystem || "npm");
  const rawName = dep.name.trim();
  const encodedName = rawName.startsWith("@") ? rawName.replace("@", "%40") : rawName;
  return dep.version
    ? `pkg:${eco}/${encodedName}@${dep.version.trim()}`
    : `pkg:${eco}/${encodedName}`;
}

export function normalizePurl(purl: string): { base: string; version: string | null } {
  const trimmed = purl.trim().split("?")[0]!.split("#")[0]!;
  const decoded = trimmed.replace(/%40/gi, "@");
  const slashIdx = decoded.indexOf("/");
  if (slashIdx === -1) return { base: decoded.toLowerCase(), version: null };

  const prefix = decoded.slice(0, slashIdx + 1).toLowerCase();
  const rest = decoded.slice(slashIdx + 1);
  const atIdx = rest.lastIndexOf("@");
  if (atIdx <= 0) {
    return { base: `${prefix}${rest}`.toLowerCase(), version: null };
  }
  return {
    base: `${prefix}${rest.slice(0, atIdx)}`.toLowerCase(),
    version: rest.slice(atIdx + 1).trim() || null,
  };
}

export function normalizeVexStatements(raw: unknown): VexStatement[] {
  if (!Array.isArray(raw)) return [];
  const normalized: VexStatement[] = [];

  for (const item of raw) {
    if (!item || typeof item !== "object") continue;
    const obj = item as Record<string, unknown>;
    const rawStatus = String(obj.status ?? "")
      .trim()
      .toLowerCase() as VexStatus;
    if (!VALID_STATUSES.has(rawStatus)) continue;

    const vulnId = String(obj.vulnerabilityId ?? obj.vulnerability ?? obj.id ?? "")
      .trim()
      .toUpperCase();
    const purl = String(obj.purl ?? obj.product ?? "").trim();
    if (!vulnId || !purl) continue;

    normalized.push({
      vulnerabilityId: vulnId,
      purl,
      status: rawStatus,
      ...(typeof obj.justification === "string" && obj.justification.trim()
        ? { justification: obj.justification.trim() }
        : {}),
      ...(typeof obj.impactStatement === "string" && obj.impactStatement.trim()
        ? { impactStatement: obj.impactStatement.trim() }
        : {}),
      ...(typeof obj.timestamp === "string" && obj.timestamp.trim()
        ? { timestamp: obj.timestamp.trim() }
        : {}),
    });
  }

  return normalized;
}

function selectLatestStatement(
  statements: readonly VexStatement[],
  cveId: string,
  depPurl: string,
): VexStatement | null {
  const targetCve = cveId.trim().toUpperCase();
  const target = normalizePurl(depPurl);

  const matches = statements.filter((stmt) => {
    if (stmt.vulnerabilityId.toUpperCase() !== targetCve) return false;
    const stmtPurl = normalizePurl(stmt.purl);
    if (stmtPurl.base !== target.base) return false;
    if (stmtPurl.version && target.version && stmtPurl.version !== target.version) return false;
    return true;
  });

  if (matches.length === 0) return null;

  return [...matches].sort((a, b) => {
    const tA = a.timestamp ? Date.parse(a.timestamp) : 0;
    const tB = b.timestamp ? Date.parse(b.timestamp) : 0;
    return (Number.isFinite(tB) ? tB : 0) - (Number.isFinite(tA) ? tA : 0);
  })[0]!;
}

export function evaluateVexAgainstVulnerabilities(
  vulnerabilities: readonly VulnerabilityMatch[],
  rawVexStatements: unknown,
): VexEvaluationResult {
  const statements = normalizeVexStatements(rawVexStatements);
  if (statements.length === 0 || vulnerabilities.length === 0) {
    return {
      activeVulnerabilities: [...vulnerabilities],
      suppressedVulnerabilities: [],
      underInvestigationCount: 0,
      auditTrail: [],
    };
  }

  const activeVulnerabilities: VulnerabilityMatch[] = [];
  const suppressedVulnerabilities: VexEvaluationResult["suppressedVulnerabilities"] = [];
  const auditTrail: VexDecisionRecord[] = [];
  let underInvestigationCount = 0;

  for (const vuln of vulnerabilities) {
    const depPurl = buildDependencyPurl(vuln.dependency);
    const matched = selectLatestStatement(statements, vuln.cveId, depPurl);

    if (!matched) {
      activeVulnerabilities.push(vuln);
      continue;
    }

    const suppressed = matched.status === "not_affected" || matched.status === "fixed";
    if (matched.status === "under_investigation") {
      underInvestigationCount += 1;
    }

    const decision: VexDecisionRecord = {
      cveId: vuln.cveId,
      purl: depPurl,
      status: matched.status,
      suppressed,
      ...(matched.justification ? { justification: matched.justification } : {}),
      ...(matched.impactStatement ? { impactStatement: matched.impactStatement } : {}),
      ...(matched.timestamp ? { timestamp: matched.timestamp } : {}),
    };
    auditTrail.push(decision);

    if (suppressed) {
      suppressedVulnerabilities.push({ vulnerability: vuln, decision });
    } else {
      activeVulnerabilities.push(vuln);
    }
  }

  return {
    activeVulnerabilities,
    suppressedVulnerabilities,
    underInvestigationCount,
    auditTrail,
  };
}
