export interface MitreAttackRef {
  techniqueId: string;
  techniqueName: string;
  tactic: string;
}

export interface TaxonomyEnrichment {
  cwe: string | null;
  owaspTop10: string;
  mitreAttack: MitreAttackRef[];
  priorityWeight: number;
  complianceTags: string[];
}

interface CweTaxonomyEntry {
  owaspTop10: string;
  mitreAttack: MitreAttackRef[];
  priorityWeight: number;
  complianceTags: string[];
}

const CWE_TAXONOMY_MAP: Readonly<Record<string, CweTaxonomyEntry>> = {
  "CWE-89": {
    owaspTop10: "A03:2021-Injection",
    mitreAttack: [
      {
        techniqueId: "T1190",
        techniqueName: "Exploit Public-Facing Application",
        tactic: "Initial Access",
      },
    ],
    priorityWeight: 95,
    complianceTags: ["OWASP-A03", "PCI-6.2.4", "SOC2-CC6.6"],
  },
  "CWE-78": {
    owaspTop10: "A03:2021-Injection",
    mitreAttack: [
      {
        techniqueId: "T1059",
        techniqueName: "Command and Scripting Interpreter",
        tactic: "Execution",
      },
    ],
    priorityWeight: 98,
    complianceTags: ["OWASP-A03", "PCI-6.2.4", "SOC2-CC6.6"],
  },
  "CWE-79": {
    owaspTop10: "A03:2021-Injection",
    mitreAttack: [
      { techniqueId: "T1189", techniqueName: "Drive-by Compromise", tactic: "Initial Access" },
    ],
    priorityWeight: 82,
    complianceTags: ["OWASP-A03", "PCI-6.2.4"],
  },
  "CWE-94": {
    owaspTop10: "A03:2021-Injection",
    mitreAttack: [
      {
        techniqueId: "T1059",
        techniqueName: "Command and Scripting Interpreter",
        tactic: "Execution",
      },
    ],
    priorityWeight: 96,
    complianceTags: ["OWASP-A03", "SOC2-CC6.6"],
  },
  "CWE-22": {
    owaspTop10: "A01:2021-Broken Access Control",
    mitreAttack: [
      { techniqueId: "T1005", techniqueName: "Data from Local System", tactic: "Collection" },
    ],
    priorityWeight: 85,
    complianceTags: ["OWASP-A01", "ISO-A.8.28"],
  },
  "CWE-352": {
    owaspTop10: "A01:2021-Broken Access Control",
    mitreAttack: [
      { techniqueId: "T1185", techniqueName: "Browser Session Hijacking", tactic: "Collection" },
    ],
    priorityWeight: 74,
    complianceTags: ["OWASP-A01", "SOC2-CC6.1"],
  },
  "CWE-918": {
    owaspTop10: "A10:2021-Server-Side Request Forgery",
    mitreAttack: [
      {
        techniqueId: "T1190",
        techniqueName: "Exploit Public-Facing Application",
        tactic: "Initial Access",
      },
    ],
    priorityWeight: 88,
    complianceTags: ["OWASP-A10", "SOC2-CC6.6"],
  },
  "CWE-798": {
    owaspTop10: "A07:2021-Identification and Authentication Failures",
    mitreAttack: [
      {
        techniqueId: "T1552.001",
        techniqueName: "Credentials In Files",
        tactic: "Credential Access",
      },
    ],
    priorityWeight: 92,
    complianceTags: ["OWASP-A07", "PCI-3.5", "SOC2-CC6.1"],
  },
  "CWE-259": {
    owaspTop10: "A07:2021-Identification and Authentication Failures",
    mitreAttack: [
      {
        techniqueId: "T1552.001",
        techniqueName: "Credentials In Files",
        tactic: "Credential Access",
      },
    ],
    priorityWeight: 90,
    complianceTags: ["OWASP-A07", "SOC2-CC6.1"],
  },
  "CWE-287": {
    owaspTop10: "A07:2021-Identification and Authentication Failures",
    mitreAttack: [
      { techniqueId: "T1078", techniqueName: "Valid Accounts", tactic: "Privilege Escalation" },
    ],
    priorityWeight: 91,
    complianceTags: ["OWASP-A07", "SOC2-CC6.1"],
  },
  "CWE-327": {
    owaspTop10: "A02:2021-Cryptographic Failures",
    mitreAttack: [
      { techniqueId: "T1600", techniqueName: "Weaken Encryption", tactic: "Defense Evasion" },
    ],
    priorityWeight: 76,
    complianceTags: ["OWASP-A02", "ISO-A.8.24", "PCI-3.5"],
  },
  "CWE-312": {
    owaspTop10: "A02:2021-Cryptographic Failures",
    mitreAttack: [
      { techniqueId: "T1552", techniqueName: "Unsecured Credentials", tactic: "Credential Access" },
    ],
    priorityWeight: 78,
    complianceTags: ["OWASP-A02", "PCI-3.5"],
  },
  "CWE-502": {
    owaspTop10: "A08:2021-Software and Data Integrity Failures",
    mitreAttack: [
      {
        techniqueId: "T1203",
        techniqueName: "Exploitation for Client Execution",
        tactic: "Execution",
      },
    ],
    priorityWeight: 90,
    complianceTags: ["OWASP-A08", "ISO-A.8.28"],
  },
  "CWE-1104": {
    owaspTop10: "A06:2021-Vulnerable and Outdated Components",
    mitreAttack: [
      {
        techniqueId: "T1195.001",
        techniqueName: "Compromise Software Dependencies",
        tactic: "Initial Access",
      },
    ],
    priorityWeight: 72,
    complianceTags: ["OWASP-A06", "SOC2-CC7.1"],
  },
  "CWE-1395": {
    owaspTop10: "A06:2021-Vulnerable and Outdated Components",
    mitreAttack: [
      {
        techniqueId: "T1195.001",
        techniqueName: "Compromise Software Dependencies",
        tactic: "Initial Access",
      },
    ],
    priorityWeight: 78,
    complianceTags: ["OWASP-A06", "SOC2-CC7.1"],
  },
  "CWE-862": {
    owaspTop10: "A01:2021-Broken Access Control",
    mitreAttack: [
      { techniqueId: "T1078", techniqueName: "Valid Accounts", tactic: "Privilege Escalation" },
    ],
    priorityWeight: 89,
    complianceTags: ["OWASP-A01", "SOC2-CC6.1"],
  },
  "CWE-732": {
    owaspTop10: "A01:2021-Broken Access Control",
    mitreAttack: [
      { techniqueId: "T1530", techniqueName: "Data from Cloud Storage", tactic: "Collection" },
    ],
    priorityWeight: 86,
    complianceTags: ["OWASP-A01", "SOC2-CC6.1"],
  },
  "CWE-284": {
    owaspTop10: "A01:2021-Broken Access Control",
    mitreAttack: [
      { techniqueId: "T1078", techniqueName: "Valid Accounts", tactic: "Initial Access" },
    ],
    priorityWeight: 84,
    complianceTags: ["OWASP-A01"],
  },
  "CWE-250": {
    owaspTop10: "A05:2021-Security Misconfiguration",
    mitreAttack: [
      { techniqueId: "T1611", techniqueName: "Escape to Host", tactic: "Privilege Escalation" },
    ],
    priorityWeight: 75,
    complianceTags: ["OWASP-A05"],
  },
  "CWE-16": {
    owaspTop10: "A05:2021-Security Misconfiguration",
    mitreAttack: [],
    priorityWeight: 65,
    complianceTags: ["OWASP-A05"],
  },
  "CWE-942": {
    owaspTop10: "A05:2021-Security Misconfiguration",
    mitreAttack: [],
    priorityWeight: 72,
    complianceTags: ["OWASP-A05"],
  },
  "CWE-693": {
    owaspTop10: "A05:2021-Security Misconfiguration",
    mitreAttack: [],
    priorityWeight: 68,
    complianceTags: ["OWASP-A05"],
  },
  "CWE-1004": {
    owaspTop10: "A05:2021-Security Misconfiguration",
    mitreAttack: [
      {
        techniqueId: "T1539",
        techniqueName: "Steal Web Session Cookie",
        tactic: "Credential Access",
      },
    ],
    priorityWeight: 70,
    complianceTags: ["OWASP-A05"],
  },
  "CWE-319": {
    owaspTop10: "A02:2021-Cryptographic Failures",
    mitreAttack: [
      { techniqueId: "T1040", techniqueName: "Network Sniffing", tactic: "Credential Access" },
    ],
    priorityWeight: 80,
    complianceTags: ["OWASP-A02", "PCI-4.2.1"],
  },
  "CWE-200": {
    owaspTop10: "A01:2021-Broken Access Control",
    mitreAttack: [
      { techniqueId: "T1552", techniqueName: "Unsecured Credentials", tactic: "Credential Access" },
    ],
    priorityWeight: 74,
    complianceTags: ["OWASP-A01"],
  },
  "CWE-532": {
    owaspTop10: "A09:2021-Security Logging and Monitoring Failures",
    mitreAttack: [
      { techniqueId: "T1552", techniqueName: "Unsecured Credentials", tactic: "Credential Access" },
    ],
    priorityWeight: 82,
    complianceTags: ["OWASP-A09", "SOC2-CC6.1"],
  },
  "CWE-778": {
    owaspTop10: "A09:2021-Security Logging and Monitoring Failures",
    mitreAttack: [
      { techniqueId: "T1562", techniqueName: "Impair Defenses", tactic: "Defense Evasion" },
    ],
    priorityWeight: 68,
    complianceTags: ["OWASP-A09", "SOC2-CC7.2"],
  },
  "CWE-613": {
    owaspTop10: "A07:2021-Identification and Authentication Failures",
    mitreAttack: [
      {
        techniqueId: "T1550",
        techniqueName: "Use Alternate Authentication Material",
        tactic: "Lateral Movement",
      },
    ],
    priorityWeight: 74,
    complianceTags: ["OWASP-A07"],
  },
  "CWE-308": {
    owaspTop10: "A07:2021-Identification and Authentication Failures",
    mitreAttack: [
      { techniqueId: "T1110", techniqueName: "Brute Force", tactic: "Credential Access" },
    ],
    priorityWeight: 80,
    complianceTags: ["OWASP-A07"],
  },
  "CWE-601": {
    owaspTop10: "A01:2021-Broken Access Control",
    mitreAttack: [
      { techniqueId: "T1566.002", techniqueName: "Spearphishing Link", tactic: "Initial Access" },
    ],
    priorityWeight: 70,
    complianceTags: ["OWASP-A01"],
  },
};

export function getCwesForOwaspFromMap(owaspPrefix: string): string[] {
  const upper = owaspPrefix.trim().toUpperCase();
  return Object.entries(CWE_TAXONOMY_MAP)
    .filter(([, entry]) => entry.owaspTop10.toUpperCase().startsWith(upper))
    .map(([cweId]) => cweId);
}

export function normalizeCweIds(raw: string | null | undefined): string[] {
  if (!raw) return [];
  const matches =
    String(raw)
      .toUpperCase()
      .match(/CWE-\d+/g) ?? [];
  return Array.from(new Set(matches));
}

export function enrichCweTaxonomy(cweInput: string | null | undefined): TaxonomyEnrichment {
  const cwes = normalizeCweIds(cweInput);
  if (cwes.length === 0) {
    return {
      cwe: null,
      owaspTop10: "A00:2021-Uncategorized",
      mitreAttack: [],
      priorityWeight: 25,
      complianceTags: [],
    };
  }

  const primary = cwes[0]!;
  const matchedEntries = cwes
    .map((id) => CWE_TAXONOMY_MAP[id])
    .filter((entry): entry is CweTaxonomyEntry => Boolean(entry));

  if (matchedEntries.length === 0) {
    return {
      cwe: primary,
      owaspTop10: "A00:2021-Uncategorized",
      mitreAttack: [],
      priorityWeight: 40,
      complianceTags: [primary],
    };
  }

  const first = matchedEntries[0]!;
  const mitreById = new Map<string, MitreAttackRef>();
  const tags = new Set<string>();
  let maxWeight = 0;

  for (const entry of matchedEntries) {
    if (entry.priorityWeight > maxWeight) maxWeight = entry.priorityWeight;
    for (const ref of entry.mitreAttack) {
      if (!mitreById.has(ref.techniqueId)) mitreById.set(ref.techniqueId, ref);
    }
    for (const tag of entry.complianceTags) {
      tags.add(tag);
    }
  }

  return {
    cwe: primary,
    owaspTop10: first.owaspTop10,
    mitreAttack: Array.from(mitreById.values()),
    priorityWeight: maxWeight,
    complianceTags: Array.from(tags).sort(),
  };
}
