import fs from "node:fs";
import path from "node:path";
import type { FileChange } from "@/lib/armor/scanner";
import { maskFindingText, REDACTION_PLACEHOLDER } from "@/lib/armor/secret-masking";

export type HistoricalCorpusOrigin = "synthetic" | "opt-in-redacted";

export interface HistoricalDiffSample {
  /** Stable anonymized identifier (no repo, org, commit SHA, or author info). */
  id: string;
  /** Origin must be synthetic or explicitly opt-in redacted historical diff. */
  origin: HistoricalCorpusOrigin;
  /** Explicit opt-in attestation (required true for every sample). */
  optInConfirmed: boolean;
  /** Redaction attestation (required true for every sample). */
  redacted: boolean;
  /** Framework / ecosystem category for grouping coverage. */
  category: string;
  /** Primary file language / format. */
  language: string;
  /** Brief anonymized description of the historical pattern. */
  description: string;
  /** Anonymized repository-relative path (no real org/repo prefixes). */
  filename: string;
  /** Redacted unified diff (`@@ ... @@` hunk lines). */
  patch: string;
}

export interface HistoricalCorpusFile {
  version: 1;
  description: string;
  samples: HistoricalDiffSample[];
}

export interface CorpusValidationResult {
  valid: boolean;
  sampleCount: number;
  violations: string[];
}

export const DEFAULT_HISTORICAL_CORPUS_PATH = path.resolve(
  process.cwd(),
  "src/data/rule-regression-corpus.json",
);

const LIVE_SECRET_PATTERNS: ReadonlyArray<{ name: string; pattern: RegExp }> = [
  { name: "GitHub PAT (classic)", pattern: /\bghp_[A-Za-z0-9]{20,}\b/ },
  { name: "GitHub fine-grained PAT", pattern: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/ },
  { name: "GitHub OAuth token", pattern: /\bgh[oprsu]_[A-Za-z0-9]{20,}\b/ },
  { name: "GitLab token", pattern: /\bglpat-[A-Za-z0-9\-_]{20,}\b/ },
  { name: "Stripe live secret key", pattern: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/ },
  { name: "Slack token", pattern: /\bxox[baprs]-[0-9]{8,}-[A-Za-z0-9-]+\b/ },
  { name: "Groq API key", pattern: /\bgsk_[A-Za-z0-9]{20,}\b/ },
  { name: "OpenAI API key", pattern: /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/ },
  { name: "Anthropic API key", pattern: /\bsk-ant-api\d*-[A-Za-z0-9_-]{20,}\b/ },
  { name: "Google API key", pattern: /\bAIza[0-9A-Za-z\-_]{35}\b/ },
  {
    name: "AWS live access key (non-example)",
    pattern: /\bAKIA(?!IOSFODNN7EXAMPLE)[0-9A-Z]{16}\b/,
  },
  { name: "HuggingFace token", pattern: /\bhf_[A-Za-z0-9]{24,}\b/ },
  { name: "npm access token", pattern: /\bnpm_[A-Za-z0-9]{30,}\b/ },
  {
    name: "Unredacted password in URL",
    pattern:
      /(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|ftp|sftp|smtp):\/\/[^/\s:]+:(?!\[REDACTED|REDACTED|<redacted>|\$\{)[^/\s@]{3,}@/i,
  },
];

const PRIVATE_IP_PATTERN =
  /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/;

const EMAIL_PATTERN = /\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;

const SAFE_EMAIL_DOMAINS = new Set([
  "example.com",
  "example.org",
  "example.net",
  "users.noreply.github.com",
  "localhost.localdomain",
]);

const PEM_HEADER_PATTERN =
  /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/;

function normalizePatchForCorpus(patch: string): string {
  return patch.replace(/\r\n?/g, "\n").trim();
}

function scrubLiveSecretsAndPii(text: string): string {
  let scrubbed = maskFindingText(text);

  for (const { pattern } of LIVE_SECRET_PATTERNS) {
    const globalFlag = pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`;
    const re = new RegExp(pattern.source, globalFlag);
    scrubbed = scrubbed.replace(re, (match) => {
      if (match.includes("://")) {
        return match.replace(/:([^/@\s]+)@/, `:${REDACTION_PLACEHOLDER}@`);
      }
      return REDACTION_PLACEHOLDER;
    });
  }

  scrubbed = scrubbed.replace(PRIVATE_IP_PATTERN, "[REDACTED_IP]");

  scrubbed = scrubbed.replace(EMAIL_PATTERN, (full, domain: string) => {
    const lowerDomain = domain.toLowerCase();
    if (SAFE_EMAIL_DOMAINS.has(lowerDomain)) return full;
    return `user+${REDACTION_PLACEHOLDER.toLowerCase()}@example.com`;
  });

  if (PEM_HEADER_PATTERN.test(scrubbed) && !scrubbed.includes(REDACTION_PLACEHOLDER)) {
    scrubbed = scrubbed.replace(
      /(-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)[\s\S]*?(-----END (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)/g,
      (_m, begin: string, end: string) => `${begin}\n${REDACTION_PLACEHOLDER}\n${end}`,
    );
  }

  return scrubbed;
}

/**
 * Normalizes and anonymizes a filename into a generic repo-relative path so
 * historical corpus entries never leak organization, user, or private repo names.
 */
export function anonymizeFilename(rawFilename: string, category = "app"): string {
  const normalized = rawFilename.replace(/\\/g, "/").replace(/^\/+/, "").trim();
  const safeBase = path.posix.basename(normalized) || "sample.ts";
  const safeCategory =
    category
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "-")
      .replace(/^-+|-+$/g, "") || "app";

  if (normalized.startsWith(".github/workflows/")) {
    return `.github/workflows/${safeBase}`;
  }

  const segments = normalized.split("/").filter(Boolean);
  if (segments.length <= 2) {
    return `repos/${safeCategory}/${segments.join("/")}`;
  }
  const tail = segments.slice(-2).join("/");
  return `repos/${safeCategory}/${tail}`;
}

export interface AnonymizeHistoricalDiffInput {
  id: string;
  filename: string;
  patch: string;
  category: string;
  language: string;
  description: string;
  origin: HistoricalCorpusOrigin;
  optIn: boolean;
}

/**
 * Converts a raw historical diff into a strictly redacted, opt-in attested
 * `HistoricalDiffSample`. Throws if opt-in is not explicitly granted for
 * historical (`opt-in-redacted`) entries or if patch content is empty.
 */
export function anonymizeHistoricalDiff(input: AnonymizeHistoricalDiffInput): HistoricalDiffSample {
  if (!input.optIn) {
    throw new Error(`Refusing to add historical diff "${input.id}" without explicit optIn=true.`);
  }

  const rawPatch = normalizePatchForCorpus(input.patch);
  if (!rawPatch) {
    throw new Error(`Historical diff "${input.id}" must contain a non-empty patch.`);
  }

  const ensuredUnified = rawPatch.includes("@@")
    ? rawPatch
    : [
        `@@ -0,0 +1,${rawPatch.split("\n").length} @@`,
        ...rawPatch.split("\n").map((line) => (line.startsWith("+") ? line : `+${line}`)),
      ].join("\n");

  const redactedPatch = scrubLiveSecretsAndPii(ensuredUnified);
  const safeFilename = anonymizeFilename(input.filename, input.category);
  const safeDescription = scrubLiveSecretsAndPii(input.description.trim());

  const sample: HistoricalDiffSample = {
    id: input.id
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "-")
      .replace(/^-+|-+$/g, ""),
    origin: input.origin,
    optInConfirmed: true,
    redacted: true,
    category: input.category.trim().toLowerCase(),
    language: input.language.trim().toLowerCase(),
    description: safeDescription,
    filename: safeFilename,
    patch: redactedPatch,
  };

  const validation = validateHistoricalCorpus([sample]);
  if (!validation.valid) {
    throw new Error(
      `Anonymized historical diff "${sample.id}" failed safety validation: ${validation.violations.join("; ")}`,
    );
  }

  return sample;
}

/**
 * Validates that every entry in the regression corpus is explicitly opt-in or
 * synthetic, marked redacted, and contains no live secrets, unredacted emails,
 * private IPs, or unredacted private key material.
 */
export function validateHistoricalCorpus(
  samples: readonly HistoricalDiffSample[],
): CorpusValidationResult {
  const violations: string[] = [];
  const seenIds = new Set<string>();

  for (const sample of samples) {
    if (!sample.id || !sample.id.trim()) {
      violations.push("Corpus entry is missing a non-empty id.");
      continue;
    }
    if (seenIds.has(sample.id)) {
      violations.push(`Duplicate corpus sample id: ${sample.id}`);
    }
    seenIds.add(sample.id);

    if (sample.origin !== "synthetic" && sample.origin !== "opt-in-redacted") {
      violations.push(`${sample.id}: invalid origin "${String(sample.origin)}"`);
    }
    if (sample.optInConfirmed !== true) {
      violations.push(`${sample.id}: optInConfirmed must be true (explicit opt-in required)`);
    }
    if (sample.redacted !== true) {
      violations.push(`${sample.id}: redacted must be true`);
    }
    if (!sample.filename || !sample.patch) {
      violations.push(`${sample.id}: filename and patch are required`);
      continue;
    }

    const inspectFields: Array<[string, string]> = [
      ["patch", sample.patch],
      ["filename", sample.filename],
      ["description", sample.description],
    ];

    for (const [field, value] of inspectFields) {
      for (const { name, pattern } of LIVE_SECRET_PATTERNS) {
        if (pattern.test(value)) {
          violations.push(`${sample.id} (${field}): matched unredacted secret (${name})`);
        }
      }

      if (PRIVATE_IP_PATTERN.test(value)) {
        violations.push(`${sample.id} (${field}): contains unredacted private IP address`);
      }

      const emailMatches = [...value.matchAll(EMAIL_PATTERN)];
      for (const match of emailMatches) {
        const domain = match[1]?.toLowerCase() ?? "";
        if (!SAFE_EMAIL_DOMAINS.has(domain)) {
          violations.push(
            `${sample.id} (${field}): contains non-anonymized email domain (${domain})`,
          );
        }
      }

      if (
        PEM_HEADER_PATTERN.test(value) &&
        !value.includes(REDACTION_PLACEHOLDER) &&
        !/synthetic|placeholder|dummy|redacted/i.test(value)
      ) {
        violations.push(
          `${sample.id} (${field}): PEM private key block lacks redaction or synthetic marker`,
        );
      }
    }
  }

  return {
    valid: violations.length === 0,
    sampleCount: samples.length,
    violations,
  };
}

/**
 * Loads and validates the regression corpus JSON file from disk.
 */
export function loadHistoricalCorpus(
  corpusPath: string = DEFAULT_HISTORICAL_CORPUS_PATH,
): HistoricalDiffSample[] {
  const raw = fs.readFileSync(corpusPath, "utf8");
  const parsed = JSON.parse(raw) as Partial<HistoricalCorpusFile>;
  if (!parsed || !Array.isArray(parsed.samples)) {
    throw new Error(`Invalid historical corpus format at ${corpusPath}: expected { samples: [] }.`);
  }

  const validation = validateHistoricalCorpus(parsed.samples);
  if (!validation.valid) {
    throw new Error(
      `Historical corpus failed privacy/redaction check:\n- ${validation.violations.join("\n- ")}`,
    );
  }

  return parsed.samples;
}

/**
 * Converts a historical diff sample into a `FileChange` object suitable for
 * synchronous rule runners.
 */
export function historicalSampleToFileChange(sample: HistoricalDiffSample): FileChange {
  return {
    filename: sample.filename,
    patch: sample.patch,
  };
}
