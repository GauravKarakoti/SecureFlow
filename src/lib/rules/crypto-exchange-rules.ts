/**
 * Deterministic Cryptocurrency Exchange API Credential Rules (#3072)
 *
 * Detects hardcoded API keys and secrets for major trading exchanges that permit
 * automated trading and asset withdrawals:
 *  1. Binance (`SEC_EXCHANGE_BINANCE_CREDENTIALS`)
 *  2. Coinbase / Coinbase Pro / Coinbase CDP (`SEC_EXCHANGE_COINBASE_CREDENTIALS`)
 *  3. Kraken (`SEC_EXCHANGE_KRAKEN_CREDENTIALS`)
 *
 * Severity policy:
 *  - Key and secret pair in the same file -> `CRITICAL`
 *  - Secret-only match without paired key -> `HIGH`
 *  - Key-only match without paired secret  -> `MEDIUM` (lower severity)
 *
 * Safeguards:
 *  - Uses format + identifier/exchange name context to avoid noisy generic matches.
 *  - Prevents cross-exchange false pairing (e.g. Binance key + Coinbase secret stays unpaired).
 *  - Ignores placeholders, env lookups (`process.env`, `os.getenv`, `${...}`), and repeated low-entropy strings.
 *  - Masks all key and secret values in snippets, descriptions, and fingerprints.
 *  - Recommends key rotation, IP allowlisting, and withdrawal permission checks.
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import { isPlaceholder, maskSecretValue } from "@/lib/armor/secret-detector";
import { maskFindingText } from "@/lib/armor/secret-masking";
import type { Severity } from "@/lib/severity";
import { createRuleDisableFilter } from "./disable-resolver";

export const CRYPTO_EXCHANGE_RULE_IDS = {
  BINANCE_CREDENTIALS: "SEC_EXCHANGE_BINANCE_CREDENTIALS",
  COINBASE_CREDENTIALS: "SEC_EXCHANGE_COINBASE_CREDENTIALS",
  KRAKEN_CREDENTIALS: "SEC_EXCHANGE_KRAKEN_CREDENTIALS",
} as const;

export type CryptoExchangeRuleId =
  (typeof CRYPTO_EXCHANGE_RULE_IDS)[keyof typeof CRYPTO_EXCHANGE_RULE_IDS];

export type CryptoExchangeId = "binance" | "coinbase" | "kraken";
export type CredentialRole = "key" | "secret" | "pair";

export interface CryptoExchangeRuleOptions {
  enabled?: boolean;
  disabledRules?: readonly string[];
  repositoryId?: string;
  customPlaceholders?: readonly string[];
}

interface AnalyzedLine {
  number: number;
  content: string;
  kind: "added" | "context";
}

interface ExchangeMeta {
  exchange: CryptoExchangeId;
  ruleId: CryptoExchangeRuleId;
  displayName: string;
  remediation: string;
}

interface CandidateMatch {
  exchange: CryptoExchangeId;
  ruleId: CryptoExchangeRuleId;
  line: AnalyzedLine;
  role: "key" | "secret";
  label: string;
  rawValue: string;
}

const MAX_SCAN_LINES = 4000;
const MAX_LINE_CHARS = 8192;

const EXCHANGE_META: Record<CryptoExchangeId, ExchangeMeta> = {
  binance: {
    exchange: "binance",
    ruleId: CRYPTO_EXCHANGE_RULE_IDS.BINANCE_CREDENTIALS,
    displayName: "Binance",
    remediation: [
      "1. Revoke and delete the exposed Binance API key immediately in Binance Account -> API Management.",
      "2. Enable strict IP allowlisting (Restrict access to trusted IPs only) on replacement API keys.",
      "3. Check API permission scopes and disable Enable Withdrawals (as well as Spot/Margin/Futures trading unless strictly needed).",
      "4. Audit recent login history, order executions, and withdrawal logs, then load keys exclusively from environment variables or a secret manager.",
    ].join("\n"),
  },
  coinbase: {
    exchange: "coinbase",
    ruleId: CRYPTO_EXCHANGE_RULE_IDS.COINBASE_CREDENTIALS,
    displayName: "Coinbase",
    remediation: [
      "1. Revoke and regenerate the exposed Coinbase API key/secret immediately in Coinbase Developer Platform (CDP) / API Settings.",
      "2. Configure IP allowlisting on the API key so requests are accepted only from known server egress IPs.",
      "3. Review and restrict API permissions, ensuring transfer/withdrawal scopes are disabled unless explicitly required.",
      "4. Audit recent account transfers, orders, and API key events, and inject credentials at runtime from a secret vault.",
    ].join("\n"),
  },
  kraken: {
    exchange: "kraken",
    ruleId: CRYPTO_EXCHANGE_RULE_IDS.KRAKEN_CREDENTIALS,
    displayName: "Kraken",
    remediation: [
      "1. Revoke the compromised Kraken API key immediately in Kraken Settings -> API -> Key Management.",
      "2. Restrict replacement API keys with IP allowlisting (IP address restriction) before enabling them.",
      "3. Audit key permission checkboxes and uncheck Withdraw Funds / Deposit Funds / Trade permissions not needed by the service.",
      "4. Review recent ledger entries, withdrawals, and open orders, and store secrets exclusively in runtime secret management.",
    ].join("\n"),
  },
};

const GENERIC_PLACEHOLDER_RE =
  /^(?:your[_-][A-Za-z0-9_-]*|placeholder[A-Za-z0-9_-]*|dummy[A-Za-z0-9_-]*|example[A-Za-z0-9_-]*|sample[A-Za-z0-9_-]*|changeme[A-Za-z0-9_-]*|replace[_-]me[A-Za-z0-9_-]*|test[_-](?:api[_-]?)?(?:key|secret|token|pass|private)[A-Za-z0-9_-]*|fake[A-Za-z0-9_-]*|mock[A-Za-z0-9_-]*|redacted|masked|omitted|hidden|none|null|undefined|organizations\/0{8}-0{4}-0{4}-0{4}-0{12}\/apiKeys\/[A-Za-z0-9-]+|\$\{[^}]+\}|\$\([^)]+\)|%[A-Z0-9_]+%|\$[A-Z_][A-Z0-9_]*$|<[^>\r\n]+>|process\.env\.|import\.meta\.env\.|os\.environ|os\.getenv)/i;

// Binance format + context patterns
const BINANCE_FILE_CTX_RE =
  /\b(?:binance|api\.binance\.com|fapi\.binance\.com|dapi\.binance\.com|testnet\.binance\.vision|@binance\/connector|python-binance|ccxt\.binance|BinanceRestClient|UMFutures|CMFutures)\b/i;

const BINANCE_EXPLICIT_KEY_RE =
  /\b(BINANCE(?:_TESTNET|_FUTURES|_US)?_API_KEY|BINANCE_KEY|binance_api_key|binanceApiKey)\b["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9_-]{16,128})["']?/gi;

const BINANCE_EXPLICIT_SECRET_RE =
  /\b(BINANCE(?:_TESTNET|_FUTURES|_US)?_(?:API_SECRET|SECRET_KEY|SECRET|PRIVATE_KEY)|binance_(?:api_)?secret|binanceApiSecret|binanceSecretKey)\b["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9+/=_-]{16,256}|-----BEGIN[ \t]+(?:RSA[ \t]+|EC[ \t]+)?PRIVATE[ \t]+KEY-----[^\r\n]*)["']?/gi;

const BINANCE_CALL_PAIR_RE =
  /\b(?:new[ \t]+(?:Spot|Client|UMFutures|CMFutures)|Binance(?:Client|RestClient)?)\([ \t]*["']([A-Za-z0-9]{48,80})["'][ \t]*,[ \t]*["']([A-Za-z0-9+/=]{48,128})["']/g;

// Coinbase format + context patterns
const COINBASE_FILE_CTX_RE =
  /\b(?:coinbase|cbpro|api\.coinbase\.com|api\.exchange\.coinbase\.com|api\.pro\.coinbase\.com|@coinbase\/coinbase-sdk|coinbase-advanced-py|RESTClient|ccxt\.coinbase)\b/i;

const COINBASE_EXPLICIT_KEY_RE =
  /\b(COINBASE(?:_PRO|_CDP|_ADVANCED)?_(?:API_KEY|ACCESS_KEY|KEY_NAME|API_KEY_NAME)|COINBASE_KEY|CB_ACCESS_KEY|CB_API_KEY|coinbase_api_key|coinbaseApiKey)\b["']?[ \t]*[:=][ \t]*["']?([^\s"'`\r\n#;]{16,160})["']?/gi;

const COINBASE_CDP_KEY_PATH_RE =
  /\b(organizations\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/apiKeys\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b/gi;

const COINBASE_EXPLICIT_SECRET_RE =
  /\b(COINBASE(?:_PRO|_CDP|_ADVANCED)?_(?:API_SECRET|SECRET_KEY|SECRET|ACCESS_SECRET|PRIVATE_KEY)|CB_ACCESS_SECRET|CB_API_SECRET|coinbase_(?:api_)?secret|coinbaseApiSecret|coinbasePrivateKey)\b["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9+/=_-]{24,256}|-----BEGIN[ \t]+(?:EC[ \t]+|RSA[ \t]+)?PRIVATE[ \t]+KEY-----[^\r\n]*)["']?/gi;

const COINBASE_HEADER_KEY_RE =
  /["']CB-ACCESS-KEY["'][ \t]*:[ \t]*["']([A-Za-z0-9_-]{16,128})["']/gi;
const COINBASE_HEADER_SIGN_RE =
  /["']CB-ACCESS-SIGN["'][ \t]*:[ \t]*["']([A-Za-z0-9+/=_-]{24,160})["']/gi;

// Kraken format + context patterns
const KRAKEN_FILE_CTX_RE =
  /\b(?:kraken|krakenex|api\.kraken\.com|futures\.kraken\.com|ccxt\.kraken|node-kraken-api|KrakenClient)\b/i;

const KRAKEN_EXPLICIT_KEY_RE =
  /\b(KRAKEN(?:_FUTURES)?_(?:API_KEY|KEY|PUBLIC_KEY)|kraken_api_key|krakenApiKey)\b["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9+/=_-]{20,128})["']?/gi;

const KRAKEN_EXPLICIT_SECRET_RE =
  /\b(KRAKEN(?:_FUTURES)?_(?:API_SECRET|SECRET_KEY|SECRET|PRIVATE_KEY)|kraken_(?:api_)?secret|krakenPrivateKey|krakenApiSecret)\b["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9+/=_-]{24,256})["']?/gi;

// Contextual generic property names (used only within verified exchange context and non-other-service guard)
const OTHER_PROVIDER_LINE_RE =
  /\b(?:stripe|paypal|razorpay|paytm|plaid|square|adyen|cashfree|openai|anthropic|huggingface|cohere|mistral|replicate|perplexity|elevenlabs|github|gitlab|slack|twilio|sendgrid|datadog|sentry|shopify|notion|hubspot|atlassian|okta|auth0|alchemy|infura|quicknode)\b/i;

const GENERIC_KEY_ASSIGN_RE =
  /\b(apiKey|api_key|accessKey|access_key|keyName|apiKeyName|key)\b["']?[ \t]*[:=][ \t]*["']([A-Za-z0-9+/=_-]{28,128}|organizations\/[0-9a-f-]{36}\/apiKeys\/[0-9a-f-]{36})["']/gi;

const GENERIC_SECRET_ASSIGN_RE =
  /\b(apiSecret|api_secret|secretKey|secret_key|privateKey|private_key|signingKey|signing_key|secret)\b["']?[ \t]*[:=][ \t]*["']([A-Za-z0-9+/=_-]{32,256}|-----BEGIN[ \t]+(?:EC[ \t]+|RSA[ \t]+)?PRIVATE[ \t]+KEY-----[^\r\n]*)["']/gi;

function extractLines(file: FileChange): AnalyzedLine[] {
  if (typeof file.content === "string" && file.content.length > 0) {
    return file.content
      .replace(/\r\n/g, "\n")
      .split("\n")
      .slice(0, MAX_SCAN_LINES)
      .map((content, idx) => ({
        number: idx + 1,
        content: content.length > MAX_LINE_CHARS ? content.slice(0, MAX_LINE_CHARS) : content,
        kind: "added" as const,
      }));
  }

  const patch = file.patch ?? "";
  if (!patch.trim()) return [];
  if (patch.includes("@@") && (patch.includes("\n+") || patch.startsWith("+"))) {
    try {
      const parsed = parseUnifiedPatch(patch);
      if (parsed.lines.length > 0) {
        return parsed.lines.slice(0, MAX_SCAN_LINES).map((line) => ({
          number: line.number,
          content:
            line.content.length > MAX_LINE_CHARS
              ? line.content.slice(0, MAX_LINE_CHARS)
              : line.content,
          kind: line.kind,
        }));
      }
    } catch {
      // Fallback below
    }
  }

  return patch
    .replace(/\r\n/g, "\n")
    .split("\n")
    .slice(0, MAX_SCAN_LINES)
    .map((content, idx) => ({
      number: idx + 1,
      content: content.length > MAX_LINE_CHARS ? content.slice(0, MAX_LINE_CHARS) : content,
      kind: "added" as const,
    }));
}

function stripOuterQuotes(val: string): string {
  const trimmed = val.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
      (trimmed.startsWith("`") && trimmed.endsWith("`")))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function isLowEntropyRepeats(val: string): boolean {
  if (/^(.)\1{9,}$/.test(val)) return true;
  const unique = new Set(val).size;
  return val.length >= 16 && unique <= 3;
}

function isSkippableValue(raw: string, customPlaceholders: readonly string[]): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length < 16) return true;
  if (GENERIC_PLACEHOLDER_RE.test(trimmed)) return true;
  if (isLowEntropyRepeats(trimmed)) return true;
  if (/^(?:[xX*.-]{6,}|0{8,}|12345678\d*)$/.test(trimmed)) return true;
  if (isPlaceholder(trimmed, [...customPlaceholders])) return true;
  return false;
}

function execAll(pattern: RegExp, text: string, onMatch: (match: RegExpExecArray) => void): void {
  pattern.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = pattern.exec(text)) !== null) {
    if (m.index === pattern.lastIndex) pattern.lastIndex += 1;
    onMatch(m);
    if (!pattern.global) break;
  }
}

function maskMultipleValues(text: string, rawValues: readonly string[]): string {
  let out = text;
  const uniqueSorted = [...new Set(rawValues.filter(Boolean))].sort((a, b) => b.length - a.length);
  for (const val of uniqueSorted) {
    const masked = maskSecretValue(val);
    out = out.split(val).join(masked);
  }
  return maskFindingText(out);
}

/**
 * Resolves which exchange is in contextual scope for generic properties (`apiKey`, `apiSecret`)
 * on a given line: prefers exchange mentioned on the same line, then surrounding window,
 * then unambiguous single-exchange file context.
 */
function resolveContextualExchange(
  lines: readonly AnalyzedLine[],
  lineIdx: number,
  fileExchanges: ReadonlySet<CryptoExchangeId>,
): CryptoExchangeId | null {
  if (fileExchanges.size === 0) return null;

  const lineText = lines[lineIdx]?.content ?? "";
  if (OTHER_PROVIDER_LINE_RE.test(lineText)) return null;

  const lineMatches: CryptoExchangeId[] = [];
  if (BINANCE_FILE_CTX_RE.test(lineText)) lineMatches.push("binance");
  if (COINBASE_FILE_CTX_RE.test(lineText)) lineMatches.push("coinbase");
  if (KRAKEN_FILE_CTX_RE.test(lineText)) lineMatches.push("kraken");
  if (lineMatches.length === 1) return lineMatches[0]!;
  if (lineMatches.length > 1) return null;

  const start = Math.max(0, lineIdx - 4);
  const end = Math.min(lines.length - 1, lineIdx + 4);
  const nearbyText = lines
    .slice(start, end + 1)
    .map((l) => l.content)
    .join("\n");
  const nearbyMatches: CryptoExchangeId[] = [];
  if (BINANCE_FILE_CTX_RE.test(nearbyText)) nearbyMatches.push("binance");
  if (COINBASE_FILE_CTX_RE.test(nearbyText)) nearbyMatches.push("coinbase");
  if (KRAKEN_FILE_CTX_RE.test(nearbyText)) nearbyMatches.push("kraken");
  if (nearbyMatches.length === 1) return nearbyMatches[0]!;

  if (fileExchanges.size === 1) {
    return [...fileExchanges][0]!;
  }
  return null;
}

/**
 * Runs deterministic detectors for Binance, Coinbase, and Kraken API keys and secrets (#3072).
 */
export function runCryptoExchangeRules(
  fileChanges: readonly FileChange[],
  options: CryptoExchangeRuleOptions = {},
): ScanFinding[] {
  const filter = createRuleDisableFilter(
    {
      enabled: options.enabled,
      disabledRules: options.disabledRules ? [...options.disabledRules] : undefined,
    },
    "cryptoExchanges",
  );
  if (filter.familyDisabled) {
    return [];
  }

  const repositoryId = options.repositoryId || "default-repo";
  const customPlaceholders = options.customPlaceholders ?? [];
  const findings: ScanFinding[] = [];

  for (const file of fileChanges) {
    const lines = extractLines(file);
    if (lines.length === 0) continue;

    const fileText = `${file.filename}\n${lines.map((l) => l.content).join("\n")}`;
    const fileExchanges = new Set<CryptoExchangeId>();
    if (BINANCE_FILE_CTX_RE.test(fileText)) fileExchanges.add("binance");
    if (COINBASE_FILE_CTX_RE.test(fileText)) fileExchanges.add("coinbase");
    if (KRAKEN_FILE_CTX_RE.test(fileText)) fileExchanges.add("kraken");

    const candidates: CandidateMatch[] = [];
    const seenCandidateKeys = new Set<string>();

    const recordCandidate = (
      exchange: CryptoExchangeId,
      line: AnalyzedLine,
      role: "key" | "secret",
      label: string,
      rawValue: string,
    ): void => {
      const ruleId = EXCHANGE_META[exchange].ruleId;
      if (filter.isRuleDisabled(ruleId)) return;
      const cleaned = stripOuterQuotes(rawValue);
      if (isSkippableValue(cleaned, customPlaceholders)) return;

      const dedupKey = `${line.number}:${exchange}:${role}:${cleaned}`;
      if (seenCandidateKeys.has(dedupKey)) return;
      seenCandidateKeys.add(dedupKey);

      candidates.push({
        exchange,
        ruleId,
        line,
        role,
        label,
        rawValue: cleaned,
      });
    };

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!;
      if (line.kind !== "added" || !line.content.trim()) continue;
      const text = line.content;
      const trimmed = text.trim();
      if (trimmed.startsWith("#") || trimmed.startsWith("//") || trimmed.startsWith("*")) continue;

      // 1. Binance explicit & client-pair matches
      if (!filter.isRuleDisabled(CRYPTO_EXCHANGE_RULE_IDS.BINANCE_CREDENTIALS)) {
        execAll(BINANCE_EXPLICIT_KEY_RE, text, (m) => {
          recordCandidate("binance", line, "key", m[1]!, m[2]!);
        });
        execAll(BINANCE_EXPLICIT_SECRET_RE, text, (m) => {
          recordCandidate("binance", line, "secret", m[1]!, m[2]!);
        });
        if (fileExchanges.has("binance")) {
          execAll(BINANCE_CALL_PAIR_RE, text, (m) => {
            recordCandidate("binance", line, "key", "Binance client apiKey", m[1]!);
            recordCandidate("binance", line, "secret", "Binance client apiSecret", m[2]!);
          });
        }
      }

      // 2. Coinbase explicit, CDP key path, and header matches
      if (!filter.isRuleDisabled(CRYPTO_EXCHANGE_RULE_IDS.COINBASE_CREDENTIALS)) {
        execAll(COINBASE_EXPLICIT_KEY_RE, text, (m) => {
          recordCandidate("coinbase", line, "key", m[1]!, m[2]!);
        });
        execAll(COINBASE_CDP_KEY_PATH_RE, text, (m) => {
          recordCandidate("coinbase", line, "key", "Coinbase CDP API key name", m[1]!);
        });
        execAll(COINBASE_HEADER_KEY_RE, text, (m) => {
          recordCandidate("coinbase", line, "key", "CB-ACCESS-KEY", m[1]!);
        });
        execAll(COINBASE_EXPLICIT_SECRET_RE, text, (m) => {
          recordCandidate("coinbase", line, "secret", m[1]!, m[2]!);
        });
        execAll(COINBASE_HEADER_SIGN_RE, text, (m) => {
          recordCandidate("coinbase", line, "secret", "CB-ACCESS-SIGN", m[1]!);
        });
      }

      // 3. Kraken explicit matches
      if (!filter.isRuleDisabled(CRYPTO_EXCHANGE_RULE_IDS.KRAKEN_CREDENTIALS)) {
        execAll(KRAKEN_EXPLICIT_KEY_RE, text, (m) => {
          recordCandidate("kraken", line, "key", m[1]!, m[2]!);
        });
        execAll(KRAKEN_EXPLICIT_SECRET_RE, text, (m) => {
          recordCandidate("kraken", line, "secret", m[1]!, m[2]!);
        });
      }

      // 4. Contextual generic key/secret properties in verified exchange scope
      const ctxExchange = resolveContextualExchange(lines, i, fileExchanges);
      if (ctxExchange && !filter.isRuleDisabled(EXCHANGE_META[ctxExchange].ruleId)) {
        execAll(GENERIC_KEY_ASSIGN_RE, text, (m) => {
          const propName = m[1]!;
          const val = m[2]!;
          if (propName.toLowerCase() === "key" && val.length < 36) return;
          recordCandidate(ctxExchange, line, "key", propName, val);
        });
        execAll(GENERIC_SECRET_ASSIGN_RE, text, (m) => {
          const propName = m[1]!;
          const val = m[2]!;
          if (propName.toLowerCase() === "secret" && val.length < 36) return;
          recordCandidate(ctxExchange, line, "secret", propName, val);
        });
      }
    }

    if (candidates.length === 0) continue;

    // Group candidates by exchange to detect key + secret pairs in the same file
    const byExchange = new Map<CryptoExchangeId, CandidateMatch[]>();
    for (const candidate of candidates) {
      const list = byExchange.get(candidate.exchange) ?? [];
      list.push(candidate);
      byExchange.set(candidate.exchange, list);
    }

    for (const [exchange, exchangeMatches] of byExchange) {
      const meta = EXCHANGE_META[exchange];
      const hasKey = exchangeMatches.some((m) => m.role === "key");
      const hasSecret = exchangeMatches.some((m) => m.role === "secret");
      const isPaired = hasKey && hasSecret;

      // Group matches by line so a single line holding both key and secret emits one paired finding
      const byLine = new Map<number, CandidateMatch[]>();
      for (const m of exchangeMatches) {
        const lineList = byLine.get(m.line.number) ?? [];
        lineList.push(m);
        byLine.set(m.line.number, lineList);
      }

      for (const [lineNumber, lineMatches] of byLine) {
        const first = lineMatches[0]!;
        const lineRoles = new Set(lineMatches.map((m) => m.role));
        const roleSummary: CredentialRole =
          lineRoles.has("key") && lineRoles.has("secret")
            ? "pair"
            : lineRoles.has("secret")
              ? "secret"
              : "key";

        const severity: Severity = isPaired
          ? "CRITICAL"
          : roleSummary === "secret"
            ? "HIGH"
            : "MEDIUM";

        const rawValues = lineMatches.map((m) => m.rawValue);
        const maskedValues = rawValues.map((val) => maskSecretValue(val));
        const labels = [...new Set(lineMatches.map((m) => m.label))];
        const maskedSnippet = maskMultipleValues(first.line.content.trim(), rawValues);

        const pairNote = isPaired
          ? `${meta.displayName} API key and secret pair appear together in this file, enabling automated trading and unauthorized asset withdrawals.`
          : roleSummary === "key"
            ? `${meta.displayName} key-only exposure (no paired API secret detected in this file), reported at reduced severity.`
            : `${meta.displayName} API secret exposure detected without its paired key in this file.`;

        const description = `[${meta.ruleId}] (${meta.displayName} ${isPaired ? "key+secret pair" : `${roleSummary}-only`} / CWE-798) Exposed ${labels.map((l) => `\`${l}\``).join(" & ")} (${maskedValues.map((v) => `\`${v}\``).join(", ")}) in \`${file.filename}\` (line ${lineNumber}). ${pairNote}\n\n${meta.remediation}`;

        const fpKey = `${meta.ruleId}:${isPaired ? "paired" : roleSummary}:${labels.join(",")}:${maskedValues.join(",")}`;
        const standardFp = computeFingerprint(repositoryId, file.filename, "Secret", fpKey);
        const dynFp = computeDynamicFingerprint(repositoryId, file.filename, "Secret", fpKey);

        findings.push({
          type: "Secret",
          category: "secret",
          severity,
          confidence: "HIGH",
          confidenceReason: `Deterministic ${meta.displayName} API credential rule (${isPaired ? "key+secret pair" : `${roleSummary}-only`}): ${meta.ruleId}`,
          fileLocation: file.filename,
          lineStart: lineNumber,
          lineEnd: lineNumber,
          codeSnippet: maskedSnippet,
          description,
          remediation: meta.remediation,
          guidance: meta.remediation,
          cwe: "CWE-798",
          matchedSignatures: [meta.ruleId],
          fingerprint: standardFp,
          dynamicFingerprint: dynFp.fingerprint,
        });
      }
    }
  }

  return findings;
}
