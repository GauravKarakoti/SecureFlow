/**
 * Deterministic Weak Cryptography & Insecure Randomness Rules (#2131)
 *
 * Detects CWE-326 / CWE-327 / CWE-328 / CWE-329 / CWE-338 across JS/TS and Python in added code:
 * 1. `SEC_CRYPTO_WEAK_HASH` (CWE-328): MD5/SHA-1 used for passwords, tokens, or signatures
 * 2. `SEC_CRYPTO_WEAK_CIPHER_OR_ECB` (CWE-327): DES, 3DES, RC4, `createCipher`, or ECB cipher modes
 * 3. `SEC_CRYPTO_STATIC_IV` (CWE-329): Static, literal, or zero-filled IVs/nonces in cipher calls
 * 4. `SEC_CRYPTO_INSECURE_RANDOM` (CWE-338): `Math.random()` / Python `random.*` used in security/token contexts
 * 5. `SEC_CRYPTO_WEAK_RSA_KEY` (CWE-326): RSA key sizes below 2048 bits
 */

import { parseUnifiedPatch } from "@/lib/armor/diff";
import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";
import type { Severity } from "@/lib/severity";

export const WEAK_CRYPTO_RULE_IDS = {
  WEAK_HASH: "SEC_CRYPTO_WEAK_HASH",
  WEAK_CIPHER_OR_ECB: "SEC_CRYPTO_WEAK_CIPHER_OR_ECB",
  STATIC_IV: "SEC_CRYPTO_STATIC_IV",
  INSECURE_RANDOM: "SEC_CRYPTO_INSECURE_RANDOM",
  WEAK_RSA_KEY: "SEC_CRYPTO_WEAK_RSA_KEY",
} as const;

export type WeakCryptoRuleId = (typeof WEAK_CRYPTO_RULE_IDS)[keyof typeof WEAK_CRYPTO_RULE_IDS];

export interface WeakCryptoFinding {
  ruleId: WeakCryptoRuleId;
  cwe: "CWE-326" | "CWE-327" | "CWE-328" | "CWE-329" | "CWE-338";
  severity: Severity;
  type: "Vulnerability";
  fileLocation: string;
  lineStart: number;
  lineEnd: number;
  snippet: string;
  description: string;
  oneLineFix: string;
  remediation: string;
}

export interface WeakCryptoRuleOptions {
  enabled?: boolean;
  disabledRules?: string[];
  repositoryId?: string;
}

interface AnalyzedLine {
  number: number;
  content: string;
  kind?: "added" | "context";
}

const CONTEXT_WINDOW_SIZE = 12;

/** Security-relevant identifiers for gating weak hash / insecure PRNG checks */
const SECURITY_CONTEXT_KEYWORDS =
  /(?:password|passwd|passphrase|secret|token|session|credential|signature|hmac|csrf|nonce|api_?key|reset_?code|verify_?code|invite_?code|auth_?code|bearer|signing)|\b(?:pwd|otp|pin|salt|sig|auth)\b/i;

const PASSWORD_CONTEXT_KEYWORDS = /(?:password|passwd|passphrase|credential)|\bpwd\b/i;

function isJsLikeFile(filename: string): boolean {
  return /\.(?:[cm]?[jt]sx?)$/i.test(filename);
}

function isPythonFile(filename: string): boolean {
  return /\.pyw?$/i.test(filename);
}

function isCommentLine(line: string, isPython: boolean): boolean {
  const trimmed = line.trim();
  if (!trimmed) return true;
  if (isPython) return trimmed.startsWith("#");
  return trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*");
}

function isImportLine(line: string): boolean {
  const trimmed = line.trim();
  return (
    trimmed.startsWith("import ") ||
    trimmed.startsWith("from ") ||
    trimmed.startsWith("export {") ||
    trimmed.startsWith("export type") ||
    (trimmed.startsWith("const ") &&
      trimmed.includes("require(") &&
      !trimmed.includes("createHash"))
  );
}

function isFunctionStart(line: string, isPython: boolean): boolean {
  const trimmed = line.trimStart();
  if (isPython) return /^(?:async\s+)?def\s+\w+\s*\(/.test(trimmed);
  return (
    /^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b/.test(trimmed) ||
    /^(?:export\s+)?const\s+[a-zA-Z_$][\w$]*\s*=\s*(?:async\s*)?\([^)]*\)\s*=>/.test(trimmed)
  );
}

function extractLines(sourceOrPatch: string): AnalyzedLine[] {
  const isDiff =
    sourceOrPatch.includes("@@ ") &&
    (sourceOrPatch.includes("\n+") ||
      sourceOrPatch.startsWith("+") ||
      sourceOrPatch.includes("--- "));
  if (isDiff) {
    return parseUnifiedPatch(sourceOrPatch).lines;
  }
  return sourceOrPatch.split(/\r?\n/).map((content, idx) => ({
    number: idx + 1,
    content,
    kind: "added",
  }));
}

function getScopedContextLines(
  lines: AnalyzedLine[],
  centerIdx: number,
  isPython: boolean,
): string[] {
  let start = Math.max(0, centerIdx - CONTEXT_WINDOW_SIZE);
  for (let i = centerIdx; i >= start; i--) {
    if (isFunctionStart(lines[i].content, isPython)) {
      start = i;
      break;
    }
  }
  const maxEnd = Math.min(lines.length, centerIdx + 4);
  let end = centerIdx + 1;
  while (end < maxEnd && !isFunctionStart(lines[end].content, isPython)) {
    end++;
  }
  return lines.slice(start, end).map((l) => l.content);
}

function collectCallSpan(lines: AnalyzedLine[], startIdx: number, matchCol: number): string {
  const chunk = lines
    .slice(startIdx, Math.min(lines.length, startIdx + 8))
    .map((l) => l.content)
    .join("\n");
  let depth = 0;
  let started = false;
  let quote: string | null = null;
  let escape = false;
  for (let i = matchCol; i < chunk.length; i++) {
    const ch = chunk[i];
    if (escape) {
      escape = false;
      continue;
    }
    if (ch === "\\" && quote !== null) {
      escape = true;
      continue;
    }
    if (quote !== null) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      quote = ch;
      continue;
    }
    if (ch === "(") {
      depth++;
      started = true;
    } else if (ch === ")") {
      depth--;
      if (started && depth === 0) return chunk.slice(matchCol, i + 1);
    }
  }
  return chunk.slice(matchCol, matchCol + 240);
}

function isStaticOrZeroIvExpr(expr: string, isPython: boolean): boolean {
  const s = expr.trim();
  if (!s) return false;
  if (isPython) {
    return (
      /^b?['"][^'"]{4,}['"]$/.test(s) ||
      /^b['"]\\x00['"]\s*\*\s*\d+$/.test(s) ||
      /^bytes\(\s*\d+\s*\)$/.test(s) ||
      /^bytearray\(\s*\d+\s*\)$/.test(s) ||
      /^\[\s*0\s*\]\s*\*\s*\d+$/.test(s)
    );
  }
  const zeroArrayMatch = s.match(/^new\s+Uint8Array\(\s*\[([^\]]*)\]\s*\)$/);
  if (zeroArrayMatch) {
    const inner = zeroArrayMatch[1].trim();
    if (!inner || inner.split(",").every((item) => item.trim() === "0")) {
      return true;
    }
  }
  return (
    /^['"][^'"]{4,}['"]$/.test(s) ||
    /^Buffer\.alloc\(\s*\d+(?:\s*,\s*0)?\s*\)$/.test(s) ||
    /^Buffer\.from\(\s*['"][^'"]+['"]/.test(s) ||
    /^new\s+Uint8Array\(\s*\d+\s*\)$/.test(s)
  );
}

function escapeRegex(v: string): string {
  return v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function splitTopLevelArgs(argBody: string): string[] {
  const args: string[] = [];
  let depth = 0;
  let quote: string | null = null;
  let escape = false;
  let cur = "";
  for (let i = 0; i < argBody.length; i++) {
    const ch = argBody[i];
    if (escape) {
      cur += ch;
      escape = false;
      continue;
    }
    if (ch === "\\" && quote !== null) {
      cur += ch;
      escape = true;
      continue;
    }
    if (quote !== null) {
      cur += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === "(" || ch === "{" || ch === "[") depth++;
    else if (ch === ")" || ch === "}" || ch === "]") {
      if (depth > 0) depth--;
    } else if (ch === "," && depth === 0) {
      if (cur.trim()) args.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) args.push(cur.trim());
  return args;
}

/**
 * Scans added lines or full source for weak cryptography and insecure randomness (#2131).
 */
export function scanSourceForWeakCrypto(
  sourceOrPatch: string,
  filename: string,
): WeakCryptoFinding[] {
  const isPython = isPythonFile(filename);
  const isJsOrTs = isJsLikeFile(filename);
  if (!sourceOrPatch || (!isPython && !isJsOrTs)) return [];

  const lines = extractLines(sourceOrPatch);
  const findings: WeakCryptoFinding[] = [];
  const emitted = new Set<string>();

  const pushFinding = (f: WeakCryptoFinding) => {
    const key = `${f.ruleId}:${f.lineStart}`;
    if (emitted.has(key)) return;
    emitted.add(key);
    findings.push(f);
  };

  for (let idx = 0; idx < lines.length; idx++) {
    const item = lines[idx];
    if (item.kind && item.kind !== "added") continue;

    const lineText = item.content;
    if (isCommentLine(lineText, isPython) || isImportLine(lineText)) continue;

    const contextLines = getScopedContextLines(lines, idx, isPython);
    const contextText = contextLines.join("\n");

    // -------------------------------------------------------------------------
    // 1. Weak Hashes (MD5, SHA-1) in security-relevant contexts
    // -------------------------------------------------------------------------
    if (!isPython) {
      const jsHashMatch =
        /\b(?:crypto\s*\.\s*)?(createHash|createHmac)\s*\(\s*['"](md5|sha-?1)['"]/i.exec(lineText);
      if (jsHashMatch) {
        const fnName = jsHashMatch[1];
        const algo = jsHashMatch[2].toUpperCase();
        const isHmac = fnName === "createHmac";
        if (isHmac || SECURITY_CONTEXT_KEYWORDS.test(contextText)) {
          const isPassword = PASSWORD_CONTEXT_KEYWORDS.test(contextText);
          pushFinding({
            ruleId: WEAK_CRYPTO_RULE_IDS.WEAK_HASH,
            cwe: "CWE-328",
            severity: "HIGH",
            type: "Vulnerability",
            fileLocation: filename,
            lineStart: item.number,
            lineEnd: item.number,
            snippet: lineText.trim(),
            description: `Weak hash algorithm ${algo} used via ${fnName}() in a security-sensitive context at line ${item.number}.`,
            oneLineFix: isPassword
              ? "Replace MD5/SHA-1 password hashing with bcrypt or argon2 (e.g. await argon2.hash(password))."
              : `Replace ${algo} with crypto.createHash('sha256') / crypto.createHmac('sha256', secret).`,
            remediation:
              "MD5 and SHA-1 are vulnerable to practical collision and brute-force attacks. Use Argon2id/bcrypt for passwords and SHA-256 or SHA-512 for signatures and tokens.",
          });
        }
      }
    } else {
      const pyHashMatch =
        /\bhashlib\s*\.\s*(md5|sha1)\s*\(|\bhashlib\s*\.\s*new\s*\(\s*['"](md5|sha-?1)['"]|\bhmac\s*\.\s*new\s*\([^)]*(?:['"](md5|sha-?1)['"]|hashlib\.(md5|sha1))/i.exec(
          lineText,
        );
      if (pyHashMatch) {
        const algo = (
          pyHashMatch[1] ||
          pyHashMatch[2] ||
          pyHashMatch[3] ||
          pyHashMatch[4] ||
          "md5"
        ).toUpperCase();
        const isHmac = /\bhmac\s*\.\s*new\s*\(/.test(lineText);
        if (isHmac || SECURITY_CONTEXT_KEYWORDS.test(contextText)) {
          const isPassword = PASSWORD_CONTEXT_KEYWORDS.test(contextText);
          pushFinding({
            ruleId: WEAK_CRYPTO_RULE_IDS.WEAK_HASH,
            cwe: "CWE-328",
            severity: "HIGH",
            type: "Vulnerability",
            fileLocation: filename,
            lineStart: item.number,
            lineEnd: item.number,
            snippet: lineText.trim(),
            description: `Weak hash algorithm ${algo} used in a security-sensitive context at line ${item.number}.`,
            oneLineFix: isPassword
              ? "Use bcrypt.hashpw() / argon2.PasswordHasher().hash() / hashlib.scrypt() for passwords instead of MD5/SHA-1."
              : "Replace MD5/SHA-1 with hashlib.sha256() or hmac.new(..., digestmod='sha256').",
            remediation:
              "MD5 and SHA-1 are cryptographically broken. Use Argon2/bcrypt for password storage and SHA-256/SHA-512 for integrity and HMAC signatures.",
          });
        }
      }
    }

    // -------------------------------------------------------------------------
    // 2. Weak Ciphers (DES, 3DES, RC4) and ECB Mode
    // -------------------------------------------------------------------------
    if (!isPython) {
      const jsWeakCipherMatch =
        /\b(?:crypto\s*\.\s*)?createCipheriv\s*\(\s*['"]([^'"]*(?:des|rc4|ecb)[^'"]*)['"]/i.exec(
          lineText,
        ) ||
        /\b(?:crypto\s*\.\s*)?createCipher\s*\(/.exec(lineText) ||
        /\bCryptoJS\s*\.\s*(?:DES|RC4|mode\.ECB)\b/.exec(lineText);
      if (jsWeakCipherMatch) {
        const cipherLabel = jsWeakCipherMatch[1] || jsWeakCipherMatch[0].trim();
        pushFinding({
          ruleId: WEAK_CRYPTO_RULE_IDS.WEAK_CIPHER_OR_ECB,
          cwe: "CWE-327",
          severity: "CRITICAL",
          type: "Vulnerability",
          fileLocation: filename,
          lineStart: item.number,
          lineEnd: item.number,
          snippet: lineText.trim(),
          description: `Deprecated or broken cipher configuration (${cipherLabel}) detected at line ${item.number}.`,
          oneLineFix:
            "Replace DES/RC4/ECB or createCipher with crypto.createCipheriv('aes-256-gcm', key, crypto.randomBytes(12)).",
          remediation:
            "DES, 3DES, RC4, and ECB mode leak plaintext patterns or lack adequate security margin. Use AEAD ciphers such as AES-256-GCM or ChaCha20-Poly1305.",
        });
      }
    } else {
      const pyWeakCipherMatch =
        /\b(?:AES|Blowfish)\s*\.\s*MODE_ECB\b|\bDES3?\s*\.\s*new\s*\(|\bARC4\s*\.\s*new\s*\(|\bmodes\s*\.\s*ECB\s*\(|\balgorithms\s*\.\s*(?:ARC4|TripleDES)\b/.exec(
          lineText,
        );
      if (pyWeakCipherMatch) {
        pushFinding({
          ruleId: WEAK_CRYPTO_RULE_IDS.WEAK_CIPHER_OR_ECB,
          cwe: "CWE-327",
          severity: "CRITICAL",
          type: "Vulnerability",
          fileLocation: filename,
          lineStart: item.number,
          lineEnd: item.number,
          snippet: lineText.trim(),
          description: `Weak cipher algorithm or ECB mode (${pyWeakCipherMatch[0].trim()}) detected at line ${item.number}.`,
          oneLineFix:
            "Use AES-256-GCM (AES.new(key, AES.MODE_GCM, nonce=os.urandom(12)) or cryptography's AESGCM).",
          remediation:
            "ECB mode leaks identical plaintext blocks and DES/3DES/RC4 are insecure. Always use an authenticated cipher mode such as AES-GCM or ChaCha20-Poly1305.",
        });
      }
    }

    // -------------------------------------------------------------------------
    // 3. Hardcoded or Zero IVs / Nonces
    // -------------------------------------------------------------------------
    if (!isPython) {
      const ivCipherMatch = /\b(?:crypto\s*\.\s*)?createCipheriv\s*\(/.exec(lineText);
      if (ivCipherMatch) {
        const callSpan = collectCallSpan(lines, idx, ivCipherMatch.index);
        const parenIdx = callSpan.indexOf("(");
        const args = parenIdx >= 0 ? splitTopLevelArgs(callSpan.slice(parenIdx + 1, -1)) : [];
        const ivArg = args[2]?.trim() ?? "";
        let staticIvDetected = isStaticOrZeroIvExpr(ivArg, false);

        if (!staticIvDetected && /^[a-zA-Z_$][\w$]*$/.test(ivArg)) {
          const assignRegex = new RegExp(
            `(?:const|let|var)\\s+${escapeRegex(ivArg)}\\s*=\\s*([^;\\n]+)`,
          );
          staticIvDetected = contextLines.some((cl) => {
            const m = assignRegex.exec(cl);
            return Boolean(m && isStaticOrZeroIvExpr(m[1], false));
          });
        }

        if (staticIvDetected) {
          pushFinding({
            ruleId: WEAK_CRYPTO_RULE_IDS.STATIC_IV,
            cwe: "CWE-329",
            severity: "HIGH",
            type: "Vulnerability",
            fileLocation: filename,
            lineStart: item.number,
            lineEnd: item.number,
            snippet: lineText.trim(),
            description: `Static or zero-filled IV (${ivArg}) passed to createCipheriv() at line ${item.number}.`,
            oneLineFix: "Generate a fresh random IV per encryption with crypto.randomBytes(12).",
            remediation:
              "Reusing a static or zero initialization vector breaks semantic security and enables keystream recovery in CBC/CTR/GCM modes.",
          });
        }
      }
    } else {
      const pyIvCallMatch =
        /\b(?:AES|DES|DES3|Blowfish|ChaCha20)\s*\.\s*new\s*\(|\bmodes\s*\.\s*(?:CBC|CTR|CFB|OFB)\s*\(/.exec(
          lineText,
        );
      if (pyIvCallMatch) {
        const callSpan = collectCallSpan(lines, idx, pyIvCallMatch.index);
        const parenIdx = callSpan.indexOf("(");
        const args = parenIdx >= 0 ? splitTopLevelArgs(callSpan.slice(parenIdx + 1, -1)) : [];
        const isModes = pyIvCallMatch[0].startsWith("modes");
        const rawIvArg = isModes
          ? args[0]
          : (args.find((a) => /^(?:iv|nonce)\s*=/.test(a))?.replace(/^(?:iv|nonce)\s*=\s*/, "") ??
            args[2] ??
            "");
        const ivArg = rawIvArg.trim();

        let staticIvDetected = isStaticOrZeroIvExpr(ivArg, true);
        if (!staticIvDetected && /^[a-zA-Z_]\w*$/.test(ivArg)) {
          const assignRegex = new RegExp(`^\\s*${escapeRegex(ivArg)}\\s*=\\s*(.+)$`);
          staticIvDetected = contextLines.some((cl) => {
            const m = assignRegex.exec(cl);
            return Boolean(m && isStaticOrZeroIvExpr(m[1], true));
          });
        }

        if (staticIvDetected) {
          pushFinding({
            ruleId: WEAK_CRYPTO_RULE_IDS.STATIC_IV,
            cwe: "CWE-329",
            severity: "HIGH",
            type: "Vulnerability",
            fileLocation: filename,
            lineStart: item.number,
            lineEnd: item.number,
            snippet: lineText.trim(),
            description: `Static or zero-filled IV/nonce (${ivArg}) detected at line ${item.number}.`,
            oneLineFix: "Generate a fresh random IV/nonce per encryption with os.urandom(12).",
            remediation:
              "Always generate an unpredictable per-message IV/nonce via os.urandom() or secrets.token_bytes().",
          });
        }
      }
    }

    // -------------------------------------------------------------------------
    // 4. Non-Cryptographic PRNG (`Math.random()` / Python `random.*`) in Security Contexts
    // -------------------------------------------------------------------------
    const prngRegex = !isPython
      ? /\bMath\s*\.\s*random\s*\(\s*\)/
      : /\brandom\s*\.\s*(?:random|randint|randrange|choice|choices|getrandbits)\s*\(/;
    if (prngRegex.test(lineText)) {
      // Check LHS variable, property key, or enclosing function name for security context
      const hasSecurityAssignment =
        SECURITY_CONTEXT_KEYWORDS.test(lineText) ||
        contextLines.some(
          (cl) => isFunctionStart(cl, isPython) && SECURITY_CONTEXT_KEYWORDS.test(cl),
        );

      if (hasSecurityAssignment) {
        pushFinding({
          ruleId: WEAK_CRYPTO_RULE_IDS.INSECURE_RANDOM,
          cwe: "CWE-338",
          severity: "HIGH",
          type: "Vulnerability",
          fileLocation: filename,
          lineStart: item.number,
          lineEnd: item.number,
          snippet: lineText.trim(),
          description: `Non-cryptographic PRNG (${isPython ? "random.*" : "Math.random()"}) used in a security-sensitive context at line ${item.number}.`,
          oneLineFix: isPython
            ? "Replace random.* with secrets.token_urlsafe(32) or secrets.randbelow()."
            : "Replace Math.random() with crypto.randomBytes(32).toString('hex') or crypto.randomUUID().",
          remediation:
            "Standard PRNGs (Math.random and Python's Mersenne Twister `random` module) are predictable. Always use CSPRNG APIs (node:crypto `randomBytes`/`randomInt` or Python `secrets`).",
        });
      }
    }

    // -------------------------------------------------------------------------
    // 5. RSA Keys Under 2048 Bits
    // -------------------------------------------------------------------------
    if (!isPython) {
      const rsaMatch = /\b(?:crypto\s*\.\s*)?generateKeyPair(?:Sync)?\s*\(\s*['"]rsa['"]/i.exec(
        lineText,
      );
      if (rsaMatch) {
        const span = collectCallSpan(lines, idx, rsaMatch.index);
        const modMatch = /\bmodulusLength\s*:\s*(\d+)/.exec(span);
        if (modMatch && Number(modMatch[1]) < 2048) {
          pushFinding({
            ruleId: WEAK_CRYPTO_RULE_IDS.WEAK_RSA_KEY,
            cwe: "CWE-326",
            severity: "HIGH",
            type: "Vulnerability",
            fileLocation: filename,
            lineStart: item.number,
            lineEnd: item.number,
            snippet: lineText.trim(),
            description: `RSA key generation with weak ${modMatch[1]}-bit modulusLength (< 2048 bits) detected at line ${item.number}.`,
            oneLineFix:
              "Increase modulusLength to at least 2048 (prefer 3072) or use Ed25519 / ECDSA P-256.",
            remediation:
              "RSA keys under 2048 bits provide inadequate factoring resistance. Use modulusLength >= 2048 bits or Ed25519.",
          });
        }
      }
    } else {
      const pyRsaMatch = /\b(?:rsa\s*\.\s*generate_private_key|RSA\s*\.\s*generate)\s*\(/.exec(
        lineText,
      );
      if (pyRsaMatch) {
        const span = collectCallSpan(lines, idx, pyRsaMatch.index);
        const sizeMatch = /(?:\bkey_size\s*=\s*|RSA\s*\.\s*generate\s*\(\s*)(\d+)/.exec(span);
        if (sizeMatch && Number(sizeMatch[1]) < 2048) {
          pushFinding({
            ruleId: WEAK_CRYPTO_RULE_IDS.WEAK_RSA_KEY,
            cwe: "CWE-326",
            severity: "HIGH",
            type: "Vulnerability",
            fileLocation: filename,
            lineStart: item.number,
            lineEnd: item.number,
            snippet: lineText.trim(),
            description: `RSA key generation with weak ${sizeMatch[1]}-bit key size (< 2048 bits) detected at line ${item.number}.`,
            oneLineFix: "Increase key_size to at least 2048 (prefer 3072) or use Ed25519 / ECDSA.",
            remediation:
              "RSA keys shorter than 2048 bits are vulnerable to integer factorization attacks. Always use >= 2048-bit RSA keys or modern elliptic-curve keys.",
          });
        }
      }
    }
  }

  return findings;
}

/**
 * Merges deterministic weak-crypto findings into existing (e.g. LLM) scan findings,
 * replacing duplicates matched by fingerprint, dynamicFingerprint, or location (#2131).
 */
export function mergeWeakCryptoWithFindings(
  existingFindings: ScanFinding[],
  weakCryptoFindings: ScanFinding[],
): ScanFinding[] {
  const merged = [...existingFindings];
  for (const wcf of weakCryptoFindings) {
    const existingIndex = merged.findIndex(
      (f) =>
        (f.dynamicFingerprint && f.dynamicFingerprint === wcf.dynamicFingerprint) ||
        (f.fingerprint && f.fingerprint === wcf.fingerprint) ||
        (f.fileLocation === wcf.fileLocation && f.lineStart === wcf.lineStart),
    );
    if (existingIndex >= 0) {
      const existing = merged[existingIndex];
      const isDeterministic = existing.matchedSignatures?.some((s) =>
        wcf.matchedSignatures?.includes(s),
      );
      if (!isDeterministic) {
        merged[existingIndex] = wcf;
      }
    } else {
      merged.push(wcf);
    }
  }
  return merged;
}

/**
 * Runs deterministic weak crypto rules on a single FileChange.
 */
export function scanFileWithWeakCryptoRules(
  file: FileChange,
  options: WeakCryptoRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has("weak-crypto") ||
    disabledSet.has("weakCrypto") ||
    disabledSet.has("weakCryptoRules")
  ) {
    return [];
  }

  const raw = file.patch || file.content;
  if (!raw || !raw.trim()) return [];

  const rawFindings = scanSourceForWeakCrypto(raw, file.filename);
  const repositoryId = options.repositoryId || "default-repo";

  return rawFindings
    .filter((f) => !disabledSet.has(f.ruleId))
    .map((finding) => {
      const standardFp = computeFingerprint(
        repositoryId,
        file.filename,
        finding.type,
        finding.snippet,
      );
      const dynFp = computeDynamicFingerprint(
        repositoryId,
        file.filename,
        finding.type,
        finding.snippet,
      );

      return {
        type: finding.type,
        severity: finding.severity,
        confidence: "HIGH",
        confidenceReason: `Deterministic weak cryptography rule: ${finding.ruleId}`,
        description: `[${finding.ruleId}] (${finding.cwe}) ${finding.description} Fix: ${finding.oneLineFix}`,
        fileLocation: file.filename,
        lineStart: finding.lineStart,
        lineEnd: finding.lineEnd,
        codeSnippet: finding.snippet,
        remediation: finding.remediation,
        matchedSignatures: [finding.ruleId],
        cwe: finding.cwe,
        fingerprint: standardFp,
        dynamicFingerprint: dynFp.fingerprint,
      };
    });
}

/**
 * Runs deterministic weak cryptography and insecure randomness rules across all files (#2131).
 */
export function runWeakCryptoRules(
  files: FileChange[],
  options: WeakCryptoRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has("weak-crypto") ||
    disabledSet.has("weakCrypto") ||
    disabledSet.has("weakCryptoRules")
  ) {
    return [];
  }

  const findings: ScanFinding[] = [];
  for (const file of files) {
    findings.push(...scanFileWithWeakCryptoRules(file, options));
  }
  return findings;
}

import { analyzeCryptoHardening } from "./crypto-hardening";
export { analyzeCryptoHardening } from "./crypto-hardening";

export function runCryptoHardeningRules(
  files: FileChange[],
  repositoryId?: string,
): ScanFinding[] {
  return analyzeCryptoHardening(files, repositoryId);
}
