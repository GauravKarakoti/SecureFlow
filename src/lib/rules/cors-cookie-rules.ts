/**
 * Deterministic CORS and Cookie Misconfiguration Security Rules (#2163)
 *
 * Detects:
 * 1. Wildcard CORS with credentials (CWE-942):
 *    - Access-Control-Allow-Origin: * combined with credentials / allow_credentials / supports_credentials
 * 2. Origin reflection without an allowlist (CWE-942):
 *    - Reflecting request Origin header directly (e.g. cors({ origin: true }), res.setHeader('Access-Control-Allow-Origin', req.headers.origin))
 * 3. Insecure cookie or session configurations:
 *    - Missing httpOnly flag (CWE-1004)
 *    - Missing Secure attribute (CWE-614)
 *    - Missing SameSite attribute (CWE-1275)
 *
 * Across Express, Flask, Django, FastAPI, Spring/Java Servlet, and Go (net/http, Gin, Echo, Fiber).
 *
 * Downgrades development-only configurations (e.g. behind NODE_ENV !== 'production' or DEBUG = True)
 * to LOW severity instead of ignoring them.
 */

import { computeDynamicFingerprint, computeFingerprint } from "@/lib/armor/fingerprint";
import { parseUnifiedPatch } from "@/lib/armor/diff";
import { resolveFrameworkRuleContext } from "@/lib/scanner/language-detector";
import type { Severity } from "@/lib/severity";
import type { FileChange, ScanFinding } from "@/lib/armor/scanner";

export const CORS_COOKIE_RULE_IDS = {
  CORS_WILDCARD_CREDENTIALS: "SEC_CORS_WILDCARD_CREDENTIALS",
  CORS_ORIGIN_REFLECTION: "SEC_CORS_ORIGIN_REFLECTION",
  COOKIE_MISSING_HTTPONLY: "SEC_COOKIE_MISSING_HTTPONLY",
  COOKIE_MISSING_SECURE: "SEC_COOKIE_MISSING_SECURE",
  COOKIE_MISSING_SAMESITE: "SEC_COOKIE_MISSING_SAMESITE",
} as const;

export type CorsCookieRuleId = (typeof CORS_COOKIE_RULE_IDS)[keyof typeof CORS_COOKIE_RULE_IDS];

export interface CorsCookieRuleFinding {
  ruleId: CorsCookieRuleId;
  cwe: "CWE-942" | "CWE-1004" | "CWE-614" | "CWE-1275";
  severity: Severity;
  type: string;
  fileLocation: string;
  lineStart: number;
  lineEnd: number;
  snippet: string;
  description: string;
  oneLineFix: string;
  remediation: string;
  isDevelopmentOnly?: boolean;
}

export interface CorsCookieRuleOptions {
  enabled?: boolean;
  disabledRules?: string[];
  repositoryId?: string;
}

interface AnalyzedLine {
  number: number;
  content: string;
  kind?: "added" | "context";
}

const CONTEXT_WINDOW_SIZE = 25;

function isCommentLine(line: string, isPython: boolean): boolean {
  const trimmed = line.trim();
  if (!trimmed) return true;
  if (isPython) {
    return trimmed.startsWith("#");
  }
  return trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*");
}

/** Determines if a context window represents a development-only configuration */
function isDevelopmentContext(contextLines: string[]): boolean {
  const combined = contextLines.join("\n");
  return (
    /NODE_ENV\s*!==\s*['"]production['"]/.test(combined) ||
    /NODE_ENV\s*===?\s*['"](?:development|dev|test)['"]/.test(combined) ||
    /DEBUG\s*=\s*(?:True|1)/.test(combined) ||
    /DEBUG\s*==\s*True/.test(combined) ||
    /\bif\s+DEBUG\b/.test(combined) ||
    /settings\.DEBUG/.test(combined) ||
    /\b(?:isDev|isDevelopment|isTest)\b/.test(combined) ||
    /ENV\s*===?\s*['"](?:development|dev|local)['"]/.test(combined) ||
    /config\[['"]ENV['"]\]\s*==\s*['"]development['"]/.test(combined) ||
    /@Profile\s*\(\s*["'](?:dev|local|test)["']\s*\)/.test(combined) ||
    /\bgin\s*\.\s*Mode\s*\(\s*\)\s*==\s*gin\s*\.\s*DebugMode\b/.test(combined) ||
    /\bos\s*\.\s*Getenv\s*\(\s*["'](?:APP_ENV|GO_ENV|ENV)["']\s*\)\s*==\s*["'](?:dev|development|local)["']/.test(
      combined,
    )
  );
}

/** Checks for allowlist verification of the Origin header */
function hasOriginAllowlistCheck(contextLines: string[]): boolean {
  const combined = contextLines.join("\n");
  return (
    /(?<!\.)\b(?:ALLOWED_ORIGINS|ALLOWED_HOSTS|ALLOWED_DOMAINS|ALLOWLIST|allowed_origins|allowedOrigins|allowedHosts)\b(?!\s*\()/.test(
      combined,
    ) ||
    /\.(?:includes|has|contains|containsKey)\s*\(\s*(?:origin|req\.headers\.origin|request\.headers|request\.getHeader|r\.Header\.Get|c\.GetHeader)/i.test(
      combined,
    ) ||
    /\bin\s+(?:ALLOWED_ORIGINS|allowed_origins|whitelist|allowlist)/i.test(combined) ||
    /\ballowed\w*\s*\[\s*(?:origin|reqOrigin)/i.test(combined) ||
    /\bslices\s*\.\s*Contains\s*\([^,]+,\s*(?:origin|reqOrigin)/i.test(combined) ||
    /\b(?:isAllowedOrigin|isValidOrigin|is_allowed_origin|IsAllowedOrigin)\s*\(/i.test(combined)
  );
}

/** Emits standardized missing cookie attribute findings across supported frameworks */
function pushCookieFlagFindings(
  findings: CorsCookieRuleFinding[],
  opts: {
    filename: string;
    lineNumber: number;
    snippet: string;
    isDev: boolean;
    hasHttpOnly: boolean;
    hasSecure: boolean;
    hasSameSite: boolean;
    httpOnlyLabel?: string;
    secureLabel?: string;
    sameSiteLabel?: string;
  },
): void {
  const {
    filename,
    lineNumber,
    snippet,
    isDev,
    hasHttpOnly,
    hasSecure,
    hasSameSite,
    httpOnlyLabel = "httpOnly: true",
    secureLabel = "secure: true",
    sameSiteLabel = 'sameSite: "lax" / "strict"',
  } = opts;
  const devSuffix = isDev ? " (Development configuration - downgraded to LOW severity)" : "";

  if (!hasHttpOnly) {
    findings.push({
      ruleId: CORS_COOKIE_RULE_IDS.COOKIE_MISSING_HTTPONLY,
      cwe: "CWE-1004",
      severity: isDev ? "LOW" : "HIGH",
      type: "Insecure Cookie Configuration",
      fileLocation: filename,
      lineStart: lineNumber,
      lineEnd: lineNumber,
      snippet,
      description: `Cookie set without '${httpOnlyLabel}' flag detected${devSuffix}. Client-side JavaScript can read the cookie, exposing sessions to XSS theft.`,
      oneLineFix: `Enable ${httpOnlyLabel} on the cookie configuration.`,
      remediation:
        "Always set HttpOnly on cookies carrying session identifiers or sensitive tokens to protect against cross-site scripting (XSS) credential theft.",
      isDevelopmentOnly: isDev,
    });
  }

  if (!hasSecure) {
    findings.push({
      ruleId: CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SECURE,
      cwe: "CWE-614",
      severity: isDev ? "LOW" : "HIGH",
      type: "Insecure Cookie Configuration",
      fileLocation: filename,
      lineStart: lineNumber,
      lineEnd: lineNumber,
      snippet,
      description: `Cookie set without '${secureLabel}' attribute detected${devSuffix}. The cookie will be transmitted over unencrypted HTTP connections.`,
      oneLineFix: `Enable ${secureLabel} on the cookie configuration.`,
      remediation:
        "Always set Secure on sensitive cookies so they are only transmitted over TLS/HTTPS connections.",
      isDevelopmentOnly: isDev,
    });
  }

  if (!hasSameSite) {
    findings.push({
      ruleId: CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SAMESITE,
      cwe: "CWE-1275",
      severity: isDev ? "LOW" : "MEDIUM",
      type: "Insecure Cookie Configuration",
      fileLocation: filename,
      lineStart: lineNumber,
      lineEnd: lineNumber,
      snippet,
      description: `Cookie set without '${sameSiteLabel}' attribute detected${devSuffix}. Omitting SameSite allows the cookie to be sent in cross-site requests, increasing CSRF risk.`,
      oneLineFix: `Configure ${sameSiteLabel} on the cookie.`,
      remediation:
        "Configure SameSite to 'Lax' or 'Strict' to restrict cookie transmission during cross-site requests.",
      isDevelopmentOnly: isDev,
    });
  }
}

function collectBlockUntil(
  lines: AnalyzedLine[],
  startIndex: number,
  stopToken: string,
  maxLookahead = 10,
): string {
  const limit = Math.min(lines.length, startIndex + maxLookahead);
  const collected: string[] = [];
  for (let idx = startIndex; idx < limit; idx++) {
    collected.push(lines[idx].content);
    if (lines[idx].content.includes(stopToken)) {
      break;
    }
  }
  return collected.join("\n");
}

function splitCallArgs(input: string): string[] {
  const result: string[] = [];
  let current = "";
  let depth = 0;
  let inQuote: string | null = null;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (inQuote) {
      current += ch;
      if (ch === inQuote && input[i - 1] !== "\\") {
        inQuote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      inQuote = ch;
      current += ch;
      continue;
    }
    if (ch === "(" || ch === "{" || ch === "[") {
      depth++;
      current += ch;
      continue;
    }
    if (ch === ")" || ch === "}" || ch === "]") {
      if (depth === 0) break;
      depth--;
      current += ch;
      continue;
    }
    if (ch === "," && depth === 0) {
      result.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim()) result.push(current.trim());
  return result;
}

/**
 * Scans lines for CORS & Cookie misconfigurations.
 */
export function scanLinesForCorsAndCookies(
  lines: AnalyzedLine[],
  filename: string,
): CorsCookieRuleFinding[] {
  const sourceText = lines.map((l) => l.content).join("\n");
  const { stackLanguage, isPython, isJsOrTs, isJava, isGo } = resolveFrameworkRuleContext(
    filename,
    sourceText,
  );

  if (!stackLanguage) {
    return [];
  }

  const findings: CorsCookieRuleFinding[] = [];

  // Check multi-line context around each line
  for (let i = 0; i < lines.length; i++) {
    const item = lines[i];
    const lineText = item.content;

    // In diff mode, only flag lines added by the PR
    if (item.kind && item.kind !== "added") {
      continue;
    }

    if (isCommentLine(lineText, isPython)) {
      continue;
    }

    const windowStart = Math.max(0, i - CONTEXT_WINDOW_SIZE);
    const windowEnd = Math.min(lines.length, i + CONTEXT_WINDOW_SIZE);
    const windowLines = lines.slice(windowStart, windowEnd).map((l) => l.content);
    const precedingLines = lines.slice(windowStart, i + 1).map((l) => l.content);
    const isDev = isDevelopmentContext(windowLines);

    // -------------------------------------------------------------
    // 1. Wildcard CORS with Credentials (CWE-942)
    // -------------------------------------------------------------

    // Express cors({ origin: "*", credentials: true }), FastAPI CORSMiddleware, Spring CorsRegistry/@CrossOrigin, Go cors.Config
    const hasWildcardOrigin =
      /\borigin\s*:\s*["']\*["']/.test(lineText) ||
      /\ballow_origins\s*=\s*\[\s*["']\*["']\s*\]/.test(lineText) ||
      /\borigins\s*=\s*["']\*["']/.test(lineText) ||
      /\bCORS_ALLOW_ALL_ORIGINS\s*=\s*True\b/.test(lineText) ||
      /\bCORS_ORIGIN_ALLOW_ALL\s*=\s*True\b/.test(lineText) ||
      /\.\s*(?:allowedOrigins|allowedOriginPatterns|setAllowedOrigins)\s*\([^)]*["']\*["']/.test(
        lineText,
      ) ||
      /@CrossOrigin\s*\(\s*["']\*["']\s*\)/.test(lineText) ||
      /@CrossOrigin\b[^)]*(?:origins|value)\s*=\s*(?:\{\s*)?["']\*["']/.test(lineText) ||
      /\bAllowOrigins\s*:\s*(?:\[\]string\s*\{\s*)?["']\*["']/.test(lineText) ||
      /\bAllowAllOrigins\s*:\s*true\b/.test(lineText) ||
      /Access-Control-Allow-Origin['"]?\s*,\s*['"]\*['"]/.test(lineText);

    if (hasWildcardOrigin) {
      // Check for credentials in the same line or surrounding window
      const hasCredentials =
        /\bcredentials\s*:\s*true\b/i.test(lineText) ||
        /\ballow_credentials\s*=\s*True\b/.test(lineText) ||
        /\bsupports_credentials\s*=\s*True\b/.test(lineText) ||
        /\bCORS_ALLOW_CREDENTIALS\s*=\s*True\b/.test(lineText) ||
        /\.\s*(?:allowCredentials|setAllowCredentials)\s*\(\s*true\s*\)/i.test(lineText) ||
        /\ballowCredentials\s*=\s*["']true["']/i.test(lineText) ||
        /\bAllowCredentials\s*:\s*true\b/.test(lineText) ||
        windowLines.some(
          (l) =>
            /\bcredentials\s*:\s*true\b/i.test(l) ||
            /\ballow_credentials\s*=\s*True\b/.test(l) ||
            /\bsupports_credentials\s*=\s*True\b/.test(l) ||
            /\bCORS_ALLOW_CREDENTIALS\s*=\s*True\b/.test(l) ||
            /\.\s*(?:allowCredentials|setAllowCredentials)\s*\(\s*true\s*\)/i.test(l) ||
            /\ballowCredentials\s*=\s*["']true["']/i.test(l) ||
            /\bAllowCredentials\s*:\s*true\b/.test(l) ||
            /Access-Control-Allow-Credentials['"]?\s*,\s*['"]true['"]/i.test(l),
        );

      if (hasCredentials) {
        findings.push({
          ruleId: CORS_COOKIE_RULE_IDS.CORS_WILDCARD_CREDENTIALS,
          cwe: "CWE-942",
          severity: isDev ? "LOW" : "HIGH",
          type: "Permissive CORS Configuration",
          fileLocation: filename,
          lineStart: item.number,
          lineEnd: item.number,
          snippet: item.content.trim(),
          description: `Access-Control-Allow-Origin wildcard ('*') combined with credentials detected${
            isDev ? " (Development configuration - downgraded to LOW severity)" : ""
          }. Browsers reject wildcard origin with credentials, and misconfigured proxies can expose sensitive authenticated responses.`,
          oneLineFix:
            "Replace wildcard origin '*' with an explicit allowlist of trusted origins when credentials are enabled.",
          remediation:
            "Specify an explicit allowlist of trusted origin domains instead of '*' when credentials (cookies, authorization headers) are permitted in CORS.",
          isDevelopmentOnly: isDev,
        });
      }
    }

    // -------------------------------------------------------------
    // 2. Reflecting Origin Header without Allowlist (CWE-942)
    // -------------------------------------------------------------
    const setsAccessControlOrigin = /Access-Control-Allow-Origin/i.test(lineText);
    const hasTaintedOriginVarInPreceding =
      setsAccessControlOrigin &&
      !/Access-Control-Allow-Origin['"]?\s*,\s*['"][^'"]+['"]/.test(lineText) &&
      precedingLines.some((l) =>
        /(?:getHeader\s*\(\s*["']Origin["']\s*\)|Header\s*\.\s*Get\s*\(\s*["']Origin["']\s*\)|GetHeader\s*\(\s*["']Origin["']\s*\))/i.test(
          l,
        ),
      );

    const reflectsOrigin =
      // cors({ origin: true }) in Express dynamically reflects request Origin
      /\bcors\s*\(\s*\{[^}]*\borigin\s*:\s*true\b/.test(lineText) ||
      (/\borigin\s*:\s*true\b/.test(lineText) &&
        windowLines.some((l) => /\bcredentials\s*:\s*true\b/i.test(l))) ||
      // Reflecting req.headers.origin, Java request.getHeader("Origin"), Go r.Header.Get("Origin") / c.GetHeader("Origin")
      /Access-Control-Allow-Origin['"]?\s*,\s*(?:req\.headers\.origin|req\.get\s*\(\s*['"]origin['"]\s*\)|request\.headers\.get\s*\(\s*['"]origin['"]\s*\)|(?:request|req)\.getHeader\s*\(\s*['"]origin['"]\s*\)|r\.Header\.Get\s*\(\s*['"]origin['"]\s*\)|c\.(?:GetHeader|Get|Request\.Header\.Get)\s*\(\s*['"]origin['"]\s*\))/i.test(
        lineText,
      ) ||
      (setsAccessControlOrigin &&
        /(?:req\.headers\.origin|request\.headers\.get\s*\(\s*['"]origin['"]\s*\)|request\.headers\[['"]Origin['"]\]|(?:request|req)\.getHeader\s*\(\s*['"]Origin['"]\s*\)|r\.Header\.Get\s*\(\s*['"]Origin['"]\s*\)|c\.(?:GetHeader|Request\.Header\.Get)\s*\(\s*['"]Origin['"]\s*\))/i.test(
          lineText,
        )) ||
      hasTaintedOriginVarInPreceding;

    if (reflectsOrigin) {
      if (!hasOriginAllowlistCheck(precedingLines)) {
        findings.push({
          ruleId: CORS_COOKIE_RULE_IDS.CORS_ORIGIN_REFLECTION,
          cwe: "CWE-942",
          severity: isDev ? "LOW" : "HIGH",
          type: "Insecure CORS Origin Reflection",
          fileLocation: filename,
          lineStart: item.number,
          lineEnd: item.number,
          snippet: item.content.trim(),
          description: `Reflecting the request Origin header without an allowlist check detected${
            isDev ? " (Development configuration - downgraded to LOW severity)" : ""
          }. Attackers can initiate cross-origin requests from arbitrary malicious domains to read sensitive authenticated data.`,
          oneLineFix:
            "Validate request Origin against a strict allowlist of permitted domains before setting Access-Control-Allow-Origin.",
          remediation:
            "Validate the incoming Origin header against a server-side allowlist of trusted origins before echoing it back in the Access-Control-Allow-Origin response header.",
          isDevelopmentOnly: isDev,
        });
      }
    }

    // -------------------------------------------------------------
    // 3. Cookie & Session Security Flags (CWE-1004, CWE-614, CWE-1275)
    // -------------------------------------------------------------

    // Case 3A: Express res.cookie() or session()
    if (isJsOrTs) {
      // res.cookie("name", value, { ... })
      const resCookieMatch = lineText.match(/\bres\s*\.\s*cookie\s*\((.*)\)/);
      if (resCookieMatch) {
        // Collect multi-line options if res.cookie spans multiple lines
        let cookieBlock = lineText;
        if (!lineText.includes("}")) {
          cookieBlock = lines
            .slice(i, Math.min(lines.length, i + 8))
            .map((l) => l.content)
            .join("\n");
        }

        const hasHttpOnly = /\bhttpOnly\s*:\s*true\b/i.test(cookieBlock);
        const hasSecure = /\bsecure\s*:\s*true\b/i.test(cookieBlock);
        const hasSameSite = /\bsameSite\s*:\s*['"](?:lax|strict|none)['"]/i.test(cookieBlock);

        if (!hasHttpOnly) {
          findings.push({
            ruleId: CORS_COOKIE_RULE_IDS.COOKIE_MISSING_HTTPONLY,
            cwe: "CWE-1004",
            severity: isDev ? "LOW" : "HIGH",
            type: "Insecure Cookie Configuration",
            fileLocation: filename,
            lineStart: item.number,
            lineEnd: item.number,
            snippet: item.content.trim(),
            description: `Cookie set without 'httpOnly: true' flag detected${
              isDev ? " (Development configuration - downgraded to LOW severity)" : ""
            }. Client-side JavaScript can read the cookie, exposing sessions to XSS theft.`,
            oneLineFix: "Add 'httpOnly: true' to the cookie options.",
            remediation:
              "Always set 'httpOnly: true' on cookies carrying session identifiers or sensitive tokens to protect against cross-site scripting (XSS) credential theft.",
            isDevelopmentOnly: isDev,
          });
        }

        if (!hasSecure) {
          findings.push({
            ruleId: CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SECURE,
            cwe: "CWE-614",
            severity: isDev ? "LOW" : "HIGH",
            type: "Insecure Cookie Configuration",
            fileLocation: filename,
            lineStart: item.number,
            lineEnd: item.number,
            snippet: item.content.trim(),
            description: `Cookie set without 'secure: true' attribute detected${
              isDev ? " (Development configuration - downgraded to LOW severity)" : ""
            }. The cookie will be transmitted over unencrypted HTTP connections.`,
            oneLineFix: "Add 'secure: true' to the cookie options.",
            remediation:
              "Always set 'secure: true' on sensitive cookies so they are only transmitted over TLS/HTTPS connections.",
            isDevelopmentOnly: isDev,
          });
        }

        if (!hasSameSite) {
          findings.push({
            ruleId: CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SAMESITE,
            cwe: "CWE-1275",
            severity: isDev ? "LOW" : "MEDIUM",
            type: "Insecure Cookie Configuration",
            fileLocation: filename,
            lineStart: item.number,
            lineEnd: item.number,
            snippet: item.content.trim(),
            description: `Cookie set without 'sameSite' attribute detected${
              isDev ? " (Development configuration - downgraded to LOW severity)" : ""
            }. Omitting SameSite allows the cookie to be sent in cross-site requests, increasing CSRF risk.`,
            oneLineFix: "Set sameSite to 'lax' or 'strict' in the cookie options.",
            remediation:
              "Configure 'sameSite: \"lax\"' or 'sameSite: \"strict\"' to restrict cookie transmission during cross-site requests.",
            isDevelopmentOnly: isDev,
          });
        }
      }

      // express-session: session({ cookie: { ... } })
      if (/\bsession\s*\(\s*\{/.test(lineText) || /\bcookie\s*:\s*\{/.test(lineText)) {
        const sessionBlock = lines
          .slice(Math.max(0, i - 2), Math.min(lines.length, i + 12))
          .map((l) => l.content)
          .join("\n");

        if (/cookie\s*:\s*\{/.test(sessionBlock)) {
          if (/httpOnly\s*:\s*false\b/i.test(sessionBlock)) {
            findings.push({
              ruleId: CORS_COOKIE_RULE_IDS.COOKIE_MISSING_HTTPONLY,
              cwe: "CWE-1004",
              severity: isDev ? "LOW" : "HIGH",
              type: "Insecure Session Cookie",
              fileLocation: filename,
              lineStart: item.number,
              lineEnd: item.number,
              snippet: item.content.trim(),
              description: `Session cookie configured with 'httpOnly: false'${
                isDev ? " (Development configuration - downgraded to LOW severity)" : ""
              }. Client scripts can access session cookies.`,
              oneLineFix: "Set 'httpOnly: true' in session cookie configuration.",
              remediation: "Ensure session cookies have httpOnly enabled to prevent theft via XSS.",
              isDevelopmentOnly: isDev,
            });
          }

          if (/secure\s*:\s*false\b/i.test(sessionBlock)) {
            findings.push({
              ruleId: CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SECURE,
              cwe: "CWE-614",
              severity: isDev ? "LOW" : "HIGH",
              type: "Insecure Session Cookie",
              fileLocation: filename,
              lineStart: item.number,
              lineEnd: item.number,
              snippet: item.content.trim(),
              description: `Session cookie configured with 'secure: false'${
                isDev ? " (Development configuration - downgraded to LOW severity)" : ""
              }. Session cookies will be transmitted over plain HTTP.`,
              oneLineFix: "Set 'secure: true' in session cookie configuration.",
              remediation: "Ensure session cookies have secure attribute enabled.",
              isDevelopmentOnly: isDev,
            });
          }
        }
      }
    }

    // Case 3B: Python (Flask / Django / FastAPI)
    if (isPython) {
      // response.set_cookie(...) in Flask or FastAPI
      if (/\bset_cookie\s*\(/.test(lineText)) {
        let cookieBlock = lineText;
        if (!lineText.includes(")")) {
          cookieBlock = lines
            .slice(i, Math.min(lines.length, i + 8))
            .map((l) => l.content)
            .join("\n");
        }

        const hasHttpOnly =
          /\bhttponly\s*=\s*True\b/i.test(cookieBlock) &&
          !/\bhttponly\s*=\s*False\b/i.test(cookieBlock);
        const hasSecure =
          /\bsecure\s*=\s*True\b/i.test(cookieBlock) &&
          !/\bsecure\s*=\s*False\b/i.test(cookieBlock);
        const hasSameSite =
          /\bsamesite\s*=\s*['"](?:Lax|Strict|None)['"]/i.test(cookieBlock) &&
          !/\bsamesite\s*=\s*None\b/i.test(cookieBlock);

        if (!hasHttpOnly) {
          findings.push({
            ruleId: CORS_COOKIE_RULE_IDS.COOKIE_MISSING_HTTPONLY,
            cwe: "CWE-1004",
            severity: isDev ? "LOW" : "HIGH",
            type: "Insecure Cookie Configuration",
            fileLocation: filename,
            lineStart: item.number,
            lineEnd: item.number,
            snippet: item.content.trim(),
            description: `Cookie set without 'httponly=True' parameter${
              isDev ? " (Development configuration - downgraded to LOW severity)" : ""
            }. Client-side scripts can read this cookie.`,
            oneLineFix: "Add 'httponly=True' to set_cookie() call.",
            remediation: "Always set httponly=True on sensitive cookies to mitigate XSS risks.",
            isDevelopmentOnly: isDev,
          });
        }

        if (!hasSecure) {
          findings.push({
            ruleId: CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SECURE,
            cwe: "CWE-614",
            severity: isDev ? "LOW" : "HIGH",
            type: "Insecure Cookie Configuration",
            fileLocation: filename,
            lineStart: item.number,
            lineEnd: item.number,
            snippet: item.content.trim(),
            description: `Cookie set without 'secure=True' parameter${
              isDev ? " (Development configuration - downgraded to LOW severity)" : ""
            }. The cookie will be transmitted over unencrypted HTTP connections.`,
            oneLineFix: "Add 'secure=True' to set_cookie() call.",
            remediation: "Always set secure=True so cookies are only sent over HTTPS.",
            isDevelopmentOnly: isDev,
          });
        }

        if (!hasSameSite) {
          findings.push({
            ruleId: CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SAMESITE,
            cwe: "CWE-1275",
            severity: isDev ? "LOW" : "MEDIUM",
            type: "Insecure Cookie Configuration",
            fileLocation: filename,
            lineStart: item.number,
            lineEnd: item.number,
            snippet: item.content.trim(),
            description: `Cookie set without 'samesite' attribute ('Lax' or 'Strict')${
              isDev ? " (Development configuration - downgraded to LOW severity)" : ""
            }. Increases vulnerability to CSRF attacks.`,
            oneLineFix: "Add 'samesite=\"Lax\"' or 'samesite=\"Strict\"' to set_cookie() call.",
            remediation: "Set samesite='Lax' or 'Strict' on cookies to mitigate CSRF.",
            isDevelopmentOnly: isDev,
          });
        }
      }

      // Django / Flask settings configurations: SESSION_COOKIE_HTTPONLY = False, SESSION_COOKIE_SECURE = False, etc.
      if (
        /\bSESSION_COOKIE_HTTPONLY\s*=\s*False\b/.test(lineText) ||
        /\bSESSION_COOKIE_HTTPONLY['"]?\s*:\s*False\b/.test(lineText)
      ) {
        findings.push({
          ruleId: CORS_COOKIE_RULE_IDS.COOKIE_MISSING_HTTPONLY,
          cwe: "CWE-1004",
          severity: isDev ? "LOW" : "HIGH",
          type: "Insecure Session Cookie Setting",
          fileLocation: filename,
          lineStart: item.number,
          lineEnd: item.number,
          snippet: item.content.trim(),
          description: `SESSION_COOKIE_HTTPONLY set to False${
            isDev ? " (Development configuration - downgraded to LOW severity)" : ""
          }. Session cookies can be accessed by client-side scripts.`,
          oneLineFix: "Set SESSION_COOKIE_HTTPONLY = True.",
          remediation: "Ensure SESSION_COOKIE_HTTPONLY is set to True in production settings.",
          isDevelopmentOnly: isDev,
        });
      }

      if (
        /\bSESSION_COOKIE_SECURE\s*=\s*False\b/.test(lineText) ||
        /\bSESSION_COOKIE_SECURE['"]?\s*:\s*False\b/.test(lineText)
      ) {
        findings.push({
          ruleId: CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SECURE,
          cwe: "CWE-614",
          severity: isDev ? "LOW" : "HIGH",
          type: "Insecure Session Cookie Setting",
          fileLocation: filename,
          lineStart: item.number,
          lineEnd: item.number,
          snippet: item.content.trim(),
          description: `SESSION_COOKIE_SECURE set to False${
            isDev ? " (Development configuration - downgraded to LOW severity)" : ""
          }. Session cookies will be transmitted over plain HTTP.`,
          oneLineFix: "Set SESSION_COOKIE_SECURE = True.",
          remediation: "Ensure SESSION_COOKIE_SECURE is set to True to mandate HTTPS transmission.",
          isDevelopmentOnly: isDev,
        });
      }

      if (
        /\bSESSION_COOKIE_SAMESITE\s*=\s*None\b/.test(lineText) ||
        /\bSESSION_COOKIE_SAMESITE['"]?\s*:\s*None\b/.test(lineText)
      ) {
        findings.push({
          ruleId: CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SAMESITE,
          cwe: "CWE-1275",
          severity: isDev ? "LOW" : "MEDIUM",
          type: "Insecure Session Cookie Setting",
          fileLocation: filename,
          lineStart: item.number,
          lineEnd: item.number,
          snippet: item.content.trim(),
          description: `SESSION_COOKIE_SAMESITE set to None${
            isDev ? " (Development configuration - downgraded to LOW severity)" : ""
          }. Session cookies will be included in cross-site requests.`,
          oneLineFix: "Set SESSION_COOKIE_SAMESITE = 'Lax' or 'Strict'.",
          remediation:
            "Set SESSION_COOKIE_SAMESITE to 'Lax' or 'Strict' to defend against CSRF attacks.",
          isDevelopmentOnly: isDev,
        });
      }

      if (
        /\bCSRF_COOKIE_SECURE\s*=\s*False\b/.test(lineText) ||
        /\bCSRF_COOKIE_SECURE['"]?\s*:\s*False\b/.test(lineText)
      ) {
        findings.push({
          ruleId: CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SECURE,
          cwe: "CWE-614",
          severity: isDev ? "LOW" : "HIGH",
          type: "Insecure CSRF Cookie Setting",
          fileLocation: filename,
          lineStart: item.number,
          lineEnd: item.number,
          snippet: item.content.trim(),
          description: `CSRF_COOKIE_SECURE set to False${
            isDev ? " (Development configuration - downgraded to LOW severity)" : ""
          }. CSRF tokens can be transmitted over unencrypted HTTP.`,
          oneLineFix: "Set CSRF_COOKIE_SECURE = True.",
          remediation: "Ensure CSRF_COOKIE_SECURE is True in production settings.",
          isDevelopmentOnly: isDev,
        });
      }
    }

    // Case 3C: Java (Spring ResponseCookie & Servlet Cookie)
    if (isJava) {
      // Spring ResponseCookie.from("session", token)...build()
      if (/\bResponseCookie\s*\.\s*from\s*\(/.test(lineText)) {
        const cookieBlock = collectBlockUntil(lines, i, ";", 10);
        const hasHttpOnly =
          /\.\s*httpOnly\s*\(\s*true\s*\)/.test(cookieBlock) &&
          !/\.\s*httpOnly\s*\(\s*false\s*\)/.test(cookieBlock);
        const hasSecure =
          /\.\s*secure\s*\(\s*true\s*\)/.test(cookieBlock) &&
          !/\.\s*secure\s*\(\s*false\s*\)/.test(cookieBlock);
        const hasSameSite = /\.\s*sameSite\s*\(\s*["'](?:Lax|Strict)["']\s*\)/i.test(cookieBlock);

        pushCookieFlagFindings(findings, {
          filename,
          lineNumber: item.number,
          snippet: item.content.trim(),
          isDev,
          hasHttpOnly,
          hasSecure,
          hasSameSite,
          httpOnlyLabel: ".httpOnly(true)",
          secureLabel: ".secure(true)",
          sameSiteLabel: '.sameSite("Lax" | "Strict")',
        });
      }

      // Java Servlet Cookie: Cookie cookie = new Cookie("session", val);
      const newCookieMatch = lineText.match(
        /(?:\bCookie\s+)?([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*new\s+Cookie\s*\(/,
      );
      if (newCookieMatch) {
        const cookieVar = newCookieMatch[1];
        const cookieBlock = lines
          .slice(i, Math.min(lines.length, i + 10))
          .map((l) => l.content)
          .join("\n");

        const hasHttpOnly =
          new RegExp(`\\b${cookieVar}\\s*\\.\\s*setHttpOnly\\s*\\(\\s*true\\s*\\)`).test(
            cookieBlock,
          ) &&
          !new RegExp(`\\b${cookieVar}\\s*\\.\\s*setHttpOnly\\s*\\(\\s*false\\s*\\)`).test(
            cookieBlock,
          );
        const hasSecure =
          new RegExp(`\\b${cookieVar}\\s*\\.\\s*setSecure\\s*\\(\\s*true\\s*\\)`).test(
            cookieBlock,
          ) &&
          !new RegExp(`\\b${cookieVar}\\s*\\.\\s*setSecure\\s*\\(\\s*false\\s*\\)`).test(
            cookieBlock,
          );
        const hasSameSite =
          new RegExp(
            `\\b${cookieVar}\\s*\\.\\s*setAttribute\\s*\\(\\s*["']SameSite["']\\s*,\\s*["'](?:Lax|Strict)["']`,
            "i",
          ).test(cookieBlock) || /\bSameSite=(?:Lax|Strict)\b/i.test(cookieBlock);

        pushCookieFlagFindings(findings, {
          filename,
          lineNumber: item.number,
          snippet: item.content.trim(),
          isDev,
          hasHttpOnly,
          hasSecure,
          hasSameSite,
          httpOnlyLabel: "setHttpOnly(true)",
          secureLabel: "setSecure(true)",
          sameSiteLabel: 'setAttribute("SameSite", "Lax" | "Strict")',
        });
      }
    }

    // Case 3D: Go (net/http, Gin, Echo, Fiber)
    if (isGo) {
      // Go stdlib & Echo: &http.Cookie{...} or http.Cookie{...}
      if (/\bhttp\s*\.\s*Cookie\s*\{/.test(lineText)) {
        const cookieBlock = collectBlockUntil(lines, i, "}", 12);
        const hasHttpOnly = /\bHttpOnly\s*:\s*true\b/.test(cookieBlock);
        const hasSecure = /\bSecure\s*:\s*true\b/.test(cookieBlock);
        const hasSameSite = /\bSameSite\s*:\s*http\s*\.\s*SameSite(?:Lax|Strict)Mode\b/.test(
          cookieBlock,
        );

        pushCookieFlagFindings(findings, {
          filename,
          lineNumber: item.number,
          snippet: item.content.trim(),
          isDev,
          hasHttpOnly,
          hasSecure,
          hasSameSite,
          httpOnlyLabel: "HttpOnly: true",
          secureLabel: "Secure: true",
          sameSiteLabel: "SameSite: http.SameSiteLaxMode / http.SameSiteStrictMode",
        });
      }

      // Fiber: &fiber.Cookie{...}
      if (/\bfiber\s*\.\s*Cookie\s*\{/.test(lineText)) {
        const cookieBlock = collectBlockUntil(lines, i, "}", 12);
        const hasHttpOnly = /\b(?:HTTPOnly|HttpOnly)\s*:\s*true\b/.test(cookieBlock);
        const hasSecure = /\bSecure\s*:\s*true\b/.test(cookieBlock);
        const hasSameSite = /\bSameSite\s*:\s*["'](?:Lax|Strict)["']/i.test(cookieBlock);

        pushCookieFlagFindings(findings, {
          filename,
          lineNumber: item.number,
          snippet: item.content.trim(),
          isDev,
          hasHttpOnly,
          hasSecure,
          hasSameSite,
          httpOnlyLabel: "HTTPOnly: true",
          secureLabel: "Secure: true",
          sameSiteLabel: 'SameSite: "Lax" | "Strict"',
        });
      }

      // Gin: c.SetCookie(name, value, maxAge, path, domain, secure, httpOnly)
      const ginSetCookieMatch = lineText.match(/\b[a-zA-Z_]\w*\s*\.\s*SetCookie\s*\(/);
      if (ginSetCookieMatch && !/\bhttp\s*\.\s*SetCookie\s*\(/.test(lineText)) {
        const openIdx = lineText.indexOf("(", lineText.indexOf(ginSetCookieMatch[0]));
        const parts = splitCallArgs(lineText.slice(openIdx + 1));
        if (parts.length >= 7) {
          const hasSecure = parts[5] === "true";
          const hasHttpOnly = parts[6] === "true";
          const hasSameSite = windowLines.some((l) =>
            /\bSetSameSite\s*\(\s*http\s*\.\s*SameSite(?:Lax|Strict)Mode\s*\)/.test(l),
          );

          pushCookieFlagFindings(findings, {
            filename,
            lineNumber: item.number,
            snippet: item.content.trim(),
            isDev,
            hasHttpOnly,
            hasSecure,
            hasSameSite,
            httpOnlyLabel: "httpOnly=true",
            secureLabel: "secure=true",
            sameSiteLabel: "c.SetSameSite(http.SameSiteLaxMode | StrictMode)",
          });
        }
      }
    }
  }

  return findings;
}

/**
 * Scan source text or unified diff patch of a file for CORS & cookie misconfigurations.
 */
export function scanSourceForCorsAndCookies(
  sourceOrPatch: string,
  filename: string,
): CorsCookieRuleFinding[] {
  if (!sourceOrPatch) return [];

  let lines: AnalyzedLine[];
  if (sourceOrPatch.includes("@@")) {
    const parsed = parseUnifiedPatch(sourceOrPatch);
    lines = parsed.lines.map((l) => ({
      number: l.number,
      content: l.content,
      kind: l.kind,
    }));
  } else {
    lines = sourceOrPatch.split(/\r?\n/).map((content, idx) => ({
      number: idx + 1,
      content,
    }));
  }

  return scanLinesForCorsAndCookies(lines, filename);
}

/**
 * Scan a single FileChange for CORS & cookie misconfigurations and return ScanFinding[].
 */
export function scanFileWithCorsCookieRules(
  file: FileChange,
  options: CorsCookieRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has("cors") ||
    disabledSet.has("cors-cookie") ||
    disabledSet.has("corsCookie") ||
    disabledSet.has("corsCookieRules")
  ) {
    return [];
  }

  const raw = file.patch || file.content;
  if (!raw || !raw.trim()) return [];

  const rawFindings = scanSourceForCorsAndCookies(raw, file.filename);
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
        confidenceReason: `Deterministic CORS/Cookie security rule: ${finding.ruleId}`,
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
 * Runs deterministic CORS & cookie security rules across all modified files (#2163).
 */
export function runCorsCookieSecurityRules(
  files: FileChange[],
  options: CorsCookieRuleOptions = {},
): ScanFinding[] {
  if (options.enabled === false) return [];

  const disabledSet = new Set(options.disabledRules ?? []);
  if (
    disabledSet.has("cors") ||
    disabledSet.has("cors-cookie") ||
    disabledSet.has("corsCookie") ||
    disabledSet.has("corsCookieRules")
  ) {
    return [];
  }

  const findings: ScanFinding[] = [];
  for (const file of files) {
    findings.push(...scanFileWithCorsCookieRules(file, options));
  }

  return findings;
}

import { analyzeCorsCookieHardening } from "./cors-cookie-hardening";
export { analyzeCorsCookieHardening } from "./cors-cookie-hardening";

export function runCorsCookieHardeningRules(
  files: FileChange[],
  repositoryId?: string,
): ScanFinding[] {
  return analyzeCorsCookieHardening(files, repositoryId);
}
