import type { Severity } from "@/lib/severity";
import { CLOUD_PROVIDER_RULE_IDS } from "./cloud-provider-rules";
import { CORS_COOKIE_RULE_IDS } from "./cors-cookie-rules";
import { DATA_PLATFORM_RULE_IDS } from "./data-platform-rules";
import { DEFAULT_CREDENTIAL_RULE_IDS } from "./default-credential-rules";
import { DEPENDENCY_RULES, DEPENDENCY_RULE_IDS } from "./dependency-rules";
import { ERROR_STACK_DEBUG_RULE_IDS } from "./error-stack-debug-rules";
import { IAC_RULES, IAC_RULE_IDS } from "./iac-rules";
import { JWT_RULE_IDS } from "./jwt-rules";
import { LICENSE_RULE_IDS } from "./license-rules";
import { OBFUSCATION_RULE_IDS } from "./obfuscation-rules";
import { OPEN_REDIRECT_RULE_IDS } from "./open-redirect-rules";
import { OUTBOUND_RULE_IDS } from "./outbound-rules";
import { PATH_TRAVERSAL_RULE_IDS } from "./path-traversal-rules";
import { PATTERN_RULES, PATTERN_RULE_IDS } from "./pattern-rules";
import { PAYMENT_GATEWAY_RULE_IDS } from "./payment-gateway-rules";
import { PROTOTYPE_POLLUTION_RULE_IDS } from "./prototype-pollution-rules";
import { REDOS_RULE_IDS } from "./redos-rules";
import { SAAS_TOKEN_RULE_IDS } from "./saas-token-rules";
import { SENSITIVE_FILE_RULE_IDS } from "./sensitive-file-rules";
import { SSRF_RULE_IDS } from "./ssrf-rules";
import { UNICODE_RULE_IDS } from "./unicode-rules";
import { WEAK_CRYPTO_RULE_IDS } from "./weak-crypto-rules";
import { RULE_IDS as WORKFLOW_RULE_IDS, WORKFLOW_RULES } from "./workflow-rules";
import { REGISTRY_TOKEN_RULE_IDS } from "./registry-token-rules";
import { AI_PLATFORM_KEY_RULE_IDS } from "./ai-platform-key-rules";
import { MONITORING_KEY_RULE_IDS } from "./monitoring-key-rules";
import { PRESIGNED_URL_RULE_IDS } from "./presigned-url-rules";
import { SOURCEMAP_RULE_IDS } from "./sourcemap-rules";
import { IDE_CONFIG_RULE_IDS } from "./ide-config-rules";
import { LOG_FILE_RULE_IDS } from "./log-file-rules";
import { IOT_EMBEDDED_RULE_IDS } from "./iot-embedded-rules";
import { DATA_SCIENCE_RULE_IDS } from "./data-science-credential-rules";
import { LEGACY_CREDENTIAL_RULE_IDS } from "./legacy-credential-rules";
import { HISTORY_FILE_RULE_IDS } from "./history-file-rules";
import { WEBSERVER_RULE_IDS } from "./webserver-rules";
import { GRPC_RULE_IDS } from "./grpc-rules";
import { DOCKER_AUTH_RULE_IDS } from "./docker-auth-rules";
import { PASSWORD_MANAGER_RULE_IDS } from "./password-manager-rules";
import { MAIL_ARCHIVE_RULE_IDS } from "./mail-archive-rules";
import { USER_DUMP_RULE_IDS } from "./user-dump-rules";
import { FRAMEWORK_CONFIG_RULE_IDS } from "./framework-config-rules";
import { SOCIAL_GAMING_RULE_IDS } from "./social-gaming-secrets-rules";
import { FRAMEWORK_SECRET_RULE_IDS } from "./framework-secrets-rules";
import { CREDENTIAL_FILE_RULE_IDS } from "./credential-file-rules";
import { DNS_CDN_RULE_IDS } from "./dns-cdn-rules";
import { BROKER_SEARCH_RULE_IDS } from "./broker-search-rules";
import { AUTH_CMS_SECRET_RULE_IDS } from "./auth-cms-secrets-rules";
import { CRYPTO_EXCHANGE_RULE_IDS } from "./crypto-exchange-rules";
import { XXE_RULE_IDS } from "./xxe-rules";
import { SSTI_RULE_IDS } from "./ssti-rules";
import { MASS_ASSIGNMENT_RULE_IDS } from "./mass-assignment-rules";
import { MISSING_AUTH_ROUTE_RULE_IDS } from "./missing-auth-route-rules";
import { FILE_UPLOAD_RULE_IDS } from "./file-upload-rules";
import { WEBSOCKET_RULE_IDS } from "./websocket-security-rules";
import { ANDROID_MANIFEST_RULE_IDS } from "./android-manifest-rules";
import { DEPENDENCY_CONFUSION_RULE_IDS } from "./dependency-confusion-rules";

export type RuleCatalogCategory =
  | "Injection & Web Sinks"
  | "Authentication, CORS & Cookies"
  | "Cryptography & Secrets"
  | "Error Handling & Debug Exposure"
  | "Dangerous Language Patterns"
  | "Supply Chain & Dependencies"
  | "Obfuscation, Outbound & Unicode"
  | "Infrastructure-as-Code (IaC)"
  | "GitHub Actions Workflows";

export interface RuleFixtureExample {
  /** Workspace-relative path to the fixture file or inline test fixture source. */
  fixturePath: string;
  /** Fenced code language identifier in generated Markdown. */
  language: string;
  /** Inline snippet when the rule's fixtures live inside its `.test.ts` file rather than `src/lib/rules/fixtures/`. */
  inlineCode?: string;
}

export interface DeterministicRuleCatalogEntry {
  id: string;
  name: string;
  category: RuleCatalogCategory;
  cwe: string;
  severity: Severity;
  languages: readonly string[];
  description: string;
  /** Exact `.secureflow.json` configuration key or `disabledRules` value to disable this rule or family. */
  disableKey: string;
  /** Family-level `.secureflow.json` boolean flag, when supported. */
  familyFlag?: string;
  vulnerableExample: RuleFixtureExample;
  safeExample: RuleFixtureExample;
}

/**
 * Authoritative metadata catalog of every deterministic rule implemented under
 * `src/lib/rules/`, used by `scripts/generate-rules-docs.ts` to generate `docs/rules.md`.
 */
export const DETERMINISTIC_RULE_CATALOG: readonly DeterministicRuleCatalogEntry[] = [
  // ── Injection & Web Sinks ───────────────────────────────────────────────────
  {
    id: SSRF_RULE_IDS.SSRF,
    name: "Server-Side Request Forgery (SSRF)",
    category: "Injection & Web Sinks",
    cwe: "CWE-918",
    severity: "HIGH",
    languages: ["JavaScript", "TypeScript", "Python (Flask, Django, FastAPI)"],
    description:
      "Detects outbound HTTP requests (fetch, axios, requests, httpx, urllib) targeting unvalidated request parameters or cloud metadata endpoints.",
    disableKey: `disabledRules: ["${SSRF_RULE_IDS.SSRF}"]`,
    familyFlag: "ssrfRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/ssrf-javascript.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/ssrf-javascript.safe.ts",
      language: "ts",
    },
  },
  {
    id: OPEN_REDIRECT_RULE_IDS.OPEN_REDIRECT,
    name: "Unvalidated Open Redirect",
    category: "Injection & Web Sinks",
    cwe: "CWE-601",
    severity: "MEDIUM",
    languages: ["JavaScript", "TypeScript (Express)", "Python (Flask, Django, FastAPI)"],
    description:
      "Flags HTTP redirect responses whose target URL is derived from unvalidated query/body parameters without host or route allowlist validation.",
    disableKey: `disabledRules: ["${OPEN_REDIRECT_RULE_IDS.OPEN_REDIRECT}"]`,
    familyFlag: "openRedirectRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/open-redirect-express.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/open-redirect-express.safe.ts",
      language: "ts",
    },
  },
  {
    id: PATH_TRAVERSAL_RULE_IDS.PATH_TRAVERSAL,
    name: "Path Traversal in Filesystem Sinks",
    category: "Injection & Web Sinks",
    cwe: "CWE-22",
    severity: "HIGH",
    languages: ["JavaScript", "TypeScript (Node.js)", "Python"],
    description:
      "Detects file reads, writes, or downloads passing user-controlled paths without canonicalization and root-directory prefix containment checks.",
    disableKey: `disabledRules: ["${PATH_TRAVERSAL_RULE_IDS.PATH_TRAVERSAL}"]`,
    familyFlag: "pathTraversalRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/path-traversal-node.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/path-traversal-node.safe.ts",
      language: "ts",
    },
  },
  {
    id: PATH_TRAVERSAL_RULE_IDS.ZIP_SLIP,
    name: "Zip Slip / Unsafe Archive Extraction",
    category: "Injection & Web Sinks",
    cwe: "CWE-22",
    severity: "HIGH",
    languages: ["JavaScript", "TypeScript (Node.js)", "Python"],
    description:
      "Flags archive extraction calls (adm-zip, tar, zipfile, tarfile.extractall) that extract entries without validating destination path containment.",
    disableKey: `disabledRules: ["${PATH_TRAVERSAL_RULE_IDS.ZIP_SLIP}"]`,
    familyFlag: "pathTraversalRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/path-traversal-python.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/path-traversal-python.safe.py",
      language: "python",
    },
  },
  {
    id: PROTOTYPE_POLLUTION_RULE_IDS.DIRECT_PROTO_SINK,
    name: "Direct Prototype Property Mutation",
    category: "Injection & Web Sinks",
    cwe: "CWE-1321",
    severity: "HIGH",
    languages: ["JavaScript", "TypeScript"],
    description:
      "Detects direct assignments to __proto__, constructor.prototype, or Object.prototype bracket keys.",
    disableKey: `disabledRules: ["${PROTOTYPE_POLLUTION_RULE_IDS.DIRECT_PROTO_SINK}"]`,
    familyFlag: "patternRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/prototype-pollution-rules.test.ts",
      language: "ts",
      inlineCode: `obj["__proto__"]["isAdmin"] = true;`,
    },
    safeExample: {
      fixturePath: "src/lib/rules/prototype-pollution-rules.test.ts",
      language: "ts",
      inlineCode: `const store = new Map<string, boolean>();\nstore.set("isAdmin", true);`,
    },
  },
  {
    id: PROTOTYPE_POLLUTION_RULE_IDS.UNGUARDED_DYNAMIC_ASSIGN,
    name: "Unguarded Dynamic Object Merge",
    category: "Injection & Web Sinks",
    cwe: "CWE-1321",
    severity: "HIGH",
    languages: ["JavaScript", "TypeScript"],
    description:
      "Detects unguarded dynamic key copy (target[key] = source[key]) without Object.hasOwn or __proto__ key filtering.",
    disableKey: `disabledRules: ["${PROTOTYPE_POLLUTION_RULE_IDS.UNGUARDED_DYNAMIC_ASSIGN}"]`,
    familyFlag: "patternRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/prototype-pollution-rules.test.ts",
      language: "ts",
      inlineCode: `for (const key in input) {\n  target[key] = input[key];\n}`,
    },
    safeExample: {
      fixturePath: "src/lib/rules/prototype-pollution-rules.test.ts",
      language: "ts",
      inlineCode: `for (const key of Object.keys(input)) {\n  if (key === "__proto__" || !Object.hasOwn(input, key)) continue;\n  target[key] = input[key];\n}`,
    },
  },
  {
    id: PROTOTYPE_POLLUTION_RULE_IDS.UNSAFE_OBJECT_ASSIGN,
    name: "Unsafe Object.assign From Request Input",
    category: "Injection & Web Sinks",
    cwe: "CWE-1321",
    severity: "MEDIUM",
    languages: ["JavaScript", "TypeScript"],
    description:
      "Flags Object.assign() calls directly merging req.body, req.query, or unvalidated user objects into shared targets.",
    disableKey: `disabledRules: ["${PROTOTYPE_POLLUTION_RULE_IDS.UNSAFE_OBJECT_ASSIGN}"]`,
    familyFlag: "patternRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/prototype-pollution-rules.test.ts",
      language: "ts",
      inlineCode: `Object.assign(settings, req.body);`,
    },
    safeExample: {
      fixturePath: "src/lib/rules/prototype-pollution-rules.test.ts",
      language: "ts",
      inlineCode: `const { theme, timezone } = settingsSchema.parse(req.body);\nObject.assign(settings, { theme, timezone });`,
    },
  },
  {
    id: REDOS_RULE_IDS.REDOS,
    name: "Catastrophic Backtracking Regular Expression (ReDoS)",
    category: "Injection & Web Sinks",
    cwe: "CWE-1333",
    severity: "HIGH",
    languages: ["JavaScript", "TypeScript", "Python"],
    description:
      "Detects nested quantifiers and ambiguous alternation inside regular expression literals, RegExp constructors, and re.compile calls.",
    disableKey: `disabledRules: ["${REDOS_RULE_IDS.REDOS}"]`,
    familyFlag: "redosRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/redos-js.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/redos-js.safe.ts",
      language: "ts",
    },
  },

  // ── Authentication, CORS & Cookies ──────────────────────────────────────────
  {
    id: CORS_COOKIE_RULE_IDS.CORS_WILDCARD_CREDENTIALS,
    name: "Wildcard CORS Origin With Credentials",
    category: "Authentication, CORS & Cookies",
    cwe: "CWE-942",
    severity: "HIGH",
    languages: ["JavaScript", "TypeScript (Express)", "Python (Flask, Django, FastAPI)"],
    description:
      "Flags CORS middleware combining wildcard/permissive origin ('*' or true) with credentials: true / supports_credentials=True.",
    disableKey: `disabledRules: ["${CORS_COOKIE_RULE_IDS.CORS_WILDCARD_CREDENTIALS}"]`,
    familyFlag: "corsCookieRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/cors-cookie-express.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/cors-cookie-express.safe.ts",
      language: "ts",
    },
  },
  {
    id: CORS_COOKIE_RULE_IDS.CORS_ORIGIN_REFLECTION,
    name: "Unvalidated CORS Origin Reflection",
    category: "Authentication, CORS & Cookies",
    cwe: "CWE-942",
    severity: "HIGH",
    languages: ["JavaScript", "TypeScript (Express)", "Python (Flask, Django, FastAPI)"],
    description:
      "Detects Access-Control-Allow-Origin headers or CORS origin callbacks that dynamically reflect incoming Origin headers without an allowlist check.",
    disableKey: `disabledRules: ["${CORS_COOKIE_RULE_IDS.CORS_ORIGIN_REFLECTION}"]`,
    familyFlag: "corsCookieRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/cors-cookie-flask.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/cors-cookie-flask.safe.py",
      language: "python",
    },
  },
  {
    id: CORS_COOKIE_RULE_IDS.COOKIE_MISSING_HTTPONLY,
    name: "Session Cookie Missing HttpOnly Flag",
    category: "Authentication, CORS & Cookies",
    cwe: "CWE-1004",
    severity: "MEDIUM",
    languages: ["JavaScript", "TypeScript (Express)", "Python (Flask, Django, FastAPI)"],
    description:
      "Detects session/auth cookies explicitly setting httpOnly: false or omitting HttpOnly protection, exposing tokens to XSS reads.",
    disableKey: `disabledRules: ["${CORS_COOKIE_RULE_IDS.COOKIE_MISSING_HTTPONLY}"]`,
    familyFlag: "corsCookieRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/cors-cookie-fastapi.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/cors-cookie-fastapi.safe.py",
      language: "python",
    },
  },
  {
    id: CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SECURE,
    name: "Session Cookie Missing Secure Flag",
    category: "Authentication, CORS & Cookies",
    cwe: "CWE-614",
    severity: "HIGH",
    languages: ["JavaScript", "TypeScript (Express)", "Python (Flask, Django, FastAPI)"],
    description:
      "Flags cookies or Django SESSION_COOKIE_SECURE/CSRF_COOKIE_SECURE settings configured with secure: false or omitting TLS transport protection.",
    disableKey: `disabledRules: ["${CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SECURE}"]`,
    familyFlag: "corsCookieRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/cors-cookie-django.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/cors-cookie-django.safe.py",
      language: "python",
    },
  },
  {
    id: CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SAMESITE,
    name: "Session Cookie Weak or Missing SameSite Attribute",
    category: "Authentication, CORS & Cookies",
    cwe: "CWE-1275",
    severity: "MEDIUM",
    languages: ["JavaScript", "TypeScript (Express)", "Python (Flask, Django, FastAPI)"],
    description:
      "Flags session cookies omitting SameSite or using SameSite=None without strict CSRF/Secure hardening.",
    disableKey: `disabledRules: ["${CORS_COOKIE_RULE_IDS.COOKIE_MISSING_SAMESITE}"]`,
    familyFlag: "corsCookieRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/cors-cookie-dev.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/cors-cookie-express.safe.ts",
      language: "ts",
    },
  },
  {
    id: JWT_RULE_IDS.MISSING_VERIFICATION,
    name: "JWT Decoded Without Signature Verification",
    category: "Authentication, CORS & Cookies",
    cwe: "CWE-347",
    severity: "CRITICAL",
    languages: ["JavaScript", "TypeScript (jsonwebtoken)", "Python (PyJWT)"],
    description:
      "Detects jwt.decode() usage or jwt.verify/decode calls with verify_signature=False or ignoreExpiration=True.",
    disableKey: `disabledRules: ["${JWT_RULE_IDS.MISSING_VERIFICATION}"]`,
    familyFlag: "jwtRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/jwt-jsonwebtoken.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/jwt-jsonwebtoken.safe.ts",
      language: "ts",
    },
  },
  {
    id: JWT_RULE_IDS.NONE_ALGORITHM,
    name: "JWT Allows Unsigned 'none' Algorithm",
    category: "Authentication, CORS & Cookies",
    cwe: "CWE-327",
    severity: "CRITICAL",
    languages: ["JavaScript", "TypeScript (jsonwebtoken)", "Python (PyJWT)"],
    description:
      "Blocks JWT verification or signing calls permitting algorithm 'none' (algorithm downgrade / signature bypass).",
    disableKey: `disabledRules: ["${JWT_RULE_IDS.NONE_ALGORITHM}"]`,
    familyFlag: "jwtRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/jwt-pyjwt.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/jwt-pyjwt.safe.py",
      language: "python",
    },
  },
  {
    id: JWT_RULE_IDS.WEAK_LITERAL_SECRET,
    name: "JWT Signed With Hardcoded Literal Secret",
    category: "Authentication, CORS & Cookies",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["JavaScript", "TypeScript (jsonwebtoken)", "Python (PyJWT)"],
    description:
      "Flags jwt.sign/encode/verify calls passing hardcoded string literal secrets instead of environment or KMS keys.",
    disableKey: `disabledRules: ["${JWT_RULE_IDS.WEAK_LITERAL_SECRET}"]`,
    familyFlag: "jwtRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/jwt-jsonwebtoken.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/jwt-jsonwebtoken.safe.ts",
      language: "ts",
    },
  },
  {
    id: JWT_RULE_IDS.EXCESSIVE_EXPIRY,
    name: "JWT Missing or Excessive Expiration Lifetime",
    category: "Authentication, CORS & Cookies",
    cwe: "CWE-613",
    severity: "HIGH",
    languages: ["JavaScript", "TypeScript (jsonwebtoken)", "Python (PyJWT)"],
    description:
      "Detects jwt.sign/encode tokens issued without an expiration or with lifetimes exceeding jwtMaxExpirySeconds.",
    disableKey: `disabledRules: ["${JWT_RULE_IDS.EXCESSIVE_EXPIRY}"]`,
    familyFlag: "jwtRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/jwt-jsonwebtoken.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/jwt-jsonwebtoken.safe.ts",
      language: "ts",
    },
  },

  // ── Cryptography & Secrets ──────────────────────────────────────────────────
  {
    id: WEAK_CRYPTO_RULE_IDS.WEAK_HASH,
    name: "Weak Hash Function (MD5 / SHA-1) in Security Context",
    category: "Cryptography & Secrets",
    cwe: "CWE-328",
    severity: "HIGH",
    languages: ["JavaScript", "TypeScript", "Python"],
    description:
      "Flags MD5 or SHA-1 hashes used for passwords, tokens, API keys, or cryptographic signatures.",
    disableKey: `disabledRules: ["${WEAK_CRYPTO_RULE_IDS.WEAK_HASH}"]`,
    familyFlag: "weakCryptoRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/weak-crypto-js.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/weak-crypto-js.safe.ts",
      language: "ts",
    },
  },
  {
    id: WEAK_CRYPTO_RULE_IDS.WEAK_CIPHER_OR_ECB,
    name: "Broken Cipher or ECB Mode (DES / 3DES / RC4)",
    category: "Cryptography & Secrets",
    cwe: "CWE-327",
    severity: "CRITICAL",
    languages: ["JavaScript", "TypeScript", "Python"],
    description:
      "Detects DES, 3DES, RC4, deprecated crypto.createCipher(), or AES-ECB modes that leak plaintext patterns.",
    disableKey: `disabledRules: ["${WEAK_CRYPTO_RULE_IDS.WEAK_CIPHER_OR_ECB}"]`,
    familyFlag: "weakCryptoRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/weak-crypto-python.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/weak-crypto-python.safe.py",
      language: "python",
    },
  },
  {
    id: WEAK_CRYPTO_RULE_IDS.STATIC_IV,
    name: "Static or Zero-Filled Encryption IV / Nonce",
    category: "Cryptography & Secrets",
    cwe: "CWE-329",
    severity: "HIGH",
    languages: ["JavaScript", "TypeScript", "Python"],
    description:
      "Detects hardcoded literal or zero-filled initialization vectors (IVs) or nonces passed to symmetric encryption routines.",
    disableKey: `disabledRules: ["${WEAK_CRYPTO_RULE_IDS.STATIC_IV}"]`,
    familyFlag: "weakCryptoRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/weak-crypto-js.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/weak-crypto-js.safe.ts",
      language: "ts",
    },
  },
  {
    id: WEAK_CRYPTO_RULE_IDS.INSECURE_RANDOM,
    name: "Non-Cryptographic PRNG for Tokens or Secrets",
    category: "Cryptography & Secrets",
    cwe: "CWE-338",
    severity: "HIGH",
    languages: ["JavaScript", "TypeScript", "Python"],
    description:
      "Flags Math.random() or Python random.* in token, session, OTP, password, or secret generation contexts.",
    disableKey: `disabledRules: ["${WEAK_CRYPTO_RULE_IDS.INSECURE_RANDOM}"]`,
    familyFlag: "weakCryptoRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/weak-crypto-python.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/weak-crypto-python.safe.py",
      language: "python",
    },
  },
  {
    id: WEAK_CRYPTO_RULE_IDS.WEAK_RSA_KEY,
    name: "Insufficient RSA Key Size (< 2048 bits)",
    category: "Cryptography & Secrets",
    cwe: "CWE-326",
    severity: "HIGH",
    languages: ["JavaScript", "TypeScript", "Python"],
    description: "Detects RSA key generation using modulus lengths below 2048 bits.",
    disableKey: `disabledRules: ["${WEAK_CRYPTO_RULE_IDS.WEAK_RSA_KEY}"]`,
    familyFlag: "weakCryptoRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/weak-crypto-js.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/weak-crypto-js.safe.ts",
      language: "ts",
    },
  },
  {
    id: DEFAULT_CREDENTIAL_RULE_IDS.DEFAULT_CREDENTIAL_PAIR,
    name: "Known Default Credential Pair",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Docker Compose", "YAML", "JSON", "Environment Configs", "SQL Seeds"],
    description:
      "Detects well-known default username/password pairs (such as admin/admin or postgres/postgres) committed outside example/test files.",
    disableKey: `disabledRules: ["${DEFAULT_CREDENTIAL_RULE_IDS.DEFAULT_CREDENTIAL_PAIR}"]`,
    familyFlag: "defaultCredentialRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/default-credential-rules.test.ts",
      language: "yaml",
      inlineCode: `services:\n  db:\n    environment:\n      POSTGRES_USER: admin\n      POSTGRES_PASSWORD: admin`,
    },
    safeExample: {
      fixturePath: "src/lib/rules/default-credential-rules.test.ts",
      language: "yaml",
      inlineCode: `services:\n  db:\n    environment:\n      POSTGRES_USER: app_service\n      POSTGRES_PASSWORD: \${DB_PASSWORD}`,
    },
  },
  {
    id: DEFAULT_CREDENTIAL_RULE_IDS.WEAK_DEFAULT_PASSWORD,
    name: "Weak or Placeholder Password Literal",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Docker Compose", "YAML", "JSON", "CI Workflows", "SQL Seeds"],
    description:
      "Detects weak hardcoded credential literals (e.g. changeme, password123, secret) in non-example configuration files.",
    disableKey: `disabledRules: ["${DEFAULT_CREDENTIAL_RULE_IDS.WEAK_DEFAULT_PASSWORD}"]`,
    familyFlag: "defaultCredentialRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/default-credential-rules.test.ts",
      language: "json",
      inlineCode: `{\n  "adminPassword": "changeme123"\n}`,
    },
    safeExample: {
      fixturePath: "src/lib/rules/default-credential-rules.test.ts",
      language: "ts",
      inlineCode: `const adminPassword = process.env.ADMIN_PASSWORD;`,
    },
  },
  {
    id: SAAS_TOKEN_RULE_IDS.ATLASSIAN_TOKEN,
    name: "Atlassian API Token",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python", "YAML"],
    description:
      "Detects Atlassian API tokens (`ATATT...`, `ATLASSIAN_API_TOKEN`, `JIRA_API_TOKEN`) and links directly to Atlassian token revocation.",
    disableKey: `disabledRules: ["${SAAS_TOKEN_RULE_IDS.ATLASSIAN_TOKEN}"]`,
    familyFlag: "saasTokenRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/saas-tokens.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/saas-tokens.safe.env",
      language: "dotenv",
    },
  },
  {
    id: SAAS_TOKEN_RULE_IDS.AIRTABLE_PAT,
    name: "Airtable Personal Access Token",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python"],
    description:
      "Detects Airtable personal access tokens (`pat...`) and key-context secrets with Airtable revocation link.",
    disableKey: `disabledRules: ["${SAAS_TOKEN_RULE_IDS.AIRTABLE_PAT}"]`,
    familyFlag: "saasTokenRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/saas-tokens.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/saas-tokens.safe.env",
      language: "dotenv",
    },
  },
  {
    id: SAAS_TOKEN_RULE_IDS.HUBSPOT_TOKEN,
    name: "HubSpot Private App Token",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python"],
    description:
      "Detects HubSpot private app tokens (`pat-na1-...`) and key-context assignments with HubSpot revocation link.",
    disableKey: `disabledRules: ["${SAAS_TOKEN_RULE_IDS.HUBSPOT_TOKEN}"]`,
    familyFlag: "saasTokenRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/saas-tokens.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/saas-tokens.safe.env",
      language: "dotenv",
    },
  },
  {
    id: SAAS_TOKEN_RULE_IDS.SALESFORCE_SECRET,
    name: "Salesforce Session Token or Client Secret",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python"],
    description:
      "Detects Salesforce session tokens (`00D...!A...`) and Connected App client secrets with revocation guidance.",
    disableKey: `disabledRules: ["${SAAS_TOKEN_RULE_IDS.SALESFORCE_SECRET}"]`,
    familyFlag: "saasTokenRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/saas-tokens.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/saas-tokens.safe.env",
      language: "dotenv",
    },
  },
  {
    id: SAAS_TOKEN_RULE_IDS.AUTH0_SECRET,
    name: "Auth0 Client Secret",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python"],
    description:
      "Detects Auth0 Application client secrets (`AUTH0_CLIENT_SECRET`, Auth0 `clientSecret`) while exempting public client IDs.",
    disableKey: `disabledRules: ["${SAAS_TOKEN_RULE_IDS.AUTH0_SECRET}"]`,
    familyFlag: "saasTokenRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/saas-tokens.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/saas-tokens.safe.env",
      language: "dotenv",
    },
  },
  {
    id: SAAS_TOKEN_RULE_IDS.OKTA_TOKEN,
    name: "Okta API Token",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python", "Shell"],
    description:
      "Detects Okta `SSWS` API tokens and `OKTA_API_TOKEN` credentials with direct Okta revocation instructions.",
    disableKey: `disabledRules: ["${SAAS_TOKEN_RULE_IDS.OKTA_TOKEN}"]`,
    familyFlag: "saasTokenRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/saas-tokens.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/saas-tokens.safe.env",
      language: "dotenv",
    },
  },
  {
    id: SAAS_TOKEN_RULE_IDS.ZENDESK_TOKEN,
    name: "Zendesk API or OAuth Token",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python", "Shell"],
    description:
      "Detects Zendesk `<email>/token:<secret>` Basic auth and API/OAuth token assignments with revocation link.",
    disableKey: `disabledRules: ["${SAAS_TOKEN_RULE_IDS.ZENDESK_TOKEN}"]`,
    familyFlag: "saasTokenRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/saas-tokens.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/saas-tokens.safe.env",
      language: "dotenv",
    },
  },
  {
    id: SAAS_TOKEN_RULE_IDS.SHOPIFY_TOKEN,
    name: "Shopify Access Token or Shared Secret",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python"],
    description:
      "Detects Shopify Admin/Custom/Private App tokens and shared secrets (`shpat_`, `shpca_`, `shppa_`, `shpss_`) with revocation link.",
    disableKey: `disabledRules: ["${SAAS_TOKEN_RULE_IDS.SHOPIFY_TOKEN}"]`,
    familyFlag: "saasTokenRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/saas-tokens.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/saas-tokens.safe.env",
      language: "dotenv",
    },
  },
  {
    id: SAAS_TOKEN_RULE_IDS.NOTION_TOKEN,
    name: "Notion Integration Token",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python"],
    description:
      "Detects Notion integration tokens (`ntn_...`, `secret_...`, `NOTION_TOKEN`) with Notion integrations revocation link.",
    disableKey: `disabledRules: ["${SAAS_TOKEN_RULE_IDS.NOTION_TOKEN}"]`,
    familyFlag: "saasTokenRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/saas-tokens.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/saas-tokens.safe.env",
      language: "dotenv",
    },
  },
  {
    id: PAYMENT_GATEWAY_RULE_IDS.RAZORPAY_SECRET,
    name: "Razorpay Key Secret",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python"],
    description:
      "Detects Razorpay live secrets (CRITICAL) and test/sandbox secrets (LOW) while ignoring public Key IDs (`rzp_live_*`, `rzp_test_*`).",
    disableKey: `disabledRules: ["${PAYMENT_GATEWAY_RULE_IDS.RAZORPAY_SECRET}"]`,
    familyFlag: "paymentGatewayRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/payment-gateways.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/payment-gateways.safe.env",
      language: "dotenv",
    },
  },
  {
    id: DATA_PLATFORM_RULE_IDS.DATABRICKS_TOKEN,
    name: "Databricks Personal Access Token",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "Python", "JavaScript", "TypeScript", "YAML"],
    description:
      "Detects Databricks personal access tokens (`dapi...`, `DATABRICKS_TOKEN`, `.databrickscfg` `token`) that grant workspace access.",
    disableKey: `disabledRules: ["${DATA_PLATFORM_RULE_IDS.DATABRICKS_TOKEN}"]`,
    familyFlag: "dataPlatformRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/data-platforms.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/data-platforms.safe.env",
      language: "dotenv",
    },
  },
  {
    id: PAYMENT_GATEWAY_RULE_IDS.PAYTM_SECRET,
    name: "Paytm Merchant Secret Key",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python"],
    description:
      "Detects Paytm live merchant keys (CRITICAL) and staging/sandbox keys (LOW) while ignoring public merchant IDs (`PAYTM_MID`).",
    disableKey: `disabledRules: ["${PAYMENT_GATEWAY_RULE_IDS.PAYTM_SECRET}"]`,
    familyFlag: "paymentGatewayRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/payment-gateways.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/payment-gateways.safe.env",
      language: "dotenv",
    },
  },
  {
    id: DATA_PLATFORM_RULE_IDS.SNOWFLAKE_CREDENTIALS,
    name: "Snowflake Connection String Password",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "Python", "Java", "JavaScript", "TypeScript"],
    description:
      "Flags Snowflake connection URIs, JDBC/ODBC connection strings, and password variables containing embedded warehouse credentials.",
    disableKey: `disabledRules: ["${DATA_PLATFORM_RULE_IDS.SNOWFLAKE_CREDENTIALS}"]`,
    familyFlag: "dataPlatformRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/data-platforms.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/data-platforms.safe.env",
      language: "dotenv",
    },
  },
  {
    id: PAYMENT_GATEWAY_RULE_IDS.PAYPAL_SECRET,
    name: "PayPal Client Secret",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python", "Shell"],
    description:
      "Detects PayPal live client secrets and `access_token$production$` tokens (CRITICAL) and sandbox secrets (LOW) while ignoring public client IDs.",
    disableKey: `disabledRules: ["${PAYMENT_GATEWAY_RULE_IDS.PAYPAL_SECRET}"]`,
    familyFlag: "paymentGatewayRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/payment-gateways.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/payment-gateways.safe.env",
      language: "dotenv",
    },
  },
  {
    id: DATA_PLATFORM_RULE_IDS.ELASTICSEARCH_KEY,
    name: "Elasticsearch API Key",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python", "Shell"],
    description:
      "Flags Elasticsearch `Authorization: ApiKey` headers, Base64 API keys, and Elastic cluster credential assignments.",
    disableKey: `disabledRules: ["${DATA_PLATFORM_RULE_IDS.ELASTICSEARCH_KEY}"]`,
    familyFlag: "dataPlatformRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/data-platforms.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/data-platforms.safe.env",
      language: "dotenv",
    },
  },
  {
    id: PAYMENT_GATEWAY_RULE_IDS.PLAID_SECRET,
    name: "Plaid API Secret or Access Token",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python"],
    description:
      "Detects Plaid production secrets/tokens (CRITICAL) and sandbox secrets/tokens (LOW) while ignoring `PLAID_CLIENT_ID` and public `link-*` tokens.",
    disableKey: `disabledRules: ["${PAYMENT_GATEWAY_RULE_IDS.PLAID_SECRET}"]`,
    familyFlag: "paymentGatewayRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/payment-gateways.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/payment-gateways.safe.env",
      language: "dotenv",
    },
  },
  {
    id: DATA_PLATFORM_RULE_IDS.KAFKA_SASL_CREDENTIALS,
    name: "Kafka SASL Username/Password Pair",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: [
      "Java Properties",
      "Environment Config",
      "YAML",
      "JavaScript",
      "TypeScript",
      "Python",
    ],
    description:
      "Flags hardcoded Kafka `sasl.jaas.config` credentials and paired SASL username/password configurations.",
    disableKey: `disabledRules: ["${DATA_PLATFORM_RULE_IDS.KAFKA_SASL_CREDENTIALS}"]`,
    familyFlag: "dataPlatformRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/data-platforms.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/data-platforms.safe.env",
      language: "dotenv",
    },
  },
  {
    id: PAYMENT_GATEWAY_RULE_IDS.SQUARE_SECRET,
    name: "Square Access Token or OAuth Secret",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python"],
    description:
      "Detects Square production credentials (`sq0csp-`, `EAAA...`, `CRITICAL`) and sandbox credentials (`sandbox-sq0csb-`, `LOW`) while ignoring public Application IDs.",
    disableKey: `disabledRules: ["${PAYMENT_GATEWAY_RULE_IDS.SQUARE_SECRET}"]`,
    familyFlag: "paymentGatewayRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/payment-gateways.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/payment-gateways.safe.env",
      language: "dotenv",
    },
  },
  {
    id: DATA_PLATFORM_RULE_IDS.MONGODB_ATLAS_KEY,
    name: "MongoDB Atlas Programmatic API Key",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "Shell", "Terraform", "JavaScript", "TypeScript", "Python"],
    description:
      "Detects MongoDB Atlas private programmatic API keys while ignoring public keys alone.",
    disableKey: `disabledRules: ["${DATA_PLATFORM_RULE_IDS.MONGODB_ATLAS_KEY}"]`,
    familyFlag: "dataPlatformRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/data-platforms.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/data-platforms.safe.env",
      language: "dotenv",
    },
  },
  {
    id: PAYMENT_GATEWAY_RULE_IDS.ADYEN_SECRET,
    name: "Adyen API or HMAC Key",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python"],
    description:
      "Detects Adyen live API/HMAC keys (`AQE...`, `CRITICAL`) and test/sandbox keys (`LOW`) while ignoring public browser `ADYEN_CLIENT_KEY` values.",
    disableKey: `disabledRules: ["${PAYMENT_GATEWAY_RULE_IDS.ADYEN_SECRET}"]`,
    familyFlag: "paymentGatewayRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/payment-gateways.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/payment-gateways.safe.env",
      language: "dotenv",
    },
  },
  {
    id: DATA_PLATFORM_RULE_IDS.PLANETSCALE_TOKEN,
    name: "PlanetScale Token or Branch Password",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python", "YAML"],
    description:
      "Detects PlanetScale service tokens (`pscale_tkn_`), branch passwords (`pscale_pw_`), OAuth tokens, and `.psdb.cloud` connection strings with passwords.",
    disableKey: `disabledRules: ["${DATA_PLATFORM_RULE_IDS.PLANETSCALE_TOKEN}"]`,
    familyFlag: "dataPlatformRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/data-platforms.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/data-platforms.safe.env",
      language: "dotenv",
    },
  },
  {
    id: PAYMENT_GATEWAY_RULE_IDS.CASHFREE_SECRET,
    name: "Cashfree Client Secret Key",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python"],
    description:
      "Detects Cashfree production client secrets (`cfsk_ma_prod_...`, `CRITICAL`) and test/sandbox secrets (`cfsk_ma_test_...`, `LOW`) while ignoring `CASHFREE_APP_ID`.",
    disableKey: `disabledRules: ["${PAYMENT_GATEWAY_RULE_IDS.CASHFREE_SECRET}"]`,
    familyFlag: "paymentGatewayRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/payment-gateways.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/payment-gateways.safe.env",
      language: "dotenv",
    },
  },
  {
    id: DATA_PLATFORM_RULE_IDS.SUPABASE_SERVICE_ROLE_JWT,
    name: "Supabase Service Role JWT",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python", "YAML"],
    description:
      "Flags Supabase `service_role` JWTs and `sb_secret_` keys that bypass Row Level Security while ignoring public `anon` keys.",
    disableKey: `disabledRules: ["${DATA_PLATFORM_RULE_IDS.SUPABASE_SERVICE_ROLE_JWT}"]`,
    familyFlag: "dataPlatformRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/data-platforms.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/data-platforms.safe.env",
      language: "dotenv",
    },
  },
  {
    id: CLOUD_PROVIDER_RULE_IDS.ALIBABA_ACCESS_KEY,
    name: "Alibaba Cloud AccessKey Pair",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python", "Terraform"],
    description:
      "Detects Alibaba Cloud AccessKey IDs (`LTAI...`) and contextual AccessKey secrets.",
    disableKey: `disabledRules: ["${CLOUD_PROVIDER_RULE_IDS.ALIBABA_ACCESS_KEY}"]`,
    familyFlag: "cloudProviderRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/cloud-providers.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/cloud-providers.safe.env",
      language: "dotenv",
    },
  },
  {
    id: CLOUD_PROVIDER_RULE_IDS.TENCENT_SECRET,
    name: "Tencent Cloud SecretId / SecretKey",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python", "Terraform"],
    description: "Detects Tencent Cloud SecretId (`AKID...`) and contextual SecretKey credentials.",
    disableKey: `disabledRules: ["${CLOUD_PROVIDER_RULE_IDS.TENCENT_SECRET}"]`,
    familyFlag: "cloudProviderRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/cloud-providers.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/cloud-providers.safe.env",
      language: "dotenv",
    },
  },
  {
    id: CLOUD_PROVIDER_RULE_IDS.HUAWEI_SECRET,
    name: "Huawei Cloud AK/SK",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "Python", "JavaScript", "TypeScript", "Terraform"],
    description:
      "Detects Huawei Cloud AK/SK credentials using Huawei / OBS SDK and key-name context.",
    disableKey: `disabledRules: ["${CLOUD_PROVIDER_RULE_IDS.HUAWEI_SECRET}"]`,
    familyFlag: "cloudProviderRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/cloud-providers.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/cloud-providers.safe.env",
      language: "dotenv",
    },
  },
  {
    id: CLOUD_PROVIDER_RULE_IDS.ORACLE_SIGNING_KEY,
    name: "Oracle Cloud (OCI) API Signing Key",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "OCI Config", "Python", "Terraform"],
    description:
      "Detects Oracle Cloud inline API signing private keys and passphrases while ignoring public OCIDs.",
    disableKey: `disabledRules: ["${CLOUD_PROVIDER_RULE_IDS.ORACLE_SIGNING_KEY}"]`,
    familyFlag: "cloudProviderRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/cloud-providers.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/cloud-providers.safe.env",
      language: "dotenv",
    },
  },
  {
    id: CLOUD_PROVIDER_RULE_IDS.IBM_CLOUD_KEY,
    name: "IBM Cloud API Key",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python", "Terraform"],
    description: "Detects IBM Cloud IAM API keys via explicit key names and IBM Cloud SDK context.",
    disableKey: `disabledRules: ["${CLOUD_PROVIDER_RULE_IDS.IBM_CLOUD_KEY}"]`,
    familyFlag: "cloudProviderRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/cloud-providers.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/cloud-providers.safe.env",
      language: "dotenv",
    },
  },
  {
    id: CLOUD_PROVIDER_RULE_IDS.LINODE_TOKEN,
    name: "Linode Personal Access Token",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "Shell", "JavaScript", "TypeScript", "Python"],
    description:
      "Detects Linode APIv4 personal access tokens with Linode key-name or endpoint context.",
    disableKey: `disabledRules: ["${CLOUD_PROVIDER_RULE_IDS.LINODE_TOKEN}"]`,
    familyFlag: "cloudProviderRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/cloud-providers.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/cloud-providers.safe.env",
      language: "dotenv",
    },
  },
  {
    id: CLOUD_PROVIDER_RULE_IDS.VULTR_TOKEN,
    name: "Vultr API Token",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "Shell", "JavaScript", "TypeScript", "Python"],
    description: "Detects Vultr API keys with Vultr key-name or API endpoint context.",
    disableKey: `disabledRules: ["${CLOUD_PROVIDER_RULE_IDS.VULTR_TOKEN}"]`,
    familyFlag: "cloudProviderRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/cloud-providers.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/cloud-providers.safe.env",
      language: "dotenv",
    },
  },
  {
    id: CLOUD_PROVIDER_RULE_IDS.SCALEWAY_TOKEN,
    name: "Scaleway Secret Key",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Environment Config", "JavaScript", "TypeScript", "Python", "Terraform"],
    description:
      "Detects Scaleway secret keys (`SCW_SECRET_KEY`, `X-Auth-Token`) while ignoring non-secret UUIDs.",
    disableKey: `disabledRules: ["${CLOUD_PROVIDER_RULE_IDS.SCALEWAY_TOKEN}"]`,
    familyFlag: "cloudProviderRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/cloud-providers.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/cloud-providers.safe.env",
      language: "dotenv",
    },
  },
  {
    id: SENSITIVE_FILE_RULE_IDS.SENSITIVE_FILE_NAME,
    name: "Committed Sensitive File Name or Key Material",
    category: "Cryptography & Secrets",
    cwe: "CWE-200",
    severity: "HIGH",
    languages: ["All Repositories"],
    description:
      "Flags newly added private key files (.pem, .key, id_rsa), .env files, keystores, and database dumps committed outside example variants.",
    disableKey: `disabledRules: ["${SENSITIVE_FILE_RULE_IDS.SENSITIVE_FILE_NAME}"]`,
    vulnerableExample: {
      fixturePath: "src/lib/rules/sensitive-file-rules.test.ts",
      language: "text",
      inlineCode: `+++ b/.env.production`,
    },
    safeExample: {
      fixturePath: "src/lib/rules/sensitive-file-rules.test.ts",
      language: "text",
      inlineCode: `+++ b/.env.example`,
    },
  },

  // ── Error Handling & Debug Exposure ─────────────────────────────────────────
  {
    id: ERROR_STACK_DEBUG_RULE_IDS.STACK_TRACE_EXPOSURE,
    name: "Stack Trace Exposure in HTTP Response",
    category: "Error Handling & Debug Exposure",
    cwe: "CWE-209",
    severity: "HIGH",
    languages: ["JavaScript", "TypeScript (Express)", "Python (Flask, FastAPI)"],
    description:
      "Flags HTTP responses returning err.stack or traceback.format_exc() directly to API callers.",
    disableKey: `disabledRules: ["${ERROR_STACK_DEBUG_RULE_IDS.STACK_TRACE_EXPOSURE}"]`,
    familyFlag: "errorStackDebugRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/error-exposure-express.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/error-exposure-express.safe.ts",
      language: "ts",
    },
  },
  {
    id: ERROR_STACK_DEBUG_RULE_IDS.EXCEPTION_OBJECT_EXPOSURE,
    name: "Raw Exception Details Returned to Client",
    category: "Error Handling & Debug Exposure",
    cwe: "CWE-209",
    severity: "MEDIUM",
    languages: ["JavaScript", "TypeScript (Express)", "Python (Flask, FastAPI)"],
    description:
      "Flags HTTP responses serializing raw exception objects or str(exc) / err.message payloads directly to clients.",
    disableKey: `disabledRules: ["${ERROR_STACK_DEBUG_RULE_IDS.EXCEPTION_OBJECT_EXPOSURE}"]`,
    familyFlag: "errorStackDebugRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/error-exposure-fastapi.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/error-exposure-fastapi.safe.py",
      language: "python",
    },
  },
  {
    id: ERROR_STACK_DEBUG_RULE_IDS.DATABASE_ERROR_EXPOSURE,
    name: "Database / SQL Error Detail Exposure",
    category: "Error Handling & Debug Exposure",
    cwe: "CWE-209",
    severity: "HIGH",
    languages: ["JavaScript", "TypeScript (Express)", "Python (Flask, FastAPI)"],
    description: "Detects raw SQL / ORM / database error messages returned in HTTP responses.",
    disableKey: `disabledRules: ["${ERROR_STACK_DEBUG_RULE_IDS.DATABASE_ERROR_EXPOSURE}"]`,
    familyFlag: "errorStackDebugRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/error-exposure-flask.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/error-exposure-flask.safe.py",
      language: "python",
    },
  },
  {
    id: ERROR_STACK_DEBUG_RULE_IDS.PRODUCTION_DEBUG_MODE,
    name: "Production Debug Mode Enabled",
    category: "Error Handling & Debug Exposure",
    cwe: "CWE-489",
    severity: "HIGH",
    languages: ["Python (Flask, Django, FastAPI)", "JavaScript", "TypeScript"],
    description:
      "Detects debug=True or DEBUG=True enabled in non-test application code or server entrypoints.",
    disableKey: `disabledRules: ["${ERROR_STACK_DEBUG_RULE_IDS.PRODUCTION_DEBUG_MODE}"]`,
    familyFlag: "errorStackDebugRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/error-exposure-flask.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/error-exposure-flask.safe.py",
      language: "python",
    },
  },

  // ── Dangerous Language Patterns ─────────────────────────────────────────────
  {
    id: PATTERN_RULE_IDS.PYTHON_TLS_VERIFY_DISABLED,
    name: PATTERN_RULES[PATTERN_RULE_IDS.PYTHON_TLS_VERIFY_DISABLED].name,
    category: "Dangerous Language Patterns",
    cwe: "CWE-295",
    severity: PATTERN_RULES[PATTERN_RULE_IDS.PYTHON_TLS_VERIFY_DISABLED].severity,
    languages: ["Python"],
    description: PATTERN_RULES[PATTERN_RULE_IDS.PYTHON_TLS_VERIFY_DISABLED].description,
    disableKey: `disabledRules: ["${PATTERN_RULE_IDS.PYTHON_TLS_VERIFY_DISABLED}"]`,
    familyFlag: "patternRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/pattern-tls-verify.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/pattern-tls-verify.safe.py",
      language: "python",
    },
  },
  {
    id: PATTERN_RULE_IDS.PYTHON_UNSAFE_YAML_LOAD,
    name: PATTERN_RULES[PATTERN_RULE_IDS.PYTHON_UNSAFE_YAML_LOAD].name,
    category: "Dangerous Language Patterns",
    cwe: "CWE-502",
    severity: PATTERN_RULES[PATTERN_RULE_IDS.PYTHON_UNSAFE_YAML_LOAD].severity,
    languages: ["Python"],
    description: PATTERN_RULES[PATTERN_RULE_IDS.PYTHON_UNSAFE_YAML_LOAD].description,
    disableKey: `disabledRules: ["${PATTERN_RULE_IDS.PYTHON_UNSAFE_YAML_LOAD}"]`,
    familyFlag: "patternRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/pattern-yaml-load.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/pattern-yaml-load.safe.py",
      language: "python",
    },
  },
  {
    id: PATTERN_RULE_IDS.PYTHON_UNSAFE_PICKLE,
    name: PATTERN_RULES[PATTERN_RULE_IDS.PYTHON_UNSAFE_PICKLE].name,
    category: "Dangerous Language Patterns",
    cwe: "CWE-502",
    severity: PATTERN_RULES[PATTERN_RULE_IDS.PYTHON_UNSAFE_PICKLE].severity,
    languages: ["Python"],
    description: PATTERN_RULES[PATTERN_RULE_IDS.PYTHON_UNSAFE_PICKLE].description,
    disableKey: `disabledRules: ["${PATTERN_RULE_IDS.PYTHON_UNSAFE_PICKLE}"]`,
    familyFlag: "patternRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/pattern-pickle.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/pattern-pickle.safe.py",
      language: "python",
    },
  },
  {
    id: PATTERN_RULE_IDS.PYTHON_DEBUG_ENABLED,
    name: PATTERN_RULES[PATTERN_RULE_IDS.PYTHON_DEBUG_ENABLED].name,
    category: "Dangerous Language Patterns",
    cwe: "CWE-489",
    severity: PATTERN_RULES[PATTERN_RULE_IDS.PYTHON_DEBUG_ENABLED].severity,
    languages: ["Python"],
    description: PATTERN_RULES[PATTERN_RULE_IDS.PYTHON_DEBUG_ENABLED].description,
    disableKey: `disabledRules: ["${PATTERN_RULE_IDS.PYTHON_DEBUG_ENABLED}"]`,
    familyFlag: "patternRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/pattern-debug.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/pattern-debug.safe.py",
      language: "python",
    },
  },
  {
    id: PATTERN_RULE_IDS.JS_TLS_REJECT_UNAUTHORIZED,
    name: PATTERN_RULES[PATTERN_RULE_IDS.JS_TLS_REJECT_UNAUTHORIZED].name,
    category: "Dangerous Language Patterns",
    cwe: "CWE-295",
    severity: PATTERN_RULES[PATTERN_RULE_IDS.JS_TLS_REJECT_UNAUTHORIZED].severity,
    languages: ["JavaScript", "TypeScript"],
    description: PATTERN_RULES[PATTERN_RULE_IDS.JS_TLS_REJECT_UNAUTHORIZED].description,
    disableKey: `disabledRules: ["${PATTERN_RULE_IDS.JS_TLS_REJECT_UNAUTHORIZED}"]`,
    familyFlag: "patternRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/pattern-node-tls.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/pattern-node-tls.safe.ts",
      language: "ts",
    },
  },
  {
    id: PATTERN_RULE_IDS.JS_EVAL_USAGE,
    name: PATTERN_RULES[PATTERN_RULE_IDS.JS_EVAL_USAGE].name,
    category: "Dangerous Language Patterns",
    cwe: "CWE-95",
    severity: PATTERN_RULES[PATTERN_RULE_IDS.JS_EVAL_USAGE].severity,
    languages: ["JavaScript", "TypeScript"],
    description: PATTERN_RULES[PATTERN_RULE_IDS.JS_EVAL_USAGE].description,
    disableKey: `disabledRules: ["${PATTERN_RULE_IDS.JS_EVAL_USAGE}"]`,
    familyFlag: "patternRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/pattern-eval.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/pattern-eval.safe.ts",
      language: "ts",
    },
  },
  {
    id: PATTERN_RULE_IDS.JS_DANGEROUS_INNER_HTML,
    name: PATTERN_RULES[PATTERN_RULE_IDS.JS_DANGEROUS_INNER_HTML].name,
    category: "Dangerous Language Patterns",
    cwe: "CWE-79",
    severity: PATTERN_RULES[PATTERN_RULE_IDS.JS_DANGEROUS_INNER_HTML].severity,
    languages: ["JavaScript", "TypeScript"],
    description: PATTERN_RULES[PATTERN_RULE_IDS.JS_DANGEROUS_INNER_HTML].description,
    disableKey: `disabledRules: ["${PATTERN_RULE_IDS.JS_DANGEROUS_INNER_HTML}"]`,
    familyFlag: "patternRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/pattern-innerhtml.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/pattern-innerhtml.safe.ts",
      language: "ts",
    },
  },
  {
    id: PATTERN_RULE_IDS.SHELL_CHMOD_777,
    name: PATTERN_RULES[PATTERN_RULE_IDS.SHELL_CHMOD_777].name,
    category: "Dangerous Language Patterns",
    cwe: "CWE-732",
    severity: PATTERN_RULES[PATTERN_RULE_IDS.SHELL_CHMOD_777].severity,
    languages: ["Shell", "Bash"],
    description: PATTERN_RULES[PATTERN_RULE_IDS.SHELL_CHMOD_777].description,
    disableKey: `disabledRules: ["${PATTERN_RULE_IDS.SHELL_CHMOD_777}"]`,
    familyFlag: "patternRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/pattern-chmod.vulnerable.sh",
      language: "bash",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/pattern-chmod.safe.sh",
      language: "bash",
    },
  },
  {
    id: PATTERN_RULE_IDS.SHELL_CURL_PIPE_SH,
    name: PATTERN_RULES[PATTERN_RULE_IDS.SHELL_CURL_PIPE_SH].name,
    category: "Dangerous Language Patterns",
    cwe: "CWE-494",
    severity: PATTERN_RULES[PATTERN_RULE_IDS.SHELL_CURL_PIPE_SH].severity,
    languages: ["Shell", "Bash"],
    description: PATTERN_RULES[PATTERN_RULE_IDS.SHELL_CURL_PIPE_SH].description,
    disableKey: `disabledRules: ["${PATTERN_RULE_IDS.SHELL_CURL_PIPE_SH}"]`,
    familyFlag: "patternRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/pattern-curl-pipe-sh.vulnerable.sh",
      language: "bash",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/pattern-curl-pipe-sh.safe.sh",
      language: "bash",
    },
  },

  // ── Supply Chain & Dependencies ─────────────────────────────────────────────
  {
    id: DEPENDENCY_RULE_IDS.TYPOSQUAT,
    name: DEPENDENCY_RULES[DEPENDENCY_RULE_IDS.TYPOSQUAT].name,
    category: "Supply Chain & Dependencies",
    cwe: "CWE-1104",
    severity: DEPENDENCY_RULES[DEPENDENCY_RULE_IDS.TYPOSQUAT].severity,
    languages: ["npm (package.json, lockfiles)", "Python (requirements.txt)"],
    description: DEPENDENCY_RULES[DEPENDENCY_RULE_IDS.TYPOSQUAT].description,
    disableKey: `disabledRules: ["${DEPENDENCY_RULE_IDS.TYPOSQUAT}"]`,
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/package-typosquat.vulnerable.json",
      language: "json",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/package-legitimate.safe.json",
      language: "json",
    },
  },
  {
    id: DEPENDENCY_RULE_IDS.GIT_OR_TARBALL,
    name: DEPENDENCY_RULES[DEPENDENCY_RULE_IDS.GIT_OR_TARBALL].name,
    category: "Supply Chain & Dependencies",
    cwe: "CWE-829",
    severity: DEPENDENCY_RULES[DEPENDENCY_RULE_IDS.GIT_OR_TARBALL].severity,
    languages: ["npm (package.json, lockfiles)", "Python (requirements.txt)"],
    description: DEPENDENCY_RULES[DEPENDENCY_RULE_IDS.GIT_OR_TARBALL].description,
    disableKey: `disabledRules: ["${DEPENDENCY_RULE_IDS.GIT_OR_TARBALL}"]`,
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/requirements-git-tarball.vulnerable.txt",
      language: "text",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/requirements-legitimate.safe.txt",
      language: "text",
    },
  },
  {
    id: DEPENDENCY_RULE_IDS.LIFECYCLE_SCRIPT,
    name: DEPENDENCY_RULES[DEPENDENCY_RULE_IDS.LIFECYCLE_SCRIPT].name,
    category: "Supply Chain & Dependencies",
    cwe: "CWE-506",
    severity: DEPENDENCY_RULES[DEPENDENCY_RULE_IDS.LIFECYCLE_SCRIPT].severity,
    languages: ["npm (package.json)"],
    description: DEPENDENCY_RULES[DEPENDENCY_RULE_IDS.LIFECYCLE_SCRIPT].description,
    disableKey: `disabledRules: ["${DEPENDENCY_RULE_IDS.LIFECYCLE_SCRIPT}"]`,
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/package-scripts.vulnerable.json",
      language: "json",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/package-scripts.safe.json",
      language: "json",
    },
  },
  {
    id: LICENSE_RULE_IDS.DENIED_LICENSE,
    name: "Denied Dependency SPDX License",
    category: "Supply Chain & Dependencies",
    cwe: "CWE-1104",
    severity: "HIGH",
    languages: [
      "npm (package.json, lockfiles)",
      "Python (requirements.txt, Pipfile.lock, poetry.lock)",
    ],
    description:
      "Flags newly added dependencies whose resolved SPDX license matches the repository denyList or falls outside allowList.",
    disableKey: `disabledRules: ["${LICENSE_RULE_IDS.DENIED_LICENSE}"]`,
    familyFlag: "licenses.enabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/license-rules.test.ts",
      language: "json",
      inlineCode: `{\n  "dependencies": {\n    "readline-sync": "^1.4.10"\n  }\n}`,
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/package-legitimate.safe.json",
      language: "json",
    },
  },
  {
    id: LICENSE_RULE_IDS.UNKNOWN_LICENSE,
    name: "Unrecognized Dependency SPDX License",
    category: "Supply Chain & Dependencies",
    cwe: "CWE-1104",
    severity: "LOW",
    languages: [
      "npm (package.json, lockfiles)",
      "Python (requirements.txt, Pipfile.lock, poetry.lock)",
    ],
    description:
      "Reports newly added dependencies whose SPDX license could not be resolved offline (configurable via licenses.reportUnknown).",
    disableKey: `disabledRules: ["${LICENSE_RULE_IDS.UNKNOWN_LICENSE}"]`,
    familyFlag: "licenses.reportUnknown: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/license-rules.test.ts",
      language: "json",
      inlineCode: `{\n  "dependencies": {\n    "obscure-internal-pkg": "^0.1.0"\n  }\n}`,
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/package-legitimate.safe.json",
      language: "json",
    },
  },

  // ── Obfuscation, Outbound & Unicode ─────────────────────────────────────────
  {
    id: OBFUSCATION_RULE_IDS.DECODE_AND_EXECUTE,
    name: "Obfuscated Decode-and-Execute Call",
    category: "Obfuscation, Outbound & Unicode",
    cwe: "CWE-506",
    severity: "HIGH",
    languages: ["JavaScript", "TypeScript", "Python"],
    description:
      "Detects eval(atob(...)), Function(...), exec(base64.b64decode(...)), and similar decode-and-execute chains.",
    disableKey: `disabledRules: ["${OBFUSCATION_RULE_IDS.DECODE_AND_EXECUTE}"]`,
    vulnerableExample: {
      fixturePath: "src/lib/rules/obfuscation-rules.test.ts",
      language: "ts",
      inlineCode: `const payload = eval(atob("Y29uc29sZS5sb2coMSk="));`,
    },
    safeExample: {
      fixturePath: "src/lib/rules/obfuscation-rules.test.ts",
      language: "ts",
      inlineCode: `const decoded = Buffer.from(encodedJson, "base64").toString("utf8");\nconst payload = JSON.parse(decoded);`,
    },
  },
  {
    id: OBFUSCATION_RULE_IDS.LONG_BASE64_BLOB,
    name: "Long Contiguous Base64 Payload Blob",
    category: "Obfuscation, Outbound & Unicode",
    cwe: "CWE-506",
    severity: "MEDIUM",
    languages: ["All Source Files (excluding lockfiles & small data URIs)"],
    description:
      "Flags long contiguous Base64 blobs (>= 200 chars) embedded directly in added source lines.",
    disableKey: `disabledRules: ["${OBFUSCATION_RULE_IDS.LONG_BASE64_BLOB}"]`,
    vulnerableExample: {
      fixturePath: "src/lib/rules/obfuscation-rules.test.ts",
      language: "ts",
      inlineCode: `const blob = "${"A".repeat(48)}..."; // >= 200 contiguous base64 chars`,
    },
    safeExample: {
      fixturePath: "src/lib/rules/obfuscation-rules.test.ts",
      language: "ts",
      inlineCode: `const iconUri = "data:image/png;base64,iVBORw0KGgo=";`,
    },
  },
  {
    id: OBFUSCATION_RULE_IDS.LONG_HEX_BLOB,
    name: "Long Contiguous Hexadecimal Payload Blob",
    category: "Obfuscation, Outbound & Unicode",
    cwe: "CWE-506",
    severity: "MEDIUM",
    languages: ["All Source Files (excluding lockfiles)"],
    description:
      "Flags long contiguous hexadecimal blobs (>= 200 chars) embedded in added code outside SHA digests and lockfiles.",
    disableKey: `disabledRules: ["${OBFUSCATION_RULE_IDS.LONG_HEX_BLOB}"]`,
    vulnerableExample: {
      fixturePath: "src/lib/rules/obfuscation-rules.test.ts",
      language: "ts",
      inlineCode: `const shellcode = "${"4a".repeat(32)}..."; // >= 200 contiguous hex chars`,
    },
    safeExample: {
      fixturePath: "src/lib/rules/obfuscation-rules.test.ts",
      language: "ts",
      inlineCode: `const sha256Digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";`,
    },
  },
  {
    id: OUTBOUND_RULE_IDS.RAW_IP_ADDRESS,
    name: "Hardcoded Public Raw IPv4 / IPv6 Destination",
    category: "Obfuscation, Outbound & Unicode",
    cwe: "CWE-200",
    severity: "MEDIUM",
    languages: ["All Source Files"],
    description:
      "Detects hardcoded non-RFC-1918 public IP addresses in added source lines outside allowlisted hosts.",
    disableKey: `disabledRules: ["${OUTBOUND_RULE_IDS.RAW_IP_ADDRESS}"]`,
    vulnerableExample: {
      fixturePath: "src/lib/rules/outbound-rules.test.ts",
      language: "ts",
      inlineCode: `const endpoint = "http://198.51.100.1/beacon";`,
    },
    safeExample: {
      fixturePath: "src/lib/rules/outbound-rules.test.ts",
      language: "ts",
      inlineCode: `const localRedis = "127.0.0.1";\nconst apiUrl = "https://api.example.com/health";`,
    },
  },
  {
    id: OUTBOUND_RULE_IDS.URL_SHORTENER,
    name: "URL Shortener Domain Reference",
    category: "Obfuscation, Outbound & Unicode",
    cwe: "CWE-829",
    severity: "MEDIUM",
    languages: ["All Source Files"],
    description:
      "Flags newly added links to URL shortener services (bit.ly, tinyurl.com, t.co, etc.) that obscure destination hosts.",
    disableKey: `disabledRules: ["${OUTBOUND_RULE_IDS.URL_SHORTENER}"]`,
    vulnerableExample: {
      fixturePath: "src/lib/rules/outbound-rules.test.ts",
      language: "ts",
      inlineCode: `const scriptUrl = "https://bit.ly/3example";`,
    },
    safeExample: {
      fixturePath: "src/lib/rules/outbound-rules.test.ts",
      language: "ts",
      inlineCode: `const docsUrl = "https://docs.example.com/security";`,
    },
  },
  {
    id: OUTBOUND_RULE_IDS.PASTE_SITE,
    name: "Paste / Ephemeral File-Sharing Host Reference",
    category: "Obfuscation, Outbound & Unicode",
    cwe: "CWE-829",
    severity: "MEDIUM",
    languages: ["All Source Files"],
    description:
      "Flags newly added references to paste and ephemeral file-sharing domains (pastebin.com, hastebin.com, file.io, transfer.sh).",
    disableKey: `disabledRules: ["${OUTBOUND_RULE_IDS.PASTE_SITE}"]`,
    vulnerableExample: {
      fixturePath: "src/lib/rules/outbound-rules.test.ts",
      language: "ts",
      inlineCode: `await fetch("https://pastebin.com/raw/abc123");`,
    },
    safeExample: {
      fixturePath: "src/lib/rules/outbound-rules.test.ts",
      language: "ts",
      inlineCode: `await fetch("https://api.github.com/zen");`,
    },
  },
  {
    id: UNICODE_RULE_IDS.BIDI_CONTROL,
    name: "Bidirectional Unicode Override (Trojan Source)",
    category: "Obfuscation, Outbound & Unicode",
    cwe: "CWE-1007",
    severity: "HIGH",
    languages: ["All Source Files"],
    description:
      "Detects Unicode Bidi override and isolate characters (CVE-2021-42574) capable of reordering displayed source logic.",
    disableKey: `disabledRules: ["${UNICODE_RULE_IDS.BIDI_CONTROL}"]`,
    familyFlag: "unicodeRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/unicode-rules.test.ts",
      language: "ts",
      inlineCode: `const isAdmin = false; // \\u202E reversed comment`,
    },
    safeExample: {
      fixturePath: "src/lib/rules/unicode-rules.test.ts",
      language: "ts",
      inlineCode: `const isAdmin = false; // plain ASCII comment`,
    },
  },
  {
    id: UNICODE_RULE_IDS.ZERO_WIDTH,
    name: "Zero-Width / Invisible Unicode Characters",
    category: "Obfuscation, Outbound & Unicode",
    cwe: "CWE-1007",
    severity: "HIGH",
    languages: ["All Source Files"],
    description:
      "Detects zero-width spaces, joiners, and hidden formatting codepoints inside source code outside localization files.",
    disableKey: `disabledRules: ["${UNICODE_RULE_IDS.ZERO_WIDTH}"]`,
    familyFlag: "unicodeRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/unicode-rules.test.ts",
      language: "ts",
      inlineCode: `const user\\u200BRole = "guest";`,
    },
    safeExample: {
      fixturePath: "src/lib/rules/unicode-rules.test.ts",
      language: "ts",
      inlineCode: `const userRole = "guest";`,
    },
  },
  {
    id: UNICODE_RULE_IDS.HOMOGLYPH_IDENTIFIER,
    name: "Mixed-Script Homoglyph Identifier",
    category: "Obfuscation, Outbound & Unicode",
    cwe: "CWE-1007",
    severity: "HIGH",
    languages: ["All Source Files (excluding i18n/docs)"],
    description:
      "Flags Cyrillic or Greek lookalike characters embedded inside ASCII identifiers (CVE-2021-42694).",
    disableKey: `disabledRules: ["${UNICODE_RULE_IDS.HOMOGLYPH_IDENTIFIER}"]`,
    familyFlag: "unicodeRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/unicode-rules.test.ts",
      language: "ts",
      inlineCode: `const p\\u0430sswordValid = true; // Cyrillic 'а'`,
    },
    safeExample: {
      fixturePath: "src/lib/rules/unicode-rules.test.ts",
      language: "ts",
      inlineCode: `const passwordValid = true;`,
    },
  },

  // ── Infrastructure-as-Code (IaC) ────────────────────────────────────────────
  {
    id: IAC_RULE_IDS.DOCKERFILE_USER_ROOT,
    name: IAC_RULES[IAC_RULE_IDS.DOCKERFILE_USER_ROOT].name,
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-250",
    severity: IAC_RULES[IAC_RULE_IDS.DOCKERFILE_USER_ROOT].severity,
    languages: ["Dockerfile"],
    description: IAC_RULES[IAC_RULE_IDS.DOCKERFILE_USER_ROOT].description,
    disableKey: `disabledRules: ["${IAC_RULE_IDS.DOCKERFILE_USER_ROOT}"]`,
    familyFlag: "iacRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/dockerfile-root.vulnerable.Dockerfile",
      language: "dockerfile",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/dockerfile-root.safe.Dockerfile",
      language: "dockerfile",
    },
  },
  {
    id: IAC_RULE_IDS.K8S_PRIVILEGED_CONTAINER,
    name: IAC_RULES[IAC_RULE_IDS.K8S_PRIVILEGED_CONTAINER].name,
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-250",
    severity: IAC_RULES[IAC_RULE_IDS.K8S_PRIVILEGED_CONTAINER].severity,
    languages: ["Kubernetes YAML"],
    description: IAC_RULES[IAC_RULE_IDS.K8S_PRIVILEGED_CONTAINER].description,
    disableKey: `disabledRules: ["${IAC_RULE_IDS.K8S_PRIVILEGED_CONTAINER}"]`,
    familyFlag: "iacRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/k8s-privileged.vulnerable.yaml",
      language: "yaml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/k8s-privileged.safe.yaml",
      language: "yaml",
    },
  },
  {
    id: IAC_RULE_IDS.K8S_HOSTPATH_VOLUME,
    name: IAC_RULES[IAC_RULE_IDS.K8S_HOSTPATH_VOLUME].name,
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-732",
    severity: IAC_RULES[IAC_RULE_IDS.K8S_HOSTPATH_VOLUME].severity,
    languages: ["Kubernetes YAML"],
    description: IAC_RULES[IAC_RULE_IDS.K8S_HOSTPATH_VOLUME].description,
    disableKey: `disabledRules: ["${IAC_RULE_IDS.K8S_HOSTPATH_VOLUME}"]`,
    familyFlag: "iacRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/k8s-hostpath.vulnerable.yaml",
      language: "yaml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/k8s-hostpath.safe.yaml",
      language: "yaml",
    },
  },
  {
    id: IAC_RULE_IDS.LATEST_IMAGE_TAG,
    name: IAC_RULES[IAC_RULE_IDS.LATEST_IMAGE_TAG].name,
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-829",
    severity: IAC_RULES[IAC_RULE_IDS.LATEST_IMAGE_TAG].severity,
    languages: ["Dockerfile", "Kubernetes YAML"],
    description: IAC_RULES[IAC_RULE_IDS.LATEST_IMAGE_TAG].description,
    disableKey: `disabledRules: ["${IAC_RULE_IDS.LATEST_IMAGE_TAG}"]`,
    familyFlag: "iacRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/k8s-latest-tag.vulnerable.yaml",
      language: "yaml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/k8s-latest-tag.safe.yaml",
      language: "yaml",
    },
  },
  {
    id: IAC_RULE_IDS.TF_OPEN_INGRESS,
    name: IAC_RULES[IAC_RULE_IDS.TF_OPEN_INGRESS].name,
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-284",
    severity: IAC_RULES[IAC_RULE_IDS.TF_OPEN_INGRESS].severity,
    languages: ["Terraform (.tf)"],
    description: IAC_RULES[IAC_RULE_IDS.TF_OPEN_INGRESS].description,
    disableKey: `disabledRules: ["${IAC_RULE_IDS.TF_OPEN_INGRESS}"]`,
    familyFlag: "iacRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/tf-open-ingress.vulnerable.tf",
      language: "hcl",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/tf-open-ingress.safe.tf",
      language: "hcl",
    },
  },
  {
    id: IAC_RULE_IDS.TF_PUBLIC_S3_ACL,
    name: IAC_RULES[IAC_RULE_IDS.TF_PUBLIC_S3_ACL].name,
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-732",
    severity: IAC_RULES[IAC_RULE_IDS.TF_PUBLIC_S3_ACL].severity,
    languages: ["Terraform (.tf)"],
    description: IAC_RULES[IAC_RULE_IDS.TF_PUBLIC_S3_ACL].description,
    disableKey: `disabledRules: ["${IAC_RULE_IDS.TF_PUBLIC_S3_ACL}"]`,
    familyFlag: "iacRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/tf-public-s3.vulnerable.tf",
      language: "hcl",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/tf-public-s3.safe.tf",
      language: "hcl",
    },
  },
  {
    id: IAC_RULE_IDS.TF_UNENCRYPTED_STORAGE,
    name: IAC_RULES[IAC_RULE_IDS.TF_UNENCRYPTED_STORAGE].name,
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-311",
    severity: IAC_RULES[IAC_RULE_IDS.TF_UNENCRYPTED_STORAGE].severity,
    languages: ["Terraform (.tf)"],
    description: IAC_RULES[IAC_RULE_IDS.TF_UNENCRYPTED_STORAGE].description,
    disableKey: `disabledRules: ["${IAC_RULE_IDS.TF_UNENCRYPTED_STORAGE}"]`,
    familyFlag: "iacRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/tf-unencrypted-storage.vulnerable.tf",
      language: "hcl",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/tf-unencrypted-storage.safe.tf",
      language: "hcl",
    },
  },
  {
    id: IAC_RULE_IDS.DOCKER_SOCKET_MOUNT,
    name: IAC_RULES[IAC_RULE_IDS.DOCKER_SOCKET_MOUNT].name,
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-250",
    severity: IAC_RULES[IAC_RULE_IDS.DOCKER_SOCKET_MOUNT].severity,
    languages: ["Docker Compose", "Kubernetes YAML"],
    description: IAC_RULES[IAC_RULE_IDS.DOCKER_SOCKET_MOUNT].description,
    disableKey: `disabledRules: ["${IAC_RULE_IDS.DOCKER_SOCKET_MOUNT}"]`,
    familyFlag: "iacRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/compose-docker-socket.vulnerable.yaml",
      language: "yaml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/compose-docker-socket.safe.yaml",
      language: "yaml",
    },
  },
  {
    id: IAC_RULE_IDS.CONTAINER_HOST_NAMESPACE,
    name: IAC_RULES[IAC_RULE_IDS.CONTAINER_HOST_NAMESPACE].name,
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-250",
    severity: IAC_RULES[IAC_RULE_IDS.CONTAINER_HOST_NAMESPACE].severity,
    languages: ["Docker Compose", "Kubernetes YAML"],
    description: IAC_RULES[IAC_RULE_IDS.CONTAINER_HOST_NAMESPACE].description,
    disableKey: `disabledRules: ["${IAC_RULE_IDS.CONTAINER_HOST_NAMESPACE}"]`,
    familyFlag: "iacRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/iac-k8s-cluster-admin.vulnerable.yaml",
      language: "yaml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/iac-k8s-cluster-admin.safe.yaml",
      language: "yaml",
    },
  },
  {
    id: IAC_RULE_IDS.K8S_PRIVILEGE_ESCALATION_OR_CAP,
    name: IAC_RULES[IAC_RULE_IDS.K8S_PRIVILEGE_ESCALATION_OR_CAP].name,
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-250",
    severity: IAC_RULES[IAC_RULE_IDS.K8S_PRIVILEGE_ESCALATION_OR_CAP].severity,
    languages: ["Kubernetes YAML"],
    description: IAC_RULES[IAC_RULE_IDS.K8S_PRIVILEGE_ESCALATION_OR_CAP].description,
    disableKey: `disabledRules: ["${IAC_RULE_IDS.K8S_PRIVILEGE_ESCALATION_OR_CAP}"]`,
    familyFlag: "iacRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/k8s-privileged.vulnerable.yaml",
      language: "yaml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/k8s-privileged.safe.yaml",
      language: "yaml",
    },
  },
  {
    id: IAC_RULE_IDS.TF_IAM_WILDCARD_POLICY,
    name: IAC_RULES[IAC_RULE_IDS.TF_IAM_WILDCARD_POLICY].name,
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-732",
    severity: IAC_RULES[IAC_RULE_IDS.TF_IAM_WILDCARD_POLICY].severity,
    languages: ["Terraform (.tf)"],
    description: IAC_RULES[IAC_RULE_IDS.TF_IAM_WILDCARD_POLICY].description,
    disableKey: `disabledRules: ["${IAC_RULE_IDS.TF_IAM_WILDCARD_POLICY}"]`,
    familyFlag: "iacRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/iac-iam-admin.vulnerable.tf",
      language: "hcl",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/iac-iam-admin.safe.tf",
      language: "hcl",
    },
  },
  {
    id: IAC_RULE_IDS.IAM_WILDCARD_FULL_ADMIN,
    name: IAC_RULES[IAC_RULE_IDS.IAM_WILDCARD_FULL_ADMIN].name,
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-269",
    severity: IAC_RULES[IAC_RULE_IDS.IAM_WILDCARD_FULL_ADMIN].severity,
    languages: ["IAM JSON", "YAML", "Terraform (.tf)"],
    description: IAC_RULES[IAC_RULE_IDS.IAM_WILDCARD_FULL_ADMIN].description,
    disableKey: `disabledRules: ["${IAC_RULE_IDS.IAM_WILDCARD_FULL_ADMIN}"]`,
    familyFlag: "iacRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/iac-iam-full-admin.vulnerable.json",
      language: "json",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/iac-iam-full-admin.safe.json",
      language: "json",
    },
  },
  {
    id: IAC_RULE_IDS.IAM_WILDCARD_PRINCIPAL_NO_CONDITIONS,
    name: IAC_RULES[IAC_RULE_IDS.IAM_WILDCARD_PRINCIPAL_NO_CONDITIONS].name,
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-284",
    severity: IAC_RULES[IAC_RULE_IDS.IAM_WILDCARD_PRINCIPAL_NO_CONDITIONS].severity,
    languages: ["IAM JSON", "YAML"],
    description: IAC_RULES[IAC_RULE_IDS.IAM_WILDCARD_PRINCIPAL_NO_CONDITIONS].description,
    disableKey: `disabledRules: ["${IAC_RULE_IDS.IAM_WILDCARD_PRINCIPAL_NO_CONDITIONS}"]`,
    familyFlag: "iacRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/iac-iam-principal.vulnerable.json",
      language: "json",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/iac-iam-principal.safe.json",
      language: "json",
    },
  },
  {
    id: IAC_RULE_IDS.IAM_PASSROLE_WILDCARD,
    name: IAC_RULES[IAC_RULE_IDS.IAM_PASSROLE_WILDCARD].name,
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-269",
    severity: IAC_RULES[IAC_RULE_IDS.IAM_PASSROLE_WILDCARD].severity,
    languages: ["IAM JSON", "Terraform (.tf)"],
    description: IAC_RULES[IAC_RULE_IDS.IAM_PASSROLE_WILDCARD].description,
    disableKey: `disabledRules: ["${IAC_RULE_IDS.IAM_PASSROLE_WILDCARD}"]`,
    familyFlag: "iacRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/iac-iam-passrole.vulnerable.json",
      language: "json",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/iac-iam-passrole.safe.json",
      language: "json",
    },
  },
  {
    id: IAC_RULE_IDS.K8S_CLUSTER_ADMIN_OR_WILDCARD_RBAC,
    name: IAC_RULES[IAC_RULE_IDS.K8S_CLUSTER_ADMIN_OR_WILDCARD_RBAC].name,
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-269",
    severity: IAC_RULES[IAC_RULE_IDS.K8S_CLUSTER_ADMIN_OR_WILDCARD_RBAC].severity,
    languages: ["Kubernetes RBAC YAML"],
    description: IAC_RULES[IAC_RULE_IDS.K8S_CLUSTER_ADMIN_OR_WILDCARD_RBAC].description,
    disableKey: `disabledRules: ["${IAC_RULE_IDS.K8S_CLUSTER_ADMIN_OR_WILDCARD_RBAC}"]`,
    familyFlag: "iacRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/iac-k8s-wildcard-rbac.vulnerable.yaml",
      language: "yaml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/iac-k8s-wildcard-rbac.safe.yaml",
      language: "yaml",
    },
  },
  {
    id: IAC_RULE_IDS.DOCKERFILE_SECRET_ENV_ARG,
    name: IAC_RULES[IAC_RULE_IDS.DOCKERFILE_SECRET_ENV_ARG].name,
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-798",
    severity: IAC_RULES[IAC_RULE_IDS.DOCKERFILE_SECRET_ENV_ARG].severity,
    languages: ["Dockerfile"],
    description: IAC_RULES[IAC_RULE_IDS.DOCKERFILE_SECRET_ENV_ARG].description,
    disableKey: `disabledRules: ["${IAC_RULE_IDS.DOCKERFILE_SECRET_ENV_ARG}"]`,
    familyFlag: "iacRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/dockerfile-secret-env-arg.vulnerable.Dockerfile",
      language: "dockerfile",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/dockerfile-secret-env-arg.safe.Dockerfile",
      language: "dockerfile",
    },
  },
  {
    id: IAC_RULE_IDS.DOCKERFILE_CURL_PIPE_SHELL,
    name: IAC_RULES[IAC_RULE_IDS.DOCKERFILE_CURL_PIPE_SHELL].name,
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-494",
    severity: IAC_RULES[IAC_RULE_IDS.DOCKERFILE_CURL_PIPE_SHELL].severity,
    languages: ["Dockerfile"],
    description: IAC_RULES[IAC_RULE_IDS.DOCKERFILE_CURL_PIPE_SHELL].description,
    disableKey: `disabledRules: ["${IAC_RULE_IDS.DOCKERFILE_CURL_PIPE_SHELL}"]`,
    familyFlag: "iacRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/dockerfile-curl-pipe-sh.vulnerable.Dockerfile",
      language: "dockerfile",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/dockerfile-curl-pipe-sh.safe.Dockerfile",
      language: "dockerfile",
    },
  },
  {
    id: IAC_RULE_IDS.COMPOSE_PRIVILEGED_CONTAINER,
    name: IAC_RULES[IAC_RULE_IDS.COMPOSE_PRIVILEGED_CONTAINER].name,
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-250",
    severity: IAC_RULES[IAC_RULE_IDS.COMPOSE_PRIVILEGED_CONTAINER].severity,
    languages: ["Docker Compose"],
    description: IAC_RULES[IAC_RULE_IDS.COMPOSE_PRIVILEGED_CONTAINER].description,
    disableKey: `disabledRules: ["${IAC_RULE_IDS.COMPOSE_PRIVILEGED_CONTAINER}"]`,
    familyFlag: "iacRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/compose-privileged.vulnerable.yaml",
      language: "yaml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/compose-privileged.safe.yaml",
      language: "yaml",
    },
  },

  // ── GitHub Actions Workflows ────────────────────────────────────────────────
  {
    id: WORKFLOW_RULE_IDS.PULL_REQUEST_TARGET_CHECKOUT,
    name: WORKFLOW_RULES[WORKFLOW_RULE_IDS.PULL_REQUEST_TARGET_CHECKOUT].name,
    category: "GitHub Actions Workflows",
    cwe: "CWE-94",
    severity: WORKFLOW_RULES[WORKFLOW_RULE_IDS.PULL_REQUEST_TARGET_CHECKOUT].severity,
    languages: ["GitHub Actions YAML"],
    description: WORKFLOW_RULES[WORKFLOW_RULE_IDS.PULL_REQUEST_TARGET_CHECKOUT].description,
    disableKey: `disabledRules: ["${WORKFLOW_RULE_IDS.PULL_REQUEST_TARGET_CHECKOUT}"]`,
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/rule1-pr-target-checkout.vulnerable.yml",
      language: "yaml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/rule1-pr-target-checkout.safe.yml",
      language: "yaml",
    },
  },
  {
    id: WORKFLOW_RULE_IDS.SCRIPT_INJECTION,
    name: WORKFLOW_RULES[WORKFLOW_RULE_IDS.SCRIPT_INJECTION].name,
    category: "GitHub Actions Workflows",
    cwe: "CWE-94",
    severity: WORKFLOW_RULES[WORKFLOW_RULE_IDS.SCRIPT_INJECTION].severity,
    languages: ["GitHub Actions YAML"],
    description: WORKFLOW_RULES[WORKFLOW_RULE_IDS.SCRIPT_INJECTION].description,
    disableKey: `disabledRules: ["${WORKFLOW_RULE_IDS.SCRIPT_INJECTION}"]`,
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/rule2-script-injection.vulnerable.yml",
      language: "yaml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/rule2-script-injection.safe.yml",
      language: "yaml",
    },
  },
  {
    id: WORKFLOW_RULE_IDS.UNPINNED_ACTION,
    name: WORKFLOW_RULES[WORKFLOW_RULE_IDS.UNPINNED_ACTION].name,
    category: "GitHub Actions Workflows",
    cwe: "CWE-829",
    severity: WORKFLOW_RULES[WORKFLOW_RULE_IDS.UNPINNED_ACTION].severity,
    languages: ["GitHub Actions YAML"],
    description: WORKFLOW_RULES[WORKFLOW_RULE_IDS.UNPINNED_ACTION].description,
    disableKey: `disabledRules: ["${WORKFLOW_RULE_IDS.UNPINNED_ACTION}"]`,
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/rule3-unpinned-action.vulnerable.yml",
      language: "yaml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/rule3-unpinned-action.safe.yml",
      language: "yaml",
    },
  },
  {
    id: WORKFLOW_RULE_IDS.PERMISSIONS_BROAD_OR_MISSING,
    name: WORKFLOW_RULES[WORKFLOW_RULE_IDS.PERMISSIONS_BROAD_OR_MISSING].name,
    category: "GitHub Actions Workflows",
    cwe: "CWE-250",
    severity: WORKFLOW_RULES[WORKFLOW_RULE_IDS.PERMISSIONS_BROAD_OR_MISSING].severity,
    languages: ["GitHub Actions YAML"],
    description: WORKFLOW_RULES[WORKFLOW_RULE_IDS.PERMISSIONS_BROAD_OR_MISSING].description,
    disableKey: `disabledRules: ["${WORKFLOW_RULE_IDS.PERMISSIONS_BROAD_OR_MISSING}"]`,
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/rule4-permissions-write-all.vulnerable.yml",
      language: "yaml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/rule4-permissions.safe.yml",
      language: "yaml",
    },
  },
  {
    id: WORKFLOW_RULE_IDS.SECRETS_INHERIT_THIRD_PARTY,
    name: WORKFLOW_RULES[WORKFLOW_RULE_IDS.SECRETS_INHERIT_THIRD_PARTY].name,
    category: "GitHub Actions Workflows",
    cwe: "CWE-200",
    severity: WORKFLOW_RULES[WORKFLOW_RULE_IDS.SECRETS_INHERIT_THIRD_PARTY].severity,
    languages: ["GitHub Actions YAML"],
    description: WORKFLOW_RULES[WORKFLOW_RULE_IDS.SECRETS_INHERIT_THIRD_PARTY].description,
    disableKey: `disabledRules: ["${WORKFLOW_RULE_IDS.SECRETS_INHERIT_THIRD_PARTY}"]`,
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/rule5-secrets-inherit.vulnerable.yml",
      language: "yaml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/rule5-secrets-inherit.safe.yml",
      language: "yaml",
    },
  },
  // ── Package & Container Registry Publish Tokens (#2992) ─────────────────────
  ...[
    {
      id: REGISTRY_TOKEN_RULE_IDS.PYPI_TOKEN,
      name: "PyPI Upload Token Exposed",
      desc: "Detects PyPI upload tokens (`pypi-*`, `.pypirc` passwords) tagged as supply-chain risk.",
      langs: ["All Source Files", ".pypirc"],
    },
    {
      id: REGISTRY_TOKEN_RULE_IDS.RUBYGEMS_KEY,
      name: "RubyGems API Key Exposed",
      desc: "Detects RubyGems API keys (`rubygems_*`, `.gem/credentials`) tagged as supply-chain risk.",
      langs: ["All Source Files", ".gem/credentials"],
    },
    {
      id: REGISTRY_TOKEN_RULE_IDS.NUGET_KEY,
      name: "NuGet Publish API Key Exposed",
      desc: "Detects NuGet API keys (`oy2*`, `NuGet.config` `ClearTextPassword`, `NUGET_API_KEY`) tagged as supply-chain risk.",
      langs: ["All Source Files", "NuGet.config"],
    },
    {
      id: REGISTRY_TOKEN_RULE_IDS.CRATES_IO_TOKEN,
      name: "crates.io Publish Token Exposed",
      desc: "Detects crates.io tokens (`cio*`, `CARGO_REGISTRY_TOKEN`, `.cargo/credentials`) tagged as supply-chain risk.",
      langs: ["All Source Files", ".cargo/credentials.toml"],
    },
    {
      id: REGISTRY_TOKEN_RULE_IDS.DOCKER_HUB_TOKEN,
      name: "Docker Hub Personal Access Token Exposed",
      desc: "Detects Docker Hub PATs (`dckr_pat_*`, `DOCKER_HUB_TOKEN`, `.docker/config.json`) tagged as supply-chain risk.",
      langs: ["All Source Files", ".docker/config.json"],
    },
    {
      id: REGISTRY_TOKEN_RULE_IDS.PACKAGIST_TOKEN,
      name: "Packagist Publish Token Exposed",
      desc: "Detects Packagist tokens (`PACKAGIST_TOKEN`, `PACKAGIST_API_TOKEN`, `composer` / `packagist.org`) tagged as supply-chain risk.",
      langs: ["All Source Files", "Composer Configs"],
    },
  ].map((item) => ({
    id: item.id,
    name: item.name,
    category: "Supply Chain & Dependencies" as const,
    cwe: "CWE-798",
    severity: "CRITICAL" as const,
    languages: item.langs,
    description: item.desc,
    disableKey: `disabledRules: ["${item.id}"]`,
    familyFlag: "registryTokenRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/registry-tokens.vulnerable.env",
      language: "bash",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/registry-tokens.safe.env",
      language: "bash",
    },
  })),
  // ── AI Platform API Key & Token Rules (#2993) ───────────────────────────────
  ...[
    {
      id: AI_PLATFORM_KEY_RULE_IDS.HUGGINGFACE_TOKEN,
      name: "Hugging Face User Access Token Exposed",
      desc: "Detects hardcoded Hugging Face tokens (`hf_*`, `HF_TOKEN`, `HUGGINGFACEHUB_API_TOKEN`) with spend risk remediation.",
    },
    {
      id: AI_PLATFORM_KEY_RULE_IDS.COHERE_KEY,
      name: "Cohere API Key Exposed",
      desc: "Detects hardcoded Cohere API keys (`COHERE_API_KEY`, `CO_API_KEY`, `cohere.Client`) with spend risk remediation.",
    },
    {
      id: AI_PLATFORM_KEY_RULE_IDS.REPLICATE_TOKEN,
      name: "Replicate API Token Exposed",
      desc: "Detects hardcoded Replicate API tokens (`r8_*`, `REPLICATE_API_TOKEN`) with GPU spend risk remediation.",
    },
    {
      id: AI_PLATFORM_KEY_RULE_IDS.MISTRAL_KEY,
      name: "Mistral API Key Exposed",
      desc: "Detects hardcoded Mistral AI API keys (`MISTRAL_API_KEY`, `Mistral(api_key=...)`) with spend risk remediation.",
    },
    {
      id: AI_PLATFORM_KEY_RULE_IDS.PERPLEXITY_KEY,
      name: "Perplexity API Key Exposed",
      desc: "Detects hardcoded Perplexity API keys (`pplx-*`, `PERPLEXITY_API_KEY`) with spend risk remediation.",
    },
    {
      id: AI_PLATFORM_KEY_RULE_IDS.ELEVENLABS_KEY,
      name: "ElevenLabs API Key Exposed",
      desc: "Detects hardcoded ElevenLabs API keys (`ELEVENLABS_API_KEY`, `xi-api-key`, `ElevenLabs`, contextual `sk_*`) with spend risk remediation.",
    },
  ].map((item) => ({
    id: item.id,
    name: item.name,
    category: "Cryptography & Secrets" as const,
    cwe: "CWE-798",
    severity: "CRITICAL" as const,
    languages: ["Python", "Jupyter Notebooks (.ipynb)", "TypeScript", "JavaScript", "Configs"],
    description: item.desc,
    disableKey: `disabledRules: ["${item.id}"]`,
    familyFlag: "aiPlatformKeyRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/ai-platform-keys.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/ai-platform-keys.safe.py",
      language: "python",
    },
  })),
  // ── Monitoring, Search & Analytics Admin Keys (#2994) ───────────────────────
  ...[
    {
      id: MONITORING_KEY_RULE_IDS.NEW_RELIC_USER_KEY,
      name: "New Relic User API Key Exposed",
      desc: "Detects privileged New Relic user keys (`NRAK-*`) while ignoring public `NRJS-*` browser license keys.",
    },
    {
      id: MONITORING_KEY_RULE_IDS.SENTRY_AUTH_TOKEN,
      name: "Sentry Auth Token Exposed",
      desc: "Detects Sentry org/user auth tokens (`sntrys_`, `sntryu_`, `SENTRY_AUTH_TOKEN`) while ignoring public Sentry DSNs.",
    },
    {
      id: MONITORING_KEY_RULE_IDS.HONEYCOMB_API_KEY,
      name: "Honeycomb API Key Exposed",
      desc: "Detects Honeycomb API/admin keys (`hcaik_`, `hcmik_`, `HONEYCOMB_API_KEY`, `x-honeycomb-team`).",
    },
    {
      id: MONITORING_KEY_RULE_IDS.MAPBOX_SECRET_TOKEN,
      name: "Mapbox Secret Access Token Exposed",
      desc: "Detects privileged Mapbox `sk.*` tokens while ignoring public browser `pk.*` tokens.",
    },
    {
      id: MONITORING_KEY_RULE_IDS.ALGOLIA_ADMIN_KEY,
      name: "Algolia Admin API Key Exposed",
      desc: "Detects Algolia admin API keys while ignoring public search-only keys.",
    },
    {
      id: MONITORING_KEY_RULE_IDS.MIXPANEL_SERVICE_SECRET,
      name: "Mixpanel Service Account Secret Exposed",
      desc: "Detects Mixpanel service account and API secrets while ignoring public project tokens.",
    },
    {
      id: MONITORING_KEY_RULE_IDS.LAUNCHDARKLY_SDK_KEY,
      name: "LaunchDarkly Server SDK Key Exposed",
      desc: "Detects LaunchDarkly `sdk-*` server SDK keys while ignoring `mob-*` mobile/client IDs.",
    },
    {
      id: MONITORING_KEY_RULE_IDS.POSTHOG_PERSONAL_KEY,
      name: "PostHog Personal API Key Exposed",
      desc: "Detects PostHog `phx_*` personal API keys while ignoring public `phc_*` project ingestion keys.",
    },
  ].map((item) => ({
    id: item.id,
    name: item.name,
    category: "Cryptography & Secrets" as const,
    cwe: "CWE-798",
    severity: "CRITICAL" as const,
    languages: ["All Source & Config Files"],
    description: item.desc,
    disableKey: `disabledRules: ["${item.id}"]`,
    familyFlag: "monitoringKeyRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/monitoring-keys.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/monitoring-keys.safe.ts",
      language: "ts",
    },
  })),
  // ── Pre-Signed Cloud Storage URLs & SAS Tokens (#2995) ──────────────────────
  {
    id: PRESIGNED_URL_RULE_IDS.AWS_PRESIGNED_URL,
    name: "Committed AWS Pre-Signed Storage URL",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["All Source & Config Files"],
    description:
      "Detects committed AWS S3 pre-signed URLs (`X-Amz-Signature` / `AWSAccessKeyId`), adjusting severity based on `X-Amz-Date` + `X-Amz-Expires` and masking signatures.",
    disableKey: `disabledRules: ["${PRESIGNED_URL_RULE_IDS.AWS_PRESIGNED_URL}"]`,
    familyFlag: "presignedUrlRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/presigned-url-cloud.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/presigned-url-cloud.safe.ts",
      language: "ts",
    },
  },
  {
    id: PRESIGNED_URL_RULE_IDS.GCP_SIGNED_URL,
    name: "Committed Google Cloud Signed URL",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["All Source & Config Files"],
    description:
      "Detects committed Google Cloud Storage signed URLs (`X-Goog-Signature` or `GoogleAccessId`), parsing expiry and masking cryptographic signatures.",
    disableKey: `disabledRules: ["${PRESIGNED_URL_RULE_IDS.GCP_SIGNED_URL}"]`,
    familyFlag: "presignedUrlRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/presigned-url-cloud.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/presigned-url-cloud.safe.ts",
      language: "ts",
    },
  },
  {
    id: PRESIGNED_URL_RULE_IDS.AZURE_SAS_TOKEN,
    name: "Committed Azure Shared Access Signature (SAS)",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["All Source & Config Files"],
    description:
      "Detects Azure SAS tokens (`sig=`, `sv=`, `se=`), avoiding false positives on unrelated `?sig=` query params and calibrating severity by `se=` expiration.",
    disableKey: `disabledRules: ["${PRESIGNED_URL_RULE_IDS.AZURE_SAS_TOKEN}"]`,
    familyFlag: "presignedUrlRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/presigned-url-cloud.vulnerable.ts",
      language: "ts",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/presigned-url-cloud.safe.ts",
      language: "ts",
    },
  },
  // ── Source Map Inspection Rules (#2996) ─────────────────────────────────────
  {
    id: SOURCEMAP_RULE_IDS.SOURCES_CONTENT_SECRET,
    name: "Secret Embedded in Source Map sourcesContent",
    category: "Cryptography & Secrets",
    cwe: "CWE-312",
    severity: "HIGH",
    languages: ["Source Maps (*.map)"],
    description:
      "Detects secrets embedded inside `sourcesContent` of committed `.map` files in build output and reports the original source file path.",
    disableKey: `disabledRules: ["${SOURCEMAP_RULE_IDS.SOURCES_CONTENT_SECRET}"]`,
    familyFlag: "sourceMapRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/sourcemap-rules.test.ts",
      language: "json",
      inlineCode:
        '{\n  "version": 3,\n  "sources": ["src/config/payments.ts"],\n  "sourcesContent": ["export const SECRET = \'Bearer prod-token-abc1234567890\';"]\n}',
    },
    safeExample: {
      fixturePath: "src/lib/rules/sourcemap-rules.test.ts",
      language: "json",
      inlineCode: '{\n  "version": 3,\n  "sources": ["src/index.ts"],\n  "mappings": "AAAA"\n}',
    },
  },
  {
    id: SOURCEMAP_RULE_IDS.SOURCES_CONTENT_DISCLOSURE,
    name: "Source Code Embedded in Committed Source Map",
    category: "Cryptography & Secrets",
    cwe: "CWE-540",
    severity: "LOW",
    languages: ["Source Maps (*.map)"],
    description:
      "Low-severity notice when committed `.map` build files embed `sourcesContent` containing original source code and comments.",
    disableKey: `disabledRules: ["${SOURCEMAP_RULE_IDS.SOURCES_CONTENT_DISCLOSURE}"]`,
    familyFlag: "sourceMapRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/sourcemap-rules.test.ts",
      language: "json",
      inlineCode:
        '{\n  "version": 3,\n  "sources": ["src/index.ts"],\n  "sourcesContent": ["export const ok = true;"]\n}',
    },
    safeExample: {
      fixturePath: "src/lib/rules/sourcemap-rules.test.ts",
      language: "json",
      inlineCode: '{\n  "version": 3,\n  "sources": ["src/index.ts"],\n  "mappings": "AAAA"\n}',
    },
  },
  {
    id: SOURCEMAP_RULE_IDS.NO_SOURCES_CONTENT,
    name: "Committed Source Map Without sourcesContent",
    category: "Cryptography & Secrets",
    cwe: "CWE-540",
    severity: "LOW",
    languages: ["Source Maps (*.map)"],
    description: "Low-severity notice when committed `.map` files exist without `sourcesContent`.",
    disableKey: `disabledRules: ["${SOURCEMAP_RULE_IDS.NO_SOURCES_CONTENT}"]`,
    familyFlag: "sourceMapRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/sourcemap-rules.test.ts",
      language: "json",
      inlineCode: '{\n  "version": 3,\n  "sources": ["src/index.ts"],\n  "mappings": "AAAA"\n}',
    },
    safeExample: {
      fixturePath: "src/lib/rules/sourcemap-rules.test.ts",
      language: "text",
      inlineCode: "# Exclude build source maps from Git\n*.map\ndist/\n",
    },
  },
  // ── IDE Launch & Run Configurations (#2997) ─────────────────────────────────
  {
    id: IDE_CONFIG_RULE_IDS.IDE_CONFIG_SECRET,
    name: "Hardcoded Credential in IDE Launch or Run Configuration",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["VS Code (.vscode/launch.json, .vscode/settings.json)", "JetBrains (.idea XML)"],
    description:
      "Detects hardcoded secrets inside `env`, `envFile`, and argument values of `.vscode/launch.json` (with JSONC comment support), `.vscode/settings.json`, and `.idea` run configuration XML files, reporting the configuration name.",
    disableKey: `disabledRules: ["${IDE_CONFIG_RULE_IDS.IDE_CONFIG_SECRET}"]`,
    familyFlag: "ideConfigRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/ide-config-rules.test.ts",
      language: "json",
      inlineCode:
        '{\n  "configurations": [{\n    "name": "Launch API",\n    "env": { "API_SIGNING_SECRET": "Bearer prod-session-secret-token-9f8e7d6c" }\n  }]\n}',
    },
    safeExample: {
      fixturePath: "src/lib/rules/ide-config-rules.test.ts",
      language: "json",
      inlineCode:
        '{\n  "configurations": [{\n    "name": "Launch API",\n    "envFile": "${workspaceFolder}/.env.local"\n  }]\n}',
    },
  },
  // ── Committed Log & Debug Output Files (#2998) ──────────────────────────────
  {
    id: LOG_FILE_RULE_IDS.LOG_SECRET_EXPOSURE,
    name: "Secret, Header, Cookie, or Connection String Exposed in Committed Log",
    category: "Cryptography & Secrets",
    cwe: "CWE-532",
    severity: "HIGH",
    languages: ["Log & Debug Output (*.log, npm-debug.log, yarn-error.log)"],
    description:
      "Scans committed `*.log`, `npm-debug.log`, and `yarn-error.log` files (sampling oversized logs with a skipped notice) for tokens, Authorization headers, cookies, and database connection strings, recommending `.gitignore` exclusions.",
    disableKey: `disabledRules: ["${LOG_FILE_RULE_IDS.LOG_SECRET_EXPOSURE}"]`,
    familyFlag: "logFileRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/log-file-rules.test.ts",
      language: "text",
      inlineCode: "Authorization: Bearer super_secret_prod_bearer_token_987654321",
    },
    safeExample: {
      fixturePath: "src/lib/rules/log-file-rules.test.ts",
      language: "text",
      inlineCode:
        "[2026-12-20T10:00:00Z] INFO Healthcheck passed\nAuthorization: Bearer [REDACTED]",
    },
  },
  // ── Embedded, Arduino/ESP32, MQTT & Home Assistant Credentials (#3073) ─────
  {
    id: IOT_EMBEDDED_RULE_IDS.WIFI_CREDENTIALS,
    name: "Hardcoded WiFi SSID or Password in Embedded Sketch / Config",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Arduino (.ino)", "C/C++ (ESP32)", "YAML (ESPHome)", "Python (MicroPython)"],
    description:
      "Detects hardcoded WiFi SSID and password literals in Arduino/ESP32 constants, `#define` macros, `WiFi.begin(...)` calls, and ESPHome configs while ignoring placeholders and `!secret` tags.",
    disableKey: `disabledRules: ["${IOT_EMBEDDED_RULE_IDS.WIFI_CREDENTIALS}"]`,
    familyFlag: "iotEmbeddedRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/iot-embedded-rules.test.ts",
      language: "cpp",
      inlineCode: 'const char* WIFI_PASS = "FactoryWifiSecret2026!";',
    },
    safeExample: {
      fixturePath: "src/lib/rules/iot-embedded-rules.test.ts",
      language: "cpp",
      inlineCode: '#include "arduino_secrets.h"\nWiFi.begin(SECRET_SSID, SECRET_PASS);',
    },
  },
  {
    id: IOT_EMBEDDED_RULE_IDS.MQTT_CREDENTIALS,
    name: "Hardcoded MQTT Broker Password, URL Credentials, or Device Token",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Arduino (.ino)", "C/C++ (ESP32)", "Python", "YAML"],
    description:
      "Detects `mqtt://`/`mqtts://` URLs with embedded passwords, MQTT password constants/calls, and hardcoded IoT device tokens (Blynk, Adafruit AIO, ThingsBoard).",
    disableKey: `disabledRules: ["${IOT_EMBEDDED_RULE_IDS.MQTT_CREDENTIALS}"]`,
    familyFlag: "iotEmbeddedRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/iot-embedded-rules.test.ts",
      language: "cpp",
      inlineCode:
        'const char* MQTT_URL = "mqtts://telemetry:BrokerPass99!@broker.example.com:8883";',
    },
    safeExample: {
      fixturePath: "src/lib/rules/iot-embedded-rules.test.ts",
      language: "cpp",
      inlineCode: "#define MQTT_PASSWORD SECRET_MQTT_PASS",
    },
  },
  {
    id: IOT_EMBEDDED_RULE_IDS.HASS_SECRETS_YAML,
    name: "Committed Home Assistant / ESPHome secrets.yaml Credentials",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["YAML (secrets.yaml / secrets.yml)"],
    description:
      "Flags populated credential entries in committed `secrets.yaml` files while ignoring empty strings and placeholders, recommending `!secret` references and `.gitignore` exclusions.",
    disableKey: `disabledRules: ["${IOT_EMBEDDED_RULE_IDS.HASS_SECRETS_YAML}"]`,
    familyFlag: "iotEmbeddedRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/iot-embedded-rules.test.ts",
      language: "yaml",
      inlineCode: 'wifi_password: "HomeNetworkSecret99!"',
    },
    safeExample: {
      fixturePath: "src/lib/rules/iot-embedded-rules.test.ts",
      language: "yaml",
      inlineCode: "wifi:\n  password: !secret wifi_password",
    },
  },
  // ── Embedded, Arduino/ESP32, MQTT & Home Assistant Credentials (#3073) ─────
  {
    id: IOT_EMBEDDED_RULE_IDS.WIFI_CREDENTIALS,
    name: "Hardcoded WiFi SSID or Password in Embedded Sketch / Config",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Arduino (.ino)", "C/C++ (ESP32)", "YAML (ESPHome)", "Python (MicroPython)"],
    description:
      "Detects hardcoded WiFi SSID and password literals in Arduino/ESP32 constants, `#define` macros, `WiFi.begin(...)` calls, and ESPHome configs while ignoring placeholders and `!secret` tags.",
    disableKey: `disabledRules: ["${IOT_EMBEDDED_RULE_IDS.WIFI_CREDENTIALS}"]`,
    familyFlag: "iotEmbeddedRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/iot-embedded-rules.test.ts",
      language: "cpp",
      inlineCode: 'const char* WIFI_PASS = "FactoryWifiSecret2026!";',
    },
    safeExample: {
      fixturePath: "src/lib/rules/iot-embedded-rules.test.ts",
      language: "cpp",
      inlineCode: '#include "arduino_secrets.h"\nWiFi.begin(SECRET_SSID, SECRET_PASS);',
    },
  },
  {
    id: IOT_EMBEDDED_RULE_IDS.MQTT_CREDENTIALS,
    name: "Hardcoded MQTT Broker Password, URL Credentials, or Device Token",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Arduino (.ino)", "C/C++ (ESP32)", "Python", "YAML"],
    description:
      "Detects `mqtt://`/`mqtts://` URLs with embedded passwords, MQTT password constants/calls, and hardcoded IoT device tokens (Blynk, Adafruit AIO, ThingsBoard).",
    disableKey: `disabledRules: ["${IOT_EMBEDDED_RULE_IDS.MQTT_CREDENTIALS}"]`,
    familyFlag: "iotEmbeddedRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/iot-embedded-rules.test.ts",
      language: "cpp",
      inlineCode:
        'const char* MQTT_URL = "mqtts://telemetry:BrokerPass99!@broker.example.com:8883";',
    },
    safeExample: {
      fixturePath: "src/lib/rules/iot-embedded-rules.test.ts",
      language: "cpp",
      inlineCode: "#define MQTT_PASSWORD SECRET_MQTT_PASS",
    },
  },
  {
    id: IOT_EMBEDDED_RULE_IDS.HASS_SECRETS_YAML,
    name: "Committed Home Assistant / ESPHome secrets.yaml Credentials",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["YAML (secrets.yaml / secrets.yml)"],
    description:
      "Flags populated credential entries in committed `secrets.yaml` files while ignoring empty strings and placeholders, recommending `!secret` references and `.gitignore` exclusions.",
    disableKey: `disabledRules: ["${IOT_EMBEDDED_RULE_IDS.HASS_SECRETS_YAML}"]`,
    familyFlag: "iotEmbeddedRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/iot-embedded-rules.test.ts",
      language: "yaml",
      inlineCode: 'wifi_password: "HomeNetworkSecret99!"',
    },
    safeExample: {
      fixturePath: "src/lib/rules/iot-embedded-rules.test.ts",
      language: "yaml",
      inlineCode: "wifi:\n  password: !secret wifi_password",
    },
  },
  // ── Data Science, Experiment Tracking & .Renviron Credentials (#3074) ──────
  {
    id: DATA_SCIENCE_RULE_IDS.KAGGLE_CREDENTIALS,
    name: "Kaggle API Token or kaggle.json Credentials Exposed",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["JSON (kaggle.json)", "Python", "Shell", "Dotenv"],
    description:
      "Detects committed `kaggle.json` API keys and `KAGGLE_KEY` literals, masking the secret value and providing a Kaggle account rotation link.",
    disableKey: `disabledRules: ["${DATA_SCIENCE_RULE_IDS.KAGGLE_CREDENTIALS}"]`,
    familyFlag: "dataScienceRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/data-science-credential-rules.test.ts",
      language: "json",
      inlineCode: '{"username": "ds_researcher", "key": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"}',
    },
    safeExample: {
      fixturePath: "src/lib/rules/data-science-credential-rules.test.ts",
      language: "python",
      inlineCode: 'kaggle_key = os.environ["KAGGLE_KEY"]',
    },
  },
  {
    id: DATA_SCIENCE_RULE_IDS.WANDB_KEY,
    name: "Weights & Biases (W&B) API Key Exposed",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["Python", "Shell", "Dotenv", "Config"],
    description:
      "Detects `wandb_v1_` keys, `WANDB_API_KEY` assignments, and `wandb.login(key=...)` literals using key-name context for ambiguous hex tokens.",
    disableKey: `disabledRules: ["${DATA_SCIENCE_RULE_IDS.WANDB_KEY}"]`,
    familyFlag: "dataScienceRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/data-science-credential-rules.test.ts",
      language: "python",
      inlineCode: 'wandb.login(key="wandb_v1_XyZ1234567890AbCdEfGhIjKlMnOpQrSt")',
    },
    safeExample: {
      fixturePath: "src/lib/rules/data-science-credential-rules.test.ts",
      language: "python",
      inlineCode: 'WANDB_API_KEY = os.environ["WANDB_API_KEY"]',
    },
  },
  {
    id: DATA_SCIENCE_RULE_IDS.COMET_KEY,
    name: "Comet ML API Key Exposed",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Python", "INI (.comet.config)", "Shell"],
    description:
      "Detects hardcoded `COMET_API_KEY`, `.comet.config` `api_key`, and `comet_ml.Experiment(api_key=...)` literals with rotation instructions.",
    disableKey: `disabledRules: ["${DATA_SCIENCE_RULE_IDS.COMET_KEY}"]`,
    familyFlag: "dataScienceRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/data-science-credential-rules.test.ts",
      language: "python",
      inlineCode: 'Experiment(api_key="CometApiKeyAbcDef1234567890")',
    },
    safeExample: {
      fixturePath: "src/lib/rules/data-science-credential-rules.test.ts",
      language: "python",
      inlineCode: 'Experiment(api_key=os.getenv("COMET_API_KEY"))',
    },
  },
  {
    id: DATA_SCIENCE_RULE_IDS.MLFLOW_CREDENTIALS,
    name: "MLflow Tracking Token or Password Exposed",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Python", "Shell", "Dotenv"],
    description:
      "Detects hardcoded `MLFLOW_TRACKING_TOKEN`, `MLFLOW_TRACKING_PASSWORD`, and MLflow tracking URLs containing embedded passwords.",
    disableKey: `disabledRules: ["${DATA_SCIENCE_RULE_IDS.MLFLOW_CREDENTIALS}"]`,
    familyFlag: "dataScienceRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/data-science-credential-rules.test.ts",
      language: "python",
      inlineCode: 'MLFLOW_TRACKING_TOKEN = "mlflow_tok_ProdSecret99887766"',
    },
    safeExample: {
      fixturePath: "src/lib/rules/data-science-credential-rules.test.ts",
      language: "python",
      inlineCode: 'MLFLOW_TRACKING_TOKEN = os.environ.get("MLFLOW_TRACKING_TOKEN")',
    },
  },
  {
    id: DATA_SCIENCE_RULE_IDS.RENVIRON_SECRET,
    name: "Secret or Token Exposed in .Renviron File",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["R Environment (.Renviron)"],
    description:
      "Scans committed `.Renviron` files for populated secret variables and known token formats while ignoring empty template entries.",
    disableKey: `disabledRules: ["${DATA_SCIENCE_RULE_IDS.RENVIRON_SECRET}"]`,
    familyFlag: "dataScienceRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/data-science-credential-rules.test.ts",
      language: "text",
      inlineCode: 'DATASET_AUTH_TOKEN="RCustomDatasetSecretValue9988"',
    },
    safeExample: {
      fixturePath: "src/lib/rules/data-science-credential-rules.test.ts",
      language: "text",
      inlineCode: "EMPTY_API_KEY=",
    },
  },
  // ── Legacy Mail, LDAP, FTP, Rsync & Curl Credentials (#3075) ────────────────
  {
    id: LEGACY_CREDENTIAL_RULE_IDS.MAIL_CREDENTIALS,
    name: "Hardcoded SMTP / Nodemailer Authentication Password",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Python", "JavaScript/TypeScript"],
    description:
      "Detects hardcoded literal SMTP passwords passed to Python `smtplib` `login()` or Node `nodemailer` `auth.pass` transport configurations while ignoring environment variable lookups.",
    disableKey: `disabledRules: ["${LEGACY_CREDENTIAL_RULE_IDS.MAIL_CREDENTIALS}"]`,
    familyFlag: "legacyCredentialRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/legacy-credential-rules.test.ts",
      language: "python",
      inlineCode: "server.login('alerts@example.com', 'SmtpPass2026!')",
    },
    safeExample: {
      fixturePath: "src/lib/rules/legacy-credential-rules.test.ts",
      language: "python",
      inlineCode: "server.login(os.environ['SMTP_USER'], os.getenv('SMTP_PASS'))",
    },
  },
  {
    id: LEGACY_CREDENTIAL_RULE_IDS.LDAP_BIND_PASSWORD,
    name: "Hardcoded LDAP Bind Password",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Shell", "Python", "JavaScript/TypeScript"],
    description:
      "Flags literal LDAP bind passwords in `simple_bind_s()`, `client.bind()`, `ldapsearch -w`, and `LDAP_BIND_PASSWORD` definitions while ignoring variable references.",
    disableKey: `disabledRules: ["${LEGACY_CREDENTIAL_RULE_IDS.LDAP_BIND_PASSWORD}"]`,
    familyFlag: "legacyCredentialRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/legacy-credential-rules.test.ts",
      language: "bash",
      inlineCode:
        'ldapsearch -x -H ldap://dir.example.com -D "cn=admin,dc=example,dc=com" -w "LdapSecret99!"',
    },
    safeExample: {
      fixturePath: "src/lib/rules/legacy-credential-rules.test.ts",
      language: "bash",
      inlineCode:
        'ldapsearch -x -H ldap://dir.example.com -D "$LDAP_BIND_DN" -w "$LDAP_BIND_PASSWORD"',
    },
  },
  {
    id: LEGACY_CREDENTIAL_RULE_IDS.FTP_URL_CREDENTIALS,
    name: "FTP / SFTP URL or Client Login With Embedded Password",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Shell", "Python", "JavaScript/TypeScript", "Config"],
    description:
      "Detects embedded literal passwords inside `ftp://` and `sftp://` URLs and Python `ftplib.login()` calls while masking passwords and ignoring template variables.",
    disableKey: `disabledRules: ["${LEGACY_CREDENTIAL_RULE_IDS.FTP_URL_CREDENTIALS}"]`,
    familyFlag: "legacyCredentialRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/legacy-credential-rules.test.ts",
      language: "bash",
      inlineCode: "sftp://uploader:TransferSecret99@files.example.com/incoming/",
    },
    safeExample: {
      fixturePath: "src/lib/rules/legacy-credential-rules.test.ts",
      language: "bash",
      inlineCode: "sftp://uploader:${SFTP_PASS}@files.example.com/incoming/",
    },
  },
  {
    id: LEGACY_CREDENTIAL_RULE_IDS.RSYNC_PASSWORD,
    name: "Hardcoded Rsync Password Setting",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Shell", "Python", "JavaScript/TypeScript", "Config"],
    description:
      "Flags literal `RSYNC_PASSWORD` assignments, inline `--password=`, and `rsync://user:pass@host` credentials while ignoring variable lookups and `--password-file` paths.",
    disableKey: `disabledRules: ["${LEGACY_CREDENTIAL_RULE_IDS.RSYNC_PASSWORD}"]`,
    familyFlag: "legacyCredentialRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/legacy-credential-rules.test.ts",
      language: "bash",
      inlineCode: 'export RSYNC_PASSWORD="RsyncBackupSecret77!"',
    },
    safeExample: {
      fixturePath: "src/lib/rules/legacy-credential-rules.test.ts",
      language: "bash",
      inlineCode: "rsync -avz --password-file=/etc/rsync.secret ./dist backup@host::repo",
    },
  },
  {
    id: LEGACY_CREDENTIAL_RULE_IDS.CURL_CREDENTIALS,
    name: "Hardcoded Credentials in curl -u / --user Command",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Shell", "Python", "JavaScript/TypeScript"],
    description:
      "Detects hardcoded `user:password` values passed to `curl -u` or `--user` while ignoring shell variable expansions such as `$API_USER:$API_TOKEN`.",
    disableKey: `disabledRules: ["${LEGACY_CREDENTIAL_RULE_IDS.CURL_CREDENTIALS}"]`,
    familyFlag: "legacyCredentialRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/legacy-credential-rules.test.ts",
      language: "bash",
      inlineCode: "curl -sSf -u deploy:CurlApiSecret66! https://artifacts.example.com/build.tar.gz",
    },
    safeExample: {
      fixturePath: "src/lib/rules/legacy-credential-rules.test.ts",
      language: "bash",
      inlineCode: 'curl -sSf -u "$API_USER:$API_TOKEN" https://artifacts.example.com/build.tar.gz',
    },
  },
  // ── Committed Shell & Editor History Files (#3076) ──────────────────────────
  {
    id: HISTORY_FILE_RULE_IDS.HISTORY_FILE_COMMITTED,
    name: "Committed Shell or Editor History File",
    category: "Cryptography & Secrets",
    cwe: "CWE-532",
    severity: "HIGH",
    languages: ["Shell & Editor History (.bash_history, .zsh_history, .python_history, .viminfo)"],
    description:
      "Flags committed `.bash_history`, `.zsh_history`, `.python_history`, and `.viminfo` files at HIGH severity even when no credential match is present, and recommends adding them to `.gitignore`.",
    disableKey: `disabledRules: ["${HISTORY_FILE_RULE_IDS.HISTORY_FILE_COMMITTED}"]`,
    familyFlag: "historyFileRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/history-file-rules.test.ts",
      language: "text",
      inlineCode: "# .bash_history\nls -la\ngit status",
    },
    safeExample: {
      fixturePath: "src/lib/rules/history-file-rules.test.ts",
      language: "text",
      inlineCode: "# .gitignore\n.bash_history\n.zsh_history\n.python_history\n.viminfo",
    },
  },
  {
    id: HISTORY_FILE_RULE_IDS.HISTORY_FILE_SECRET,
    name: "Credential or Token Exposed in Committed History File",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Shell & Editor History (.bash_history, .zsh_history, .python_history, .viminfo)"],
    description:
      "Scans committed `.bash_history`, `.zsh_history`, `.python_history`, and `.viminfo` lines with secret and CLI credential detectors, reporting masked matches by exact line number with `.gitignore` remediation.",
    disableKey: `disabledRules: ["${HISTORY_FILE_RULE_IDS.HISTORY_FILE_SECRET}"]`,
    familyFlag: "historyFileRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/history-file-rules.test.ts",
      language: "text",
      inlineCode: "export GITHUB_TOKEN=ghp_exampletoken1234567890abcdef1234",
    },
    safeExample: {
      fixturePath: "src/lib/rules/history-file-rules.test.ts",
      language: "text",
      inlineCode: "export GITHUB_TOKEN=$GITHUB_TOKEN",
    },
  },
  // ── Nginx & Apache Web Server Config Rules (#2999) ──────────────────────────
  {
    id: WEBSERVER_RULE_IDS.DIR_LISTING,
    name: "Web Server Directory Listing Enabled",
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-548",
    severity: "MEDIUM",
    languages: ["Nginx", "Apache (.conf, .htaccess)"],
    description:
      "Detects directory listing enabled via `autoindex on;` (nginx) or `Options +Indexes` / `All` (Apache) in configs and included files.",
    disableKey: `disabledRules: ["${WEBSERVER_RULE_IDS.DIR_LISTING}"]`,
    familyFlag: "webserverRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/webserver-nginx.vulnerable.conf",
      language: "nginx",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/webserver-nginx.safe.conf",
      language: "nginx",
    },
  },
  {
    id: WEBSERVER_RULE_IDS.VERSION_DISCLOSURE,
    name: "Web Server Version Disclosure",
    category: "Error Handling & Debug Exposure",
    cwe: "CWE-200",
    severity: "MEDIUM",
    languages: ["Nginx", "Apache (.conf, .htaccess)"],
    description:
      "Flags `server_tokens on;` or missing `server_tokens off;` in nginx and non-`Prod` `ServerTokens` / active `ServerSignature` in Apache.",
    disableKey: `disabledRules: ["${WEBSERVER_RULE_IDS.VERSION_DISCLOSURE}"]`,
    familyFlag: "webserverRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/webserver-apache.vulnerable.conf",
      language: "apache",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/webserver-apache.safe.conf",
      language: "apache",
    },
  },
  {
    id: WEBSERVER_RULE_IDS.OUTDATED_TLS,
    name: "Web Server Outdated TLS Protocol",
    category: "Cryptography & Secrets",
    cwe: "CWE-326",
    severity: "HIGH",
    languages: ["Nginx", "Apache (.conf)"],
    description:
      "Detects SSLv2, SSLv3, TLSv1, or TLSv1.1 enabled in `ssl_protocols` (nginx) or `SSLProtocol` (Apache).",
    disableKey: `disabledRules: ["${WEBSERVER_RULE_IDS.OUTDATED_TLS}"]`,
    familyFlag: "webserverRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/webserver-nginx.vulnerable.conf",
      language: "nginx",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/webserver-nginx.safe.conf",
      language: "nginx",
    },
  },
  {
    id: WEBSERVER_RULE_IDS.WEAK_CIPHERS,
    name: "Web Server Weak TLS Cipher List",
    category: "Cryptography & Secrets",
    cwe: "CWE-327",
    severity: "HIGH",
    languages: ["Nginx", "Apache (.conf)"],
    description:
      "Detects weak ciphers (`RC4`, `3DES`, `MD5`, `NULL`, `EXPORT`, `ADH`) in `ssl_ciphers` (nginx) or `SSLCipherSuite` (Apache).",
    disableKey: `disabledRules: ["${WEBSERVER_RULE_IDS.WEAK_CIPHERS}"]`,
    familyFlag: "webserverRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/webserver-apache.vulnerable.conf",
      language: "apache",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/webserver-apache.safe.conf",
      language: "apache",
    },
  },
  {
    id: WEBSERVER_RULE_IDS.MISSING_HEADERS,
    name: "Web Server Missing Security Response Headers",
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-693",
    severity: "MEDIUM",
    languages: ["Nginx", "Apache (.conf, .htaccess)"],
    description:
      "Flags nginx `server` and Apache `<VirtualHost>` configs missing `X-Content-Type-Options`, `X-Frame-Options`, or `Strict-Transport-Security`.",
    disableKey: `disabledRules: ["${WEBSERVER_RULE_IDS.MISSING_HEADERS}"]`,
    familyFlag: "webserverRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/webserver-nginx.vulnerable.conf",
      language: "nginx",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/webserver-nginx.safe.conf",
      language: "nginx",
    },
  },
  {
    id: WEBSERVER_RULE_IDS.UNTRUSTED_PROXY_IP_HEADER,
    name: "Proxy Forwarding Client IP Headers Without Trusted-Proxy Limit",
    category: "Infrastructure-as-Code (IaC)",
    cwe: "CWE-348",
    severity: "HIGH",
    languages: ["Nginx", "Apache (.conf)"],
    description:
      "Flags client IP forwarding (`proxy_set_header X-Forwarded-For` / `real_ip_header` without `set_real_ip_from` CIDR restriction in nginx; `RemoteIPHeader` / forwarded `RequestHeader` without `RemoteIPTrustedProxy` in Apache).",
    disableKey: `disabledRules: ["${WEBSERVER_RULE_IDS.UNTRUSTED_PROXY_IP_HEADER}"]`,
    familyFlag: "webserverRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/webserver-apache.vulnerable.conf",
      language: "apache",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/webserver-apache.safe.conf",
      language: "apache",
    },
  },
  // ── gRPC Transport & Authentication Rules (#3000) ───────────────────────────
  {
    id: GRPC_RULE_IDS.PLAINTEXT_CHANNEL,
    name: "Plaintext gRPC Client Channel",
    category: "Authentication, CORS & Cookies",
    cwe: "CWE-319",
    severity: "HIGH",
    languages: [
      "Python (grpc / grpcio / grpc.aio)",
      "Go (google.golang.org/grpc)",
      "Java (io.grpc ManagedChannelBuilder / NettyChannelBuilder / Grpc)",
      "Node.js / TypeScript (@grpc/grpc-js / grpc)",
    ],
    description:
      "Flags unencrypted gRPC channels (`grpc.insecure_channel`, `grpc.aio.insecure_channel`, `grpc.WithInsecure`, `insecure.NewCredentials`, `grpc.Dial` / `grpc.NewClient` missing `WithTransportCredentials`, `ManagedChannelBuilder.usePlaintext()`, `InsecureChannelCredentials.create()`, `credentials.createInsecure()`). Loopback targets (`localhost`, `127.0.0.1`, `::1`, `[::1]`) are lowered to LOW severity by default or skipped via `rules.grpc.loopbackBehavior`.",
    disableKey: `disabledRules: ["${GRPC_RULE_IDS.PLAINTEXT_CHANNEL}"]`,
    familyFlag: "grpcRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/grpc-go.vulnerable.go",
      language: "go",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/grpc-go.safe.go",
      language: "go",
    },
  },
  {
    id: GRPC_RULE_IDS.SERVER_NO_TLS,
    name: "gRPC Server Configured Without TLS Credentials",
    category: "Authentication, CORS & Cookies",
    cwe: "CWE-319",
    severity: "HIGH",
    languages: [
      "Python (grpc / grpcio / grpc.aio)",
      "Go (google.golang.org/grpc)",
      "Java (io.grpc ServerBuilder / NettyServerBuilder / Grpc)",
      "Node.js / TypeScript (@grpc/grpc-js / grpc)",
    ],
    description:
      "Flags gRPC servers binding plaintext listeners (`add_insecure_port`, `grpc.NewServer()` without `grpc.Creds`, `ServerBuilder.forPort` without `useTransportSecurity`/`TlsServerCredentials`, `ServerCredentials.createInsecure()`).",
    disableKey: `disabledRules: ["${GRPC_RULE_IDS.SERVER_NO_TLS}"]`,
    familyFlag: "grpcRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/grpc-java.vulnerable.java",
      language: "java",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/grpc-java.safe.java",
      language: "java",
    },
  },
  {
    id: GRPC_RULE_IDS.NO_AUTH_INTERCEPTOR,
    name: "gRPC Server Missing Authentication Interceptor",
    category: "Authentication, CORS & Cookies",
    cwe: "CWE-306",
    severity: "MEDIUM",
    languages: [
      "Python (grpc / grpcio / grpc.aio)",
      "Go (google.golang.org/grpc)",
      "Java (io.grpc ServerBuilder / NettyServerBuilder / Grpc)",
      "Node.js / TypeScript (@grpc/grpc-js / grpc)",
    ],
    description:
      "Flags gRPC servers constructed without authentication interceptors (`interceptors=[...]` in Python, `UnaryInterceptor`/`ChainUnaryInterceptor` in Go, `.intercept(...)` in Java, or server interceptor / metadata authorization checks in Node.js).",
    disableKey: `disabledRules: ["${GRPC_RULE_IDS.NO_AUTH_INTERCEPTOR}"]`,
    familyFlag: "grpcRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/grpc-python.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/grpc-python.safe.py",
      language: "python",
    },
  },
  // ── Docker & Kubernetes Registry Auth Rules (#3061) ─────────────────────────
  {
    id: DOCKER_AUTH_RULE_IDS.REGISTRY_AUTH_CONFIG,
    name: "Docker / Kubernetes Registry Auth Config With Embedded Credentials",
    category: "Supply Chain & Dependencies",
    cwe: "CWE-522",
    severity: "CRITICAL",
    languages: ["JSON (Docker config.json, .dockerconfigjson)", "YAML (K8s Secret)"],
    description:
      "Decodes `auths` entries inside Docker `config.json` and Kubernetes `.dockerconfigjson` structures (including Kubernetes Secret `data` / `stringData`), flags embedded base64 `username:password` or inline tokens with the registry host and masked credential, and ignores secretless credential helper configs (`credsStore`, `credHelpers`).",
    disableKey: `disabledRules: ["${DOCKER_AUTH_RULE_IDS.REGISTRY_AUTH_CONFIG}"]`,
    familyFlag: "dockerAuthRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/docker-auth-config.vulnerable.json",
      language: "json",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/docker-auth-config.safe.json",
      language: "json",
    },
  },
  // ── Password Manager Export Rules (#3062) ───────────────────────────────────
  {
    id: PASSWORD_MANAGER_RULE_IDS.KEEPASS_EXPORT,
    name: "Committed KeePass Database or XML Vault Export",
    category: "Cryptography & Secrets",
    cwe: "CWE-312",
    severity: "CRITICAL",
    languages: ["KeePass (*.kdbx, *.kdb, XML)"],
    description:
      "Detects KeePass `.kdbx` and `.kdb` databases by binary signature (`03 D9 A2 9A`) and non-empty `<KeePassFile>` XML exports regardless of file extension, flagging at CRITICAL severity with full-vault credential rotation guidance.",
    disableKey: `disabledRules: ["${PASSWORD_MANAGER_RULE_IDS.KEEPASS_EXPORT}"]`,
    familyFlag: "passwordManagerRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/password-manager-keepass.vulnerable.kdbx",
      language: "text",
      inlineCode:
        "<KeePassFile>\n  <Meta><Generator>KeePass</Generator></Meta>\n  <Root><Group><Entry><String><Key>Password</Key><Value>...</Value></String></Entry></Group></Root>\n</KeePassFile>",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/password-manager.safe.json",
      language: "json",
    },
  },
  // ── Mail Archive Rules (#3063) ──────────────────────────────────────────────
  {
    id: MAIL_ARCHIVE_RULE_IDS.ARCHIVE_ARTIFACT,
    name: "Committed Mail Archive Artifact (PST, MBOX, EML)",
    category: "Cryptography & Secrets",
    cwe: "CWE-200",
    severity: "MEDIUM",
    languages: ["Mail Archives (*.pst, *.mbox, *.eml)"],
    description:
      "Detects committed Outlook PST (`!BDN` signature), Unix MBOX, and RFC 5322 EML mail archives regardless of filename, flagging them as sensitive artifacts even when no secret is present.",
    disableKey: `disabledRules: ["${MAIL_ARCHIVE_RULE_IDS.ARCHIVE_ARTIFACT}"]`,
    familyFlag: "mailArchiveRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/mail-archive-eml.vulnerable.eml",
      language: "text",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/mail-archive-eml.safe.txt",
      language: "text",
    },
  },
  {
    id: MAIL_ARCHIVE_RULE_IDS.ARCHIVE_SECRET,
    name: "Secret or Password Reset Token Inside Mail Archive",
    category: "Cryptography & Secrets",
    cwe: "CWE-312",
    severity: "HIGH",
    languages: ["Mail Archives (*.mbox, *.eml)"],
    description:
      "Decodes EML and MBOX MIME text bodies (`base64`, `quoted-printable`, plain text, and `message/rfc822` parts) within a configurable size cap, scans for secrets and password reset link tokens, and reports findings with the message index and masked values.",
    disableKey: `disabledRules: ["${MAIL_ARCHIVE_RULE_IDS.ARCHIVE_SECRET}"]`,
    familyFlag: "mailArchiveRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/mail-archive-mbox.vulnerable.mbox",
      language: "text",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/mail-archive-eml.safe.txt",
      language: "text",
    },
  },
  // ── SQL & CSV User Dump Password Hash Rules (#3064) ──────────────────────
  {
    id: USER_DUMP_RULE_IDS.SQL_PASSWORD_HASHES,
    name: "SQL User Table INSERT Dump Containing Password Hashes",
    category: "Cryptography & Secrets",
    cwe: "CWE-312",
    severity: "HIGH",
    languages: ["SQL", "Text Dumps (.sql, .txt, .dat, any extension)"],
    description:
      "Detects SQL `INSERT` statements for user-like tables (`users`, `accounts`, `auth_user`) or `(email, password_hash)` columns containing bcrypt, argon2, scrypt, or PBKDF2 hashes regardless of filename. Reports counts and masked samples without exposing raw hashes or emails, lowering seed dumps with dummy emails to `LOW`.",
    disableKey: `disabledRules: ["${USER_DUMP_RULE_IDS.SQL_PASSWORD_HASHES}"]`,
    familyFlag: "userDumpRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/user-dump-sql.vulnerable.txt",
      language: "sql",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/user-dump-sql.safe.txt",
      language: "sql",
    },
  },
  {
    id: USER_DUMP_RULE_IDS.CSV_PASSWORD_HASHES,
    name: "CSV User Export Containing Password Hashes",
    category: "Cryptography & Secrets",
    cwe: "CWE-312",
    severity: "HIGH",
    languages: ["CSV / TSV (.csv, .tsv, .txt, any extension)"],
    description:
      "Detects CSV headers with user/email and password hash columns accompanied by bcrypt, argon2, scrypt, or PBKDF2 rows regardless of filename. Reports counts and masked samples without exposing raw emails or hashes, lowering dummy-email seed files to `LOW`.",
    disableKey: `disabledRules: ["${USER_DUMP_RULE_IDS.CSV_PASSWORD_HASHES}"]`,
    familyFlag: "userDumpRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/user-dump-csv.vulnerable.csv",
      language: "csv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/user-dump-csv.safe.csv",
      language: "csv",
    },
  },
  // ── Framework Configuration Credential Rules (#3065) ─────────────────────
  {
    id: FRAMEWORK_CONFIG_RULE_IDS.WEB_CONFIG,
    name: "Hardcoded Credentials or Machine Key in ASP.NET web.config",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["XML (web.config)"],
    description:
      "Parses `web.config` `<connectionStrings>`, `<machineKey>`, and `<appSettings>` blocks for literal passwords and keys while ignoring `AutoGenerate` and `${...}` placeholders.",
    disableKey: `disabledRules: ["${FRAMEWORK_CONFIG_RULE_IDS.WEB_CONFIG}"]`,
    familyFlag: "frameworkConfigRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/fw-config-web.vulnerable.config",
      language: "xml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/fw-config-web.safe.config",
      language: "xml",
    },
  },
  {
    id: FRAMEWORK_CONFIG_RULE_IDS.APPSETTINGS,
    name: "Hardcoded Connection Strings or Secrets in appsettings.json",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["JSON (.NET appsettings.json)"],
    description:
      "Parses `appsettings.json` `ConnectionStrings` and secret JSON property paths for literal credentials while skipping `Trusted_Connection=True` and `${...}` placeholders.",
    disableKey: `disabledRules: ["${FRAMEWORK_CONFIG_RULE_IDS.APPSETTINGS}"]`,
    familyFlag: "frameworkConfigRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/fw-config-appsettings.vulnerable.json",
      language: "json",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/fw-config-appsettings.safe.json",
      language: "json",
    },
  },
  // ── Social & Gaming Platform App Secret Rules (#3067) ────────────────────
  {
    id: SOCIAL_GAMING_RULE_IDS.FACEBOOK_APP_SECRET,
    name: "Exposed Facebook App Secret",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["All Languages & Env/Config Files (.env, .ts, .js, .py)"],
    description:
      "Detects hardcoded Facebook App Secrets (`FACEBOOK_APP_SECRET`, `FB_APP_SECRET`) while skipping public `FACEBOOK_APP_ID` identifiers.",
    disableKey: `disabledRules: ["${SOCIAL_GAMING_RULE_IDS.FACEBOOK_APP_SECRET}"]`,
    familyFlag: "socialGamingRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/social-facebook.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/social-facebook.safe.env",
      language: "dotenv",
    },
  },
  // ── Application Framework Session & Encryption Secret Rules (#3066) ──────
  {
    id: FRAMEWORK_SECRET_RULE_IDS.DJANGO_SECRET_KEY,
    name: "Hardcoded Django SECRET_KEY",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["Python (Django settings.py)", "dotenv (.env)"],
    description:
      "Detects hardcoded Django `SECRET_KEY` literals while ignoring environment lookups (`os.environ`, `os.getenv`) and documented placeholder strings, and explains session/cookie rotation impact.",
    disableKey: `disabledRules: ["${FRAMEWORK_SECRET_RULE_IDS.DJANGO_SECRET_KEY}"]`,
    familyFlag: "frameworkSecretRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/framework-django.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/framework-django.safe.py",
      language: "python",
    },
  },
  {
    id: FRAMEWORK_SECRET_RULE_IDS.RAILS_SECRET,
    name: "Exposed Ruby on Rails master.key or secret_key_base",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["Ruby (Rails)", "YAML (config/secrets.yml)", "Rails master.key"],
    description:
      "Detects committed Rails `master.key`, `credentials/*.key`, `RAILS_MASTER_KEY`, and hardcoded `secret_key_base` values while ignoring `<%= ENV[...] %>` lookups, and documents cookie/credential rotation impact.",
    disableKey: `disabledRules: ["${FRAMEWORK_SECRET_RULE_IDS.RAILS_SECRET}"]`,
    familyFlag: "frameworkSecretRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/framework-rails-secrets.vulnerable.yml",
      language: "yaml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/framework-rails-secrets.safe.yml",
      language: "yaml",
    },
  },
  {
    id: FRAMEWORK_SECRET_RULE_IDS.LARAVEL_APP_KEY,
    name: "Hardcoded Laravel APP_KEY",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["PHP (Laravel config/app.php)", "dotenv (.env)"],
    description:
      "Detects hardcoded Laravel `APP_KEY` encryption keys while ignoring `env('APP_KEY')` and documented placeholders (`SomeRandomString`), and explains encrypted payload/session rotation impact.",
    disableKey: `disabledRules: ["${FRAMEWORK_SECRET_RULE_IDS.LARAVEL_APP_KEY}"]`,
    familyFlag: "frameworkSecretRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/framework-laravel.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/framework-laravel.safe.env",
      language: "dotenv",
    },
  },
  // ── Mobile / Cloud Credential File Rules (#3068) ─────────────────────────
  {
    id: CREDENTIAL_FILE_RULE_IDS.APPLE_P8_PRIVATE_KEY,
    name: "Exposed Apple APNs / App Store Connect .p8 Private Key",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["PKCS#8 PEM (.p8)"],
    description:
      "Detects committed Apple `.p8` PKCS#8 private keys with App Store Connect or APNs context, reporting the file kind and revocation page while masking private key material.",
    disableKey: `disabledRules: ["${CREDENTIAL_FILE_RULE_IDS.APPLE_P8_PRIVATE_KEY}"]`,
    familyFlag: "credentialFileRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/apple-apns-AuthKey_9X8Y7Z6W5V.vulnerable.p8",
      language: "text",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/apple-apns-AuthKey_SAMPLE0001.safe.p8",
      language: "text",
    },
  },
  {
    id: CREDENTIAL_FILE_RULE_IDS.GOOGLE_OAUTH_CLIENT_SECRET_FILE,
    name: "Exposed Google OAuth Client Secret JSON File",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["JSON (Google OAuth client_secret*.json)"],
    description:
      "Detects Google OAuth 2.0 `installed` / `web` client secret JSON structures regardless of filename while masking secrets and ignoring placeholder values.",
    disableKey: `disabledRules: ["${CREDENTIAL_FILE_RULE_IDS.GOOGLE_OAUTH_CLIENT_SECRET_FILE}"]`,
    familyFlag: "credentialFileRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/google-client-secret.vulnerable.json",
      language: "json",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/google-client-secret.safe.json",
      language: "json",
    },
  },
  {
    id: PASSWORD_MANAGER_RULE_IDS.BITWARDEN_EXPORT,
    name: "Committed Bitwarden JSON or CSV Vault Export",
    category: "Cryptography & Secrets",
    cwe: "CWE-312",
    severity: "CRITICAL",
    languages: ["Bitwarden (*.json, *.csv)"],
    description:
      "Detects encrypted and unencrypted Bitwarden JSON and CSV vault exports by schema structure and column headers regardless of filename, ignoring empty exports and allowlisted samples.",
    disableKey: `disabledRules: ["${PASSWORD_MANAGER_RULE_IDS.BITWARDEN_EXPORT}"]`,
    familyFlag: "passwordManagerRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/password-manager-bitwarden.vulnerable.json",
      language: "json",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/password-manager.safe.json",
      language: "json",
    },
  },
  {
    id: FRAMEWORK_CONFIG_RULE_IDS.SPRING_PROPERTIES,
    name: "Hardcoded Credentials in Spring application.properties or application.yml",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["Java Properties (application.properties)", "YAML (application.yml)"],
    description:
      "Parses Spring `application.properties` and nested `application*.yml` configs for literal datasource, mail, OAuth2 client-secret, and JWT secrets while ignoring `${...}` env placeholders.",
    disableKey: `disabledRules: ["${FRAMEWORK_CONFIG_RULE_IDS.SPRING_PROPERTIES}"]`,
    familyFlag: "frameworkConfigRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/fw-config-application-yaml.vulnerable.yml",
      language: "yaml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/fw-config-application-yaml.safe.yml",
      language: "yaml",
    },
  },
  // ── DNS & CDN Provider Token Rules (#3069) ──────────────────────────────
  {
    id: DNS_CDN_RULE_IDS.CLOUDFLARE_TOKEN,
    name: "Exposed Cloudflare API Token or Global Key",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["All Languages & Env/Config Files (.env, .ts, .js, .py, .yaml)"],
    description:
      "Detects Cloudflare API Tokens (`CLOUDFLARE_API_TOKEN`, `CF_API_TOKEN`, Bearer) and Global API Keys (`CLOUDFLARE_API_KEY`, `X-Auth-Key`) while skipping non-secret Zone/Account IDs and emails.",
    disableKey: `disabledRules: ["${DNS_CDN_RULE_IDS.CLOUDFLARE_TOKEN}"]`,
    familyFlag: "dnsCdnRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/dns-cloudflare.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/dns-cloudflare.safe.env",
      language: "dotenv",
    },
  },
  {
    id: SOCIAL_GAMING_RULE_IDS.X_API_CREDENTIALS,
    name: "Exposed X (Twitter) API Secret or Bearer Token",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["All Languages & Env/Config Files (.env, .ts, .js, .py)"],
    description:
      "Detects X (Twitter) API/Consumer secrets and OAuth 2.0 Bearer Tokens (`TWITTER_BEARER_TOKEN`, `AAAAA...`) while ignoring public `CLIENT_ID` values.",
    disableKey: `disabledRules: ["${SOCIAL_GAMING_RULE_IDS.X_API_CREDENTIALS}"]`,
    familyFlag: "socialGamingRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/social-x.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/social-x.safe.env",
      language: "dotenv",
    },
  },
  {
    id: SOCIAL_GAMING_RULE_IDS.LINKEDIN_CLIENT_SECRET,
    name: "Exposed LinkedIn OAuth Client Secret",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["All Languages & Env/Config Files (.env, .ts, .js, .py)"],
    description:
      "Detects hardcoded LinkedIn OAuth Client Secrets (`LINKEDIN_CLIENT_SECRET`) while ignoring public `LINKEDIN_CLIENT_ID` values.",
    disableKey: `disabledRules: ["${SOCIAL_GAMING_RULE_IDS.LINKEDIN_CLIENT_SECRET}"]`,
    familyFlag: "socialGamingRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/social-linkedin.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/social-linkedin.safe.env",
      language: "dotenv",
    },
  },
  {
    id: SOCIAL_GAMING_RULE_IDS.TWITCH_CLIENT_SECRET,
    name: "Exposed Twitch OAuth Client Secret",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["All Languages & Env/Config Files (.env, .ts, .js, .py)"],
    description:
      "Detects hardcoded Twitch Client Secrets and OAuth chat tokens (`TWITCH_CLIENT_SECRET`, `oauth:...`) while skipping public `TWITCH_CLIENT_ID` values.",
    disableKey: `disabledRules: ["${SOCIAL_GAMING_RULE_IDS.TWITCH_CLIENT_SECRET}"]`,
    familyFlag: "socialGamingRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/gaming-twitch.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/gaming-twitch.safe.env",
      language: "dotenv",
    },
  },
  {
    id: SOCIAL_GAMING_RULE_IDS.STEAM_API_KEY,
    name: "Exposed Steam Web API Key",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["All Languages & Env/Config Files (.env, .ts, .js, .py)"],
    description:
      "Detects Steam Web API keys (`STEAM_API_KEY`, `?key=...` on Steam endpoints) while ignoring public `STEAM_APP_ID` and `STEAM_ID` fields.",
    disableKey: `disabledRules: ["${SOCIAL_GAMING_RULE_IDS.STEAM_API_KEY}"]`,
    familyFlag: "socialGamingRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/gaming-steam.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/gaming-steam.safe.env",
      language: "dotenv",
    },
  },
  {
    id: SOCIAL_GAMING_RULE_IDS.DISCORD_CLIENT_SECRET,
    name: "Exposed Discord OAuth Client Secret",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["All Languages & Env/Config Files (.env, .ts, .js, .py)"],
    description:
      "Detects Discord OAuth2 Client Secrets (`DISCORD_CLIENT_SECRET`, `DISCORD_OAUTH_SECRET`) while skipping public `DISCORD_CLIENT_ID` / `DISCORD_APPLICATION_ID` values.",
    disableKey: `disabledRules: ["${SOCIAL_GAMING_RULE_IDS.DISCORD_CLIENT_SECRET}"]`,
    familyFlag: "socialGamingRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/social-discord.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/social-discord.safe.env",
      language: "dotenv",
    },
  },
  {
    id: DNS_CDN_RULE_IDS.GODADDY_KEY,
    name: "Exposed GoDaddy API Key or Secret",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["All Languages & Env/Config Files (.env, .ts, .js, .py)"],
    description:
      "Detects GoDaddy `sso-key` authorization headers and `GODADDY_API_KEY` / `GODADDY_API_SECRET` credentials while ignoring public Shopper IDs and domain names.",
    disableKey: `disabledRules: ["${DNS_CDN_RULE_IDS.GODADDY_KEY}"]`,
    familyFlag: "dnsCdnRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/dns-godaddy.vulnerable.ts",
      language: "typescript",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/dns-godaddy.safe.ts",
      language: "typescript",
    },
  },
  {
    id: DNS_CDN_RULE_IDS.NAMECHEAP_KEY,
    name: "Exposed Namecheap API Key",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["All Languages & Env/Config Files (.env, .ts, .js, .py)"],
    description:
      "Detects Namecheap API keys (`NAMECHEAP_API_KEY`, `&ApiKey=...`) with Namecheap context while skipping `NAMECHEAP_API_USER` and `ClientIp` fields.",
    disableKey: `disabledRules: ["${DNS_CDN_RULE_IDS.NAMECHEAP_KEY}"]`,
    familyFlag: "dnsCdnRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/dns-namecheap.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/dns-namecheap.safe.env",
      language: "dotenv",
    },
  },
  {
    id: DNS_CDN_RULE_IDS.FASTLY_TOKEN,
    name: "Exposed Fastly API Token",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["All Languages & Env/Config Files (.env, .ts, .js, .py)"],
    description:
      "Detects Fastly API tokens (`FASTLY_API_TOKEN`, `Fastly-Key` header) while ignoring public `FASTLY_SERVICE_ID` and domains.",
    disableKey: `disabledRules: ["${DNS_CDN_RULE_IDS.FASTLY_TOKEN}"]`,
    familyFlag: "dnsCdnRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/cdn-fastly.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/cdn-fastly.safe.env",
      language: "dotenv",
    },
  },
  {
    id: DNS_CDN_RULE_IDS.AKAMAI_EDGEGRID,
    name: "Exposed Akamai EdgeGrid Credentials",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: [".edgerc", "All Languages & Env/Config Files (.env, .ts, .py)"],
    description:
      "Detects Akamai EdgeGrid `client_secret`, `access_token`, and `client_token` (`akab-...`) in `.edgerc` files and code while skipping EdgeGrid `host` endpoints.",
    disableKey: `disabledRules: ["${DNS_CDN_RULE_IDS.AKAMAI_EDGEGRID}"]`,
    familyFlag: "dnsCdnRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/cdn-akamai-edgerc.vulnerable.edgerc",
      language: "ini",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/cdn-akamai-edgerc.safe.edgerc",
      language: "ini",
    },
  },
  // ── Message Broker & Search Engine Credential Rules (#3070) ────────────────
  {
    id: BROKER_SEARCH_RULE_IDS.AMQP_CREDENTIALS,
    name: "AMQP / AMQPS URL With Embedded Password",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["All Languages & Env/Config Files (.env, .py, .ts, .js, .yaml)"],
    description:
      "Detects `amqp://` and `amqps://` broker connection URLs containing embedded username/password credentials and masks the password in every output.",
    disableKey: `disabledRules: ["${BROKER_SEARCH_RULE_IDS.AMQP_CREDENTIALS}"]`,
    familyFlag: "brokerSearchRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/broker-amqp.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/broker-amqp.safe.env",
      language: "dotenv",
    },
  },
  {
    id: BROKER_SEARCH_RULE_IDS.NATS_CREDENTIALS,
    name: "NATS Credential File (.creds), NKey Seed, or Auth URL",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["NATS (.creds)", "All Languages & Env/Config Files"],
    description:
      "Detects NATS `.creds` user JWT/NKey seed files, private `SU...` NKey seeds, `nats://` credentialed URLs, and NATS auth tokens.",
    disableKey: `disabledRules: ["${BROKER_SEARCH_RULE_IDS.NATS_CREDENTIALS}"]`,
    familyFlag: "brokerSearchRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/broker-nats.vulnerable.creds",
      language: "text",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/broker-nats.safe.env",
      language: "dotenv",
    },
  },
  // ── Auth Provider & CMS Secret Rules (#3071) ─────────────────────────────
  {
    id: AUTH_CMS_SECRET_RULE_IDS.CLERK_SECRET_KEY,
    name: "Exposed Clerk Secret Key",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["All Languages & Env/Config Files (.env, .ts, .js, .py)"],
    description:
      "Detects hardcoded Clerk backend Secret Keys (`CLERK_SECRET_KEY`, `sk_live_*`, `sk_test_*`) while ignoring publishable browser keys (`pk_live_*`, `pk_test_*`).",
    disableKey: `disabledRules: ["${AUTH_CMS_SECRET_RULE_IDS.CLERK_SECRET_KEY}"]`,
    familyFlag: "authCmsSecretRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/auth-cms-clerk.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/auth-cms-clerk.safe.env",
      language: "dotenv",
    },
  },
  // ── Cryptocurrency Exchange API Credential Rules (#3072) ──────────────────
  {
    id: CRYPTO_EXCHANGE_RULE_IDS.BINANCE_CREDENTIALS,
    name: "Exposed Binance API Key or Secret",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["All Languages & Env/Config Files (.env, .py, .ts, .js, .json, .yaml)"],
    description:
      "Detects hardcoded Binance API keys and secrets via format and exchange context (`BINANCE_API_KEY`, `BINANCE_API_SECRET`, `@binance/connector`, `python-binance`, `ccxt.binance`). Flags key+secret pairs as `CRITICAL`, key-only matches as `MEDIUM`, masks values, and recommends IP allowlisting and withdrawal permission checks.",
    disableKey: `disabledRules: ["${CRYPTO_EXCHANGE_RULE_IDS.BINANCE_CREDENTIALS}"]`,
    familyFlag: "cryptoExchangeRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/crypto-exchange-binance.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/crypto-exchange-binance.safe.env",
      language: "dotenv",
    },
  },
  {
    id: FRAMEWORK_SECRET_RULE_IDS.WORDPRESS_SALTS,
    name: "Hardcoded WordPress wp-config.php Auth Keys & Salts",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["PHP (wp-config.php)", "dotenv (.env)"],
    description:
      "Detects hardcoded `AUTH_KEY`, `SECURE_AUTH_KEY`, `LOGGED_IN_KEY`, `NONCE_KEY`, and `*_SALT` constants in WordPress configs while ignoring `'put your unique phrase here'` and `getenv(...)` lookups.",
    disableKey: `disabledRules: ["${FRAMEWORK_SECRET_RULE_IDS.WORDPRESS_SALTS}"]`,
    familyFlag: "frameworkSecretRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/framework-wordpress-wp-config.vulnerable.php",
      language: "php",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/framework-wordpress-wp-config.safe.php",
      language: "php",
    },
  },
  {
    id: BROKER_SEARCH_RULE_IDS.MEILISEARCH_KEY,
    name: "Exposed Meilisearch Master/Admin or Search Key",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["All Languages & Env/Config Files (.env, .ts, .js, .py)"],
    description:
      "Detects Meilisearch master/admin keys (`HIGH`) and distinguishes search-only keys (`LOW`) across env files and SDK client configs.",
    disableKey: `disabledRules: ["${BROKER_SEARCH_RULE_IDS.MEILISEARCH_KEY}"]`,
    familyFlag: "brokerSearchRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/search-meilisearch.vulnerable.ts",
      language: "typescript",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/search-meilisearch.safe.ts",
      language: "typescript",
    },
  },
  {
    id: BROKER_SEARCH_RULE_IDS.TYPESENSE_KEY,
    name: "Exposed Typesense Admin or Search-Only API Key",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["All Languages & Env/Config Files (.env, .ts, .js, .py)"],
    description:
      "Detects Typesense admin/bootstrap keys (`HIGH`) and reports search-only keys (`SearchClient`, `searchOnlyApiKey`, `TYPESENSE_SEARCH_KEY`) at lower severity (`LOW`).",
    disableKey: `disabledRules: ["${BROKER_SEARCH_RULE_IDS.TYPESENSE_KEY}"]`,
    familyFlag: "brokerSearchRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/search-typesense.vulnerable.ts",
      language: "typescript",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/search-typesense.safe.ts",
      language: "typescript",
    },
  },
  {
    id: AUTH_CMS_SECRET_RULE_IDS.COGNITO_CLIENT_SECRET,
    name: "Exposed AWS Cognito App Client Secret",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["All Languages & Env/Config Files (.env, .ts, .js, .py)"],
    description:
      "Detects hardcoded AWS Cognito confidential App Client Secrets (`COGNITO_CLIENT_SECRET`, `cognito-idp` `ClientSecret`) while ignoring public `UserPoolId` and `ClientId` identifiers.",
    disableKey: `disabledRules: ["${AUTH_CMS_SECRET_RULE_IDS.COGNITO_CLIENT_SECRET}"]`,
    familyFlag: "authCmsSecretRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/auth-cms-cognito.vulnerable.ts",
      language: "typescript",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/auth-cms-cognito.safe.ts",
      language: "typescript",
    },
  },
  {
    id: AUTH_CMS_SECRET_RULE_IDS.KEYCLOAK_CLIENT_SECRET,
    name: "Exposed Keycloak Client Secret",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["All Languages & Env/Config Files (.env, .json, .ts, .js, .py)"],
    description:
      "Detects hardcoded Keycloak confidential client secrets (`KEYCLOAK_CLIENT_SECRET`, `keycloak.json` `credentials.secret`) while ignoring public realm/client IDs.",
    disableKey: `disabledRules: ["${AUTH_CMS_SECRET_RULE_IDS.KEYCLOAK_CLIENT_SECRET}"]`,
    familyFlag: "authCmsSecretRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/auth-cms-keycloak.vulnerable.json",
      language: "json",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/auth-cms-keycloak.safe.json",
      language: "json",
    },
  },
  {
    id: PASSWORD_MANAGER_RULE_IDS.ONEPASSWORD_EXPORT,
    name: "Committed 1Password 1PUX or CSV Vault Export",
    category: "Cryptography & Secrets",
    cwe: "CWE-312",
    severity: "CRITICAL",
    languages: ["1Password (*.1pux, *.csv)"],
    description:
      "Detects 1Password `.1pux` containers (`export.data` / `export.attributes`), unpacked `export.data` JSON, and 1Password CSV exports by structure and column headers regardless of filename, ignoring empty exports and allowlisted samples.",
    disableKey: `disabledRules: ["${PASSWORD_MANAGER_RULE_IDS.ONEPASSWORD_EXPORT}"]`,
    familyFlag: "passwordManagerRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/password-manager-1password.vulnerable.csv",
      language: "csv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/password-manager.safe.json",
      language: "json",
    },
  },
  {
    id: CREDENTIAL_FILE_RULE_IDS.FIREBASE_ADMIN_SERVICE_ACCOUNT,
    name: "Exposed Firebase Admin SDK / GCP Service Account JSON File",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["JSON (Firebase Admin SDK service_account)"],
    description:
      "Detects Firebase Admin SDK and GCP service account JSON files by structure (`type: service_account` + `private_key`) as CRITICAL while ignoring public Firebase client configs.",
    disableKey: `disabledRules: ["${CREDENTIAL_FILE_RULE_IDS.FIREBASE_ADMIN_SERVICE_ACCOUNT}"]`,
    familyFlag: "credentialFileRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/firebase-adminsdk.vulnerable.json",
      language: "json",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/firebase-client-config.safe.json",
      language: "json",
    },
  },
  {
    id: AUTH_CMS_SECRET_RULE_IDS.CONTENTFUL_MANAGEMENT_TOKEN,
    name: "Exposed Contentful Management API Token",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["All Languages & Env/Config Files (.env, .ts, .js, .py)"],
    description:
      "Detects Contentful Content Management API tokens (`CFPAT-*`, `CONTENTFUL_MANAGEMENT_TOKEN`) while skipping read-only Content Delivery (`CDA`) and Preview (`CPA`) tokens.",
    disableKey: `disabledRules: ["${AUTH_CMS_SECRET_RULE_IDS.CONTENTFUL_MANAGEMENT_TOKEN}"]`,
    familyFlag: "authCmsSecretRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/auth-cms-contentful.vulnerable.ts",
      language: "typescript",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/auth-cms-contentful.safe.ts",
      language: "typescript",
    },
  },
  {
    id: CRYPTO_EXCHANGE_RULE_IDS.COINBASE_CREDENTIALS,
    name: "Exposed Coinbase API Key or Secret",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["All Languages & Env/Config Files (.env, .py, .ts, .js, .json, .yaml)"],
    description:
      "Detects hardcoded Coinbase API keys, CDP key paths (organizations/uuid/apiKeys/uuid), EC private keys, and secrets (`COINBASE_API_KEY`, `COINBASE_API_SECRET`, `CB_ACCESS_KEY`, `@coinbase/coinbase-sdk`). Flags key+secret pairs as `CRITICAL`, key-only matches as `MEDIUM`, masks values, and recommends IP allowlisting and withdrawal permission checks.",
    disableKey: `disabledRules: ["${CRYPTO_EXCHANGE_RULE_IDS.COINBASE_CREDENTIALS}"]`,
    familyFlag: "cryptoExchangeRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/crypto-exchange-coinbase.vulnerable.ts",
      language: "typescript",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/crypto-exchange-coinbase.safe.ts",
      language: "typescript",
    },
  },
  {
    id: AUTH_CMS_SECRET_RULE_IDS.SANITY_TOKEN,
    name: "Exposed Sanity Write/Management API Token",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["All Languages & Env/Config Files (.env, .ts, .js, .py)"],
    description:
      "Detects Sanity write/editor API tokens (`sk*`, `SANITY_API_TOKEN`) while ignoring public `projectId`/`dataset` metadata and read-only tokens.",
    disableKey: `disabledRules: ["${AUTH_CMS_SECRET_RULE_IDS.SANITY_TOKEN}"]`,
    familyFlag: "authCmsSecretRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/auth-cms-sanity.vulnerable.ts",
      language: "typescript",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/auth-cms-sanity.safe.ts",
      language: "typescript",
    },
  },
  {
    id: AUTH_CMS_SECRET_RULE_IDS.STRAPI_API_TOKEN,
    name: "Exposed Strapi API Token",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "HIGH",
    languages: ["All Languages & Env/Config Files (.env, .ts, .js, .py)"],
    description:
      "Detects Strapi API and admin tokens (`STRAPI_API_TOKEN`, `STRAPI_ADMIN_TOKEN`) while skipping public URLs and read-only/delivery keys.",
    disableKey: `disabledRules: ["${AUTH_CMS_SECRET_RULE_IDS.STRAPI_API_TOKEN}"]`,
    familyFlag: "authCmsSecretRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/auth-cms-strapi.vulnerable.env",
      language: "dotenv",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/auth-cms-strapi.safe.env",
      language: "dotenv",
    },
  },
  {
    id: CRYPTO_EXCHANGE_RULE_IDS.KRAKEN_CREDENTIALS,
    name: "Exposed Kraken API Key or Private Secret",
    category: "Cryptography & Secrets",
    cwe: "CWE-798",
    severity: "CRITICAL",
    languages: ["All Languages & Env/Config Files (.env, .py, .ts, .js, .json, .yaml)"],
    description:
      "Detects hardcoded Kraken API keys and base64 private keys (`KRAKEN_API_KEY`, `KRAKEN_API_SECRET`, `KRAKEN_PRIVATE_KEY`, `krakenex`, `ccxt.kraken`). Flags key+secret pairs as `CRITICAL`, key-only matches as `MEDIUM`, masks values, and recommends IP allowlisting and withdrawal permission checks.",
    disableKey: `disabledRules: ["${CRYPTO_EXCHANGE_RULE_IDS.KRAKEN_CREDENTIALS}"]`,
    familyFlag: "cryptoExchangeRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/crypto-exchange-kraken.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/crypto-exchange-kraken.safe.py",
      language: "python",
    },
  },
  // ── XML External Entity (XXE) Rules (#3189) ────────────────────────────────
  {
    id: XXE_RULE_IDS.NODE_XXE,
    name: "Node.js Unsafe XML Parser External Entity Processing (XXE)",
    category: "Injection & Web Sinks",
    cwe: "CWE-611",
    severity: "HIGH",
    languages: ["JavaScript / TypeScript (libxmljs, fast-xml-parser, xml2js)"],
    description:
      "Flags `libxmljs` (`noent: true`), `fast-xml-parser` (`processEntities: true`), and `xml2js` entity expansion enabled on user-supplied XML.",
    disableKey: `disabledRules: ["${XXE_RULE_IDS.NODE_XXE}"]`,
    familyFlag: "patternRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/xxe-node.vulnerable.ts",
      language: "typescript",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/xxe-node.safe.ts",
      language: "typescript",
    },
  },
  {
    id: XXE_RULE_IDS.PYTHON_XXE,
    name: "Python Unsafe XML Parser External Entity Resolution (XXE)",
    category: "Injection & Web Sinks",
    cwe: "CWE-611",
    severity: "HIGH",
    languages: ["Python (lxml, xml.sax, minidom)"],
    description:
      "Flags `lxml.etree.XMLParser(resolve_entities=True / load_dtd=True)` and stdlib `xml.sax` / `minidom` parsing without `defusedxml`.",
    disableKey: `disabledRules: ["${XXE_RULE_IDS.PYTHON_XXE}"]`,
    familyFlag: "patternRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/xxe-python.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/xxe-python.safe.py",
      language: "python",
    },
  },
  // ── Server-Side Template Injection Rules (#3190) ──────────────────────────
  {
    id: SSTI_RULE_IDS.PYTHON_SSTI,
    name: "Python Server-Side Template Injection (Jinja2 / Flask / Mako)",
    category: "Injection & Web Sinks",
    cwe: "CWE-1336",
    severity: "HIGH",
    languages: ["Python (Flask, Jinja2, Mako)"],
    description:
      "Detects `render_template_string`, `jinja2.Template`, `mako.template.Template`, and `Environment().from_string` rendered with request-derived or interpolated strings instead of static templates + variables, recommending `SandboxedEnvironment`.",
    disableKey: `disabledRules: ["${SSTI_RULE_IDS.PYTHON_SSTI}"]`,
    familyFlag: "patternRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/ssti-jinja2.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/ssti-jinja2.safe.py",
      language: "python",
    },
  },
  // ── Mass Assignment Rules (#3191) ─────────────────────────────────────────
  {
    id: MASS_ASSIGNMENT_RULE_IDS.NODE_MASS_ASSIGNMENT,
    name: "Unfiltered Request Body in Node.js ORM Write (Mass Assignment)",
    category: "Injection & Web Sinks",
    cwe: "CWE-915",
    severity: "HIGH",
    languages: ["TypeScript / JavaScript (Prisma, Sequelize, Mongoose)"],
    description:
      "Detects Prisma, Sequelize, and Mongoose create/update/`findOneAndUpdate` calls receiving unfiltered `req.body` or `request.json()` directly or via spread, reporting both source and sink while suppressing schema-parsed or `pick()`-filtered inputs.",
    disableKey: `disabledRules: ["${MASS_ASSIGNMENT_RULE_IDS.NODE_MASS_ASSIGNMENT}"]`,
    familyFlag: "massAssignmentRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/mass-assignment-prisma.vulnerable.ts",
      language: "typescript",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/mass-assignment-prisma.safe.ts",
      language: "typescript",
    },
  },
  // ── Unauthenticated Mutating Route Rules (#3192) ──────────────────────────
  {
    id: MISSING_AUTH_ROUTE_RULE_IDS.NODE_UNAUTHENTICATED_ROUTE,
    name: "Unauthenticated Mutating Node.js Route (Express / Fastify / Next.js)",
    category: "Authentication, CORS & Cookies",
    cwe: "CWE-862",
    severity: "MEDIUM",
    languages: ["TypeScript / JavaScript (Express, Fastify, Next.js Route Handlers)"],
    description:
      "Flags newly added POST, PUT, PATCH, and DELETE Express, Fastify, and Next.js Route Handlers lacking recognizable auth middleware (`requireAuth`, `getServerSession`, configurable `.secureflow.json` `authHelpers`) or explicit `@public` allowlist comments.",
    disableKey: `disabledRules: ["${MISSING_AUTH_ROUTE_RULE_IDS.NODE_UNAUTHENTICATED_ROUTE}"]`,
    familyFlag: "missingAuthRouteRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/missing-auth-express.vulnerable.ts",
      language: "typescript",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/missing-auth-express.safe.ts",
      language: "typescript",
    },
  },
  // ── Arbitrary File Upload Rules (#3193) ───────────────────────────────────
  {
    id: FILE_UPLOAD_RULE_IDS.NODE_UNSAFE_UPLOAD,
    name: "Node.js File Upload Missing Limits, Filter, or Using Client Filename",
    category: "Injection & Web Sinks",
    cwe: "CWE-434",
    severity: "HIGH",
    languages: ["JavaScript / TypeScript (Express, Multer, formidable, busboy)"],
    description:
      "Flags Multer, formidable, and busboy upload configs missing size limits or file filters, as well as storage paths built from `req.file.originalname` / `info.filename`, recommending server-generated names, size/MIME/magic-byte checks, and storing outside the web root.",
    disableKey: `disabledRules: ["${FILE_UPLOAD_RULE_IDS.NODE_UNSAFE_UPLOAD}"]`,
    familyFlag: "patternRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/file-upload-express.vulnerable.ts",
      language: "typescript",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/file-upload-express.safe.ts",
      language: "typescript",
    },
  },
  // ── WebSocket Origin & Authentication Rules (#3194) ───────────────────────
  {
    id: WEBSOCKET_RULE_IDS.NODE_NO_ORIGIN_OR_AUTH,
    name: "Node.js WebSocket Server Missing Origin Allowlist or Connect Authentication",
    category: "Authentication, CORS & Cookies",
    cwe: "CWE-1385",
    severity: "HIGH",
    languages: ["TypeScript / JavaScript (ws, socket.io, uWebSockets.js)"],
    description:
      "Flags `ws`, `socket.io`, and `uWebSockets.js` servers that accept WebSocket upgrades without validating both an explicit `Origin`/CORS allowlist and connect authentication, recommending `verifyClient`/`io.use`/`upgrade` remediation snippets.",
    disableKey: `disabledRules: ["${WEBSOCKET_RULE_IDS.NODE_NO_ORIGIN_OR_AUTH}"]`,
    familyFlag: "websocketRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/websocket-ws.vulnerable.ts",
      language: "typescript",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/websocket-ws.safe.ts",
      language: "typescript",
    },
  },
  {
    id: MASS_ASSIGNMENT_RULE_IDS.PYTHON_MASS_ASSIGNMENT,
    name: "Unfiltered Request Data in Python ORM Write (Mass Assignment)",
    category: "Injection & Web Sinks",
    cwe: "CWE-915",
    severity: "HIGH",
    languages: ["Python (Django ORM, SQLAlchemy / FastAPI)"],
    description:
      "Detects `Model.objects.create(**request.data)` and `Model(**request.json())` calls unpacking unfiltered request data, reporting sink, source, and allowlist/serializer remediation examples.",
    disableKey: `disabledRules: ["${MASS_ASSIGNMENT_RULE_IDS.PYTHON_MASS_ASSIGNMENT}"]`,
    familyFlag: "massAssignmentRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/mass-assignment-django.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/mass-assignment-django.safe.py",
      language: "python",
    },
  },
  {
    id: MISSING_AUTH_ROUTE_RULE_IDS.PYTHON_UNAUTHENTICATED_ROUTE,
    name: "Unauthenticated Mutating Python Route (Flask / FastAPI)",
    category: "Authentication, CORS & Cookies",
    cwe: "CWE-862",
    severity: "MEDIUM",
    languages: ["Python (Flask, FastAPI)"],
    description:
      "Flags newly added POST, PUT, PATCH, and DELETE Flask and FastAPI routes missing authentication decorators (`@login_required`), dependencies (`Depends(get_current_user)`), configurable `authHelpers`, or `@public` allowlist comments.",
    disableKey: `disabledRules: ["${MISSING_AUTH_ROUTE_RULE_IDS.PYTHON_UNAUTHENTICATED_ROUTE}"]`,
    familyFlag: "missingAuthRouteRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/missing-auth-fastapi.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/missing-auth-fastapi.safe.py",
      language: "python",
    },
  },
  {
    id: XXE_RULE_IDS.PHP_XXE,
    name: "PHP Unsafe libxml External Entity Loading (XXE)",
    category: "Injection & Web Sinks",
    cwe: "CWE-611",
    severity: "HIGH",
    languages: ["PHP (libxml, SimpleXML, DOMDocument)"],
    description:
      "Flags `libxml_disable_entity_loader(false)` and `LIBXML_NOENT` / `LIBXML_DTDLOAD` flags enabling external entity substitution.",
    disableKey: `disabledRules: ["${XXE_RULE_IDS.PHP_XXE}"]`,
    familyFlag: "patternRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/xxe-php.vulnerable.php",
      language: "php",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/xxe-php.safe.php",
      language: "php",
    },
  },
  {
    id: SSTI_RULE_IDS.NODE_SSTI,
    name: "Node.js Server-Side Template Injection (EJS / Pug / Handlebars / Eval Helpers)",
    category: "Injection & Web Sinks",
    cwe: "CWE-1336",
    severity: "HIGH",
    languages: ["JavaScript / TypeScript (EJS, Pug, Handlebars)"],
    description:
      "Detects `ejs.render`, `pug.render`, `handlebars.compile`, and eval-style template helpers called with request-derived or concatenated template source strings instead of static templates + data variables.",
    disableKey: `disabledRules: ["${SSTI_RULE_IDS.NODE_SSTI}"]`,
    familyFlag: "patternRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/ssti-ejs.vulnerable.ts",
      language: "typescript",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/ssti-ejs.safe.ts",
      language: "typescript",
    },
  },
  {
    id: FILE_UPLOAD_RULE_IDS.PYTHON_UNSAFE_UPLOAD,
    name: "Python File Upload Saved Without Sanitization or Validators",
    category: "Injection & Web Sinks",
    cwe: "CWE-434",
    severity: "HIGH",
    languages: ["Python (Flask, Django)"],
    description:
      "Flags Flask and Django uploads saved using client filenames without `secure_filename` / randomized server naming and size, MIME, or magic-byte validators, recommending out-of-web-root storage.",
    disableKey: `disabledRules: ["${FILE_UPLOAD_RULE_IDS.PYTHON_UNSAFE_UPLOAD}"]`,
    familyFlag: "patternRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/file-upload-flask.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/file-upload-flask.safe.py",
      language: "python",
    },
  },
  {
    id: WEBSOCKET_RULE_IDS.PYTHON_NO_ORIGIN_OR_AUTH,
    name: "Python WebSocket Route Missing Origin Validation or Connect Authentication",
    category: "Authentication, CORS & Cookies",
    cwe: "CWE-1385",
    severity: "HIGH",
    languages: ["Python (FastAPI, Starlette, Django Channels)"],
    description:
      "Flags FastAPI WebSocket routes and Django Channels consumers accepting connections without checking `Origin` against an allowlist and validating session/token authentication.",
    disableKey: `disabledRules: ["${WEBSOCKET_RULE_IDS.PYTHON_NO_ORIGIN_OR_AUTH}"]`,
    familyFlag: "websocketRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/websocket-fastapi.vulnerable.py",
      language: "python",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/websocket-fastapi.safe.py",
      language: "python",
    },
  },
  // ── AndroidManifest.xml Security Rules (#3195) ─────────────────────────────
  {
    id: ANDROID_MANIFEST_RULE_IDS.DEBUGGABLE_TRUE,
    name: "AndroidManifest Debuggable Application Enabled",
    category: "Error Handling & Debug Exposure",
    cwe: "CWE-489",
    severity: "HIGH",
    languages: ["AndroidManifest.xml"],
    description:
      'Flags `<application android:debuggable="true">` in `AndroidManifest.xml` (downgraded to `LOW` in debug/test source sets) and recommends removing it so release APKs/AABs remain non-debuggable.',
    disableKey: `disabledRules: ["${ANDROID_MANIFEST_RULE_IDS.DEBUGGABLE_TRUE}"]`,
    familyFlag: "androidManifestRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/android-manifest-debuggable.vulnerable.xml",
      language: "xml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/android-manifest-debuggable.safe.xml",
      language: "xml",
    },
  },
  {
    id: ANDROID_MANIFEST_RULE_IDS.ALLOW_BACKUP_NO_RULES,
    name: "AndroidManifest AllowBackup Enabled Without Backup Rules",
    category: "Authentication, CORS & Cookies",
    cwe: "CWE-926",
    severity: "MEDIUM",
    languages: ["AndroidManifest.xml"],
    description:
      'Flags `<application android:allowBackup="true">` when neither `android:fullBackupContent` nor `android:dataExtractionRules` is configured, and recommends disabling backups or adding explicit XML exclusion rules.',
    disableKey: `disabledRules: ["${ANDROID_MANIFEST_RULE_IDS.ALLOW_BACKUP_NO_RULES}"]`,
    familyFlag: "androidManifestRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/android-manifest-allow-backup.vulnerable.xml",
      language: "xml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/android-manifest-allow-backup.safe.xml",
      language: "xml",
    },
  },
  {
    id: ANDROID_MANIFEST_RULE_IDS.CLEARTEXT_TRAFFIC_TRUE,
    name: "AndroidManifest Cleartext Traffic Enabled",
    category: "Cryptography & Secrets",
    cwe: "CWE-319",
    severity: "HIGH",
    languages: ["AndroidManifest.xml"],
    description:
      'Flags `<application android:usesCleartextTraffic="true">` in `AndroidManifest.xml` (downgraded to `LOW` in debug/test source sets) and recommends enforcing HTTPS via `android:usesCleartextTraffic="false"` and `android:networkSecurityConfig`.',
    disableKey: `disabledRules: ["${ANDROID_MANIFEST_RULE_IDS.CLEARTEXT_TRAFFIC_TRUE}"]`,
    familyFlag: "androidManifestRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/android-manifest-cleartext.vulnerable.xml",
      language: "xml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/android-manifest-cleartext.safe.xml",
      language: "xml",
    },
  },
  {
    id: ANDROID_MANIFEST_RULE_IDS.EXPORTED_NO_JUSTIFICATION,
    name: "Exported Android Component Without Permission or Intent-Filter Justification",
    category: "Authentication, CORS & Cookies",
    cwe: "CWE-926",
    severity: "HIGH",
    languages: ["AndroidManifest.xml"],
    description:
      'Flags exported `<activity>`, `<activity-alias>`, `<service>`, or `<receiver>` elements (`android:exported="true"`) lacking an `android:permission` guard or `<intent-filter>` justification.',
    disableKey: `disabledRules: ["${ANDROID_MANIFEST_RULE_IDS.EXPORTED_NO_JUSTIFICATION}"]`,
    familyFlag: "androidManifestRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/android-manifest-exported.vulnerable.xml",
      language: "xml",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/android-manifest-exported.safe.xml",
      language: "xml",
    },
  },
  // ── Dependency Confusion & Misconfigured Registry Rules (#3198) ────────────
  {
    id: DEPENDENCY_CONFUSION_RULE_IDS.PIP_EXTRA_INDEX_URL,
    name: "Pip Secondary Package Index (--extra-index-url)",
    category: "Supply Chain & Dependencies",
    cwe: "CWE-427",
    severity: "HIGH",
    languages: ["pip.conf", "requirements.txt", "pyproject.toml", "Dockerfile"],
    description:
      "Flags `--extra-index-url`, `extra-index-url =`, and `PIP_EXTRA_INDEX_URL` settings that expose installs to PyPI dependency confusion while permitting single `--index-url` configurations, and recommends a single trusted index plus hash verification.",
    disableKey: `disabledRules: ["${DEPENDENCY_CONFUSION_RULE_IDS.PIP_EXTRA_INDEX_URL}"]`,
    familyFlag: "dependencyConfusionRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/dependency-confusion-pip.vulnerable.txt",
      language: "text",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/dependency-confusion-pip.safe.txt",
      language: "text",
    },
  },
  {
    id: DEPENDENCY_CONFUSION_RULE_IDS.NPM_SCOPED_NO_REGISTRY_MAPPING,
    name: "Scoped npm Package Missing Registry Mapping",
    category: "Supply Chain & Dependencies",
    cwe: "CWE-427",
    severity: "HIGH",
    languages: [".npmrc", "package.json", "Dockerfile"],
    description:
      "Detects scoped npm packages (`@scope/pkg`) referenced in `.npmrc`, `package.json`, or `Dockerfile` commands without an explicit `@scope:registry=` mapping, recommending scope mappings and lockfile integrity checks.",
    disableKey: `disabledRules: ["${DEPENDENCY_CONFUSION_RULE_IDS.NPM_SCOPED_NO_REGISTRY_MAPPING}"]`,
    familyFlag: "dependencyConfusionRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/dependency-confusion-npm.vulnerable.json",
      language: "json",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/dependency-confusion-npm.safe.json",
      language: "json",
    },
  },
  {
    id: DEPENDENCY_CONFUSION_RULE_IDS.UNSCOPED_PRIVATE_REGISTRY,
    name: "Unscoped Internal Package Alongside Private Registry",
    category: "Supply Chain & Dependencies",
    cwe: "CWE-427",
    severity: "HIGH",
    languages: [".npmrc", "package.json", "Dockerfile"],
    description:
      "Flags unscoped internal package names installed alongside private registry settings in `.npmrc`, `package.json`, or `Dockerfile`s, recommending organization scoping with `@scope:registry=`, a single trusted virtual index, and lockfile integrity checks.",
    disableKey: `disabledRules: ["${DEPENDENCY_CONFUSION_RULE_IDS.UNSCOPED_PRIVATE_REGISTRY}"]`,
    familyFlag: "dependencyConfusionRulesEnabled: false",
    vulnerableExample: {
      fixturePath: "src/lib/rules/fixtures/dependency-confusion-unscoped.vulnerable.dockerfile",
      language: "dockerfile",
    },
    safeExample: {
      fixturePath: "src/lib/rules/fixtures/dependency-confusion-unscoped.safe.dockerfile",
      language: "dockerfile",
    },
  },
];
