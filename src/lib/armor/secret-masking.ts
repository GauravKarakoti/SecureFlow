/**
 * Redaction for anything a finding carries out of the scanner.
 *
 * This is the last thing standing between a credential found in a repository
 * and a pull request comment that everyone with read access can see.
 *
 * Refinements (#591, #669):
 *  1. Expanded provider-specific secret patterns (GitLab, Azure, Vault, Discord, HuggingFace, Datadog, Bearer/Basic headers).
 *  2. False positive mitigation (UUIDs, hex color codes, SVG paths, tailwind/CSS classes, word-based long identifiers, mock/test placeholders, safe environment variables).
 *  3. Enhanced Shannon entropy and character-class distribution analysis.
 *  4. Transparent auditing helper `auditSecretMasking` for finding inspection and observability.
 */

import { maskWalletSecretsInText } from "./wallet-secrets";
import {
  inspectOutputForCanaryLeak,
  type CanaryMatchType,
} from "./canary-tripwire";

/** Kept verbatim: it is asserted on in tests and appears in stored findings. */
export const REDACTION_PLACEHOLDER = "[REDACTED_BY_THE_PROFESSOR]";

export interface MaskRule {
  /** Stable identifier, so a test can name the rule it is exercising. */
  id: string;
  pattern: RegExp;
  /** Defaults to replacing the whole match with the placeholder. */
  replace?: (match: string, ...groups: string[]) => string;
}

/**
 * Values that are obviously not credentials, so an assignment carrying one is
 * left alone.
 *
 * Two kinds of alternative, and the difference matters:
 *
 *  - Prefixes (`process.env`, `${`, `your_`, `mock_`, ...) mark the whole value
 *    as a lookup or a template however it continues.
 *  - Literals (`true`, `null`, `0`, `1`, `none`, `changeme`, ...) only mean
 *    "not a secret" when they are the entire value. Matched as prefixes, `0`
 *    and `1` exempted every value starting with either digit — one hex API key
 *    in eight, and passwords like `1qaz2wsx!QAZ` — from both the assignment
 *    rules and the entropy pass, and `true`/`none`/`null` did the same for
 *    `trueN0rth!2024` or `nonesuchP4ss`.
 */
export const NON_SECRET_VALUE =
  /^(?:process\.env\b|import\.meta(?:\.env)?\b|os\.(?:environ|getenv)\b|System\.getenv\b|Deno\.env\b|getenv\b|config\.(?:get|has)\b|secrets?\.\w+|vault\.\w+|env::var\b|\$\{|<|your[_-]|actual[_-]|placeholder|change[_-]me|replace[_-]me|xxx+|(?:localhost|127\.0\.0\.1|0\.0\.0\.0)\b|mock[_-]|fake[_-]|dummy[_-]|sample[_-]|example[_-]|test[_-]|temp[_-]|insert[_-]|your-api-key|YOUR_SECRET_KEY|(?:changeme|todo|none|null|undefined|true|false|0|1|""|'')$)/i;

/**
 * Identifier fragments that mark an assignment as secret-bearing.
 */
const SECRET_NAME =
  "(?:key|secret|token|password|passwd|pwd|credential|auth|apikey|api_key|private_key|access_key|client_secret|signing_key|encryption_key|refresh_token|id_token|access_token|webhook_secret|master_key)";

/**
 * Common non-secret UUID pattern to exclude from entropy redaction.
 */
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Color and CSS class tokens to exclude from entropy redaction.
 */
const COLOR_OR_CSS_TOKEN_REGEX =
  /^(?:#[0-9a-f]{3,8}|rgba?\([^)]+\)|hsla?\([^)]+\)|(?:bg|text|border|p|m|gap|flex|grid|col|row|rounded|shadow|w|h)-[a-z0-9/_-]+)$/i;

const RULES: readonly MaskRule[] = [
  // ── Connection strings ───────────────────────────────────────────────────
  {
    id: "db-uri-password",
    pattern:
      /((?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|rediss|amqp|amqps|nats(?:s|tls)?|ftp|ssh|smtp|clickhouse|cassandra|snowflake):\/\/[^/\s:]+:)([^/\s@]+)(@)/gi,
    replace: (_m, prefix, _pwd, at) => `${prefix}${REDACTION_PLACEHOLDER}${at}`,
  },
  {
    id: "internal-ip-address",
    pattern:
      /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g,
    replace: () => "[REDACTED_BY_THE_PROFESSOR:IP_ADDR]",
  },
  {
    id: "internal-domain-url",
    pattern:
      /(https?:\/\/)(?:[a-zA-Z0-9-]+\.)*(?:internal|local|corp|private|lan|cluster\.local)(?::\d+)?(\/[^\s"']*)?/gi,
    replace: (_m, scheme, path) => `${scheme}[REDACTED_BY_THE_PROFESSOR:INTERNAL_URL]${path || ""}`,
  },
  {
    id: "url-userinfo",
    pattern: /(:\/\/[^@\s/]*:)([^@\s/]+)(@)/g,
    replace: (_m, prefix, _pwd, at) => `${prefix}${REDACTION_PLACEHOLDER}${at}`,
  },
  {
    id: "adonet-connection-string",
    pattern: /((?:password|pwd)\s*=\s*)([^;\s"']+)/gi,
    replace: (match, prefix: string, value: string) =>
      NON_SECRET_VALUE.test(value) ? match : `${prefix}${REDACTION_PLACEHOLDER}`,
  },
  {
    id: "azure-storage-connection-string",
    pattern: /(AccountKey=)([a-zA-Z0-9+/]{86}==)/gi,
    replace: (_m, prefix) => `${prefix}${REDACTION_PLACEHOLDER}`,
  },

  // ── Private keys ─────────────────────────────────────────────────────────
  {
    id: "pem-private-key",
    pattern:
      /(-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)[\s\S]*?(-----END (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)/g,
    replace: (_m, begin, end) => `${begin}\n${REDACTION_PLACEHOLDER}\n${end}`,
  },
  {
    id: "pem-private-key-unterminated",
    pattern:
      /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----(?![\s\S]*-----END)[\s\S]*/g,
  },

  // ── Provider-prefixed keys, most specific first ──────────────────────────
  { id: "anthropic", pattern: /sk-ant-api\d*-[a-zA-Z0-9-_]{20,}/g },
  { id: "openai-project", pattern: /sk-proj-[a-zA-Z0-9-_]{20,}/g },
  { id: "openai", pattern: /sk-[a-zA-Z0-9-_]{32,}/g },
  { id: "github-pat-fine-grained", pattern: /github_pat_[a-zA-Z0-9_]{22,}/g },
  { id: "github-pat-classic", pattern: /ghp_[a-zA-Z0-9]{36,}/g },
  { id: "github-token", pattern: /gh[oprsu]_[a-zA-Z0-9]{36,}/g },
  { id: "gitlab-pat", pattern: /glpat-[a-zA-Z0-9\-_]{20,}/g },
  { id: "gitlab-pipeline-token", pattern: /glcbt-[a-zA-Z0-9\-_]{20,}/g },
  { id: "gitlab-deploy-token", pattern: /gldt-[a-zA-Z0-9\-_]{20,}/g },
  { id: "hashicorp-vault-token", pattern: /(?:hvs\.[a-zA-Z0-9_-]{24,}|s\.[a-zA-Z0-9_-]{24,})/g },
  { id: "huggingface-token", pattern: /hf_[a-zA-Z0-9]{24,}/g },
  { id: "replicate-token", pattern: /\br8_[A-Za-z0-9]{20,}\b/g },
  { id: "perplexity-api-key", pattern: /\bpplx-[A-Za-z0-9]{20,}\b/g },
  {
    id: "elevenlabs-api-key",
    pattern:
      /(?:((?:ELEVENLABS_API_KEY|ELEVEN_API_KEY|xi-api-key)["']?\s*[:=]\s*["']?)([A-Za-z0-9_-]{20,})(["']?)|\b(sk_[a-f0-9]{40,})\b)/gi,
    replace: (match, prefix?: string, val?: string, suffix?: string, bareSk?: string) =>
      bareSk ? REDACTION_PLACEHOLDER : `${prefix ?? ""}${REDACTION_PLACEHOLDER}${suffix ?? ""}`,
  },
  {
    id: "cohere-api-key",
    pattern:
      /((?:COHERE_API_KEY|CO_API_KEY|cohereApiKey)["']?\s*[:=]\s*["']?|cohere\.(?:Client|ClientV2)\(\s*(?:api_key\s*=\s*)?["'])([A-Za-z0-9_-]{20,})(["']?)/gi,
    replace: (_m, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim()) ? _m : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  {
    id: "mistral-api-key",
    pattern:
      /((?:MISTRAL_API_KEY|mistralApiKey)["']?\s*[:=]\s*["']?|Mistral(?:Client)?\(\s*(?:api_key\s*=\s*)?["'])([A-Za-z0-9_-]{20,})(["']?)/gi,
    replace: (_m, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim()) ? _m : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  {
    id: "discord-bot-token",
    pattern:
      /(?:Bot\s+|discord\s*[:=]\s*['"]?)[MNO][a-zA-Z0-9_-]{23,25}\.[a-zA-Z0-9_-]{6}\.[a-zA-Z0-9_-]{27,38}/g,
  },
  {
    id: "datadog-api-key",
    pattern: /(?:DD_API_KEY|datadog_api_key)\s*[:=]\s*['"]?([a-f0-9]{32})['"]?/gi,
    replace: (match, token: string) => match.replace(token, REDACTION_PLACEHOLDER),
  },
  { id: "stripe", pattern: /[sr]k_(?:live|test)_[a-zA-Z0-9]{24,}/g },
  { id: "slack", pattern: /xox[baprse]-[a-zA-Z0-9-]{10,}/g },
  {
    id: "slack-webhook",
    pattern: /(?<![\w.-])https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9_\-/]+/g,
  },
  { id: "aws-access-key-id", pattern: /(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}/g },
  { id: "google-api-key", pattern: /AIza[0-9A-Za-z\-_]{35}/g },
  { id: "sendgrid", pattern: /SG\.[A-Za-z0-9\-_]{16,}\.[A-Za-z0-9\-_]{16,}/g },
  { id: "npm-token", pattern: /npm_[A-Za-z0-9]{36}/g },
  { id: "twilio", pattern: /(?:AC|SK)[a-f0-9]{32}/g },
  { id: "alibaba-access-key-id", pattern: /\bLTAI[A-Za-z0-9]{16,24}\b/g },
  { id: "tencent-secret-id", pattern: /\bAKID[A-Za-z0-9]{32,}\b/g },
  { id: "huawei-ak", pattern: /\bHPUA[A-Z0-9]{16,}\b/g },
  {
    id: "huawei-basic-credentials",
    pattern: /(\bBasicCredentials\b[^\r\n]*?\b(?:ak|sk)\s*=\s*["'])(?!\[REDACTED)([^"'\r\n]+)/gi,
    replace: (_m, prefix) => `${prefix}${REDACTION_PLACEHOLDER}`,
  },
  { id: "atlassian-api-token", pattern: /\bATATT[A-Za-z0-9_-]{24,}\b/g },
  { id: "airtable-pat", pattern: /\bpat[A-Za-z0-9]{14}\.[a-f0-9]{32,64}\b/gi },
  {
    id: "hubspot-private-app-token",
    pattern:
      /\bpat-(?:na\d|eu\d|ap\d)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi,
  },
  { id: "salesforce-session-id", pattern: /\b00D[A-Za-z0-9]{12,15}![A-Za-z0-9._]{24,}\b/g },
  { id: "shopify-token", pattern: /\bshp(?:at|ca|pa|ss)_[a-f0-9]{32,}\b/gi },
  { id: "notion-token", pattern: /\b(?:ntn_[A-Za-z0-9]{32,}|secret_[A-Za-z0-9]{36,})\b/g },
  {
    id: "zendesk-email-token",
    pattern: /(\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\/token:)([A-Za-z0-9]{20,})/g,
    replace: (_m, prefix) => `${prefix}${REDACTION_PLACEHOLDER}`,
  },
  { id: "square-oauth-secret", pattern: /(?:sandbox-)?sq0cs[bp]-[A-Za-z0-9_-]{20,}/g },
  { id: "square-access-token", pattern: /\bEAAA[A-Za-z0-9_-]{40,}\b/g },
  { id: "cashfree-secret-key", pattern: /\bcfsk_ma_(?:prod|test)_[A-Za-z0-9_-]{16,}\b/g },
  { id: "adyen-api-key", pattern: /\bAQE[A-Za-z0-9+/=_-]{40,}\b/g },
  {
    id: "plaid-access-token",
    pattern:
      /\baccess-(?:production|sandbox|development)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi,
  },
  {
    id: "paypal-access-token",
    pattern: /\baccess_token\$(?:production|sandbox)\$[A-Za-z0-9_$-]{16,}\b/g,
  },
  { id: "databricks-pat", pattern: /dapi[a-f0-9]{32}(?:-\d+)?/gi },
  { id: "planetscale-token", pattern: /pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_=-]{16,}/g },
  { id: "supabase-secret-key", pattern: /sb_secret_[A-Za-z0-9_-]{20,}/g },
  // ── Package & Container Registry Publish Tokens (#2992) ──────────────────
  { id: "pypi-token", pattern: /\bpypi-[A-Za-z0-9_-]{24,}\b/g },
  { id: "rubygems-api-key", pattern: /\brubygems_[a-f0-9]{32,}\b/g },
  { id: "nuget-api-key", pattern: /\boy2[a-z0-9]{38,}\b/g },
  { id: "crates-io-token", pattern: /\bcio[A-Za-z0-9]{24,}\b/g },
  { id: "docker-hub-pat", pattern: /\bdckr_pat_[A-Za-z0-9_-]{20,}\b/g },
  {
    id: "registry-config-credential",
    pattern:
      /((?::rubygems_api_key:|ClearTextPassword["']?\s+value\s*=|PACKAGIST_(?:API_)?TOKEN|CARGO_REGISTRY_TOKEN|CRATES_IO_TOKEN|DOCKER_HUB_TOKEN|DOCKERHUB_TOKEN|NUGET_API_KEY|RUBYGEMS_API_KEY|PYPI_API_TOKEN)["']?\s*[:=]?\s*["']?)([A-Za-z0-9_.+/=-]{16,})(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  // ── Monitoring, Search & Analytics Admin Keys (#2994) ────────────────────
  { id: "new-relic-user-key", pattern: /\bNRAK-[A-Z0-9]{20,}\b/g },
  { id: "sentry-auth-token", pattern: /\bsntry[su]_[A-Za-z0-9=_-]{20,}/g },
  {
    id: "sentry-legacy-auth-token",
    pattern: /(SENTRY_AUTH_TOKEN\s*[:=]\s*["']?)([a-f0-9]{48,})(["']?)/gi,
    replace: (_m, prefix: string, _tok: string, suffix: string) =>
      `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  { id: "honeycomb-api-key", pattern: /\bhc[am]ik_[A-Za-z0-9]{16,}\b/g },
  {
    id: "honeycomb-contextual-key",
    pattern:
      /((?:HONEYCOMB_(?:API|ADMIN)_KEY|x-honeycomb-team)\s*[:=]\s*["']?)([A-Za-z0-9_-]{20,})(["']?)/gi,
    replace: (_m, prefix: string, _tok: string, suffix: string) =>
      `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  {
    id: "mapbox-secret-token",
    pattern: /\bsk\.eyJ1[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
  },
  {
    id: "algolia-admin-key",
    pattern:
      /((?:ALGOLIA_ADMIN(?:_API)?_KEY|algoliaAdmin(?:Api)?Key)\s*[:=]\s*["']?)([A-Za-z0-9]{20,})(["']?)/gi,
    replace: (_m, prefix: string, _tok: string, suffix: string) =>
      `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  {
    id: "mixpanel-service-secret",
    pattern:
      /((?:MIXPANEL_SERVICE_ACCOUNT_SECRET|MIXPANEL_API_SECRET|mixpanelServiceAccountSecret|mixpanelApiSecret)\s*[:=]\s*["']?)([A-Za-z0-9._-]{16,})(["']?)/gi,
    replace: (_m, prefix: string, _tok: string, suffix: string) =>
      `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  {
    id: "launchdarkly-sdk-key",
    pattern: /\bsdk-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi,
  },
  { id: "posthog-personal-api-key", pattern: /\bphx_[A-Za-z0-9_-]{24,}\b/g },
  // ── Framework Configuration Credentials (#3065) ──────────────────────────
  {
    id: "aspnet-machine-key",
    pattern:
      /(\b(?:validationKey|decryptionKey)\s*=\s*["'])(?!AutoGenerate)([A-Za-z0-9+/=_-]{16,128})(["'])/gi,
    replace: (_m, prefix: string, _val: string, suffix: string) =>
      `${prefix}${REDACTION_PLACEHOLDER}${suffix}`,
  },
  {
    id: "spring-config-secret-property",
    pattern:
      /(\b(?:spring\.(?:datasource|redis|mail|rabbitmq|ldap)\.[a-z0-9._-]*password|spring\.security\.oauth2\.[a-z0-9._-]*client-secret|jwt\.secret)\s*[:=]\s*["']?)(?!\$\{)([^\s"'`\r\n#;]{6,256})(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  // ── Social & Gaming Platform App Secrets (#3067) ─────────────────────────
  { id: "x-twitter-bearer-token", pattern: /\bA{10,30}[B-Za-z0-9%_-][A-Za-z0-9%_-]{23,160}\b/g },
  {
    id: "social-gaming-explicit-secret",
    pattern:
      /((?:(?:FACEBOOK|FB)_(?:APP_)?SECRET|facebookAppSecret|fbAppSecret|(?:TWITTER|X)_(?:API_SECRET(?:_KEY)?|CONSUMER_SECRET|ACCESS_TOKEN_SECRET|BEARER_TOKEN|CLIENT_SECRET)|LINKEDIN_(?:CLIENT_SECRET|SECRET)|TWITCH_(?:CLIENT_SECRET|APP_SECRET|OAUTH_TOKEN)|STEAM_(?:WEB_)?API_KEY|STEAMWORKS_(?:WEB_)?API_KEY|DISCORD_(?:CLIENT_SECRET|OAUTH_SECRET))["']?\s*[:=]\s*["']?)([A-Za-z0-9%+/=_-]{14,180}|oauth:[a-z0-9]{24,64})(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  // ── Application Framework Session & Encryption Secrets (#3066) ───────────
  {
    id: "django-insecure-key",
    pattern: /\bdjango-insecure-[A-Za-z0-9_@.+=-]{16,}\b/g,
  },
  {
    id: "framework-session-salt-or-key",
    pattern:
      /((?:WP_(?:AUTH|SECURE_AUTH|LOGGED_IN|NONCE)_(?:KEY|SALT)|AUTH_KEY|SECURE_AUTH_KEY|LOGGED_IN_KEY|NONCE_KEY|AUTH_SALT|SECURE_AUTH_SALT|LOGGED_IN_SALT|NONCE_SALT|APP_KEY|RAILS_MASTER_KEY|secret_key_base)["']?\s*[:=]\s*["']?)(?!put your unique phrase here)(?!SomeRandomString)([A-Za-z0-9+/=:_-]{16,256})(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  // ── Google OAuth Client Secret (#3068) ───────────────────────────────────
  { id: "google-oauth-client-secret", pattern: /\bGOCSPX-[A-Za-z0-9_-]{20,}\b/g },
  // ── DNS & CDN Provider Tokens (#3069) ────────────────────────────────────
  {
    id: "cloudflare-api-credential",
    pattern:
      /((?:CLOUDFLARE_(?:API_TOKEN|API_KEY|GLOBAL_API_KEY|AUTH_KEY|DNS_API_TOKEN|WORKERS_API_TOKEN)|CF_(?:API_TOKEN|API_KEY|GLOBAL_API_KEY|AUTH_KEY)|X-Auth-Key)["']?\s*[:=]\s*["']?)([A-Za-z0-9_-]{24,80}|[a-f0-9]{37})(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  // ── Broker & Search Engine Credentials (#3070) ───────────────────────────
  { id: "nats-nkey-seed", pattern: /\bS[UAO][A-Z2-7]{52,60}\b/g },
  {
    id: "nats-explicit-secret",
    pattern:
      /((?:NATS_(?:TOKEN|AUTH_TOKEN|USER_JWT|NKEY_SEED|SEED|PASSWORD|CREDS_CONTENT)|natsToken)\s*[:=]\s*["']?)([^\s"'`\r\n#;]{12,256})(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  {
    id: "godaddy-sso-key",
    pattern: /(\bsso-key[ \t]+)[A-Za-z0-9_-]{16,64}:[A-Za-z0-9_-]{16,64}\b/g,
    replace: (_m, prefix: string) => `${prefix}${REDACTION_PLACEHOLDER}`,
  },
  {
    id: "godaddy-api-credential",
    pattern:
      /((?:GODADDY_(?:API_KEY|API_SECRET|KEY|SECRET)|godaddy_?api_?(?:key|secret))["']?\s*[:=]\s*["']?)([A-Za-z0-9+/=_-]{16,128})(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  // ── Auth Provider & Headless CMS Secrets (#3071) ─────────────────────────
  {
    id: "clerk-secret-key",
    pattern:
      /((?:CLERK_(?:BACKEND_)?(?:SECRET|API)_KEY|clerkSecretKey|clerk_secret_key)\s*[:=]\s*["']?)([^\s"'`\r\n#;]{16,256})(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim()) || /^pk_(?:live|test)_/i.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  {
    id: "cognito-client-secret",
    pattern:
      /((?:AWS_)?COGNITO_(?:APP_)?CLIENT_SECRET\s*[:=]\s*["']?|cognitoClientSecret\s*[:=]\s*["']?)([^\s"'`\r\n#;]{16,256})(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  {
  // ── Cryptocurrency Exchange API Keys & Secrets (#3072) ───────────────────
  {
    id: "binance-exchange-credential",
    pattern:
      /((?:BINANCE(?:_TESTNET|_FUTURES|_US)?_(?:API_KEY|KEY|API_SECRET|SECRET_KEY|SECRET|PRIVATE_KEY)|binance_?(?:api_?key|api_?secret|secret_?key))\s*[:=]\s*["']?)([A-Za-z0-9+/=_-]{16,256}|-----BEGIN[ \t]+(?:RSA[ \t]+|EC[ \t]+)?PRIVATE[ \t]+KEY-----[^\r\n]*)(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  {
    id: "namecheap-api-key",
    pattern:
      /((?:NAMECHEAP_(?:API_KEY|KEY|SANDBOX_API_KEY)|NC_API_KEY|namecheap_?api_?key)["']?\s*[:=]\s*["']?)([a-f0-9]{32}|[A-Za-z0-9_-]{24,64})(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  {
    id: "keycloak-client-secret",
    pattern:
      /((?:KEYCLOAK|KC)_CLIENT_SECRET\s*[:=]\s*["']?|keycloakClientSecret\s*[:=]\s*["']?)([^\s"'`\r\n#;]{16,256})(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  { id: "contentful-cma-token", pattern: /\bCFPAT-[A-Za-z0-9_-]{32,}\b/g },
  {
    id: "contentful-explicit-cma-token",
    pattern:
      /((?:CONTENTFUL_(?:MANAGEMENT|CMA|PERSONAL_ACCESS)_TOKEN|contentfulManagementToken)\s*[:=]\s*["']?)([^\s"'`\r\n#;]{20,256})(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  {
    id: "fastly-api-token",
    pattern:
      /((?:FASTLY_(?:API_TOKEN|API_KEY|KEY|TOKEN)|Fastly-Key|fastly_?api_?(?:token|key))["']?\s*[:=]\s*["']?)([A-Za-z0-9_-]{24,80})(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  { id: "sanity-write-token", pattern: /\bsk[A-Za-z0-9]{100,240}\b/g },
  {
    id: "sanity-explicit-token",
    pattern:
      /((?:SANITY_(?:API_|WRITE_|AUTH_)?TOKEN|sanityApiToken)\s*[:=]\s*["']?)([^\s"'`\r\n#;]{20,256})(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  {
    id: "akamai-akab-credential",
    pattern: /\bakab-[A-Za-z0-9+/=_-]{12,120}(?![A-Za-z0-9-]*\.(?:luna|purge)\.akamaiapis\.net)\b/g,
  },
  {
    id: "akamai-edgegrid-credential",
    pattern:
      /((?:AKAMAI_(?:CLIENT_SECRET|ACCESS_TOKEN|CLIENT_TOKEN|EDGEGRID_SECRET)|EDGEGRID_(?:CLIENT_SECRET|ACCESS_TOKEN|CLIENT_TOKEN)|client_secret|access_token|client_token)["']?\s*[:=]\s*["']?)(akab-[A-Za-z0-9+/=_-]{12,120}|[A-Za-z0-9+/]{32,128}={0,2})(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  {
    id: "meilisearch-api-key",
    pattern:
      /((?:MEILISEARCH|MEILI)_(?:MASTER|ADMIN|PRIVATE|SEARCH(?:_ONLY)?|API)_KEY\s*[:=]\s*["']?)([^\s"'`\r\n#;]{12,256})(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  {
    id: "strapi-api-token",
    pattern:
      /((?:STRAPI_(?:API_|ADMIN_)?TOKEN|STRAPI_ADMIN_JWT_SECRET|STRAPI_JWT_SECRET|strapiApiToken)\s*[:=]\s*["']?)([^\s"'`\r\n#;]{20,256})(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  {
    id: "coinbase-cdp-key-path",
    pattern:
      /\borganizations\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/apiKeys\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi,
  },
  {
    id: "coinbase-exchange-credential",
    pattern:
      /((?:COINBASE(?:_PRO|_CDP|_ADVANCED)?_(?:API_KEY|ACCESS_KEY|KEY_NAME|API_KEY_NAME|API_SECRET|SECRET_KEY|SECRET|ACCESS_SECRET|PRIVATE_KEY)|COINBASE_KEY|CB_ACCESS_KEY|CB_API_KEY|CB_ACCESS_SECRET|CB_API_SECRET|coinbase_?(?:api_?key|api_?secret|private_?key))\s*[:=]\s*["']?)([^\s"'`\r\n#;]{16,256}|-----BEGIN[ \t]+(?:EC[ \t]+|RSA[ \t]+)?PRIVATE[ \t]+KEY-----[^\r\n]*)(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  {
    id: "typesense-api-key",
    pattern:
      /((?:TYPESENSE_(?:ADMIN_API|ADMIN|MASTER|BOOTSTRAP|SEARCH(?:_ONLY)?|API)_KEY|X-TYPESENSE-API-KEY)\s*[:=]\s*["']?)([^\s"'`\r\n#;]{12,256})(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  {
    id: "kraken-exchange-credential",
    pattern:
      /((?:KRAKEN(?:_FUTURES)?_(?:API_KEY|KEY|PUBLIC_KEY|API_SECRET|SECRET_KEY|SECRET|PRIVATE_KEY)|kraken_?(?:api_?key|api_?secret|private_?key))\s*[:=]\s*["']?)([A-Za-z0-9+/=_-]{20,256})(["']?)/gi,
    replace: (match, prefix: string, value: string, suffix: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${REDACTION_PLACEHOLDER}${suffix || ""}`,
  },
  { id: "jwt", pattern: /eyJ[a-zA-Z0-9-_]{8,}\.[a-zA-Z0-9-_]{8,}\.[a-zA-Z0-9-_]+/g },
  { id: "jwt-header-only", pattern: /eyJhbGciOi[a-zA-Z0-9-_]{20,}/g },

  // ── Authorization Headers ────────────────────────────────────────────────
  {
    id: "auth-header-bearer",
    pattern: /((?:Authorization|Proxy-Authorization)\s*:\s*Bearer\s+)([a-zA-Z0-9\-_.+/=]{20,})/gi,
    replace: (_m, prefix) => `${prefix}${REDACTION_PLACEHOLDER}`,
  },
  {
    id: "auth-header-apikey",
    pattern: /((?:Authorization|Proxy-Authorization)\s*:\s*ApiKey\s+)([a-zA-Z0-9\-_.+/=]{16,})/gi,
    replace: (_m, prefix) => `${prefix}${REDACTION_PLACEHOLDER}`,
  },
  {
    id: "elasticsearch-apikey-header",
    pattern: /\b(ApiKey\s+)([A-Za-z0-9+/=_-]{24,})/g,
    replace: (_m, prefix) => `${prefix}${REDACTION_PLACEHOLDER}`,
  },
  {
    id: "mongodb-atlas-curl-key-u-first",
    pattern:
      /((?:^|\s)-u\s+["']?[^:\s"']+:)(?!\[REDACTED)([^@\s"']+)(["']?[^\r\n]*cloud\.mongodb\.com\/api\/atlas)/gi,
    replace: (_m, prefix, _pwd, suffix) => `${prefix}${REDACTION_PLACEHOLDER}${suffix}`,
  },
  {
    id: "mongodb-atlas-curl-key-url-first",
    pattern:
      /(\bcloud\.mongodb\.com\/api\/atlas[^\r\n]*?\s-u\s+["']?[^:\s"']+:)(?!\[REDACTED)([^@\s"']+)/gi,
    replace: (_m, prefix) => `${prefix}${REDACTION_PLACEHOLDER}`,
  },
  {
    id: "auth-header-basic",
    pattern: /((?:Authorization|Proxy-Authorization)\s*:\s*Basic\s+)([a-zA-Z0-9+/=]{16,})/gi,
    replace: (_m, prefix) => `${prefix}${REDACTION_PLACEHOLDER}`,
  },
  {
    id: "scaleway-x-auth-token",
    pattern:
      /(["']?\bX-Auth-Token["']?\s*:\s*["']?)(?!\[REDACTED)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[^\s"'\r\n;,]{20,})/gi,
    replace: (_m, prefix) => `${prefix}${REDACTION_PLACEHOLDER}`,
  },
  {
    id: "auth-header-okta-ssws",
    pattern: /(\b(?:Authorization\s*:\s*)?SSWS\s+)([A-Za-z0-9_-]{24,})/gi,
    replace: (_m, prefix) => `${prefix}${REDACTION_PLACEHOLDER}`,
  },
  {
    id: "shopify-access-token-header",
    pattern: /(\bX-Shopify-Access-Token\s*:\s*)(?!\[REDACTED)([^\s"'\r\n;,]{12,})/gi,
    replace: (_m, prefix) => `${prefix}${REDACTION_PLACEHOLDER}`,
  },
  {
    id: "gateway-secret-header",
    pattern: /((?:X-API-Key|x-client-secret)\s*:\s*)(?!\[REDACTED)([^\s"'\r\n;,]{10,})/gi,
    replace: (_m, prefix) => `${prefix}${REDACTION_PLACEHOLDER}`,
  },

  // ── Generic assignments ──────────────────────────────────────────────────
  {
    id: "quoted-secret-assignment",
    pattern: new RegExp(
      `([\\w.$\\[\\]'"-]*${SECRET_NAME}[\\w.$\\[\\]'"-]*\\s*[:=]\\s*)(["'\`])([^"'\`\\n]{4,})\\2`,
      "gi",
    ),
    replace: (match, prefix: string, quote: string, value: string) =>
      NON_SECRET_VALUE.test(value.trim())
        ? match
        : `${prefix}${quote}${REDACTION_PLACEHOLDER}${quote}`,
  },
  {
    id: "bare-secret-assignment",
    pattern: new RegExp(`([\\w.$-]*${SECRET_NAME}[\\w.$-]*=)([^\\s"'\`;,)]{4,})`, "gi"),
    replace: (match, prefix: string, value: string) =>
      NON_SECRET_VALUE.test(value.trim()) ? match : `${prefix}${REDACTION_PLACEHOLDER}`,
  },
];

/** Minimum length before a token is considered for the entropy check. */
const ENTROPY_MIN_LENGTH = 24;

/** Shannon entropy in bits per character threshold. */
const ENTROPY_THRESHOLD = 3.5;

/** Characters a credential candidate is built from. */
const ENTROPY_CANDIDATE = /[A-Za-z0-9+=_-]{24,}/g;

/** Shannon entropy of `value`, in bits per character. */
export function shannonEntropy(value: string): number {
  if (!value) return 0;

  const frequencies = new Map<string, number>();
  for (const char of value) {
    frequencies.set(char, (frequencies.get(char) ?? 0) + 1);
  }

  let entropy = 0;
  for (const count of frequencies.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }

  return entropy;
}

/**
 * Checks if a candidate token consists predominantly of English word fragments
 * (e.g. camelCase identifier or hyphenated words) rather than high-entropy secret bits.
 */
export function isWordBasedIdentifier(token: string): boolean {
  if (!token || token.length < 16) return false;

  // If token has typical word syllables or camelCase transitions without random symbol entropy
  const words = token.split(/(?=[A-Z])|[_-]/).filter(Boolean);
  if (words.length >= 3) {
    const allWordLike = words.every((w) => w.length >= 2 && /^[a-zA-Z]+$/.test(w));
    if (allWordLike) return true;
  }

  // Count vowel ratio in purely alphabetic tokens
  if (/^[a-zA-Z]+$/.test(token)) {
    const vowels = (token.match(/[aeiouyAEIOUY]/g) || []).length;
    const vowelRatio = vowels / token.length;
    if (vowelRatio >= 0.28 && vowelRatio <= 0.65) {
      return true;
    }
  }

  return false;
}

/**
 * Whether `token` looks like credential material rather than a long name or safe token.
 */
export function looksLikeCredential(token: string): boolean {
  if (!token || token.length < ENTROPY_MIN_LENGTH) return false;

  // Filter known non-secret false positives
  if (UUID_REGEX.test(token)) return false;
  if (COLOR_OR_CSS_TOKEN_REGEX.test(token)) return false;
  if (NON_SECRET_VALUE.test(token)) return false;
  if (isWordBasedIdentifier(token)) return false;

  const hasLower = /[a-z]/.test(token);
  const hasUpper = /[A-Z]/.test(token);
  const hasDigit = /[0-9]/.test(token);

  const isLongHex = token.length >= 32 && /^[a-f0-9]+$/i.test(token);
  const isMixedAlphanumeric = hasDigit && hasLower && hasUpper;
  const isBase64Blob = token.length >= 32 && /[+=]/.test(token) && (hasLower || hasUpper);

  if (!isLongHex && !isMixedAlphanumeric && !isBase64Blob) return false;

  return shannonEntropy(token) >= ENTROPY_THRESHOLD;
}

/**
 * Redact high-entropy tokens the named rules did not recognise.
 */
export function maskHighEntropyTokens(text: string): string {
  if (!text) return text;

  return text.replace(ENTROPY_CANDIDATE, (token) =>
    looksLikeCredential(token) ? REDACTION_PLACEHOLDER : token,
  );
}

/**
 * Apply the named rules only.
 */
export function maskKnownSecretFormats(text: string): string {
  if (!text) return text;

  let sanitized = text;
  for (const rule of RULES) {
    sanitized = rule.replace
      ? sanitized.replace(
          rule.pattern,
          rule.replace as (substring: string, ...args: unknown[]) => string,
        )
      : sanitized.replace(rule.pattern, REDACTION_PLACEHOLDER);
  }

  return maskWalletSecretsInText(sanitized, REDACTION_PLACEHOLDER);
}

/**
 * Redact known secret formats and high-entropy strings.
 */
export function maskSecrets(text: string): string {
  if (!text) return text;
  return maskHighEntropyTokens(maskKnownSecretFormats(text));
}

/**
 * The full pass for anything a finding carries out of the scanner.
 */
export function maskFindingText(text: unknown): string {
  if (typeof text !== "string") return "";
  return maskSecrets(text);
}

export interface SecretMaskingAuditResult {
  originalText: string;
  maskedText: string;
  containsMaskedSecrets: boolean;
  appliedRuleIds: string[];
  entropyRedactedTokenCount: number;
}

/**
 * Audit and inspect secret masking application for a given text snippet.
 */
export function auditSecretMasking(text: string): SecretMaskingAuditResult {
  if (!text) {
    return {
      originalText: "",
      maskedText: "",
      containsMaskedSecrets: false,
      appliedRuleIds: [],
      entropyRedactedTokenCount: 0,
    };
  }

  const appliedRuleIds: string[] = [];
  let intermediate = text;

  for (const rule of RULES) {
    const before = intermediate;
    intermediate = rule.replace
      ? intermediate.replace(
          rule.pattern,
          rule.replace as (substring: string, ...args: unknown[]) => string,
        )
      : intermediate.replace(rule.pattern, REDACTION_PLACEHOLDER);

    if (intermediate !== before) {
      appliedRuleIds.push(rule.id);
    }
  }

  const afterWalletMask = maskWalletSecretsInText(intermediate, REDACTION_PLACEHOLDER);
  if (afterWalletMask !== intermediate) {
    appliedRuleIds.push("wallet-secret");
    intermediate = afterWalletMask;
  }

  let entropyTokens = 0;
  const finalMasked = intermediate.replace(ENTROPY_CANDIDATE, (token) => {
    if (looksLikeCredential(token)) {
      entropyTokens++;
      return REDACTION_PLACEHOLDER;
    }
    return token;
  });

  return {
    originalText: text,
    maskedText: finalMasked,
    containsMaskedSecrets: finalMasked.includes(REDACTION_PLACEHOLDER),
    appliedRuleIds,
    entropyRedactedTokenCount: entropyTokens,
  };
}

/**
 * Pre-computation masking layer for incoming file diffs and snippets.
 * Ensures hardcoded secrets, proprietary variables, and credentials are obfuscated
 * before transmitting content to third-party LLMs or enterprise endpoints.
 */
export function maskIngressFileContent(
  fileContent: string,
  options?: {
    enableEntropyScrubbing?: boolean;
    enableRegexRedaction?: boolean;
    enableTargetedContextIsolation?: boolean;
  },
): string {
  if (!fileContent) return fileContent;

  const opts = {
    enableEntropyScrubbing: true,
    enableRegexRedaction: true,
    enableTargetedContextIsolation: false,
    ...options,
  };

  let processed = fileContent;

  if (opts.enableRegexRedaction) {
    processed = maskKnownSecretFormats(processed);
  }

  if (opts.enableEntropyScrubbing) {
    processed = maskHighEntropyTokens(processed);
  }

  if (opts.enableTargetedContextIsolation) {
    // Isolate function definitions, class definitions, exported entities, or changed hunks
    const lines = processed.split("\n");
    const targetedLines = lines.filter(
      (line) =>
        line.startsWith("+") ||
        line.startsWith("-") ||
        line.startsWith("@@") ||
        /^\s*(?:export|function|const|let|var|class|interface|type|public|private|async)\b/.test(
          line,
        ),
    );
    if (targetedLines.length > 0) {
      processed = targetedLines.join("\n");
    }
  }

  return processed;
}

export interface MaskedModelOutputResult {
  sanitizedText: string;
  canaryLeaked: boolean;
  matchType?: CanaryMatchType;
  redactedCanaryCount: number;
}

export function maskAndVerifyModelOutput(
  modelOutput: string,
  canaryToken?: string,
): MaskedModelOutputResult {
  const masked = maskKnownSecretFormats(modelOutput);
  if (!canaryToken) {
    return {
      sanitizedText: masked,
      canaryLeaked: false,
      redactedCanaryCount: 0,
    };
  }
  const inspection = inspectOutputForCanaryLeak(masked, canaryToken);
  return {
    sanitizedText: inspection.sanitizedText,
    canaryLeaked: inspection.leaked,
    matchType: inspection.matchType,
    redactedCanaryCount: inspection.redactedCount,
  };
}
