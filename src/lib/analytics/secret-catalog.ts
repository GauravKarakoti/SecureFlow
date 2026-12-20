/**
 * Canonical Secret Type & Provider Catalog (#3006).
 *
 * Kept pure (free of server-only or Prisma imports) so both server analytics
 * aggregators, `/dashboard/findings` query filters, and client UI components
 * share the same secret taxonomy without duplicating lists.
 */

export interface SecretTypeDefinition {
  /** Stable kebab-case identifier usable in URL query params and API filters. */
  readonly id: string;
  /** Human-readable credential type label. */
  readonly label: string;
  /** Cloud, VCS, SaaS, or infrastructure provider name. */
  readonly provider: string;
  /** Lowercased tokens/identifiers matched in complianceTags, rule tags, or explanations (never raw secret values). */
  readonly matchTerms: readonly string[];
}

export const SECRET_TYPE_CATALOG: readonly SecretTypeDefinition[] = [
  {
    id: "aws-access-key-id",
    label: "AWS Access Key ID",
    provider: "AWS",
    matchTerms: [
      "aws-access-key-id",
      "aws access key",
      "aws secret",
      "aws_access_key",
      "aws_secret",
    ],
  },
  {
    id: "github-token",
    label: "GitHub Token",
    provider: "GitHub",
    matchTerms: ["github-token", "github-pat", "github token", "github pat", "github fine-grained"],
  },
  {
    id: "gitlab-token",
    label: "GitLab Token",
    provider: "GitLab",
    matchTerms: ["gitlab-pat", "gitlab-pipeline-token", "gitlab-deploy-token", "gitlab"],
  },
  {
    id: "slack-token",
    label: "Slack Token & Webhook",
    provider: "Slack",
    matchTerms: ["slack-token", "slack-webhook", "slack token", "slack webhook", "slack bot"],
  },
  {
    id: "stripe-key",
    label: "Stripe API Key",
    provider: "Stripe",
    matchTerms: ["stripe", "stripe_secret", "stripe_live"],
  },
  {
    id: "openai-key",
    label: "OpenAI API Key",
    provider: "OpenAI",
    matchTerms: ["openai-project", "openai"],
  },
  {
    id: "anthropic-key",
    label: "Anthropic API Key",
    provider: "Anthropic",
    matchTerms: ["anthropic", "claude api key"],
  },
  {
    id: "google-api-key",
    label: "Google / Firebase API Key",
    provider: "Google Cloud",
    matchTerms: ["google-api-key", "google api key", "firebase", "gcp", "service-account"],
  },
  {
    id: "azure-storage-key",
    label: "Azure Storage / Service Key",
    provider: "Azure",
    matchTerms: ["azure-storage", "azure storage", "azure"],
  },
  {
    id: "hashicorp-vault-token",
    label: "HashiCorp Vault Token",
    provider: "HashiCorp Vault",
    matchTerms: ["hashicorp-vault", "vault token", "hashicorp"],
  },
  {
    id: "huggingface-token",
    label: "HuggingFace Token",
    provider: "HuggingFace",
    matchTerms: ["huggingface", "hugging face"],
  },
  {
    id: "discord-bot-token",
    label: "Discord Bot Token",
    provider: "Discord",
    matchTerms: ["discord-bot-token", "discord bot", "discord"],
  },
  {
    id: "datadog-api-key",
    label: "Datadog API Key",
    provider: "Datadog",
    matchTerms: ["datadog-api-key", "datadog", "dd_api_key"],
  },
  {
    id: "sendgrid-api-key",
    label: "SendGrid API Key",
    provider: "SendGrid",
    matchTerms: ["sendgrid"],
  },
  {
    id: "npm-token",
    label: "npm Access Token",
    provider: "npm",
    matchTerms: ["npm-token", "npm token", "npm_token"],
  },
  {
    id: "twilio-key",
    label: "Twilio Credential",
    provider: "Twilio",
    matchTerms: ["twilio"],
  },
  {
    id: "pem-private-key",
    label: "PEM / SSH Private Key",
    provider: "Cryptographic Key",
    matchTerms: ["pem-private-key", "pem private key", "private key", "ssh key", "rsa key"],
  },
  {
    id: "jwt-secret",
    label: "JWT / Signing Secret",
    provider: "JWT",
    matchTerms: [
      "jwt-header-only",
      "jwt_secret",
      "jwt token",
      "jwt secret",
      "json web token",
      "jwt",
    ],
  },
  {
    id: "db-uri-password",
    label: "Database Connection Credential",
    provider: "Database",
    matchTerms: [
      "db-uri-password",
      "adonet-connection-string",
      "database_url",
      "postgres",
      "mongodb",
      "mysql",
      "redis",
      "connection string",
    ],
  },
  {
    id: "wallet-seed-phrase",
    label: "BIP-39 Wallet Seed Phrase",
    provider: "Crypto Wallet",
    matchTerms: [
      "bip-39",
      "bip39",
      "seed phrase",
      "recovery phrase",
      "mnemonic",
      "sec_wallet_bip39",
    ],
  },
  {
    id: "wallet-private-key",
    label: "Crypto Wallet Private Key",
    provider: "Crypto Wallet",
    matchTerms: [
      "bitcoin-wif",
      "ethereum-private-key",
      "bitcoin wif",
      "ethereum private",
      "sec_wallet_",
    ],
  },
  {
    id: "postman-har-credential",
    label: "API Collection / HAR Credential",
    provider: "API / Capture",
    matchTerms: ["sec_postman", "sec_har", "postman", "har credential", "har cookie"],
  },
  {
    id: "client-exposed-secret",
    label: "Client-Exposed Env Secret",
    provider: "Frontend Config",
    matchTerms: ["client-exposed", "sec_client_secret", "next_public_", "vite_", "react_app_"],
  },
  {
    id: "notebook-secret",
    label: "Jupyter Notebook Secret",
    provider: "Notebook",
    matchTerms: ["sec_notebook", "notebook"],
  },
  {
    id: "auth-header-credential",
    label: "HTTP Authorization Header",
    provider: "HTTP Auth",
    matchTerms: ["auth-header-bearer", "auth-header-basic", "bearer token", "authorization header"],
  },
  {
    id: "generic-secret-assignment",
    label: "Generic Secret / Password",
    provider: "Generic",
    matchTerms: [
      "quoted-secret-assignment",
      "bare-secret-assignment",
      "hardcoded secret",
      "hardcoded password",
      "api key",
      "credential",
    ],
  },
];

export const SECRET_TYPE_MAP: ReadonlyMap<string, SecretTypeDefinition> = new Map(
  SECRET_TYPE_CATALOG.map((entry) => [entry.id, entry]),
);

const DEFAULT_SECRET_DEFINITION = SECRET_TYPE_MAP.get("generic-secret-assignment")!;

export function isValidSecretType(secretType: string | null | undefined): boolean {
  if (!secretType) return false;
  return SECRET_TYPE_MAP.has(secretType.trim().toLowerCase());
}

export function getSecretTypeDefinition(secretType: string): SecretTypeDefinition | null {
  return SECRET_TYPE_MAP.get(secretType.trim().toLowerCase()) ?? null;
}

const SECRET_CLASS_TAG_HINTS = [
  "SEC_WALLET_",
  "SEC_POSTMAN_",
  "SEC_HAR_",
  "SEC_NOTEBOOK_",
  "SEC_CLIENT_SECRET_",
];

/**
 * Returns true if the persisted finding represents a leaked secret / credential.
 */
export function isSecretFindingRecord(finding: {
  type?: string | null;
  cwe?: string | null;
  tag?: string | null;
  complianceTags?: readonly string[] | null;
  explanation?: string | null;
}): boolean {
  const upperType = String(finding.type ?? "")
    .trim()
    .toUpperCase();
  if (
    upperType === "SECRET" ||
    upperType === "SECRETS" ||
    upperType.includes("SECRET") ||
    upperType.includes("CREDENTIAL")
  ) {
    return true;
  }

  const tags = [finding.tag ?? "", ...(finding.complianceTags ?? [])]
    .map((t) => String(t).trim().toUpperCase())
    .filter(Boolean);

  return tags.some((tag) => SECRET_CLASS_TAG_HINTS.some((prefix) => tag.startsWith(prefix)));
}

/**
 * Classifies a secret finding into its canonical `SecretTypeDefinition` using
 * safe metadata fields only (compliance tags, rule tags, and finding description
 * labels), never inspecting or storing secret literal values.
 */
export function classifySecretFinding(finding: {
  tag?: string | null;
  complianceTags?: readonly string[] | null;
  explanation?: string | null;
  remediation?: string | null;
  fileLocation?: string | null;
}): SecretTypeDefinition {
  const searchCorpus = [
    finding.tag ?? "",
    ...(finding.complianceTags ?? []),
    finding.explanation ?? "",
    finding.remediation ?? "",
    finding.fileLocation ?? "",
  ]
    .join(" ")
    .toLowerCase();

  for (const definition of SECRET_TYPE_CATALOG) {
    if (definition.id === "generic-secret-assignment") continue;
    if (definition.matchTerms.some((term) => searchCorpus.includes(term))) {
      return definition;
    }
  }

  return DEFAULT_SECRET_DEFINITION;
}
