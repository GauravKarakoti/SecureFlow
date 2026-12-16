import {
  isAllowlistedWalletSecret,
  isValidBip39Mnemonic,
  isValidBitcoinWif,
  isValidEthereumPrivateKey,
  maskWalletSecretValue,
} from "./wallet-secrets";

export type SecretVerificationTier = "CONFIRMED_SECRET" | "LIKELY_SECRET" | "PLACEHOLDER";

export interface SecretVerificationResult {
  classification: SecretVerificationTier;
  entropy: number;
  providerFormat: string | null;
  maskedPreview: string;
  reason: string;
}

export interface VerifySecretOptions {
  familyId?: string;
  filename?: string;
  customPlaceholders?: readonly string[];
}

export function computeShannonEntropy(input: string): number {
  if (!input || input.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of input) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(4));
}

function maskPreview(secret: string): string {
  if (secret.includes(" ")) {
    return maskWalletSecretValue(secret);
  }
  if (secret.length <= 8) {
    return `${secret.slice(0, 2)}...${secret.slice(-2)}`;
  }
  return `${secret.slice(0, 4)}...${secret.slice(-4)}`;
}

function detectProviderFormat(secret: string, familyId?: string): string | null {
  if (/^(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}$/.test(secret)) return "GITHUB_TOKEN";
  if (/^github_pat_[A-Za-z0-9_]{22,}$/.test(secret)) return "GITHUB_FINE_GRAINED_PAT";
  if (/^AKIA[0-9A-Z]{16}$/.test(secret)) return "AWS_ACCESS_KEY_ID";
  if (/^(?:sk|rk)_live_[0-9a-zA-Z]{16,}$/.test(secret)) return "STRIPE_LIVE_KEY";
  if (/^-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/.test(secret))
    return "PEM_PRIVATE_KEY";
  if (isValidBip39Mnemonic(secret)) return "BIP39_SEED_PHRASE";
  if (isValidBitcoinWif(secret)) return "BITCOIN_WIF_KEY";
  if (
    (/^0x/i.test(secret) || familyId === "ethereum-private-key") &&
    isValidEthereumPrivateKey(secret)
  ) {
    return "ETHEREUM_PRIVATE_KEY";
  }
  return null;
}

export function verifySecretCandidate(
  rawSecret: string,
  options: VerifySecretOptions = {},
): SecretVerificationResult {
  const trimmed = rawSecret.trim();
  const maskedPreview = maskPreview(trimmed);
  const entropy = computeShannonEntropy(trimmed);
  const providerFormat = detectProviderFormat(trimmed, options.familyId);

  if (!trimmed || /\.{3}|\*{4,}|\[MASKED\]|\[REDACTED\]/i.test(trimmed)) {
    return {
      classification: "PLACEHOLDER",
      entropy,
      providerFormat,
      maskedPreview,
      reason: "Already masked or redacted placeholder",
    };
  }

  if (
    isAllowlistedWalletSecret(trimmed, {
      customPlaceholders: options.customPlaceholders ? [...options.customPlaceholders] : undefined,
    })
  ) {
    return {
      classification: "PLACEHOLDER",
      entropy,
      providerFormat,
      maskedPreview,
      reason: "Matched repository custom placeholder",
    };
  }

  for (const custom of options.customPlaceholders ?? []) {
    if (custom && trimmed.toLowerCase().includes(custom.toLowerCase())) {
      return {
        classification: "PLACEHOLDER",
        entropy,
        providerFormat,
        maskedPreview,
        reason: "Matched repository custom placeholder",
      };
    }
  }

  if (/^(?:example|sample|dummy|mock|fake|placeholder|changeme)/i.test(trimmed)) {
    return {
      classification: "PLACEHOLDER",
      entropy,
      providerFormat,
      maskedPreview,
      reason: "Placeholder prefix detected",
    };
  }

  if (providerFormat) {
    return {
      classification: "CONFIRMED_SECRET",
      entropy,
      providerFormat,
      maskedPreview,
      reason: `Matched verified provider token format (${providerFormat})`,
    };
  }

  if (entropy >= 3.5 && trimmed.length >= 16) {
    return {
      classification: "CONFIRMED_SECRET",
      entropy,
      providerFormat: null,
      maskedPreview,
      reason: "High-entropy credential candidate",
    };
  }

  return {
    classification: "LIKELY_SECRET",
    entropy,
    providerFormat: null,
    maskedPreview,
    reason: "Matched secret pattern with moderate entropy",
  };
}
