import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  BIP39_WORDLIST,
  KNOWN_DOCUMENTATION_WALLET_KEYS,
  detectWalletSecretsInLine,
  findBip39MnemonicsInText,
  findBitcoinWifsInText,
  findEthereumPrivateKeysInText,
  isAllowlistedWalletSecret,
  isValidBip39Mnemonic,
  isValidBitcoinWif,
  isValidEthereumPrivateKey,
  maskWalletSecretValue,
  maskWalletSecretsInText,
  validateBip39Mnemonic,
} from "./wallet-secrets";
import { detectSecretsInAddedLines, detectSecretsInPatch } from "./secret-detector";
import { precheckFilePatch } from "./precheck";
import { REDACTION_PLACEHOLDER } from "./secret-masking";

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function encodeBase58(bytes: Uint8Array): string {
  const digits = [0];
  for (const byte of bytes) {
    let carry = byte;
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] * 256;
      digits[j] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = Math.floor(carry / 58);
    }
  }
  let output = "";
  for (const byte of bytes) {
    if (byte === 0) output += "1";
    else break;
  }
  for (let i = digits.length - 1; i >= 0; i--) {
    output += BASE58_ALPHABET[digits[i]];
  }
  return output;
}

function generateBip39MnemonicFromEntropy(entropyHex: string): string {
  const entropy = Buffer.from(entropyHex, "hex");
  const csLen = entropy.length === 16 ? 4 : 8;
  const hash = createHash("sha256").update(entropy).digest();
  const totalBits = entropy.length * 8 + csLen;
  const words: string[] = [];

  let current = 0;
  let bitCount = 0;
  for (let bitIdx = 0; bitIdx < totalBits; bitIdx++) {
    let bit = 0;
    if (bitIdx < entropy.length * 8) {
      bit = (entropy[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1;
    } else {
      const csBitIdx = bitIdx - entropy.length * 8;
      bit = (hash[0] >> (7 - csBitIdx)) & 1;
    }
    current = (current << 1) | bit;
    bitCount++;
    if (bitCount === 11) {
      words.push(BIP39_WORDLIST[current]);
      current = 0;
      bitCount = 0;
    }
  }
  return words.join(" ");
}

function generateBitcoinWif(
  privateKeyHex: string,
  options: { compressed?: boolean; testnet?: boolean } = {},
): string {
  const { compressed = true, testnet = false } = options;
  const version = testnet ? 0xef : 0x80;
  const keyBytes = Buffer.from(privateKeyHex, "hex");
  const payload = compressed
    ? Buffer.concat([Buffer.from([version]), keyBytes, Buffer.from([0x01])])
    : Buffer.concat([Buffer.from([version]), keyBytes]);
  const firstHash = createHash("sha256").update(payload).digest();
  const secondHash = createHash("sha256").update(firstHash).digest();
  const full = Buffer.concat([payload, secondHash.subarray(0, 4)]);
  return encodeBase58(full);
}

// Deterministic synthetic non-doc test fixtures generated at runtime
const VALID_BIP39_12 = generateBip39MnemonicFromEntropy("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f");
const VALID_BIP39_24 = generateBip39MnemonicFromEntropy(
  "9e885d952ad362caeb4efe34a8e91bd2c7426f89ab10fe5431c9a0d2f5a12345",
);
const VALID_WIF_COMPRESSED = generateBitcoinWif(
  "8f3b2c1a9d7e6f504132231405968778695a4b3c2d1e0f9a8b7c6d5e4f3a2b1c",
  { compressed: true, testnet: false },
);
const VALID_WIF_UNCOMPRESSED = generateBitcoinWif(
  "5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d",
  { compressed: false, testnet: false },
);
const VALID_WIF_TESTNET = generateBitcoinWif(
  "2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f70819",
  { compressed: true, testnet: true },
);
const VALID_ETH_PRIVATE_KEY =
  "0x" + "7d4c9a1b2e3f405162738495a6b7c8d9e0f102132435465768798a9bacbdcedf";

describe("wallet-secrets (#2852)", () => {
  it("contains the official 2048-word BIP-39 English wordlist", () => {
    expect(BIP39_WORDLIST).toHaveLength(2048);
    const serialized = `${BIP39_WORDLIST.join("\n")}\n`;
    const digest = createHash("sha256").update(serialized).digest("hex");
    expect(digest).toBe("2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda");
  });

  describe("BIP-39 recovery phrases", () => {
    it("detects and validates genuine 12-word and 24-word BIP-39 phrases as CRITICAL", () => {
      expect(isValidBip39Mnemonic(VALID_BIP39_12)).toBe(true);
      expect(isValidBip39Mnemonic(VALID_BIP39_24)).toBe(true);
      expect(validateBip39Mnemonic(VALID_BIP39_12).wordCount).toBe(12);
      expect(validateBip39Mnemonic(VALID_BIP39_24).wordCount).toBe(24);

      const line12 = `const mnemonic = "${VALID_BIP39_12}";`;
      const matches12 = detectWalletSecretsInLine(line12);
      expect(matches12).toHaveLength(1);
      expect(matches12[0].familyId).toBe("bip39-seed-phrase");
      expect(matches12[0].severity).toBe("CRITICAL");

      const findings = detectSecretsInAddedLines("src/wallet.ts", [
        { number: 4, content: `const backupPhrase = "${VALID_BIP39_24}";` },
      ]);
      expect(findings).toHaveLength(1);
      expect(findings[0].severity).toBe("CRITICAL");
      expect(findings[0].type).toBe("Secret");
      expect(findings[0].codeSnippet).not.toContain(VALID_BIP39_24);
      expect(findings[0].codeSnippet).toContain("[BIP39_MASKED]");
    });

    it("rejects random BIP-39 word sequences with invalid checksums or unsupported word counts", () => {
      // Corrupt the last word of a valid 12-word phrase so checksum fails
      const words12 = VALID_BIP39_12.split(" ");
      const altLast = words12[11] === "abandon" ? "ability" : "abandon";
      const badChecksum12 = [...words12.slice(0, 11), altLast].join(" ");
      // Ensure checksum genuinely changed if unlucky 1/16 collision happens
      const fallbackWord = altLast === "abandon" ? "able" : "zoo";
      const guaranteedBad12 = isValidBip39Mnemonic(badChecksum12)
        ? [...words12.slice(0, 11), fallbackWord].join(" ")
        : badChecksum12;

      expect(isValidBip39Mnemonic(guaranteedBad12)).toBe(false);
      expect(findBip39MnemonicsInText(`const bad = "${guaranteedBad12}";`)).toHaveLength(0);

      // Corrupt 24-word checksum
      const words24 = VALID_BIP39_24.split(" ");
      const badChecksum24 = [
        ...words24.slice(0, 23),
        words24[23] === "zoo" ? "abandon" : "zoo",
      ].join(" ");
      expect(isValidBip39Mnemonic(badChecksum24)).toBe(false);
      expect(findBip39MnemonicsInText(`const bad24 = "${badChecksum24}";`)).toHaveLength(0);

      // Invalid word counts (11, 13 appended onto valid 12, 15, 18, 21, 23)
      const invalidCount11 = words12.slice(0, 11).join(" ");
      const invalidCount13 = `${VALID_BIP39_12} abandon`;
      const invalidCount15 = BIP39_WORDLIST.slice(0, 15).join(" ");
      expect(findBip39MnemonicsInText(`const m11 = "${invalidCount11}";`)).toHaveLength(0);
      expect(findBip39MnemonicsInText(`const m13 = "${invalidCount13}";`)).toHaveLength(0);
      expect(findBip39MnemonicsInText(`const m15 = "${invalidCount15}";`)).toHaveLength(0);

      // Random words outside BIP-39 dictionary
      const nonBip39 = "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu";
      expect(findBip39MnemonicsInText(`const greek = "${nonBip39}";`)).toHaveLength(0);
    });
  });

  describe("Bitcoin WIF private keys", () => {
    it("detects valid compressed, uncompressed, and testnet Bitcoin WIF keys with Base58Check", () => {
      expect(isValidBitcoinWif(VALID_WIF_COMPRESSED)).toBe(true);
      expect(isValidBitcoinWif(VALID_WIF_UNCOMPRESSED)).toBe(true);
      expect(isValidBitcoinWif(VALID_WIF_TESTNET)).toBe(true);

      const findings = detectSecretsInAddedLines("src/btc.ts", [
        { number: 1, content: `const btcMain = "${VALID_WIF_COMPRESSED}";` },
        { number: 2, content: `const btcLegacy = "${VALID_WIF_UNCOMPRESSED}";` },
      ]);
      expect(findings).toHaveLength(2);
      expect(findings.every((f) => f.severity === "CRITICAL")).toBe(true);
      expect(findings[0].codeSnippet).not.toContain(VALID_WIF_COMPRESSED);
      expect(findings[1].codeSnippet).not.toContain(VALID_WIF_UNCOMPRESSED);
    });

    it("rejects Bitcoin WIF strings with invalid Base58Check checksum or zero scalar", () => {
      const lastChar = VALID_WIF_COMPRESSED.slice(-1);
      const corrupted = VALID_WIF_COMPRESSED.slice(0, -1) + (lastChar === "1" ? "2" : "1");
      expect(isValidBitcoinWif(corrupted)).toBe(false);
      expect(findBitcoinWifsInText(`const badWif = "${corrupted}";`)).toHaveLength(0);

      // Valid Base58Check but all-zero 32-byte private key scalar
      const zeroKeyWif = generateBitcoinWif("00".repeat(32), { compressed: true });
      expect(isValidBitcoinWif(zeroKeyWif)).toBe(false);
    });
  });

  describe("Ethereum private keys", () => {
    it("detects valid Ethereum private keys in wallet/signer/env contexts and masks values", () => {
      expect(isValidEthereumPrivateKey(VALID_ETH_PRIVATE_KEY)).toBe(true);

      const findings = detectSecretsInPatch(
        "deploy/wallet.ts",
        [
          "@@ -1,1 +1,3 @@",
          `+const ETH_PRIVATE_KEY = "${VALID_ETH_PRIVATE_KEY}";`,
          `+const deployer = new ethers.Wallet("${VALID_ETH_PRIVATE_KEY}");`,
        ].join("\n"),
      );

      expect(findings).toHaveLength(2);
      expect(findings[0].severity).toBe("CRITICAL");
      expect(findings[0].matchedSignatures).toContain("ethereum-private-key");
      expect(findings[0].codeSnippet).not.toContain(VALID_ETH_PRIVATE_KEY);
      expect(findings[1].codeSnippet).not.toContain(VALID_ETH_PRIVATE_KEY);
    });

    it("ignores invalid scalars, low-entropy hex, and transaction or SHA-256 hashes", () => {
      // Zero scalar & >= secp256k1 n
      expect(isValidEthereumPrivateKey(`0x${"00".repeat(32)}`)).toBe(false);
      expect(
        isValidEthereumPrivateKey(
          "0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        ),
      ).toBe(false);
      expect(
        isValidEthereumPrivateKey(
          "0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142",
        ),
      ).toBe(false);
      // Repetitive stub pattern
      expect(
        isValidEthereumPrivateKey(
          "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ),
      ).toBe(false);

      // SHA-256 digest / commit / tx hash must not be flagged
      expect(
        findEthereumPrivateKeysInText(
          'const sha256Digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";',
        ),
      ).toHaveLength(0);
      expect(
        findEthereumPrivateKeysInText(`const txHash = "${VALID_ETH_PRIVATE_KEY}";`),
      ).toHaveLength(0);
      expect(
        findEthereumPrivateKeysInText(`const commitSha = "${VALID_ETH_PRIVATE_KEY}";`),
      ).toHaveLength(0);
    });
  });

  describe("Documentation example allowlisting and precheck masking", () => {
    it("allows known documentation example keys to be allowlisted via presets or customPlaceholders", () => {
      const docMnemonic = KNOWN_DOCUMENTATION_WALLET_KEYS[0];
      const docEthKey = KNOWN_DOCUMENTATION_WALLET_KEYS[6];
      const docWif = KNOWN_DOCUMENTATION_WALLET_KEYS[9];

      expect(isValidBip39Mnemonic(docMnemonic)).toBe(true);
      expect(isValidEthereumPrivateKey(docEthKey)).toBe(true);
      expect(isValidBitcoinWif(docWif)).toBe(true);

      // Flagged when not allowlisted
      expect(detectWalletSecretsInLine(`const mn = "${docMnemonic}";`)).toHaveLength(1);
      expect(detectWalletSecretsInLine(`const ETH_PRIVATE_KEY = "${docEthKey}";`)).toHaveLength(1);
      expect(detectWalletSecretsInLine(`const wif = "${docWif}";`)).toHaveLength(1);

      // Ignored when allowDocExamples is enabled
      expect(
        detectWalletSecretsInLine(`const mn = "${docMnemonic}";`, { allowDocExamples: true }),
      ).toHaveLength(0);
      expect(
        detectWalletSecretsInLine(`const ETH_PRIVATE_KEY = "${docEthKey}";`, {
          allowDocExamples: true,
        }),
      ).toHaveLength(0);
      expect(
        detectWalletSecretsInLine(`const wif = "${docWif}";`, { allowDocExamples: true }),
      ).toHaveLength(0);

      // Ignored when passed explicitly via customPlaceholders / walletAllowlist (with normalization)
      expect(
        isAllowlistedWalletSecret(docMnemonic, {
          customPlaceholders: [docMnemonic.replace(/ /g, "   ")],
        }),
      ).toBe(true);
      expect(
        isAllowlistedWalletSecret(docEthKey, {
          walletAllowlist: [docEthKey.replace(/^0x/, "").toUpperCase()],
        }),
      ).toBe(true);

      const allowlistedFindings = detectSecretsInAddedLines(
        "docs/examples.ts",
        [
          { number: 1, content: `const seed = "${docMnemonic}";` },
          { number: 2, content: `const ETH_PRIVATE_KEY = "${docEthKey}";` },
          { number: 3, content: `const btcKey = "${docWif}";` },
        ],
        [...KNOWN_DOCUMENTATION_WALLET_KEYS],
      );
      expect(allowlistedFindings).toHaveLength(0);
    });

    it("redacts wallet secrets cleanly in precheck, maskWalletSecretValue, and maskWalletSecretsInText", () => {
      const precheckFindings = precheckFilePatch(
        "config/keys.ts",
        [
          "@@ -0,0 +1,2 @@",
          `+const mnemonic = "${VALID_BIP39_12}";`,
          `+const btc = "${VALID_WIF_COMPRESSED}";`,
        ].join("\n"),
      );
      expect(precheckFindings).toHaveLength(2);
      expect(precheckFindings[0].severity).toBe("CRITICAL");
      expect(precheckFindings[0].codeSnippet).not.toContain(VALID_BIP39_12);
      expect(precheckFindings[1].codeSnippet).not.toContain(VALID_WIF_COMPRESSED);

      expect(maskWalletSecretValue(VALID_BIP39_12)).toMatch(/^[a-z]{1,4}\.\.\.\[BIP39_MASKED\]$/);
      const maskedText = maskWalletSecretsInText(
        `SEED="${VALID_BIP39_12}"\nWIF=${VALID_WIF_COMPRESSED}\nETH_PRIVATE_KEY=${VALID_ETH_PRIVATE_KEY}`,
      );
      expect(maskedText).not.toContain(VALID_BIP39_12);
      expect(maskedText).not.toContain(VALID_WIF_COMPRESSED);
      expect(maskedText).not.toContain(VALID_ETH_PRIVATE_KEY);
      expect(maskedText).toContain(REDACTION_PLACEHOLDER);
    });
  });
});
