import { describe, it, expect } from "vitest";
import {
  DEFAULT_PII_SEVERITY,
  isAadhaarCandidate,
  isPaymentCardCandidate,
  isUsSsnCandidate,
  isValidLuhn,
  isValidVerhoeff,
  PII_PRIVACY_CATEGORY,
  PII_RULE_IDS,
  runPiiSecurityRules,
} from "./pii-rules";
import type { FileChange } from "@/lib/armor/scanner";

function makePatch(filename: string, lines: string[]): FileChange {
  const diffBody = lines.map((line) => `+${line}`).join("\n");
  return {
    filename,
    patch: `@@ -0,0 +1,${lines.length} @@\n${diffBody}`,
  };
}

describe("PII & Privacy Detectors (#2837)", () => {
  describe("Checksum algorithms & validators", () => {
    it("validates Luhn checksums and rejects invalid digits or known test cards", () => {
      expect(isValidLuhn("4532015112830366")).toBe(true);
      expect(isValidLuhn("4532015112830367")).toBe(false);

      expect(isPaymentCardCandidate("4532-0151-1283-0366")).toBe(true);
      expect(isPaymentCardCandidate("3759 876543 21004")).toBe(true);
      expect(isPaymentCardCandidate("4532-0151-1283-0367")).toBe(false); // bad Luhn
      expect(isPaymentCardCandidate("4242-4242-4242-4242")).toBe(false); // Stripe test Visa
      expect(isPaymentCardCandidate("5555-5555-5555-4444")).toBe(false); // Stripe test Mastercard
      expect(isPaymentCardCandidate("3782-822463-10005")).toBe(false); // Stripe test Amex
    });

    it("validates Verhoeff checksums for Aadhaar and rejects invalid or dummy numbers", () => {
      expect(isValidVerhoeff("384729104827")).toBe(true);
      expect(isValidVerhoeff("384729104829")).toBe(false); // single-digit error
      expect(isValidVerhoeff("384729108427")).toBe(false); // transposition error

      expect(isAadhaarCandidate("3847 2910 4827")).toBe(true);
      expect(isAadhaarCandidate("1847 2910 4827")).toBe(false); // starts with 1 (invalid)
      expect(isAadhaarCandidate("9999 9999 0019")).toBe(false); // UIDAI sample number
      expect(isAadhaarCandidate("3847 2910 4829")).toBe(false); // fails Verhoeff
    });

    it("validates US SSN SSA format rules and rejects known fake/reserved SSNs", () => {
      expect(isUsSsnCandidate("412-58-9274")).toBe(true);
      expect(isUsSsnCandidate("123-45-6789")).toBe(false); // known sample
      expect(isUsSsnCandidate("078-05-1120")).toBe(false); // Woolworth sample
      expect(isUsSsnCandidate("000-12-3456")).toBe(false); // invalid area 000
      expect(isUsSsnCandidate("666-12-3456")).toBe(false); // invalid area 666
      expect(isUsSsnCandidate("912-12-3456")).toBe(false); // invalid area >= 900
      expect(isUsSsnCandidate("412-00-9274")).toBe(false); // invalid group 00
      expect(isUsSsnCandidate("412-58-0000")).toBe(false); // invalid serial 0000
    });
  });

  describe("Positive detections with masking, category, and severity", () => {
    it("flags real payment card, Aadhaar, and US SSN values copied into fixtures/seeds and masks them", () => {
      const card = "4532-0151-1283-0366";
      const aadhaar = "3847 2910 4827";
      const ssn = "412-58-9274";

      const findings = runPiiSecurityRules([
        makePatch("tests/fixtures/seed-customers.json", [
          "{",
          `  "cardNumber": "${card}",`,
          `  "aadhaar": "${aadhaar}",`,
          `  "ssn": "${ssn}"`,
          "}",
        ]),
      ]);

      expect(findings).toHaveLength(3);

      for (const f of findings) {
        expect(f.category).toBe(PII_PRIVACY_CATEGORY);
        expect(f.severity).toBe(DEFAULT_PII_SEVERITY);
        expect(f.cwe).toBe("CWE-359");
      }

      const cardFinding = findings.find((f) =>
        f.matchedSignatures?.includes(PII_RULE_IDS.PAYMENT_CARD),
      );
      expect(cardFinding).toBeDefined();
      expect(cardFinding!.lineStart).toBe(2);
      expect(cardFinding!.codeSnippet).not.toContain(card);
      expect(cardFinding!.codeSnippet).toContain("4532********0366");

      const aadhaarFinding = findings.find((f) =>
        f.matchedSignatures?.includes(PII_RULE_IDS.AADHAAR),
      );
      expect(aadhaarFinding).toBeDefined();
      expect(aadhaarFinding!.lineStart).toBe(3);
      expect(aadhaarFinding!.codeSnippet).not.toContain(aadhaar);
      expect(aadhaarFinding!.codeSnippet).toContain("3847-****-4827");

      const ssnFinding = findings.find((f) => f.matchedSignatures?.includes(PII_RULE_IDS.US_SSN));
      expect(ssnFinding).toBeDefined();
      expect(ssnFinding!.lineStart).toBe(4);
      expect(ssnFinding!.codeSnippet).not.toContain(ssn);
      expect(ssnFinding!.codeSnippet).toContain("***-**-9274");
    });

    it("detects unformatted 9-digit US SSN only when accompanied by explicit SSN context", () => {
      const findings = runPiiSecurityRules([
        makePatch("scripts/seed.ts", ['const ssn = "412589274";', 'const orderId = "412589274";']),
      ]);

      expect(findings).toHaveLength(1);
      expect(findings[0]!.lineStart).toBe(1);
      expect(findings[0]!.matchedSignatures).toContain(PII_RULE_IDS.US_SSN);
    });
  });

  describe("Negative cases: test numbers, failed checksums, and placeholder contexts", () => {
    it("ignores known test cards, random checksum-failing digits, invalid SSNs, and placeholder context", () => {
      const findings = runPiiSecurityRules([
        makePatch("src/payments/test-cards.ts", [
          'const stripeVisa = "4242 4242 4242 4242";',
          'const stripeMastercard = "5555555555554444";',
          'const stripeAmex = "378282246310005";',
          'const randomBadLuhn = "4532015112830367";',
          'const randomBadVerhoeff = "3847 2910 4829";',
          'const sampleSsn = "123-45-6789";',
          'const reservedSsn = "901-12-3456";',
          'const placeholderCard = "4532-0151-1283-0366"; // dummy card for docs',
          'const exampleSsn = "412-58-9274"; // example format',
        ]),
      ]);

      expect(findings).toHaveLength(0);
    });
  });

  describe("Configurable severity and disabling", () => {
    it("applies configured severity and supports disabling globally or per rule", () => {
      const patch = [
        makePatch("seed.sql", [`INSERT INTO users VALUES ('4532015112830366', '412-58-9274');`]),
      ];

      const criticalFindings = runPiiSecurityRules(patch, { severity: "CRITICAL" });
      expect(criticalFindings).toHaveLength(2);
      expect(criticalFindings.every((f) => f.severity === "CRITICAL")).toBe(true);

      expect(runPiiSecurityRules(patch, { enabled: false })).toEqual([]);

      const withoutCard = runPiiSecurityRules(patch, {
        disabledRules: [PII_RULE_IDS.PAYMENT_CARD],
      });
      expect(withoutCard).toHaveLength(1);
      expect(withoutCard[0]!.matchedSignatures).toContain(PII_RULE_IDS.US_SSN);
    });
  });
});
