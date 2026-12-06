import { describe, expect, it } from "vitest";
import { validateOutboundUrlSafety } from "./ssrf-guard";

describe("ssrf-guard (#2477)", () => {
  it("allows valid public HTTPS webhook URLs", () => {
    expect(validateOutboundUrlSafety("https://hooks.example.com/secureflow")).toEqual({
      safe: true,
      normalizedHost: "hooks.example.com",
    });
  });

  it("blocks cloud metadata, private CIDRs, and obfuscated IP encodings", () => {
    expect(validateOutboundUrlSafety("https://169.254.169.254/latest/meta-data").reasonCode).toBe(
      "METADATA_ENDPOINT",
    );
    expect(validateOutboundUrlSafety("https://[fd00:ec2::254]/latest").reasonCode).toBe(
      "METADATA_ENDPOINT",
    );
    expect(validateOutboundUrlSafety("https://2130706433/admin").reasonCode).toBe(
      "OBFUSCATED_HOST",
    );
    expect(validateOutboundUrlSafety("https://0x7f000001/admin").reasonCode).toBe(
      "OBFUSCATED_HOST",
    );
    expect(validateOutboundUrlSafety("https://0177.0.0.1/admin").reasonCode).toBe(
      "OBFUSCATED_HOST",
    );
    expect(validateOutboundUrlSafety("https://100.64.10.5/hook").reasonCode).toBe("PRIVATE_IP");
    expect(validateOutboundUrlSafety("https://[::ffff:127.0.0.1]/hook").reasonCode).toBe(
      "PRIVATE_IP",
    );
    expect(validateOutboundUrlSafety("http://hooks.example.com/hook").reasonCode).toBe(
      "UNSAFE_SCHEME",
    );
  });
});
