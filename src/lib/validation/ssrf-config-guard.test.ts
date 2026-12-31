import { describe, expect, it } from "vitest";
import { auditSecurityConfigConsistency } from "./config-consistency-guard";
import { ssrfSafeUrlSchema } from "./schemas";
import { validateOutboundUrlSafety } from "./ssrf-config-guard";

describe("ssrf-config-guard", () => {
  it("blocks SSRF private/loopback/metadata hosts, credentials, and unsafe schemes", () => {
    expect(validateOutboundUrlSafety("https://169.254.169.254/latest/meta-data").reason).toBe(
      "PRIVATE_OR_METADATA_HOST_BLOCKED",
    );
    expect(validateOutboundUrlSafety("https://127.0.0.1:8080/hook").reason).toBe(
      "PRIVATE_OR_METADATA_HOST_BLOCKED",
    );
    expect(validateOutboundUrlSafety("https://10.0.0.5/internal").reason).toBe(
      "PRIVATE_OR_METADATA_HOST_BLOCKED",
    );
    expect(validateOutboundUrlSafety("https://[::ffff:127.0.0.1]/admin").reason).toBe(
      "PRIVATE_OR_METADATA_HOST_BLOCKED",
    );
    expect(validateOutboundUrlSafety("https://user:pass@hooks.example.com/wh").reason).toBe(
      "EMBEDDED_CREDENTIALS_BLOCKED",
    );
    expect(
      validateOutboundUrlSafety("http://hooks.example.com/wh", { allowHttpsOnly: true }).reason,
    ).toBe("DISALLOWED_SCHEME");
    expect(validateOutboundUrlSafety("https://hooks.example.com/webhook")).toMatchObject({
      safe: true,
    });
  });

  it("wires ssrfSafeUrlSchema into schemas.ts", () => {
    const schema = ssrfSafeUrlSchema();
    expect(schema.safeParse("https://hooks.example.com/events").success).toBe(true);
    expect(schema.safeParse("https://192.168.1.10/events").success).toBe(false);
  });

  it("detects cross-field production security misconfigurations via config-consistency-guard", () => {
    const bad = auditSecurityConfigConsistency({
      nodeEnv: "production",
      signingSecretLength: 16,
      allowInsecureHttp: true,
      mockAuthEnabled: true,
    });
    expect(bad.valid).toBe(false);
    expect(bad.violations).toHaveLength(3);

    const good = auditSecurityConfigConsistency({
      nodeEnv: "production",
      signingSecretLength: 64,
      allowInsecureHttp: false,
      mockAuthEnabled: false,
    });
    expect(good.valid).toBe(true);
  });
});
