import { describe, expect, it } from "vitest";
import {
  buildPrivacyExportManifest,
  createPrivacyExportStream,
  stripSensitiveExportFields,
} from "./export-manifest";

describe("privacy export-manifest (#2791)", () => {
  it("strips sensitive secret digests and password hashes recursively", () => {
    const raw = {
      user: { id: "u1", email: "a@b.com", passwordHash: "bcrypt$123" },
      apiKeys: [{ id: "k1", keyHash: "sha256$abc", secretDigest: "deadbeef" }],
      repositories: [{ id: "r1", webhookSecret: "whsec_123" }],
    };

    const clean = stripSensitiveExportFields(raw);
    const serialized = JSON.stringify(clean);
    expect(serialized).not.toContain("bcrypt$123");
    expect(serialized).not.toContain("sha256$abc");
    expect(serialized).not.toContain("deadbeef");
    expect(serialized).not.toContain("whsec_123");
    expect(clean.user.email).toBe("a@b.com");
  });

  it("computes deterministic per-section SHA-256 manifest and streams chunked JSON", async () => {
    const archive = {
      user: { id: "u1" },
      repositories: [{ id: "r1" }, { id: "r2" }],
      findings: [],
    };

    const m1 = buildPrivacyExportManifest(archive);
    const m2 = buildPrivacyExportManifest(archive);
    expect(m1.archiveSha256).toBe(m2.archiveSha256);
    expect(m1.sections.find((s) => s.section === "repositories")?.itemCount).toBe(2);

    const stream = createPrivacyExportStream(archive, 32);
    const reader = stream.getReader();
    const decoder = new TextDecoder();
    let text = "";
    let chunks = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks += 1;
      text += decoder.decode(value, { stream: true });
    }
    text += decoder.decode();
    expect(chunks).toBeGreaterThan(1);
    const parsed = JSON.parse(text) as { manifest: { archiveSha256: string } };
    expect(parsed.manifest.archiveSha256).toBe(m1.archiveSha256);
  });
});
