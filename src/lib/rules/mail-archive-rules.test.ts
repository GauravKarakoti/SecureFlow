import { describe, expect, it } from "vitest";
import { parseSecureFlowConfig } from "@/lib/scanner/gate-config";
import {
  DEFAULT_MAX_MAIL_ARCHIVE_BYTES,
  MAIL_ARCHIVE_RULE_IDS,
  detectMailArchiveFormat,
  inspectMailArchives,
  runMailArchiveRules,
} from "./mail-archive-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

describe("PST, MBOX & EML Mail Archive Scanner (#3063)", () => {
  it("flags PST, clean EML, and clean MBOX archives as sensitive artifacts even without secrets", () => {
    const cleanPst = "!BDN\u0000\u0000\u0000\u0000SM\u0000\u0000pst-fixture-header";
    const cleanEml = [
      "From: notices@acme-corp.internal",
      "To: team@acme-corp.internal",
      "Subject: Weekly Digest",
      "Date: Mon, 21 Dec 2026 08:00:00 +0000",
      "Message-ID: <digest-1@acme-corp.internal>",
      "",
      "No tokens here, just a routine summary.",
    ].join("\n");
    const cleanMbox = [
      "From sender@acme-corp.internal Mon Dec 21 08:05:00 2026",
      "From: sender@acme-corp.internal",
      "To: ops@acme-corp.internal",
      "Subject: Maintenance Window",
      "Date: Mon, 21 Dec 2026 08:05:00 +0000",
      "",
      "Maintenance scheduled for Sunday.",
    ].join("\n");

    const res = inspectMailArchives([
      { filename: "fixtures/outlook-backup.bin", patch: "", content: cleanPst },
      { filename: "fixtures/digest.eml", patch: "", content: cleanEml },
      { filename: "fixtures/team-mail.mbox", patch: "", content: cleanMbox },
    ]);

    expect(res.skippedArchives).toEqual([]);
    expect(res.findings).toHaveLength(3);
    expect(
      res.findings.every((f) =>
        f.matchedSignatures?.includes(MAIL_ARCHIVE_RULE_IDS.ARCHIVE_ARTIFACT),
      ),
    ).toBe(true);
    expect(res.findings[0]!.severity).toBe("HIGH"); // PST
    expect(res.findings[1]!.severity).toBe("MEDIUM"); // EML
    expect(res.findings[2]!.severity).toBe("MEDIUM"); // MBOX
  });

  it("detects PST, MBOX, and EML by header structure and binary signature without relying on extensions", () => {
    expect(
      detectMailArchiveFormat("raw/unknown.bin", "!BDN\u0000\u0000\u0000\u0000SM\u0001\u0002"),
    ).toBe("pst");
    expect(
      detectMailArchiveFormat(
        "raw/exported-mail.txt",
        [
          "From bot@acme.internal Mon Dec 21 09:00:00 2026",
          "From: bot@acme.internal",
          "Subject: Report",
        ].join("\n"),
      ),
    ).toBe("mbox");
    expect(
      detectMailArchiveFormat(
        "raw/message-export.txt",
        [
          "From: support@acme.internal",
          "To: dev@acme.internal",
          "Subject: Onboarding",
          "Message-ID: <abc@acme.internal>",
        ].join("\n"),
      ),
    ).toBe("eml");
    expect(
      detectMailArchiveFormat(
        "src/archive.pst",
        "Binary files a/src/archive.pst and b/src/archive.pst differ",
        true,
      ),
    ).toBe("pst");
  });

  it("scans decoded base64, quoted-printable, reset links, and nested message/rfc822 EML bodies with message index", () => {
    const resetToken = "rst_LiveToken9876543210ZyXwVuTs";
    const nestedSecret = "npm_" + "NestedEmlToken1234567890abcd";
    const plainBase64Line = `DEPLOY_SECRET="prod_eml_secret_8K2mP9xQ4wL7nR3vT6yZ"\n`;
    const encodedBody = Buffer.from(plainBase64Line, "utf8").toString("base64");

    const eml = [
      "From: auth@acme-corp.internal",
      "To: user@acme-corp.internal",
      "Subject: Account Reset & Forwarded Deploy Mail",
      "Date: Mon, 21 Dec 2026 10:00:00 +0000",
      "Message-ID: <multi-1@acme-corp.internal>",
      'Content-Type: multipart/mixed; boundary="PART-SEP"',
      "",
      "--PART-SEP",
      "Content-Type: text/html; charset=utf-8",
      "Content-Transfer-Encoding: quoted-printable",
      "",
      `<a href=3D"https://portal.acme-corp.internal/reset-password?token=3D${resetToken}">Reset</a>`,
      "",
      "--PART-SEP",
      "Content-Type: text/plain; charset=utf-8",
      "Content-Transfer-Encoding: base64",
      "",
      encodedBody,
      "",
      "--PART-SEP",
      "Content-Type: message/rfc822",
      "",
      "From: ci@acme-corp.internal",
      "To: deploy@acme-corp.internal",
      "Subject: Nested Credentials",
      "",
      `NPM_TOKEN=${nestedSecret}`,
      "--PART-SEP--",
    ].join("\n");

    const res = inspectMailArchives([
      { filename: "test/reset-fixture.eml", patch: "", content: eml },
    ]);
    expect(res.skippedArchives).toEqual([]);

    const secretFindings = res.findings.filter((f) =>
      f.matchedSignatures?.includes(MAIL_ARCHIVE_RULE_IDS.ARCHIVE_SECRET),
    );
    expect(secretFindings.length).toBeGreaterThanOrEqual(3);

    const serialized = JSON.stringify(res.findings);
    expect(serialized).not.toContain(resetToken);
    expect(serialized).not.toContain("prod_eml_secret_8K2mP9xQ4wL7nR3vT6yZ");
    expect(serialized).not.toContain(nestedSecret);

    expect(secretFindings.some((f) => f.codeSnippet.includes("message index 0"))).toBe(true);
    expect(secretFindings.some((f) => f.codeSnippet.includes("message index 1"))).toBe(true);
    expect(secretFindings.some((f) => f.description.includes("message index 0"))).toBe(true);
    expect(secretFindings.some((f) => f.description.includes("message index 1"))).toBe(true);
  });

  it("scans MBOX multi-message archives and attributes secrets to the exact message index", () => {
    const mboxSecret = ["glpat", "MboxTokenValue1234567890abc"].join("-");
    const mbox = [
      "From alice@acme-corp.internal Mon Dec 21 08:00:00 2026",
      "From: alice@acme-corp.internal",
      "To: bob@acme-corp.internal",
      "Subject: Hello",
      "",
      "Just checking in.",
      "",
      "From bot@acme-corp.internal Mon Dec 21 08:05:00 2026",
      "From: bot@acme-corp.internal",
      "To: sre@acme-corp.internal",
      "Subject: GitLab Token Rotation",
      "Content-Type: text/plain; charset=utf-8",
      "",
      `Token value: ${mboxSecret}`,
    ].join("\n");

    const findings = runMailArchiveRules([
      { filename: "data/export.txt", patch: "", content: mbox },
    ]);
    const secretFindings = findings.filter((f) =>
      f.matchedSignatures?.includes(MAIL_ARCHIVE_RULE_IDS.ARCHIVE_SECRET),
    );
    expect(secretFindings).toHaveLength(1);
    expect(secretFindings[0]!.codeSnippet).toContain("message index 1");
    expect(secretFindings[0]!.description).toContain("MBOX message index 1");
    expect(JSON.stringify(findings)).not.toContain(mboxSecret);
  });

  it("skips oversized PST, MBOX, and EML archives with a clear notice", () => {
    const padding = "x".repeat(4096);
    const largeEml = [
      "From: big@acme-corp.internal",
      "To: archive@acme-corp.internal",
      "Subject: Large Export",
      "",
      padding,
    ].join("\n");
    const largePst = `!BDN\u0000\u0000\u0000\u0000SM\u0000\u0000${padding}`;

    const res = inspectMailArchives(
      [
        { filename: "fixtures/huge.eml", patch: "", content: largeEml },
        { filename: "fixtures/huge.pst", patch: "", content: largePst },
      ],
      { maxArchiveBytes: 1024 },
    );

    expect(DEFAULT_MAX_MAIL_ARCHIVE_BYTES).toBe(2 * 1024 * 1024);
    expect(res.findings).toEqual([]);
    expect(res.skippedArchives).toHaveLength(2);
    expect(res.skippedArchives[0]!.reason).toBe("oversized-mail-archive");
    expect(res.skippedArchives[0]!.notice).toContain("fixtures/huge.eml");
    expect(res.skippedArchives[0]!.notice).toContain("exceeds 1024 byte cap");
    expect(res.skippedArchives[1]!.notice).toContain("fixtures/huge.pst");
    expect(res.skippedArchives[1]!.notice).toContain("(PST)");
  });

  it("ignores non-mail files, placeholder links, binary attachments, respects disable flags, and has zero safe-corpus hits", () => {
    const emlWithSafeContent = [
      "From:noreply@acme.internal",
      "From: noreply@acme.internal",
      "To: dev@acme.internal",
      "Subject: Docs & Image Attachment",
      'Content-Type: multipart/mixed; boundary="SAFE-BND"',
      "",
      "--SAFE-BND",
      "Content-Type: text/plain; charset=utf-8",
      "",
      "Reset URL template: https://portal.acme.internal/reset-password?token=YOUR_API_KEY_HERE",
      "",
      "--SAFE-BND",
      "Content-Type: image/png",
      "Content-Transfer-Encoding: base64",
      "",
      "Z2hwX0Zha2VCaW5hcnlJbWFnZUJ5dGVzTm90U2Nhbm5lZDEyMzQ1Njc4OTA=",
      "--SAFE-BND--",
    ].join("\n");

    const safeRes = inspectMailArchives([
      { filename: "fixtures/template-mail.eml", patch: "", content: emlWithSafeContent },
    ]);
    // Archive artifact still flagged; no secret finding emitted for placeholders or image/* parts
    expect(
      safeRes.findings.filter((f) =>
        f.matchedSignatures?.includes(MAIL_ARCHIVE_RULE_IDS.ARCHIVE_SECRET),
      ),
    ).toEqual([]);

    // Disable controls
    expect(
      runMailArchiveRules(
        [{ filename: "fixtures/template-mail.eml", patch: "", content: emlWithSafeContent }],
        { enabled: false },
      ),
    ).toEqual([]);
    expect(
      runMailArchiveRules(
        [{ filename: "fixtures/template-mail.eml", patch: "", content: emlWithSafeContent }],
        { disabledRules: [MAIL_ARCHIVE_RULE_IDS.ARCHIVE_ARTIFACT] },
      ),
    ).toEqual([]);

    const parsedCfg = parseSecureFlowConfig(JSON.stringify({ rules: { mailArchives: false } }));
    expect(parsedCfg.mailArchiveRulesEnabled).toBe(false);

    // Safe corpus zero false positives
    expect(runMailArchiveRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
