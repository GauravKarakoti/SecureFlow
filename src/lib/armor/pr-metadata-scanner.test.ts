import { describe, expect, it } from "vitest";
import {
  PR_DESCRIPTION_LOCATION,
  PR_TITLE_LOCATION,
  formatCommitMessageLocation,
  isPrMetadataLocation,
  scanPullRequestMetadataAndCommits,
  scanPullRequestMetadataText,
} from "./pr-metadata-scanner";
import { renderScanReportSummary } from "@/lib/github/scan-report";

describe("PR metadata & commit message secret scanner (#3002)", () => {
  it("flags a token pasted into the PR description and masks the secret value", () => {
    const fakeGhToken = ["ghp_", "9876543210abcdefghijklmnopqrstuvwxyz"].join("");
    const findings = scanPullRequestMetadataAndCommits({
      title: "Update auth docs",
      body: `Testing notes:\nUse token ${fakeGhToken} when verifying staging.`,
    });

    expect(findings).toHaveLength(1);
    const finding = findings[0]!;
    expect(finding.type).toBe("Secret");
    expect(finding.severity).toBe("CRITICAL");
    expect(finding.fileLocation).toBe(PR_DESCRIPTION_LOCATION);
    expect(finding.lineStart).toBe(2);
    expect(JSON.stringify(findings)).not.toContain(fakeGhToken);
  });

  it("flags a secret in PR title and in PR commit messages with commit SHA location", () => {
    const fakeAwsKey = ["AKIA", "Z9876543210ZYXWV"].join("");
    const fakeStripeKey = ["sk_live_", "99AbCdEfGhIjKlMnOpQrStUvWx"].join("");

    const findings = scanPullRequestMetadataAndCommits({
      title: `Hotfix with ${fakeAwsKey}`,
      body: "Normal description without credentials.",
      commits: [
        { sha: "abcdef1234567890", message: `chore: temporary test\n\nstripe=${fakeStripeKey}` },
        { sha: "abcdef1234567890", message: `duplicate sha should be deduped ${fakeStripeKey}` },
        { sha: "1122334455667788", message: "fix: clean commit message" },
      ],
    });

    expect(findings).toHaveLength(2);
    expect(findings[0]!.fileLocation).toBe(PR_TITLE_LOCATION);
    expect(findings[1]!.fileLocation).toBe(formatCommitMessageLocation("abcdef1234567890"));
    expect(findings[1]!.fileLocation).toBe("commit message (abcdef1)");
    expect(findings[1]!.lineStart).toBe(3);

    const serialized = JSON.stringify(findings);
    expect(serialized).not.toContain(fakeAwsKey);
    expect(serialized).not.toContain(fakeStripeKey);
  });

  it("never echoes the secret value in rendered PR comments", () => {
    const fakeSlackToken = ["xoxb-", "123456789012-1234567890123-SecretValueToken99"].join("");
    const findings = scanPullRequestMetadataText(
      `Debug curl with ${fakeSlackToken}`,
      PR_DESCRIPTION_LOCATION,
    );

    expect(findings).toHaveLength(1);
    const prComment = renderScanReportSummary({
      findings: findings.map((f) => ({
        severity: f.severity,
        type: f.type,
        fileLocation: f.fileLocation,
        explanation: f.description,
        remediation: f.remediation,
      })),
      totalFindings: findings.length,
      inlineCount: 0,
    });

    expect(prComment).toContain("**Secret** in `PR description`");
    expect(prComment).not.toContain(fakeSlackToken);
  });

  it("identifies PR metadata locations accurately", () => {
    expect(isPrMetadataLocation("PR description")).toBe(true);
    expect(isPrMetadataLocation("PR title")).toBe(true);
    expect(isPrMetadataLocation("commit message (abc1234)")).toBe(true);
    expect(isPrMetadataLocation("src/index.ts")).toBe(false);
  });
});
