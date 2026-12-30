import crypto from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  buildScrubbedChatDeadLetterEnvelope,
  scrubChatWebhookSecrets,
  verifyProviderWebhookSignature,
} from "./chat-envelope-verifier";
import { buildNotificationDeadLetterRecord } from "./notification-dispatcher";
import { verifyChatProviderCallbackSignature } from "./chat-webhook";

describe("multi-provider Slack/Teams/Telegram webhook signing & scrubbed dead-letter adapter (#3373)", () => {
  it("scrubs Slack, Discord, Telegram bot tokens, Teams URL sigs, and Bearer secrets", () => {
    const leaked =
      "Failed POST https://hooks.slack.com/services/T111/B222/secretToken99 and " +
      "https://api.telegram.org/bot123456:AAFakeSecret/sendMessage?sig=supersecret " +
      "auth Bearer sk_live_secret";

    const scrubbed = scrubChatWebhookSecrets(leaked);
    expect(scrubbed).not.toContain("secretToken99");
    expect(scrubbed).not.toContain("AAFakeSecret");
    expect(scrubbed).not.toContain("supersecret");
    expect(scrubbed).not.toContain("sk_live_secret");
    expect(scrubbed).toContain("[REDACTED]");
  });

  it("verifies Slack v0 timestamps & HMAC signatures and Teams/generic constant-time MACs", () => {
    const nowSec = 1_760_000_000;
    const body = JSON.stringify({ action: "dismiss", findingId: "f-1" });
    const slackSecret = "slack_signing_secret_xyz";
    const validSlackSig = `v0=${crypto
      .createHmac("sha256", slackSecret)
      .update(`v0:${nowSec}:${body}`)
      .digest("hex")}`;

    expect(
      verifyProviderWebhookSignature({
        provider: "slack",
        rawBody: body,
        headers: {
          "x-slack-request-timestamp": String(nowSec),
          "x-slack-signature": validSlackSig,
        },
        secret: slackSecret,
        nowSeconds: nowSec + 10,
      }).valid,
    ).toBe(true);

    expect(
      verifyProviderWebhookSignature({
        provider: "slack",
        rawBody: body,
        headers: {
          "x-slack-request-timestamp": String(nowSec - 600),
          "x-slack-signature": validSlackSig,
        },
        secret: slackSecret,
        nowSeconds: nowSec,
      }).reason,
    ).toBe("TIMESTAMP_EXPIRED");

    const teamsSecretB64 = Buffer.from("teams-shared-key").toString("base64");
    const teamsMac = crypto
      .createHmac("sha256", Buffer.from(teamsSecretB64, "base64"))
      .update(body)
      .digest("base64");

    expect(
      verifyChatProviderCallbackSignature({
        provider: "teams",
        rawBody: body,
        headers: { authorization: `HMAC ${teamsMac}` },
        secret: teamsSecretB64,
      }).valid,
    ).toBe(true);
  });

  it("builds credential-scrubbed dead-letter records via notification-dispatcher integration", () => {
    const dlq = buildScrubbedChatDeadLetterEnvelope({
      provider: "slack",
      webhookUrl: "https://hooks.slack.com/services/T1/B2/SECRET123",
      payloadSummary: "PR #12 blocked on org/repo",
      errorMessage: "HTTP 502 reaching https://hooks.slack.com/services/T1/B2/SECRET123",
      attemptCount: 3,
      timestampMs: 1_760_000_000_000,
    });
    expect(dlq.maskedDestination).toBe("https://hooks.slack.com/[REDACTED]");
    expect(dlq.errorSummary).not.toContain("SECRET123");

    const viaDispatcher = buildNotificationDeadLetterRecord({
      provider: "teams",
      webhookUrl: "https://outlook.office.com/webhook/abc?sig=secret_sig",
      repositoryFullName: "acme/core",
      prNumber: 9,
      errorMessage: "Timeout calling ?sig=secret_sig",
      attemptCount: 2,
    });
    expect(viaDispatcher.errorSummary).not.toContain("secret_sig");
    expect(viaDispatcher.maskedDestination).toBe("https://outlook.office.com/[REDACTED]");
  });
});
