import { describe, it, expect, vi, beforeEach } from "vitest";

const mocks = vi.hoisted(() => ({
  findManyChannels: vi.fn(),
  updateChannel: vi.fn(),
  createAuditLog: vi.fn(),
  dispatchOutboundWebhook: vi.fn(),
  delayMs: vi.fn(async () => {}),
}));

vi.mock("@/lib/queue/redis", () => ({
  redis: null,
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    chatAlertChannel: {
      findMany: mocks.findManyChannels,
      update: mocks.updateChannel,
    },
    auditLog: {
      create: mocks.createAuditLog,
    },
  },
}));

vi.mock("./chat-webhook", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./chat-webhook")>();
  return {
    ...actual,
    delayMs: mocks.delayMs,
  };
});

vi.mock("@/lib/queue/outbound-dispatch", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/queue/outbound-dispatch")>();
  return {
    ...actual,
    dispatchOutboundWebhook: mocks.dispatchOutboundWebhook,
  };
});

import { OutboundDeliveryError } from "@/lib/queue/outbound-dispatch";
import {
  assertIncidentDestinationUrl,
  buildIncidentDestinationUrl,
  clearInMemoryOpenIncidents,
  decryptIncidentDestinationUrl,
  dispatchIncidentAlerts,
  encryptIncidentDestinationUrl,
  maskIncidentDestinationUrl,
  maskIncidentSecrets,
  resolveIncidentAlerts,
} from "./incident-alerts";

const PD_KEY = "pd_routing_key_1234567890abcdef1234";
const OG_KEY = "og_genie_key_1234567890abcdef123456";

describe("PagerDuty & Opsgenie on-call incident alerts (#2841)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    clearInMemoryOpenIncidents();
    mocks.updateChannel.mockResolvedValue({});
    mocks.createAuditLog.mockResolvedValue({});
  });

  it("validates, encrypts, and masks PagerDuty and Opsgenie destinations cleanly", () => {
    const pdUrl = buildIncidentDestinationUrl({
      provider: "pagerduty",
      apiKey: PD_KEY,
      region: "eu",
    });
    const ogUrl = buildIncidentDestinationUrl({
      provider: "opsgenie",
      apiKey: OG_KEY,
      region: "us",
    });

    expect(assertIncidentDestinationUrl(pdUrl, "pagerduty")).toMatchObject({
      provider: "pagerduty",
      region: "eu",
    });
    expect(assertIncidentDestinationUrl(ogUrl, "opsgenie")).toMatchObject({
      provider: "opsgenie",
      region: "us",
    });

    const encPd = encryptIncidentDestinationUrl(pdUrl);
    expect(encPd).toMatch(/^enc:v1:aes-256-gcm:/);
    expect(encPd).not.toContain(PD_KEY);
    expect(decryptIncidentDestinationUrl(encPd)).toBe(pdUrl);

    const maskedPd = maskIncidentDestinationUrl(pdUrl);
    const maskedOg = maskIncidentDestinationUrl(ogUrl);
    expect(maskedPd).toContain("events.eu.pagerduty.com");
    expect(maskedPd).not.toContain(PD_KEY);
    expect(maskedOg).toContain("api.opsgenie.com");
    expect(maskedOg).not.toContain(OG_KEY);

    expect(maskIncidentSecrets(`Header GenieKey ${OG_KEY} routing_key=${PD_KEY}`)).toBe(
      "Header GenieKey [REDACTED] routing_key=[REDACTED]",
    );
  });

  it("creates one alert per critical finding with links (never secrets) and deduplicates repeated scans", async () => {
    const pdUrl = buildIncidentDestinationUrl({ provider: "pagerduty", apiKey: PD_KEY });
    const ogUrl = buildIncidentDestinationUrl({ provider: "opsgenie", apiKey: OG_KEY });

    const channels = [
      {
        id: "ch-pd",
        userId: "user-1",
        name: "PagerDuty Primary",
        provider: "pagerduty",
        encryptedUrl: encryptIncidentDestinationUrl(pdUrl),
        maskedUrl: maskIncidentDestinationUrl(pdUrl),
        minSeverity: "CRITICAL",
        enabled: true,
      },
      {
        id: "ch-og",
        userId: "user-1",
        name: "Opsgenie Security",
        provider: "opsgenie",
        encryptedUrl: encryptIncidentDestinationUrl(ogUrl),
        maskedUrl: maskIncidentDestinationUrl(ogUrl),
        minSeverity: "HIGH",
        enabled: true,
      },
    ];

    mocks.findManyChannels.mockResolvedValue(channels);
    mocks.dispatchOutboundWebhook.mockResolvedValue({
      status: 202,
      bodyPreview: '{"status":"ok"}',
    });

    const fakePat = ["ghp_", "A".repeat(36)].join("");
    const scanInput = {
      userId: "user-1",
      repositoryId: "repo-42",
      repositoryFullName: "acme/billing-api",
      prNumber: 88,
      webUrl: "https://github.com",
      dashboardUrl: "https://app.secureflow.dev",
      findings: [
        {
          id: "finding-1",
          fingerprint: "fp-aws-key-1",
          severity: "CRITICAL",
          type: `Exposed PAT \`${fakePat}\``,
          fileLocation: "src/auth.ts",
          lineStart: 19,
        },
        {
          id: "finding-2",
          fingerprint: "fp-low-1",
          severity: "LOW",
          type: "Minor style warning",
          fileLocation: "src/util.ts",
          lineStart: 3,
        },
      ],
    };

    const firstRun = await dispatchIncidentAlerts(scanInput);
    expect(firstRun).toEqual({ attempted: 2, sent: 2, failed: 0, deduplicated: 0 });
    expect(mocks.dispatchOutboundWebhook).toHaveBeenCalledTimes(2);

    const pdCall = mocks.dispatchOutboundWebhook.mock.calls.find((c: any[]) =>
      String(c[0].url).includes("pagerduty.com"),
    )![0];
    expect(pdCall.payload.event_action).toBe("trigger");
    expect(pdCall.payload.dedup_key).toMatch(/^secureflow-/);
    expect(JSON.stringify(pdCall.payload)).toContain("https://github.com/acme/billing-api/pull/88");
    expect(JSON.stringify(pdCall.payload)).toContain(
      "https://app.secureflow.dev/dashboard/findings/finding-1",
    );
    expect(JSON.stringify(pdCall.payload)).not.toContain(fakePat);

    const ogCall = mocks.dispatchOutboundWebhook.mock.calls.find((c: any[]) =>
      String(c[0].url).includes("opsgenie.com"),
    )![0];
    expect(ogCall.headers.Authorization).toBe(`GenieKey ${OG_KEY}`);
    expect(ogCall.payload.alias).toBe(pdCall.payload.dedup_key);
    expect(ogCall.payload.priority).toBe("P1");
    expect(JSON.stringify(ogCall.payload)).not.toContain(fakePat);

    // Repeated scan of the exact same PR/finding must not trigger duplicate alerts.
    const secondRun = await dispatchIncidentAlerts(scanInput);
    expect(secondRun).toEqual({ attempted: 0, sent: 0, failed: 0, deduplicated: 2 });
    expect(mocks.dispatchOutboundWebhook).toHaveBeenCalledTimes(2);
  });

  it("retries failed deliveries (429/5xx) and resolves/closes alerts when findings are fixed or dismissed", async () => {
    const pdUrl = buildIncidentDestinationUrl({ provider: "pagerduty", apiKey: PD_KEY });
    const ogUrl = buildIncidentDestinationUrl({ provider: "opsgenie", apiKey: OG_KEY });

    const channels = [
      {
        id: "ch-pd",
        userId: "user-1",
        name: "PagerDuty Primary",
        provider: "pagerduty",
        encryptedUrl: encryptIncidentDestinationUrl(pdUrl),
        maskedUrl: maskIncidentDestinationUrl(pdUrl),
        minSeverity: "CRITICAL",
        enabled: true,
      },
      {
        id: "ch-og",
        userId: "user-1",
        name: "Opsgenie Security",
        provider: "opsgenie",
        encryptedUrl: encryptIncidentDestinationUrl(ogUrl),
        maskedUrl: maskIncidentDestinationUrl(ogUrl),
        minSeverity: "CRITICAL",
        enabled: true,
      },
    ];

    mocks.findManyChannels.mockResolvedValue(channels);
    mocks.dispatchOutboundWebhook
      .mockRejectedValueOnce(new OutboundDeliveryError("HTTP 503", true, 503))
      .mockResolvedValueOnce({ status: 202, bodyPreview: "{}" })
      .mockRejectedValueOnce(
        new OutboundDeliveryError("HTTP 429", true, 429, { retryAfterSeconds: 1 }),
      )
      .mockResolvedValueOnce({ status: 202, bodyPreview: "{}" });

    const triggerRes = await dispatchIncidentAlerts({
      userId: "user-1",
      repositoryId: "repo-42",
      repositoryFullName: "acme/billing-api",
      prNumber: 90,
      findings: [{ fingerprint: "fp-crit-1", severity: "CRITICAL", type: "Hardcoded Secret" }],
      maxRetries: 2,
      initialBackoffMs: 1,
    });

    expect(triggerRes).toEqual({ attempted: 2, sent: 2, failed: 0, deduplicated: 0 });
    expect(mocks.delayMs).toHaveBeenCalledTimes(2);

    mocks.dispatchOutboundWebhook.mockResolvedValue({ status: 202, bodyPreview: "{}" });
    const resolveRes = await resolveIncidentAlerts({
      userId: "user-1",
      repositoryId: "repo-42",
      repositoryFullName: "acme/billing-api",
      fingerprints: ["fp-crit-1"],
      note: "Finding auto-resolved",
    });

    expect(resolveRes).toEqual({ attempted: 2, resolved: 2, failed: 0 });
    const pdResolve = mocks.dispatchOutboundWebhook.mock.calls.find(
      (c: any[]) =>
        String(c[0].url).includes("pagerduty.com") && c[0].payload.event_action === "resolve",
    );
    const ogClose = mocks.dispatchOutboundWebhook.mock.calls.find((c: any[]) =>
      String(c[0].url).includes("/close?identifierType=alias"),
    );
    expect(pdResolve).toBeDefined();
    expect(ogClose).toBeDefined();

    // After resolution, reintroducing the same finding triggers a fresh incident.
    const retriggerRes = await dispatchIncidentAlerts({
      userId: "user-1",
      repositoryId: "repo-42",
      repositoryFullName: "acme/billing-api",
      prNumber: 91,
      findings: [{ fingerprint: "fp-crit-1", severity: "CRITICAL", type: "Hardcoded Secret" }],
    });
    expect(retriggerRes).toEqual({ attempted: 2, sent: 2, failed: 0, deduplicated: 0 });
  });

  it("logs failed deliveries without exposing secrets when retries are exhausted or credentials fail", async () => {
    const pdUrl = buildIncidentDestinationUrl({ provider: "pagerduty", apiKey: PD_KEY });
    mocks.findManyChannels.mockResolvedValueOnce([
      {
        id: "ch-pd",
        userId: "user-1",
        name: "PagerDuty Primary",
        provider: "pagerduty",
        encryptedUrl: encryptIncidentDestinationUrl(pdUrl),
        maskedUrl: maskIncidentDestinationUrl(pdUrl),
        minSeverity: "CRITICAL",
        enabled: true,
      },
    ]);

    mocks.dispatchOutboundWebhook.mockRejectedValue(
      new OutboundDeliveryError("HTTP 500 upstream error", true, 500),
    );

    const res = await dispatchIncidentAlerts({
      userId: "user-1",
      repositoryId: "repo-1",
      repositoryFullName: "acme/api",
      prNumber: 5,
      findings: [{ fingerprint: "fp-1", severity: "CRITICAL", type: "SQLi" }],
      maxRetries: 2,
      initialBackoffMs: 1,
    });

    expect(res).toEqual({ attempted: 1, sent: 0, failed: 1, deduplicated: 0 });
    expect(mocks.dispatchOutboundWebhook).toHaveBeenCalledTimes(2);
    expect(mocks.createAuditLog).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          action: "INCIDENT_ALERT_FAILED",
          decision: "FAILURE",
        }),
      }),
    );
    expect(JSON.stringify(mocks.createAuditLog.mock.calls[0])).not.toContain(PD_KEY);
  });
});
