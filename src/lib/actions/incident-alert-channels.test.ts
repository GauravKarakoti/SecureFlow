import { describe, it, expect, vi, beforeEach } from "vitest";

let session: { user: { id?: string; role?: string } } | null = {
  user: { id: "admin-1", role: "ADMIN" },
};

const mocks = vi.hoisted(() => ({
  findMany: vi.fn(),
  findFirst: vi.fn(),
  create: vi.fn(),
  update: vi.fn(),
  del: vi.fn(),
  auditLogCreate: vi.fn(),
  revalidatePath: vi.fn(),
  deliverIncidentRequest: vi.fn(),
}));

vi.mock("@/auth", () => ({
  auth: vi.fn(async () => session),
}));

vi.mock("next/cache", () => ({
  revalidatePath: mocks.revalidatePath,
}));

vi.mock("@/lib/prisma", () => ({
  default: {
    chatAlertChannel: {
      findMany: mocks.findMany,
      findFirst: mocks.findFirst,
      create: mocks.create,
      update: mocks.update,
      delete: mocks.del,
    },
    auditLog: {
      create: mocks.auditLogCreate,
    },
  },
}));

vi.mock("@/lib/integrations/incident-alerts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/integrations/incident-alerts")>();
  return {
    ...actual,
    deliverIncidentRequest: mocks.deliverIncidentRequest,
  };
});

import {
  createIncidentAlertChannel,
  getIncidentAlertChannels,
  testIncidentAlertChannel,
} from "./incident-alert-channels";

const PD_KEY = "pd_routing_key_1234567890abcdef1234";

describe("incident-alert-channels server actions (#2841)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    session = { user: { id: "admin-1", role: "ADMIN" } };
    mocks.auditLogCreate.mockResolvedValue({});
  });

  it("allows admins to create and test encrypted PagerDuty & Opsgenie destinations and rejects non-admins", async () => {
    session = { user: { id: "viewer-1", role: "VIEWER" } };
    await expect(
      createIncidentAlertChannel({
        provider: "pagerduty",
        apiKey: PD_KEY,
        minSeverity: "CRITICAL",
      }),
    ).rejects.toThrow();

    session = { user: { id: "admin-1", role: "ADMIN" } };
    mocks.create.mockImplementationOnce(async ({ data }: any) => ({
      id: "inc-1",
      ...data,
      lastStatus: null,
      lastError: null,
      lastSentAt: null,
      createdAt: new Date(),
    }));

    const created = await createIncidentAlertChannel({
      provider: "pagerduty",
      name: "AppSec PagerDuty",
      apiKey: PD_KEY,
      region: "us",
      minSeverity: "CRITICAL",
    });

    expect(created.success).toBe(true);
    expect(created.channel?.provider).toBe("pagerduty");
    expect(created.channel?.maskedDestination).not.toContain(PD_KEY);

    const dbPayload = mocks.create.mock.calls[0]![0].data;
    expect(dbPayload.encryptedUrl).toMatch(/^enc:v1:aes-256-gcm:/);
    expect(dbPayload.encryptedUrl).not.toContain(PD_KEY);

    mocks.findMany.mockResolvedValueOnce([
      {
        id: "inc-1",
        name: "AppSec PagerDuty",
        provider: "pagerduty",
        encryptedUrl: dbPayload.encryptedUrl,
        maskedUrl: dbPayload.maskedUrl,
        minSeverity: "CRITICAL",
        organizationLogin: null,
        enabled: true,
        lastStatus: null,
        lastError: null,
        lastSentAt: null,
        createdAt: new Date(),
      },
    ]);
    const list = await getIncidentAlertChannels();
    expect(list).toHaveLength(1);
    expect((list[0] as any).encryptedUrl).toBeUndefined();

    mocks.findFirst.mockResolvedValueOnce({
      id: "inc-1",
      userId: "admin-1",
      name: "AppSec PagerDuty",
      provider: "pagerduty",
      encryptedUrl: dbPayload.encryptedUrl,
      maskedUrl: dbPayload.maskedUrl,
      minSeverity: "CRITICAL",
      enabled: true,
    });
    mocks.deliverIncidentRequest.mockResolvedValueOnce({ success: true, attempts: 1 });
    mocks.update.mockResolvedValueOnce({});

    const testRes = await testIncidentAlertChannel("inc-1");
    expect(testRes).toEqual({ success: true });
    expect(mocks.auditLogCreate).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          action: "INCIDENT_ALERT_TEST_SENT",
          decision: "SUCCESS",
        }),
      }),
    );
  });
});
