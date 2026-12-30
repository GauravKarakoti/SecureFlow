import { describe, expect, it, vi } from "vitest";
import {
  BounceSuppressionGuard,
  classifyDeliveryError,
  FailoverMailRouter,
  validateEmailHeaders,
} from "./failover-bounce-guard";
import type { EmailPayload, MailTransport } from "./mail-transport";
import { sendEmailWithFailoverAndBounceGuard } from "./mail-transport";

const basePayload: EmailPayload = {
  to: "Alice <alice@example.com>",
  from: "SecureFlow <noreply@secureflow.local>",
  subject: "Security Alert",
  text: "Alert body",
  html: "<p>Alert body</p>",
};

describe("failover-bounce-guard", () => {
  it("blocks CRLF header injection in subject, to, or from", () => {
    expect(validateEmailHeaders(basePayload)).toEqual({ valid: true });
    expect(
      validateEmailHeaders({
        ...basePayload,
        subject: "Alert\r\nBcc: attacker@evil.test",
      }),
    ).toEqual({ valid: false, error: "HEADER_INJECTION_BLOCKED" });
    expect(
      validateEmailHeaders({
        ...basePayload,
        to: "victim@example.com\nCc: leak@evil.test",
      }),
    ).toEqual({ valid: false, error: "HEADER_INJECTION_BLOCKED" });
  });

  it("short-circuits suppressed recipients without invoking transports", async () => {
    const guard = new BounceSuppressionGuard();
    guard.suppress("ALICE@EXAMPLE.COM", "550 5.1.1 User unknown");

    const primary: MailTransport = { sendMail: vi.fn() };
    const secondary: MailTransport = { sendMail: vi.fn() };
    const router = new FailoverMailRouter({ primary, secondary, suppressionGuard: guard });

    const res = await router.send(basePayload);
    expect(res.success).toBe(false);
    expect(res.error).toBe("SUPPRESSED_BOUNCE");
    expect(res.suppressed).toBe(true);
    expect(res.usedTransport).toBe("none");
    expect(primary.sendMail).not.toHaveBeenCalled();
    expect(secondary.sendMail).not.toHaveBeenCalled();
  });

  it("fails over to secondary transport on transient primary errors", async () => {
    const guard = new BounceSuppressionGuard();
    const primary: MailTransport = {
      sendMail: vi.fn().mockResolvedValue({ success: false, error: "SMTP 421 ETIMEDOUT" }),
    };
    const secondary: MailTransport = {
      sendMail: vi.fn().mockResolvedValue({ success: true, messageId: "sec-123" }),
    };
    const router = new FailoverMailRouter({ primary, secondary, suppressionGuard: guard });

    const res = await router.send(basePayload);
    expect(res.success).toBe(true);
    expect(res.messageId).toBe("sec-123");
    expect(res.usedTransport).toBe("secondary");
    expect(res.failoverTriggered).toBe(true);
    expect(res.classification).toBe("transient");
    expect(guard.isSuppressed(basePayload.to)).toBe(false);
  });

  it("does not fail over on permanent 5xx errors and auto-suppresses recipient", async () => {
    const guard = new BounceSuppressionGuard();
    const primary: MailTransport = {
      sendMail: vi.fn().mockResolvedValue({
        success: false,
        error: "550 5.1.1 User unknown",
      }),
    };
    const secondary: MailTransport = {
      sendMail: vi.fn().mockResolvedValue({ success: true, messageId: "should-not-run" }),
    };
    const router = new FailoverMailRouter({ primary, secondary, suppressionGuard: guard });

    const res = await router.send(basePayload);
    expect(res.success).toBe(false);
    expect(res.classification).toBe("permanent");
    expect(res.failoverTriggered).toBe(false);
    expect(secondary.sendMail).not.toHaveBeenCalled();
    expect(guard.isSuppressed("alice@example.com")).toBe(true);
  });

  it("classifies transient vs permanent errors accurately", () => {
    expect(classifyDeliveryError("421 Service not available")).toBe("transient");
    expect(classifyDeliveryError("554 Transaction failed: invalid recipient")).toBe("permanent");
  });

  it("wires sendEmailWithFailoverAndBounceGuard into mail-transport", async () => {
    const guard = new BounceSuppressionGuard();
    const primary: MailTransport = {
      sendMail: vi.fn().mockRejectedValue(new Error("ECONNRESET")),
    };
    const secondary: MailTransport = {
      sendMail: vi.fn().mockResolvedValue({ success: true, messageId: "wired-ok" }),
    };
    const res = await sendEmailWithFailoverAndBounceGuard(basePayload, {
      primary,
      secondary,
      suppressionGuard: guard,
    });
    expect(res.success).toBe(true);
    expect(res.messageId).toBe("wired-ok");
    expect(res.failoverTriggered).toBe(true);
  });
});
