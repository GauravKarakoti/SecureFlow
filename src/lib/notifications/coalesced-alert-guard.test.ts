import { describe, expect, it } from "vitest";
import { AlertCooldownCoalescer } from "./coalesced-alert-guard";
import { routeAlertsWithCooldownCoalescer } from "./alert-router";
import { formatSeverityRoutedAlertSummary } from "./payload-formatter";

describe("coalesced-alert-guard", () => {
  it("coalesces duplicate bursts within cooldown while bypassing on severity escalation", () => {
    const coalescer = new AlertCooldownCoalescer(60_000);
    const t0 = 1_700_000_000_000;
    const channels = [{ id: "slack-sec", type: "SLACK" as const, minSeverity: "LOW" }];

    const first = routeAlertsWithCooldownCoalescer(
      [
        {
          id: "a1",
          repository: "acme/web",
          severity: "MEDIUM",
          title: "Issue 1",
          fingerprint: "fp-shared",
        },
      ],
      channels,
      coalescer,
      t0,
    );
    expect(first.dispatched).toHaveLength(1);

    // Duplicate same severity inside cooldown -> suppressed!
    const dup = routeAlertsWithCooldownCoalescer(
      [
        {
          id: "a2",
          repository: "acme/web",
          severity: "MEDIUM",
          title: "Issue 1 repeat",
          fingerprint: "fp-shared",
        },
      ],
      channels,
      coalescer,
      t0 + 10_000,
    );
    expect(dup.dispatched).toHaveLength(0);
    expect(dup.coalescedCount).toBe(1);

    // Escalated to CRITICAL inside cooldown -> bypasses cooldown!
    const escalated = routeAlertsWithCooldownCoalescer(
      [
        {
          id: "a3",
          repository: "acme/web",
          severity: "CRITICAL",
          title: "Issue 1 escalated",
          fingerprint: "fp-shared",
        },
      ],
      channels,
      coalescer,
      t0 + 20_000,
    );
    expect(escalated.dispatched).toHaveLength(1);
    expect(escalated.dispatched[0].coalesceReason).toBe("SEVERITY_ESCALATED");
  });

  it("routes alerts by severity and redacts secrets via payload-formatter", () => {
    const immediate = formatSeverityRoutedAlertSummary({
      channelType: "SLACK",
      repositoryFullName: "acme/app",
      severity: "CRITICAL",
      title: "Secret postgres://user:topsecret@db.internal:5432/prod leaked",
      fileLocation: "src/db.ts",
    });
    expect(immediate.tier).toBe("IMMEDIATE");
    expect(immediate.formattedSummary).not.toContain("topsecret");

    const digest = formatSeverityRoutedAlertSummary({
      channelType: "EMAIL",
      repositoryFullName: "acme/app",
      severity: "LOW",
      title: "Minor style issue",
      fileLocation: "src/ui.ts",
    });
    expect(digest.tier).toBe("DIGEST");
  });
});
