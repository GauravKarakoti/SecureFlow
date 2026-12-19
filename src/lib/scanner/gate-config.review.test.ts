import { describe, it, expect } from "vitest";
import { parseSecureFlowConfig, resolvePullRequestReviewConfig } from "./gate-config";

describe("gate-config pullRequestReview / requestChangesOnCritical (#2728)", () => {
  it("defaults pull request review blocking to disabled (off by default)", () => {
    expect(resolvePullRequestReviewConfig(undefined)).toEqual({ enabled: false });
    expect(resolvePullRequestReviewConfig(parseSecureFlowConfig("{}"))).toEqual({
      enabled: false,
    });
  });

  it("parses requestChangesOnCritical shorthand in .secureflow.json", () => {
    const parsed = parseSecureFlowConfig(
      JSON.stringify({
        gate: {
          requestChangesOnCritical: true,
        },
      }),
    );

    expect(resolvePullRequestReviewConfig(parsed)).toEqual({
      enabled: true,
      triggerOn: "CRITICAL",
      blockedEvent: undefined,
      dismissOnPass: true,
      blockedMessage: undefined,
      passedMessage: undefined,
    });
  });

  it("supports repository DB opt-in while allowing .secureflow.json pullRequestReview.enabled=false to override", () => {
    const defaultParsed = parseSecureFlowConfig("{}");
    expect(
      resolvePullRequestReviewConfig(defaultParsed, { requestChangesOnCritical: true }),
    ).toMatchObject({
      enabled: true,
      triggerOn: "CRITICAL",
    });

    const explicitlyDisabled = parseSecureFlowConfig(
      JSON.stringify({ gate: { pullRequestReview: { enabled: false } } }),
    );
    expect(
      resolvePullRequestReviewConfig(explicitlyDisabled, { requestChangesOnCritical: true }),
    ).toEqual({ enabled: false });
  });
});
