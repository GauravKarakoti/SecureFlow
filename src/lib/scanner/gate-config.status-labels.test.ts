import { describe, it, expect } from "vitest";
import { parseSecureFlowConfig, resolveStatusLabelsConfig } from "./gate-config";

describe("Gate config statusLabels configuration (#2727)", () => {
  it("defaults to disabled when neither gate config nor repo override enables status labels", () => {
    expect(resolveStatusLabelsConfig(null)).toEqual({ enabled: false });
    expect(resolveStatusLabelsConfig(undefined, { statusLabelsEnabled: false })).toEqual({
      enabled: false,
    });
  });

  it("enables status labels when repository override is true and .secureflow.json leaves it unset", () => {
    const parsed = parseSecureFlowConfig(JSON.stringify({ gate: { blockOn: "CRITICAL" } }));
    expect(resolveStatusLabelsConfig(parsed, { statusLabelsEnabled: true })).toEqual({
      enabled: true,
    });
  });

  it("parses boolean and object statusLabels config from .secureflow.json", () => {
    const enabledBool = parseSecureFlowConfig(JSON.stringify({ statusLabelsEnabled: true }));
    expect(resolveStatusLabelsConfig(enabledBool)).toEqual({ enabled: true });

    const withCustomLabels = parseSecureFlowConfig(
      JSON.stringify({
        gate: {
          statusLabels: {
            enabled: true,
            labels: {
              blocked: "security: blocked",
              warnings: "security: warn",
              clean: "security: pass",
            },
          },
        },
      }),
    );

    expect(resolveStatusLabelsConfig(withCustomLabels)).toEqual({
      enabled: true,
      labels: {
        blocked: "security: blocked",
        warnings: "security: warn",
        clean: "security: pass",
      },
    });
  });

  it("honors explicit false in .secureflow.json over repository override", () => {
    const disabledInFile = parseSecureFlowConfig(JSON.stringify({ statusLabelsEnabled: false }));
    expect(resolveStatusLabelsConfig(disabledInFile, { statusLabelsEnabled: true })).toEqual({
      enabled: false,
    });
  });
});
