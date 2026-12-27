import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { parseEvalArgs, runPromptEvalCli } from "./eval-prompts";

describe("scripts/eval-prompts CLI (#2552)", () => {
  let logSpy: ReturnType<typeof vi.spyOn>;
  let errSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("parses recorded, live, threshold, model, and filter flags", () => {
    expect(parseEvalArgs([])).toEqual({ mode: "recorded" });

    expect(
      parseEvalArgs([
        "--live",
        "--update",
        "--sample=sql-injection",
        "--model=llama-test",
        "--min-precision=0.95",
        "--min-recall=0.9",
        "--json",
      ]),
    ).toEqual({
      mode: "live",
      update: true,
      sampleId: "sql-injection",
      model: "llama-test",
      minPrecision: 0.95,
      minRecall: 0.9,
      json: true,
    });
  });

  it("runs deterministically offline in recorded mode without GROQ_API_KEY and prints metrics table", async () => {
    const { report, exitCode } = await runPromptEvalCli(
      ["--recorded", "--min-precision=0.9", "--min-recall=0.9"],
      {},
    );

    expect(exitCode).toBe(0);
    expect(report).not.toBeNull();
    expect(report!.mode).toBe("recorded");
    expect(report!.overall.precision).toBe(1);
    expect(report!.overall.recall).toBe(1);

    const output = logSpy.mock.calls.map((c: unknown[]) => String(c[0])).join("\n");
    expect(output).toContain("Overall Precision:");
    expect(output).toContain("Prompt Version");
    expect(output).toContain("SECRET");
    expect(output).toContain("VULNERABILITY");
    expect(output).toContain("MISCONFIG");
    expect(output).toContain("CLEAN_CODE");
  });

  it("supports --prompt-version to attribute evaluation metrics (#3202)", async () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});

    const { report, exitCode } = await runPromptEvalCli(
      ["--recorded", "--prompt-version=2026-12-15.1"],
      { GROQ_API_KEY: "test-key" },
    );

    expect(exitCode).toBe(0);
    expect(report?.promptVersion).toBe("2026-12-15.1");
    expect(report?.promptVersions).toHaveLength(1);
    expect(report?.promptVersions[0]?.promptVersion).toBe("2026-12-15.1");
    const output = logSpy.mock.calls.map((c: unknown[]) => String(c[0])).join("\n");
    expect(output).toContain("2026-12-15.1");
  });

  it("fails fast with exitCode 1 when --live is requested without a real GROQ_API_KEY", async () => {
    const { report, exitCode } = await runPromptEvalCli(["--live"], {
      GROQ_API_KEY: "test-key",
    });

    expect(exitCode).toBe(1);
    expect(report).toBeNull();
    expect(errSpy).toHaveBeenCalledWith(expect.stringContaining("requires a real GROQ_API_KEY"));
  });
});
