import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { createCliOutput, sanitizeCliText } from "./output.js";
import { setColorEnabled } from "./tui.js";

const ANSI_RE = /\x1b\[[0-9;]*[a-zA-Z]/;

describe("shared CLI output helper (#2647)", () => {
  beforeEach(() => {
    setColorEnabled(null);
  });

  afterEach(() => {
    setColorEnabled(null);
  });

  describe("color handling", () => {
    it("enables colors when stdout is a TTY and no disable flags or env vars are set", () => {
      const logs: string[] = [];
      const out = createCliOutput({
        argv: ["node", "secureflow"],
        env: {},
        isTTY: true,
        log: (msg) => logs.push(msg),
      });

      expect(out.colorEnabled).toBe(true);
      out.info(out.style.green("passed"));
      expect(ANSI_RE.test(logs[0]!)).toBe(true);
    });

    it("disables colors when output is not a TTY", () => {
      const logs: string[] = [];
      const errors: string[] = [];
      const out = createCliOutput({
        argv: ["node", "secureflow"],
        env: {},
        isTTY: false,
        log: (msg) => logs.push(msg),
        error: (msg) => errors.push(msg),
      });

      expect(out.colorEnabled).toBe(false);
      out.summary(out.style.green("ok"));
      out.error(`\x1b[31mfailed\x1b[39m`);
      expect(logs[0]).toBe("ok");
      expect(errors[0]).toBe("failed");
      expect(ANSI_RE.test(logs[0]!)).toBe(false);
      expect(ANSI_RE.test(errors[0]!)).toBe(false);
    });

    it("disables colors when NO_COLOR is non-empty even on a TTY", () => {
      const logs: string[] = [];
      const out = createCliOutput({
        argv: ["node", "secureflow"],
        env: { NO_COLOR: "1" },
        isTTY: true,
        log: (msg) => logs.push(msg),
      });

      expect(out.colorEnabled).toBe(false);
      out.info(out.style.yellow("warning"));
      expect(logs[0]).toBe("warning");
    });

    it("ignores empty NO_COLOR string on a TTY per no-color.org", () => {
      const out = createCliOutput({
        argv: ["node", "secureflow"],
        env: { NO_COLOR: "" },
        isTTY: true,
      });
      expect(out.colorEnabled).toBe(true);
    });

    it("disables colors with --no-color even when TTY and FORCE_COLOR=1 are set", () => {
      const out = createCliOutput({
        argv: ["node", "secureflow", "--no-color"],
        env: { FORCE_COLOR: "1" },
        isTTY: true,
      });
      expect(out.colorEnabled).toBe(false);
      expect(out.style.bold("title")).toBe("title");
    });

    it("allows --color to override NO_COLOR and non-TTY output", () => {
      const out = createCliOutput({
        argv: ["node", "secureflow", "--color"],
        env: { NO_COLOR: "1" },
        isTTY: false,
      });
      expect(out.colorEnabled).toBe(true);
      expect(ANSI_RE.test(out.style.red("error"))).toBe(true);
    });
  });

  describe("verbosity levels (--quiet, normal, --verbose)", () => {
    it("prints only errors and final summary in --quiet / -q mode", () => {
      for (const flag of ["--quiet", "-q"]) {
        const logs: string[] = [];
        const warns: string[] = [];
        const errors: string[] = [];
        const out = createCliOutput({
          argv: ["node", "secureflow", flag],
          env: {},
          isTTY: false,
          log: (m) => logs.push(m),
          warn: (m) => warns.push(m),
          error: (m) => errors.push(m),
        });

        expect(out.verbosity).toBe("quiet");
        expect(out.isQuiet).toBe(true);
        expect(out.isVerbose).toBe(false);

        out.verbose("timing detail");
        out.verboseWarn("verbose warning");
        out.info("progress info");
        out.warn("non-fatal warning");
        out.summary("final summary");
        out.error("fatal error");

        expect(logs).toEqual(["final summary"]);
        expect(warns).toEqual([]);
        expect(errors).toEqual(["fatal error"]);
      }
    });

    it("prints info, warnings, summary, and errors in normal mode, suppressing verbose diagnostics", () => {
      const logs: string[] = [];
      const warns: string[] = [];
      const errors: string[] = [];
      const out = createCliOutput({
        argv: ["node", "secureflow"],
        env: {},
        isTTY: false,
        log: (m) => logs.push(m),
        warn: (m) => warns.push(m),
        error: (m) => errors.push(m),
      });

      expect(out.verbosity).toBe("normal");
      out.verbose("timing detail");
      out.verboseWarn("verbose warning");
      out.info("progress info");
      out.warn("advisory warning");
      out.summary("final summary");
      out.error("fatal error");

      expect(logs).toEqual(["progress info", "final summary"]);
      expect(warns).toEqual(["advisory warning"]);
      expect(errors).toEqual(["fatal error"]);
    });

    it("prints extra diagnostics in --verbose mode", () => {
      const logs: string[] = [];
      const warns: string[] = [];
      const errors: string[] = [];
      const out = createCliOutput({
        argv: ["node", "secureflow", "--verbose"],
        env: {},
        isTTY: false,
        log: (m) => logs.push(m),
        warn: (m) => warns.push(m),
        error: (m) => errors.push(m),
      });

      expect(out.verbosity).toBe("verbose");
      expect(out.isVerbose).toBe(true);
      out.verbose("timing detail");
      out.verboseWarn("verbose warning");
      out.info("progress info");
      out.warn("advisory warning");
      out.summary("final summary");
      out.error("fatal error");

      expect(logs).toEqual(["timing detail", "progress info", "final summary"]);
      expect(warns).toEqual(["verbose warning", "advisory warning"]);
      expect(errors).toEqual(["fatal error"]);
    });
  });

  describe("color x verbosity matrix", () => {
    const cases: Array<{
      label: string;
      argv: string[];
      env: Record<string, string | undefined>;
      isTTY: boolean;
      expectedColor: boolean;
      expectedVerbosity: "quiet" | "normal" | "verbose";
    }> = [
      {
        label: "TTY + NO_COLOR + --quiet",
        argv: ["node", "cli", "--quiet"],
        env: { NO_COLOR: "1" },
        isTTY: true,
        expectedColor: false,
        expectedVerbosity: "quiet",
      },
      {
        label: "TTY + --no-color + --verbose",
        argv: ["node", "cli", "--no-color", "--verbose"],
        env: {},
        isTTY: true,
        expectedColor: false,
        expectedVerbosity: "verbose",
      },
      {
        label: "non-TTY + normal",
        argv: ["node", "cli"],
        env: {},
        isTTY: false,
        expectedColor: false,
        expectedVerbosity: "normal",
      },
      {
        label: "TTY + normal",
        argv: ["node", "cli"],
        env: {},
        isTTY: true,
        expectedColor: true,
        expectedVerbosity: "normal",
      },
      {
        label: "TTY + --verbose",
        argv: ["node", "cli", "--verbose"],
        env: {},
        isTTY: true,
        expectedColor: true,
        expectedVerbosity: "verbose",
      },
      {
        label: "non-TTY + NO_COLOR + -q",
        argv: ["node", "cli", "-q"],
        env: { NO_COLOR: "true" },
        isTTY: false,
        expectedColor: false,
        expectedVerbosity: "quiet",
      },
    ];

    it.each(cases)("$label", ({ argv, env, isTTY, expectedColor, expectedVerbosity }) => {
      const logs: string[] = [];
      const errors: string[] = [];
      const out = createCliOutput({
        argv,
        env,
        isTTY,
        log: (m) => logs.push(m),
        error: (m) => errors.push(m),
      });

      expect(out.colorEnabled).toBe(expectedColor);
      expect(out.verbosity).toBe(expectedVerbosity);

      out.verbose(out.style.cyan("diag"));
      out.info(out.style.blue("info"));
      out.summary(out.style.green("done"));
      out.error(out.style.red("err"));

      const allEmitted = [...logs, ...errors].join("\n");
      expect(ANSI_RE.test(allEmitted)).toBe(expectedColor);

      if (expectedVerbosity === "quiet") {
        expect(logs).toHaveLength(1);
        expect(logs[0]).toContain("done");
        expect(logs[0]).not.toContain("diag");
        expect(logs[0]).not.toContain("info");
      } else if (expectedVerbosity === "normal") {
        expect(logs).toHaveLength(2);
        expect(logs.join("\n")).not.toContain("diag");
      } else {
        expect(logs).toHaveLength(3);
        expect(logs[0]).toContain("diag");
      }
      expect(errors).toHaveLength(1);
      expect(errors[0]).toContain("err");
    });
  });

  describe("secret redaction in --verbose and other output channels", () => {
    it("never prints known secret formats, URL credentials, auth headers, or inline secrets", () => {
      const fakeAws = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
      const fakeGhp = ["ghp", "1234567890abcdef1234567890abcdef1234"].join("_");
      const fakeBearer = ["Bearer", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig"].join(" ");
      const fakeUrl = ["https://alice", "s3cr3tpass@llm.example.com/v1?api_key=rawkey99"].join(":");
      const fakeAssign = 'API_KEY="my-secret-api-value"';
      const fakeFlag = "--token my-cli-secret";

      const logs: string[] = [];
      const warns: string[] = [];
      const errors: string[] = [];
      const out = createCliOutput({
        argv: ["node", "secureflow", "--verbose", "--no-color"],
        env: {},
        isTTY: false,
        log: (m) => logs.push(m),
        warn: (m) => warns.push(m),
        error: (m) => errors.push(m),
      });

      out.verbose(`Scanned with key ${fakeAws} and ${fakeGhp}`);
      out.verbose(`baseUrl=${fakeUrl}`);
      out.verboseWarn(`Header ${fakeBearer} failed with ${fakeAssign}`);
      out.error(`CLI failed for ${fakeFlag}`);

      const combined = [...logs, ...warns, ...errors].join("\n");
      for (const secret of [
        fakeAws,
        fakeGhp,
        "payload.sig",
        "s3cr3tpass",
        "rawkey99",
        "my-secret-api-value",
        "my-cli-secret",
      ]) {
        expect(combined).not.toContain(secret);
      }
      expect(combined).toContain("[REDACTED]");
    });

    it("preserves benign diagnostic output cleanly", () => {
      expect(
        sanitizeCliText("provider=ollama, model=codellama, baseUrl=http://localhost:11434/v1"),
      ).toBe("provider=ollama, model=codellama, baseUrl=http://localhost:11434/v1");
      expect(sanitizeCliText("Findings by severity: critical: 0, high: 1, medium: 0, low: 0")).toBe(
        "Findings by severity: critical: 0, high: 1, medium: 0, low: 0",
      );
    });
  });

  it("uses injected vitest spy functions when setColorEnabled toggles state", () => {
    const logSpy = vi.fn();
    const out = createCliOutput({
      argv: ["node", "secureflow"],
      env: {},
      isTTY: true,
      log: logSpy,
    });
    out.summary(out.style.green("ok"));
    expect(logSpy).toHaveBeenCalledTimes(1);
    expect(ANSI_RE.test(logSpy.mock.calls[0]![0] as string)).toBe(true);
  });
});
