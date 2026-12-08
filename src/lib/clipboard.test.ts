/**
 * @vitest-environment jsdom
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { copyTextToClipboard } from "./clipboard";

describe("copyTextToClipboard (#2589)", () => {
  const originalClipboardDescriptor = Object.getOwnPropertyDescriptor(navigator, "clipboard");
  const originalExecCommand = document.execCommand;

  beforeEach(() => {
    vi.clearAllMocks();
  });

  afterEach(() => {
    if (originalClipboardDescriptor) {
      Object.defineProperty(navigator, "clipboard", originalClipboardDescriptor);
    } else {
      delete (navigator as { clipboard?: unknown }).clipboard;
    }
    document.execCommand = originalExecCommand;
    document.body.innerHTML = "";
  });

  it("uses navigator.clipboard.writeText when available", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });

    const result = await copyTextToClipboard("Policy: SECRET");

    expect(result).toEqual({ ok: true, method: "clipboard" });
    expect(writeText).toHaveBeenCalledWith("Policy: SECRET");
  });

  it("falls back to document.execCommand('copy') when Clipboard API is unavailable", async () => {
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: undefined,
    });
    const execCommand = vi.fn().mockReturnValue(true);
    document.execCommand = execCommand;

    const result = await copyTextToClipboard("Fallback text");

    expect(result).toEqual({ ok: true, method: "execCommand" });
    expect(execCommand).toHaveBeenCalledWith("copy");
    expect(document.querySelector("textarea")).toBeNull();
  });

  it("returns ok=false when Clipboard API rejects and execCommand is unavailable", async () => {
    const writeText = vi.fn().mockRejectedValue(new Error("Clipboard permission denied"));
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });
    (document as { execCommand?: unknown }).execCommand = undefined;

    const result = await copyTextToClipboard("Will fail");

    expect(result).toEqual({ ok: false, method: "none" });
  });

  it("returns ok=false and cleans up textarea when execCommand returns false or throws", async () => {
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: undefined,
    });
    document.execCommand = vi.fn().mockReturnValue(false);

    const falseResult = await copyTextToClipboard("Copy returns false");
    expect(falseResult).toEqual({ ok: false, method: "none" });
    expect(document.querySelector("textarea")).toBeNull();

    document.execCommand = vi.fn(() => {
      throw new Error("execCommand failed");
    });

    const throwResult = await copyTextToClipboard("Copy throws");
    expect(throwResult).toEqual({ ok: false, method: "none" });
    expect(document.querySelector("textarea")).toBeNull();
  });
});
