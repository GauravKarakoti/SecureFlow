import { describe, it, expect } from "vitest";
import { computePolicyMetadataChanges, computeTextDiff } from "./versioning";

describe("computeTextDiff", () => {
  it("detects unchanged lines", () => {
    const diff = computeTextDiff("line 1\nline 2", "line 1\nline 2");
    expect(diff).toEqual([
      { type: "unchanged", content: "line 1" },
      { type: "unchanged", content: "line 2" },
    ]);
  });

  it("detects added lines", () => {
    const diff = computeTextDiff("line 1", "line 1\nline 2");
    expect(diff).toEqual([
      { type: "unchanged", content: "line 1" },
      { type: "added", content: "line 2" },
    ]);
  });

  it("detects removed lines", () => {
    const diff = computeTextDiff("line 1\nline 2", "line 1");
    expect(diff).toEqual([
      { type: "unchanged", content: "line 1" },
      { type: "removed", content: "line 2" },
    ]);
  });

  it("detects modified lines as removed then added", () => {
    const diff = computeTextDiff("old text", "new text");
    expect(diff).toEqual([
      { type: "removed", content: "old text" },
      { type: "added", content: "new text" },
    ]);
  });

  it("aligns multi-line insertions with repeated surrounding lines via LCS", () => {
    const oldText = ["rule A", "", "rule B"].join("\n");
    const newText = ["rule A", "", "rule X", "", "rule B"].join("\n");
    expect(computeTextDiff(oldText, newText)).toEqual([
      { type: "unchanged", content: "rule A" },
      { type: "unchanged", content: "" },
      { type: "added", content: "rule X" },
      { type: "added", content: "" },
      { type: "unchanged", content: "rule B" },
    ]);
  });
});

describe("computePolicyMetadataChanges", () => {
  it("detects changed severity, action, guidance, and help URL", () => {
    const changes = computePolicyMetadataChanges(
      {
        severity: "HIGH",
        action: "REVIEW REQUIRED",
        guidance: "Old guidance",
        helpUrl: "https://example.com/old",
      },
      {
        severity: "CRITICAL",
        action: "BLOCK",
        guidance: "Old guidance",
        helpUrl: "https://example.com/new",
      },
    );
    expect(changes).toEqual([
      { field: "Severity", from: "HIGH", to: "CRITICAL" },
      { field: "Action", from: "REVIEW REQUIRED", to: "BLOCK" },
      { field: "Help URL", from: "https://example.com/old", to: "https://example.com/new" },
    ]);
  });
});
