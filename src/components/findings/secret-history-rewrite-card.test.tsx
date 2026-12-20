/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import React from "react";
import SecretHistoryRewriteCard from "./secret-history-rewrite-card";

describe("SecretHistoryRewriteCard (#3003)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    Object.assign(navigator, {
      clipboard: { writeText: vi.fn().mockResolvedValue(undefined) },
    });
  });

  it("does not render for non-secret findings", () => {
    const { container } = render(
      <SecretHistoryRewriteCard findingType="VULNERABILITY" fileLocation="src/db.ts" />,
    );
    expect(container.firstChild).toBeNull();
  });

  it("renders rotation first, exposure warning, and tailored git filter-repo + BFG commands", () => {
    render(
      <SecretHistoryRewriteCard findingType="SECRET" fileLocation="src/config/stripe.ts:42" />,
    );

    expect(screen.getByTestId("secret-history-rewrite-card")).toBeInTheDocument();
    expect(screen.getByTestId("history-rewrite-exposure-warning")).toHaveTextContent(
      /does NOT undo exposure/i,
    );
    expect(screen.getByTestId("history-rewrite-step-1")).toHaveTextContent(
      /Rotate and revoke the secret first/i,
    );
    expect(screen.getByTestId("cmd-filter-repo-file")).toHaveTextContent(
      "git filter-repo --invert-paths --path 'src/config/stripe.ts' --force",
    );
    expect(screen.getByTestId("cmd-bfg-file")).toHaveTextContent(
      "bfg --delete-files 'stripe.ts' repo.git",
    );
    expect(screen.getByTestId("cmd-force-push")).toHaveTextContent(
      "git push --force-with-lease --all",
    );
    expect(screen.getByTestId("history-rewrite-step-4")).toHaveTextContent(/Purge CI\/CD/i);

    fireEvent.click(screen.getByTestId("cmd-filter-repo-file-copy"));
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith(
      "git filter-repo --invert-paths --path 'src/config/stripe.ts' --force",
    );
  });
});
