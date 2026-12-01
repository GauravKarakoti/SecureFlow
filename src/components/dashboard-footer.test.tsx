/**
 * @vitest-environment jsdom
 */
import React from "react";
import { render, screen } from "@testing-library/react";
import { describe, it, expect, vi } from "vitest";
import { DashboardFooter } from "./dashboard-footer";

vi.mock("next/link", () => ({
  __esModule: true,
  default: ({ href, children, ...props }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...props}>
      {children}
    </a>
  ),
}));

describe("DashboardFooter component", () => {
  it("links to the Data Handling & Privacy documentation in a new tab", () => {
    render(<DashboardFooter />);

    const link = screen.getByRole("link", { name: "Data Handling" });
    expect(link).toHaveAttribute(
      "href",
      "https://github.com/GauravKarakoti/SecureFlow/blob/main/docs/data-handling.md",
    );
    expect(link).toHaveAttribute("target", "_blank");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
  });

  it("renders product title, version, Changelog, and /api/version links", () => {
    render(<DashboardFooter />);

    expect(screen.getByText("SecureFlow Mission Control")).toBeInTheDocument();
    expect(screen.getByTestId("dashboard-version")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Changelog" })).toHaveAttribute(
      "href",
      "https://github.com/GauravKarakoti/SecureFlow/blob/main/CHANGELOG.md",
    );
    expect(screen.getByRole("link", { name: "/api/version" })).toHaveAttribute(
      "href",
      "/api/version",
    );
  });
});
