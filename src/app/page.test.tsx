/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, within } from "@testing-library/react";
import React from "react";
import LandingPage from "./page";
import * as landingStatsModule from "@/lib/metrics/landing-stats";

vi.mock("@/components/landing/InteractiveDemo", () => {
  return {
    default: ({
      prsCount,
      secretsCount,
      reposCount,
      scanAverage,
    }: {
      prsCount: number;
      secretsCount: number;
      reposCount: number;
      scanAverage: number;
    }) => (
      <div data-testid="interactive-demo">
        <span data-testid="demo-prs">{prsCount}</span>
        <span data-testid="demo-secrets">{secretsCount}</span>
        <span data-testid="demo-repos">{reposCount}</span>
        <span data-testid="demo-average">{scanAverage}</span>
      </div>
    ),
  };
});

vi.mock("@/components/ui/login-button", () => ({
  LoginButton: () => <button data-testid="login-button">Login</button>,
}));

vi.mock("@/components/theme-toggle", () => ({
  ThemeToggle: () => <div data-testid="theme-toggle" />,
}));

describe("LandingPage Component (#632)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("fetches and feeds database metrics to InteractiveDemo", async () => {
    vi.spyOn(landingStatsModule, "getLandingStats").mockResolvedValue({
      prsCount: 154,
      secretsCount: 22,
      reposCount: 8,
      scanAverage: 1.4,
      isLive: true,
    });

    const pageElement = await LandingPage();
    render(pageElement);

    expect(screen.getByText("The Digital Heist")).toBeInTheDocument();
    expect(screen.getByText("Defense System")).toBeInTheDocument();
    expect(screen.getByTestId("demo-prs").textContent).toBe("154");
    expect(screen.getByTestId("demo-secrets").textContent).toBe("22");
    expect(screen.getByTestId("demo-repos").textContent).toBe("8");
    expect(screen.getByTestId("demo-average").textContent).toBe("1.4");
  });

  it("falls back cleanly to baseline numbers if metrics fetching degrades", async () => {
    vi.spyOn(landingStatsModule, "getLandingStats").mockResolvedValue({
      prsCount: 45208,
      secretsCount: 1842,
      reposCount: 948,
      scanAverage: 1.4,
      isLive: false,
    });

    const pageElement = await LandingPage();
    render(pageElement);

    expect(screen.getByTestId("demo-prs").textContent).toBe("45208");
    expect(screen.getByTestId("demo-secrets").textContent).toBe("1842");
    expect(screen.getByTestId("demo-repos").textContent).toBe("948");
  });

  it("links View Documentation button to the documentation site (#2107)", async () => {
    vi.spyOn(landingStatsModule, "getLandingStats").mockResolvedValue({
      prsCount: 10,
      secretsCount: 2,
      reposCount: 1,
      scanAverage: 1.0,
      isLive: true,
    });

    const pageElement = await LandingPage();
    render(pageElement);

    const docLink = screen.getByRole("link", { name: /view documentation/i });
    expect(docLink).toHaveAttribute("href", "https://secureflow-docs.netlify.app");
    expect(docLink).toHaveAttribute("target", "_blank");
  });

  it("links the npm API client and the Marketplace GitHub Action from the navbar (#2170)", async () => {
    vi.spyOn(landingStatsModule, "getLandingStats").mockResolvedValue({
      prsCount: 10,
      secretsCount: 2,
      reposCount: 1,
      scanAverage: 1.0,
      isLive: true,
    });

    const pageElement = await LandingPage();
    render(pageElement);

    // The footer has its own <nav> columns; the top navbar comes first.
    const [navbar] = screen.getAllByRole("navigation");
    const cases = [
      {
        name: /api client on npm/i,
        href: "https://www.npmjs.com/package/@secureflow/api-client",
        label: "API Client",
      },
      {
        name: /github action on the marketplace/i,
        href: "https://github.com/marketplace/actions/secureflow-security-scan",
        label: "GitHub Action",
      },
    ];

    for (const { name, href, label } of cases) {
      const link = within(navbar).getByRole("link", { name });
      expect(link).toHaveAttribute("href", href);
      expect(link).toHaveAttribute("target", "_blank");
      expect(link).toHaveAttribute("rel", "noopener noreferrer");
      expect(link.getAttribute("aria-label")).toMatch(/opens in a new tab/i);
      // Visible label from xl up; below that the link is icon-only.
      expect(link).toHaveTextContent(label);
    }
  });

  it("links Homebrew, the VS Code extension, the JetBrains plugin and the extensions releases page from the navbar (#2948, #3038)", async () => {
    vi.spyOn(landingStatsModule, "getLandingStats").mockResolvedValue({
      prsCount: 10,
      secretsCount: 2,
      reposCount: 1,
      scanAverage: 1.0,
      isLive: true,
    });

    const pageElement = await LandingPage();
    render(pageElement);

    const [navbar] = screen.getAllByRole("navigation");
    const cases = [
      {
        name: /cli on homebrew/i,
        href: "https://github.com/GauravKarakoti/homebrew-tap/blob/main/Formula/secureflow.rb",
        label: "Homebrew",
      },
      {
        name: /vs code extension on open vsx/i,
        href: "https://open-vsx.org/extension/gauravkarakoti/secureflow-vscode",
        label: "VS Code",
      },
      {
        name: /jetbrains plugin on the jetbrains marketplace/i,
        href: "https://plugins.jetbrains.com/plugin/37532-secureflow",
        label: "JetBrains",
      },
      {
        name: /extensions and releases on github/i,
        href: "https://github.com/GauravKarakoti/SecureFlow/releases",
        label: "Extensions",
      },
    ];

    for (const { name, href, label } of cases) {
      const link = within(navbar).getByRole("link", { name });
      expect(link).toHaveAttribute("href", href);
      expect(link).toHaveAttribute("target", "_blank");
      expect(link).toHaveAttribute("rel", "noopener noreferrer");
      expect(link.getAttribute("aria-label")).toMatch(/opens in a new tab/i);
      expect(link).toHaveTextContent(label);
    }
  });
});
