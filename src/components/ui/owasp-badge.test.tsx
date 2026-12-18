/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import React from "react";
import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { OwaspBadge } from "./owasp-badge";

describe("OwaspBadge Component (#2655)", () => {
  it("renders badge with link to official OWASP Top 10 page", () => {
    render(<OwaspBadge owasp="A03:2021" />);

    const badge = screen.getByTestId("owasp-badge");
    expect(badge).toBeInTheDocument();
    expect(badge).toHaveTextContent("A03:2021");

    const link = screen.getByRole("link", { name: /view owasp category a03:2021/i });
    expect(link).toHaveAttribute("href", "https://owasp.org/Top10/A03_2021-Injection/");
    expect(link).toHaveAttribute("target", "_blank");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
  });

  it("normalizes OWASP aliases cleanly", () => {
    render(<OwaspBadge owasp="OWASP-A10" />);

    expect(screen.getByTestId("owasp-badge")).toHaveTextContent("A10:2021");
    expect(screen.getByRole("link")).toHaveAttribute(
      "href",
      "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
    );
  });

  it("renders plain badge without link when showLink is false", () => {
    render(<OwaspBadge owasp="A01:2021" showLink={false} />);

    expect(screen.getByTestId("owasp-badge")).toHaveTextContent("A01:2021");
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
  });

  it("returns null gracefully for absent, none, or invalid values", () => {
    const { container: c1 } = render(<OwaspBadge owasp={undefined} />);
    expect(c1.firstChild).toBeNull();

    const { container: c2 } = render(<OwaspBadge owasp={null} />);
    expect(c2.firstChild).toBeNull();

    const { container: c3 } = render(<OwaspBadge owasp="none" />);
    expect(c3.firstChild).toBeNull();

    const { container: c4 } = render(<OwaspBadge owasp="NOT_AN_OWASP_ID" />);
    expect(c4.firstChild).toBeNull();
  });
});
