/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import SsoConfigCard from "./sso-config-card";

const mocks = vi.hoisted(() => ({
  toastSuccess: vi.fn(),
  toastError: vi.fn(),
}));

vi.mock("sonner", () => ({
  toast: {
    success: mocks.toastSuccess,
    error: mocks.toastError,
  },
}));

describe("SsoConfigCard component (#2834)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("renders disabled by default and lets an admin configure and test an IdP connection via /api/settings/sso", async () => {
    const savedConfig = {
      organizationSlug: "default",
      enabled: true,
      providerType: "oidc",
      displayName: "Okta",
      issuer: "https://corp.okta.com/oauth2/default",
      ssoUrl: null,
      tokenUrl: null,
      jwksUri: null,
      clientId: "okta-client-1",
      hasClientSecret: true,
      samlCertificatePem: null,
      audience: null,
      groupClaimName: "groups",
      groupRoleMappings: [{ group: "security-admins", role: "ADMIN" }],
      defaultRole: "VIEWER",
      allowGithubFallback: true,
      lastTestedAt: null,
      lastTestStatus: null,
      lastTestMessage: null,
    };

    const fetchMock = vi.fn(async (_url: string, init?: RequestInit) => {
      if (init?.method === "POST") {
        return {
          ok: true,
          json: async () => ({
            ok: true,
            message: "Verified OIDC discovery for https://corp.okta.com/oauth2/default.",
          }),
        };
      }
      return {
        ok: true,
        json: async () => ({ ok: true, config: savedConfig }),
      };
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<SsoConfigCard initialConfig={null} canEdit={true} />);

    expect(screen.getByText("Disabled (Default)")).toBeInTheDocument();

    // Enable SSO and fill Okta preset + issuer + client ID
    fireEvent.click(screen.getByRole("switch", { name: "Enable Enterprise SSO" }));
    fireEvent.change(screen.getByLabelText("OIDC Issuer URL"), {
      target: { value: "https://corp.okta.com/oauth2/default" },
    });
    fireEvent.change(screen.getByLabelText("OIDC Client ID"), {
      target: { value: "okta-client-1" },
    });

    fireEvent.click(screen.getByRole("button", { name: "Test IdP Connection" }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/settings/sso",
        expect.objectContaining({ method: "PUT" }),
      );
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/settings/sso",
        expect.objectContaining({
          method: "POST",
          body: JSON.stringify({ organizationSlug: "default" }),
        }),
      );
      expect(
        screen.getByText("Verified OIDC discovery for https://corp.okta.com/oauth2/default."),
      ).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Save SSO Settings" }));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledTimes(3);
      expect(mocks.toastSuccess).toHaveBeenCalledWith("Enterprise SSO configuration saved.");
    });
  });
});
