/**
 * @vitest-environment jsdom
 */
import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";

const mockRefresh = vi.hoisted(() => vi.fn());

vi.mock("next/navigation", () => ({
  useRouter: () => ({ refresh: mockRefresh, push: vi.fn(), replace: vi.fn(), prefetch: vi.fn() }),
  usePathname: () => "/dashboard",
}));

vi.mock("next-auth/react", () => ({
  useSession: () => ({
    data: {
      user: { id: "u-1", name: "Agent", codename: "Tokyo", roles: ["USER"] },
    },
  }),
  signOut: vi.fn(),
}));

import { I18nProvider, useTranslations } from "./i18n-provider";
import { LanguageSwitcher } from "./language-switcher";

function SampleDashboardProbe() {
  const t = useTranslations("nav");
  return (
    <div>
      <h1 data-testid="nav-label">{t("missionControl")}</h1>
      <span data-testid="defense-label">{t("defenseStrategy")}</span>
      <span data-testid="vault-label">{t("vaultLogs")}</span>
      <LanguageSwitcher />
    </div>
  );
}

describe("LanguageSwitcher and live client switching (#2367)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    const store = new Map<string, string>();
    Object.defineProperty(window, "localStorage", {
      configurable: true,
      value: {
        getItem: (k: string) => store.get(k) ?? null,
        setItem: (k: string, v: string) => {
          store.set(k, v);
        },
        clear: () => store.clear(),
        removeItem: (k: string) => store.delete(k),
      },
    });
    global.fetch = vi.fn(
      async () => new Response(JSON.stringify({ ok: true, locale: "es" }), { status: 200 }),
    ) as unknown as typeof fetch;
  });

  it("updates translated labels immediately without a full page reload and persists preference", async () => {
    render(
      <I18nProvider initialLocale="en">
        <SampleDashboardProbe />
      </I18nProvider>,
    );

    expect(screen.getByTestId("nav-label").textContent).toBe("Mission Control");
    expect(screen.getByTestId("defense-label").textContent).toBe("Defense Strategy");
    expect(document.documentElement.dir).toBe("ltr");

    const select = screen.getByTestId("language-switcher") as HTMLSelectElement;
    fireEvent.change(select, { target: { value: "es" } });

    expect(screen.getByTestId("nav-label").textContent).toBe("Control de Misión");
    expect(screen.getByTestId("defense-label").textContent).toBe("Estrategia de Defensa");
    expect(screen.getByTestId("vault-label").textContent).toBe("Registros de la Bóveda");
    expect(document.documentElement.lang).toBe("es");
    expect(document.documentElement.dir).toBe("ltr");
    expect(window.localStorage.getItem("secureflow-locale")).toBe("es");

    await waitFor(() => {
      expect(global.fetch).toHaveBeenCalledWith(
        "/api/preferences/locale",
        expect.objectContaining({
          method: "POST",
          body: JSON.stringify({ locale: "es" }),
        }),
      );
    });

    fireEvent.change(select, { target: { value: "ar" } });
    expect(screen.getByTestId("nav-label").textContent).toBe("مركز العمليات");
    expect(document.documentElement.lang).toBe("ar");
    expect(document.documentElement.dir).toBe("rtl");

    fireEvent.change(select, { target: { value: "hi" } });
    expect(screen.getByTestId("nav-label").textContent).toBe("मिशन कंट्रोल");
    expect(document.documentElement.lang).toBe("hi");
    expect(document.documentElement.dir).toBe("ltr");
  });
});
