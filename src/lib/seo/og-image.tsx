import { ImageResponse } from "next/og";
import { loadOrbitron } from "@/lib/og/fonts";
import { SITE_METADATA } from "./metadata";

/**
 * Renders the branded OpenGraph / Twitter preview card for SecureFlow (#2643).
 */
export async function renderBrandSocialImage(): Promise<ImageResponse> {
  let fonts: Array<{ name: string; data: ArrayBuffer; weight: 400 | 700; style: "normal" }> = [];
  try {
    const { regular, bold } = await loadOrbitron();
    fonts = [
      { name: "Orbitron", data: regular, weight: 400, style: "normal" },
      { name: "Orbitron", data: bold, weight: 700, style: "normal" },
    ];
  } catch {
    // Fallback to default sans-serif if font files are absent
  }

  return new ImageResponse(
    <div
      style={{
        width: "100%",
        height: "100%",
        display: "flex",
        flexDirection: "column",
        justifyContent: "space-between",
        padding: "56px 64px",
        background: "linear-gradient(135deg, #09090b 0%, #0f172a 55%, #052e16 100%)",
        color: "#f8fafc",
        fontFamily: fonts.length > 0 ? "Orbitron, sans-serif" : "sans-serif",
        border: "2px solid rgba(34, 197, 94, 0.35)",
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: "18px" }}>
        <div
          style={{
            width: "52px",
            height: "52px",
            borderRadius: "12px",
            background: "#22c55e",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            color: "#052e16",
            fontSize: "28px",
            fontWeight: 700,
          }}
        >
          SF
        </div>
        <div style={{ display: "flex", flexDirection: "column" }}>
          <span style={{ fontSize: "28px", fontWeight: 700, letterSpacing: "0.08em" }}>
            SECUREFLOW
          </span>
          <span style={{ fontSize: "14px", color: "#86efac", letterSpacing: "0.14em" }}>
            AI SECURITY GATEKEEPER
          </span>
        </div>
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: "16px", maxWidth: "980px" }}>
        <div style={{ fontSize: "48px", fontWeight: 700, lineHeight: 1.15, color: "#ffffff" }}>
          Block exposed secrets &amp; security risks before merge.
        </div>
        <div
          style={{ fontSize: "22px", lineHeight: 1.45, color: "#cbd5e1", fontFamily: "sans-serif" }}
        >
          {SITE_METADATA.description}
        </div>
      </div>

      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          borderTop: "1px solid rgba(148, 163, 184, 0.25)",
          paddingTop: "22px",
          fontSize: "16px",
          color: "#94a3b8",
          fontFamily: "sans-serif",
        }}
      >
        <span>CI/CD Pull Requests • Pre-Commit CLI • Tamper-Evident Audit Logs</span>
        <span style={{ color: "#4ade80", fontWeight: 700 }}>secureflow</span>
      </div>
    </div>,
    {
      width: SITE_METADATA.ogImageWidth,
      height: SITE_METADATA.ogImageHeight,
      ...(fonts.length > 0 ? { fonts } : {}),
    },
  );
}
