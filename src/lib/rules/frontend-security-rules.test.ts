import { describe, expect, it } from "vitest";
import {
  FRONTEND_SECURITY_RULE_IDS,
  runFrontendSecurityRules,
  scanFileWithFrontendSecurityRules,
  scanSourceForFrontendSecurity,
} from "./frontend-security-rules";

const VULNERABLE_FRONTEND_FIXTURE = `
import React from "react";

export function handleOAuthCallback(response: { accessToken: string; refreshToken: string }) {
  localStorage.setItem("accessToken", response.accessToken);
  sessionStorage["refreshToken"] = response.refreshToken;
  localStorage.authToken = "Bearer " + response.accessToken;
}

export function broadcastToParent(targetWindow: Window, payload: Record<string, unknown>) {
  targetWindow.postMessage({ type: "AUTH_READY", payload }, "*");
}

function processFrameEvent(event: MessageEvent) {
  console.log("Received frame payload", event.data);
}

export function registerUnsafeListeners() {
  window.addEventListener("message", (event) => {
    doSomething(event.data);
  });
  window.addEventListener("message", processFrameEvent);
  window.onmessage = (e) => handlePayload(e.data);
}

export function ExternalLinks({ externalUrl }: { externalUrl: string }) {
  return (
    <div>
      <a href="https://docs.external.example/guide" target="_blank">
        Read Guide
      </a>
      <a
        href={externalUrl}
        target="_blank"
        rel="nofollow"
      >
        Open Partner Portal
      </a>
      <button onClick={() => window.open("https://partner.example", "_blank")}>Launch</button>
    </div>
  );
}
`;

const SAFE_FRONTEND_FIXTURE = `
import React from "react";

export function savePreferences() {
  localStorage.setItem("theme", "dark");
  localStorage.setItem("locale", "en-US");
  localStorage.setItem("sidebarCollapsed", "true");
  sessionStorage.setItem("activeTab", "overview");
  localStorage.setItem("pageToken", "cursor_abc");
  localStorage.removeItem("accessToken");
  localStorage.setItem("accessToken", "");
  const existing = localStorage.getItem("refreshToken");
  return existing;
}

export function sendSafePostMessage(targetWindow: Window) {
  targetWindow.postMessage({ type: "SYNC" }, "https://app.example.com");
  window.parent.postMessage("ping", window.location.origin);
}

const ALLOWED_ORIGINS = new Set(["https://app.example.com"]);

function handleVerifiedMessage(event: MessageEvent) {
  if (!ALLOWED_ORIGINS.has(event.origin)) return;
  processSafe(event.data);
}

export function registerSafeListeners(ws: WebSocket, worker: Worker) {
  window.addEventListener("message", (event) => {
    if (event.origin !== "https://app.example.com") return;
    applyUpdate(event.data);
  });
  window.addEventListener("message", handleVerifiedMessage);
  ws.addEventListener("message", (event) => console.log(event.data));
  worker.addEventListener("message", (event) => console.log(event.data));
}

export function SafeLinks() {
  return (
    <div>
      <a href="https://docs.external.example" target="_blank" rel="noopener noreferrer">
        Safe External
      </a>
      <a href="https://partner.example" target="_blank" rel="noopener">
        Explicit Noopener
      </a>
      <a href="/dashboard/settings" target="_blank">
        Internal Route
      </a>
      <a href="#section-2" target="_blank">
        Hash Anchor
      </a>
      <button onClick={() => window.open("https://partner.example", "_blank", "noopener,noreferrer")}>
        Launch Safe
      </button>
    </div>
  );
}
`;

describe("frontend-security-rules (#2851)", () => {
  it("flags auth tokens in localStorage/sessionStorage, wildcard postMessage, unchecked message handlers, and unsafe target=_blank links with remediation examples", () => {
    const findings = scanSourceForFrontendSecurity(
      VULNERABLE_FRONTEND_FIXTURE,
      "src/components/Portal.tsx",
    );

    const ruleIds = findings.map((f) => f.ruleId);
    expect(
      ruleIds.filter((id) => id === FRONTEND_SECURITY_RULE_IDS.WEB_STORAGE_TOKEN),
    ).toHaveLength(3);
    expect(
      ruleIds.filter((id) => id === FRONTEND_SECURITY_RULE_IDS.POSTMESSAGE_WILDCARD_ORIGIN),
    ).toHaveLength(1);
    expect(
      ruleIds.filter((id) => id === FRONTEND_SECURITY_RULE_IDS.POSTMESSAGE_MISSING_ORIGIN_CHECK),
    ).toHaveLength(3);
    expect(
      ruleIds.filter((id) => id === FRONTEND_SECURITY_RULE_IDS.TARGET_BLANK_NOOPENER),
    ).toHaveLength(3);

    for (const finding of findings) {
      expect(finding.remediation).toContain("Example:");
      expect(finding.remediation).toContain("// Secure");
      expect(finding.description.length).toBeGreaterThan(15);
    }
  });

  it("does not flag non-sensitive preferences, explicit targetOrigins, origin-checked handlers, internal links, or rel=noopener links", () => {
    const findings = scanSourceForFrontendSecurity(
      SAFE_FRONTEND_FIXTURE,
      "src/components/SafePortal.tsx",
    );
    expect(findings).toEqual([]);
  });

  it("scans unified diff added lines accurately, ignores removed lines, and includes remediation in ScanFinding output", () => {
    const patch = [
      "@@ -1,4 +1,6 @@",
      '-localStorage.setItem("accessToken", oldToken);',
      '-window.postMessage(payload, "*");',
      '+localStorage.setItem("theme", "light");',
      '+sessionStorage.setItem("auth_token", jwtToken);',
      '+window.parent.postMessage({ ready: true }, "*");',
      '+<a href="https://example.org" target="_blank">Docs</a>',
    ].join("\n");

    const scanFindings = runFrontendSecurityRules([{ filename: "src/app/auth-widget.tsx", patch }]);

    expect(scanFindings).toHaveLength(3);
    expect(scanFindings.map((f) => f.matchedSignatures?.[0])).toEqual([
      FRONTEND_SECURITY_RULE_IDS.WEB_STORAGE_TOKEN,
      FRONTEND_SECURITY_RULE_IDS.POSTMESSAGE_WILDCARD_ORIGIN,
      FRONTEND_SECURITY_RULE_IDS.TARGET_BLANK_NOOPENER,
    ]);
    // Ensure line numbers map cleanly to lines 2, 3, 4 (after 1 safe line, ignoring 2 removed lines)
    expect(scanFindings.map((f) => f.lineStart)).toEqual([2, 3, 4]);
    expect(scanFindings.every((f) => f.remediation && f.remediation.includes("```"))).toBe(true);
  });

  it("respects enabled: false, disabledRules, and ignores non-frontend files", () => {
    const patch = '+localStorage.setItem("accessToken", token);';
    expect(
      runFrontendSecurityRules([{ filename: "src/app/login.ts", patch }], { enabled: false }),
    ).toEqual([]);
    expect(
      runFrontendSecurityRules([{ filename: "src/app/login.ts", patch }], {
        disabledRules: [FRONTEND_SECURITY_RULE_IDS.WEB_STORAGE_TOKEN],
      }),
    ).toEqual([]);
    expect(scanFileWithFrontendSecurityRules({ filename: "README.md", patch })).toEqual([]);
  });
});
