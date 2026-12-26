import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { parseSecureFlowConfig } from "@/lib/scanner/gate-config";
import { runWebSocketSecurityRules, WEBSOCKET_RULE_IDS } from "./websocket-security-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readWsFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

describe("WebSocket Origin & Authentication CSWSH Rules (#3194)", () => {
  it("flags vulnerable ws, socket.io, and FastAPI fixtures with CWE-1385 and Origin/token remediation snippets, while passing safe fixtures", () => {
    const cases = [
      {
        vulnFixture: "websocket-ws.vulnerable.ts",
        safeFixture: "websocket-ws.safe.ts",
        filename: "src/ws-server.ts",
        ruleId: WEBSOCKET_RULE_IDS.NODE_NO_ORIGIN_OR_AUTH,
        expectedLine: 3,
      },
      {
        vulnFixture: "websocket-socketio.vulnerable.ts",
        safeFixture: "websocket-socketio.safe.ts",
        filename: "src/socket-server.ts",
        ruleId: WEBSOCKET_RULE_IDS.NODE_NO_ORIGIN_OR_AUTH,
        expectedLine: 5,
      },
      {
        vulnFixture: "websocket-fastapi.vulnerable.py",
        safeFixture: "websocket-fastapi.safe.py",
        filename: "app/ws.py",
        ruleId: WEBSOCKET_RULE_IDS.PYTHON_NO_ORIGIN_OR_AUTH,
        expectedLine: 8,
      },
    ];

    for (const c of cases) {
      const vulnFindings = runWebSocketSecurityRules([
        { filename: c.filename, patch: "", content: readWsFixture(c.vulnFixture) },
      ]);

      expect(vulnFindings, c.vulnFixture).toHaveLength(1);
      const finding = vulnFindings[0]!;
      expect(finding.cwe).toBe("CWE-1385");
      expect(finding.severity).toBe("HIGH");
      expect(finding.matchedSignatures).toContain(c.ruleId);
      expect(finding.lineStart).toBe(c.expectedLine);
      expect(finding.remediation?.toLowerCase()).toContain("origin");
      expect(finding.remediation?.toLowerCase()).toContain("token");

      const safeFindings = runWebSocketSecurityRules([
        { filename: c.filename, patch: "", content: readWsFixture(c.safeFixture) },
      ]);
      expect(safeFindings, c.safeFixture).toEqual([]);
    }
  });

  it("covers uWebSockets.js server setups with and without upgrade origin/token checks", () => {
    const vulnUws = [
      'import uWS from "uWebSockets.js";',
      'uWS.App().ws("/*", {',
      "  message: (ws, message) => {",
      "    ws.send(message);",
      "  },",
      "});",
    ].join("\n");

    const safeUws = [
      'import uWS from "uWebSockets.js";',
      'const ALLOWED_ORIGINS = new Set(["https://app.example.com"]);',
      'uWS.App().ws("/*", {',
      "  upgrade: (res, req, context) => {",
      '    const origin = req.getHeader("origin");',
      '    const token = req.getHeader("authorization");',
      '    if (!ALLOWED_ORIGINS.has(origin) || !token) return res.writeStatus("403").end();',
      '    res.upgrade({ token }, req.getHeader("sec-websocket-key"), req.getHeader("sec-websocket-protocol"), req.getHeader("sec-websocket-extensions"), context);',
      "  },",
      "});",
    ].join("\n");

    const vulnFindings = runWebSocketSecurityRules([
      { filename: "src/uws-server.ts", patch: "", content: vulnUws },
    ]);
    expect(vulnFindings).toHaveLength(1);
    expect(vulnFindings[0]!.cwe).toBe("CWE-1385");
    expect(vulnFindings[0]!.matchedSignatures).toContain(WEBSOCKET_RULE_IDS.NODE_NO_ORIGIN_OR_AUTH);

    expect(
      runWebSocketSecurityRules([{ filename: "src/uws-server.ts", patch: "", content: safeUws }]),
    ).toEqual([]);
  });

  it("covers Django Channels WebSocket consumers with and without origin and user authentication checks", () => {
    const vulnChannels = [
      "from channels.generic.websocket import AsyncWebsocketConsumer",
      "",
      "class ChatConsumer(AsyncWebsocketConsumer):",
      "    async def connect(self):",
      "        await self.accept()",
    ].join("\n");

    const safeChannels = [
      "from channels.generic.websocket import AsyncWebsocketConsumer",
      "ALLOWED_ORIGINS = {'https://app.example.com'}",
      "",
      "class ChatConsumer(AsyncWebsocketConsumer):",
      "    async def connect(self):",
      '        origin = dict(self.scope.get("headers", [])).get(b"origin", b"").decode()',
      '        user = self.scope.get("user")',
      "        if origin not in ALLOWED_ORIGINS or not user or not user.is_authenticated:",
      "            await self.close()",
      "            return",
      "        await self.accept()",
    ].join("\n");

    const vulnFindings = runWebSocketSecurityRules([
      { filename: "chat/consumers.py", patch: "", content: vulnChannels },
    ]);
    expect(vulnFindings).toHaveLength(1);
    expect(vulnFindings[0]!.cwe).toBe("CWE-1385");
    expect(vulnFindings[0]!.lineStart).toBe(5);
    expect(vulnFindings[0]!.matchedSignatures).toContain(
      WEBSOCKET_RULE_IDS.PYTHON_NO_ORIGIN_OR_AUTH,
    );

    expect(
      runWebSocketSecurityRules([
        { filename: "chat/consumers.py", patch: "", content: safeChannels },
      ]),
    ).toEqual([]);
  });

  it("respects disabledRules, per-repo .secureflow.json disablement, unified diffs, and has zero safe-corpus hits", () => {
    const wsContent = readWsFixture("websocket-ws.vulnerable.ts").trim();
    const lines = wsContent.split("\n");
    const patch = [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((l) => `+${l}`)].join("\n");

    expect(runWebSocketSecurityRules([{ filename: "src/ws.ts", patch }])).toHaveLength(1);

    expect(
      runWebSocketSecurityRules([{ filename: "src/ws.ts", patch }], { enabled: false }),
    ).toEqual([]);

    expect(
      runWebSocketSecurityRules([{ filename: "src/ws.ts", patch }], {
        disabledRules: [WEBSOCKET_RULE_IDS.NODE_NO_ORIGIN_OR_AUTH],
      }),
    ).toEqual([]);

    const parsed = parseSecureFlowConfig(JSON.stringify({ rules: { websocket: false } }));
    expect(parsed.websocketRulesEnabled).toBe(false);

    expect(runWebSocketSecurityRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
