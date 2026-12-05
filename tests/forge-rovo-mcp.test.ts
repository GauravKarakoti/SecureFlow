import fs from "node:fs";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { validate as validateForgeManifest } from "@forge/manifest";
import { MCP_TOOLS, handleMcpRequest } from "../forge/SecureFlow/src/index.js";

const FORGE_DIR = path.resolve(process.cwd(), "forge/SecureFlow");
const MANIFEST_PATH = path.join(FORGE_DIR, "manifest.yml");

type ManifestInput = { type: string; required?: boolean };
type ManifestYaml = {
  modules?: {
    "rovo:mcp"?: Array<{ key: string; name: string; tools: string[] }>;
    action?: Array<{
      key: string;
      function: string;
      actionVerb: string;
      description: string;
      inputs?: Record<string, ManifestInput>;
    }>;
    function?: Array<{ key: string; handler: string }>;
  };
};

let manifest: { yaml: ManifestYaml; errors: unknown[] };

// Forge manifest validation is slow (several seconds, more under parallel load), so run it once.
async function loadManifest() {
  return manifest;
}

async function rpc(method: string, params?: unknown, deps: Record<string, unknown> = {}) {
  const res = await handleMcpRequest(
    { method: "POST", body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) },
    deps,
  );
  return { res, body: res.body ? JSON.parse(res.body) : null };
}

describe("Forge rovo:mcp module (#2217)", () => {
  beforeAll(async () => {
    const result = await validateForgeManifest(false, MANIFEST_PATH);
    manifest = {
      yaml: result.manifestObject?.yamlContent as ManifestYaml,
      errors: result.errors ?? [],
    };
  }, 120_000);

  it("declares exactly one valid rovo:mcp module that passes Forge manifest validation", async () => {
    const { yaml, errors } = await loadManifest();
    expect(errors).toEqual([]);

    const mcpModules = yaml.modules?.["rovo:mcp"] ?? [];
    expect(mcpModules).toHaveLength(1);

    const [mcp] = mcpModules;
    expect(mcp.key).toMatch(/^[a-zA-Z0-9_-]+$/);
    expect(mcp.name.length).toBeLessThanOrEqual(30);
    expect(mcp.tools.length).toBeGreaterThan(0);
    expect(mcp.tools.length).toBeLessThanOrEqual(50);
    expect(new Set(mcp.tools).size).toBe(mcp.tools.length);
    for (const tool of mcp.tools) {
      expect(tool.length).toBeLessThan(64);
    }
  });

  it("only references actions that exist and whose handlers are registered functions", async () => {
    const { yaml } = await loadManifest();
    const actions = new Map((yaml.modules?.action ?? []).map((a) => [a.key, a]));
    const functions = new Map((yaml.modules?.function ?? []).map((f) => [f.key, f]));

    for (const toolKey of yaml.modules?.["rovo:mcp"]?.[0]?.tools ?? []) {
      const action = actions.get(toolKey);
      expect(action, `${toolKey} must be a defined action`).toBeDefined();
      expect(action?.description?.length).toBeGreaterThan(0);
      expect(functions.has(action?.function ?? ""), `${toolKey} handler`).toBe(true);
    }
  });

  it("keeps every MCP inputSchema in sync with the manifest action inputs", async () => {
    const { yaml } = await loadManifest();
    const actions = new Map((yaml.modules?.action ?? []).map((a) => [a.key, a]));

    for (const tool of MCP_TOOLS) {
      const action = actions.get(tool.name);
      expect(action, `${tool.name} missing from manifest`).toBeDefined();

      const manifestInputs = action?.inputs ?? {};
      expect(Object.keys(tool.inputSchema.properties).sort(), `${tool.name} properties`).toEqual(
        Object.keys(manifestInputs).sort(),
      );

      const manifestRequired = Object.entries(manifestInputs)
        .filter(([, def]) => def.required === true)
        .map(([name]) => name)
        .sort();
      expect([...tool.inputSchema.required].sort(), `${tool.name} required`).toEqual(
        manifestRequired,
      );

      for (const [name, def] of Object.entries(manifestInputs)) {
        const schemaProp = (
          tool.inputSchema.properties as unknown as Record<string, { type: string }>
        )[name];
        expect(schemaProp.type, `${tool.name}.${name} type`).toBe(def.type);
      }
    }
  });

  it("ships the external-agent connection guide with every tool documented", () => {
    const guide = fs.readFileSync(path.join(FORGE_DIR, "skill.md"), "utf8");
    for (const tool of MCP_TOOLS) {
      expect(guide, `skill.md must document ${tool.name}`).toContain(`\`${tool.name}\``);
    }
    expect(guide).toContain("https://mcp.atlassian.com/forge/");
  });

  it("negotiates the protocol version and advertises only the tools capability", async () => {
    const supported = await rpc("initialize", { protocolVersion: "2025-03-26" });
    expect(supported.body.result.protocolVersion).toBe("2025-03-26");
    expect(Object.keys(supported.body.result.capabilities)).toEqual(["tools"]);

    const unknown = await rpc("initialize", { protocolVersion: "1999-01-01" });
    expect(unknown.body.result.protocolVersion).toBe("2025-06-18");

    const ping = await rpc("ping");
    expect(ping.body.result).toEqual({});
  });

  it("lists tools with JSON-Schema object inputs and no internal fields", async () => {
    const { body } = await rpc("tools/list");
    for (const tool of body.result.tools) {
      expect(Object.keys(tool).sort()).toEqual(["description", "inputSchema", "name"]);
      expect(tool.inputSchema.type).toBe("object");
      expect(Array.isArray(tool.inputSchema.required)).toBe(true);
    }
  });

  it("rejects invalid arguments with -32602 and never runs the tool", async () => {
    const cases: Array<[string, Record<string, unknown>, string]> = [
      ["triage-security-context", {}, '"target" is required'],
      ["triage-security-context", { target: "   " }, '"target" is required'],
      ["triage-security-context", { target: "SEC-1", extra: 1 }, 'unknown argument "extra"'],
      ["triage-security-context", { target: "SEC-1", severityFilter: "SEVERE" }, "must be one of"],
      ["query-teamwork-context", { entityRef: "SEC-1", includeGraphRelations: "yes" }, "boolean"],
      ["correlate-confluence-decisions", { topic: "xss", limit: 0 }, ">= 1"],
      ["correlate-confluence-decisions", { topic: "xss", limit: 11 }, "<= 10"],
      ["correlate-confluence-decisions", { topic: "xss", limit: 1.5 }, "integer"],
      ["evaluate-release-readiness", { target: "api", environment: "moon" }, "must be one of"],
      ["post-remediation-checklist", { issueKey: "SEC-1", summaryTitle: "t" }, "checklistItems"],
      ["assign-security-followup", { issueKey: "SEC-1", priority: "Urgent" }, "must be one of"],
      ["assign-security-followup", { issueKey: 42 }, "non-empty string"],
    ];

    for (const [name, args, fragment] of cases) {
      // No forgeApi is supplied: if validation let the call through it would fail differently.
      const { res, body } = await rpc("tools/call", { name, arguments: args });
      expect(res.statusCode, `${name} ${JSON.stringify(args)}`).toBe(200);
      expect(body.error?.code, `${name} ${JSON.stringify(args)}`).toBe(-32602);
      expect(body.error.message).toContain(fragment);
    }

    const notAnObject = await rpc("tools/call", {
      name: "triage-security-context",
      arguments: ["SEC-1"],
    });
    expect(notAnObject.body.error.code).toBe(-32602);
  });

  it("reports unknown tools and unknown methods as structured JSON-RPC errors", async () => {
    const unknownTool = await rpc("tools/call", { name: "delete-everything", arguments: {} });
    expect(unknownTool.body.error.code).toBe(-32602);
    expect(unknownTool.body.error.message).toContain("Unknown tool");

    const unknownMethod = await rpc("resources/list");
    expect(unknownMethod.body.error.code).toBe(-32601);
  });

  it("rejects malformed transport input without throwing", async () => {
    const badJson = await handleMcpRequest({ method: "POST", body: "{not json" });
    expect(badJson.statusCode).toBe(400);
    expect(JSON.parse(badJson.body).error.code).toBe(-32700);

    const batch = await handleMcpRequest({ method: "POST", body: "[]" });
    expect(batch.statusCode).toBe(400);
    expect(JSON.parse(batch.body).error.code).toBe(-32600);

    const wrongVersion = await handleMcpRequest({
      method: "POST",
      body: JSON.stringify({ jsonrpc: "1.0", id: 7, method: "ping" }),
    });
    expect(wrongVersion.statusCode).toBe(400);
    expect(JSON.parse(wrongVersion.body).error.id).toBeUndefined();

    const notification = await handleMcpRequest({
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    });
    expect(notification.statusCode).toBe(202);

    const get = await handleMcpRequest({ method: "GET", body: "" });
    expect(get.statusCode).toBe(405);
    expect(get.headers.allow).toEqual(["POST"]);
  });

  it("returns a tool-level error (isError) when execution throws", async () => {
    const throwing = {
      forgeApi: {
        asUser: () => {
          throw new Error("forge runtime unavailable");
        },
        asApp: () => {
          throw new Error("forge runtime unavailable");
        },
      },
    };
    const { res, body } = await rpc(
      "tools/call",
      { name: "triage-security-context", arguments: { target: "SEC-42" } },
      throwing,
    );
    expect(res.statusCode).toBe(200);
    expect(body.error).toBeUndefined();
    expect(body.result.isError).toBe(true);
    expect(body.result.content[0].type).toBe("text");
    expect(typeof body.result.content[0].text).toBe("string");
  });
});
