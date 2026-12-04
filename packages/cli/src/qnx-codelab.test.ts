import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it, expect } from "vitest";
import { validateSecureFlowIgnore, validateSecureFlowJson } from "./contracts/index.js";
import { loadCustomRulesFromConfig } from "./custom-rules.js";
import { findQnxProjectMarker } from "./doctor.js";
import { scanSuppliedContent } from "./mcp/scan.js";
import { scanFile } from "./scanner.js";

const SRC_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SRC_DIR, "../../..");
const DEMO_DIR = path.join(REPO_ROOT, "examples", "qnx", "codelab", "realtime-resmgr");

describe("QNX 8.0 (QNX Everywhere) Codelab & Sample Project (#2213)", () => {
  it("keeps the repository MIT LICENSE, codelab guide, and VitePress navigation consistent", () => {
    const license = fs.readFileSync(path.join(REPO_ROOT, "LICENSE"), "utf-8");
    expect(license).toContain("MIT License");

    const codelab = fs.readFileSync(path.join(REPO_ROOT, "docs", "qnx8-codelab.md"), "utf-8");
    for (const requiredToken of [
      "QNX SDP 8.0",
      "QNX Everywhere",
      "qcc",
      "gcc_ntox86_64",
      "gcc_ntoaarch64le",
      "QEMU",
      "mkqnximage",
      "ChannelCreate",
      "MsgReceivePulse",
      "resmgr_attach",
      "secureflow doctor",
      "secureflow validate",
      "secureflow mcp",
    ]) {
      expect(codelab).toContain(requiredToken);
    }

    const viteConfig = fs.readFileSync(
      path.join(REPO_ROOT, "docs", ".vitepress", "config.ts"),
      "utf-8",
    );
    expect(viteConfig).toContain('link: "/qnx8-codelab"');
  });

  it("validates demo .secureflow.json and .secureflowignore and loads custom QNX rules cleanly", () => {
    const configPath = path.join(DEMO_DIR, ".secureflow.json");
    const ignorePath = path.join(DEMO_DIR, ".secureflowignore");

    const jsonErrors = validateSecureFlowJson(fs.readFileSync(configPath, "utf-8"), configPath);
    expect(jsonErrors).toEqual([]);

    const ignoreErrors = validateSecureFlowIgnore(fs.readFileSync(ignorePath, "utf-8"), ignorePath);
    expect(ignoreErrors).toEqual([]);

    const loaded = loadCustomRulesFromConfig({ targetDir: DEMO_DIR, configPath });
    expect(loaded.errors).toEqual([]);
    expect(loaded.rules.map((r) => r.id)).toEqual([
      "QNX8-NO-LEGACY-ISR",
      "QNX8-REQUIRE-PINNED-TOOLCHAIN",
    ]);
  });

  it("detects QNX project marker inside the demo directory without polluting repo root doctor diagnostics", () => {
    expect(findQnxProjectMarker(DEMO_DIR)).toBe("Makefile");
    expect(findQnxProjectMarker(REPO_ROOT)).toBeNull();
  });

  it("passes SecureFlow CLI & custom-rule scans with zero findings on every checked-in QNX 8.0 demo file", () => {
    const loaded = loadCustomRulesFromConfig({
      targetDir: DEMO_DIR,
      configPath: path.join(DEMO_DIR, ".secureflow.json"),
    });
    const checkedFiles = [
      "Makefile",
      "images/qnx8-qemu.build",
      "src/sensor_protocol.h",
      "src/realtime_worker.h",
      "src/realtime_worker.c",
      "src/resmgr_server.c",
      "src/telemetry_client.cpp",
    ];

    for (const relPath of checkedFiles) {
      const fullPath = path.join(DEMO_DIR, relPath);
      const content = fs.readFileSync(fullPath, "utf-8");
      const res = scanFile(relPath, content, [], { customRules: loaded.rules });
      expect(res.violations, `Expected 0 violations in ${relPath}`).toEqual([]);
    }

    const cleanMcp = scanSuppliedContent({
      path: "src/resmgr_server.c",
      workspaceRoot: DEMO_DIR,
      content: fs.readFileSync(path.join(DEMO_DIR, "src/resmgr_server.c"), "utf-8"),
      format: "json",
    });
    expect(cleanMcp.violationCount).toBe(0);
  });

  it("detects real QNX real-time, resource manager, build provenance, and MCP bugs on the lab templates", () => {
    const loaded = loadCustomRulesFromConfig({
      targetDir: DEMO_DIR,
      configPath: path.join(DEMO_DIR, ".secureflow.json"),
    });

    const vulnSource = fs.readFileSync(
      path.join(DEMO_DIR, "lab", "vulnerable_resmgr.c.template"),
      "utf-8",
    );
    const vulnScan = scanFile("src/vulnerable_resmgr.c", vulnSource, [], {
      customRules: loaded.rules,
    });
    const ruleIds = new Set(vulnScan.violations.map((v) => v.ruleId));

    for (const expectedRule of [
      "QNX-RT-001",
      "QNX-RT-002",
      "QNX-API-001",
      "QNX-MSG-001",
      "QNX-MSG-002",
      "QNX-IOCTL-001",
      "QNX-IOCTL-002",
      "QNX-BOUNDS-001",
      "QNX-BOUNDS-002",
      "QNX-BOUNDS-003",
      "QNX8-NO-LEGACY-ISR",
    ]) {
      expect(ruleIds.has(expectedRule), `Missing expected detection ${expectedRule}`).toBe(true);
    }

    const unpinnedMakefile = fs.readFileSync(
      path.join(DEMO_DIR, "lab", "unpinned.Makefile.template"),
      "utf-8",
    );
    const makefileScan = scanFile("Makefile", unpinnedMakefile, [], {
      customRules: loaded.rules,
    });
    const makeRuleIds = new Set(makefileScan.violations.map((v) => v.ruleId));
    expect(makeRuleIds.has("QNX-BUILD-001")).toBe(true);
    expect(makeRuleIds.has("QNX8-REQUIRE-PINNED-TOOLCHAIN")).toBe(true);

    const mcpPayload = JSON.parse(
      fs.readFileSync(path.join(DEMO_DIR, "lab", "mcp-scan-request.json"), "utf-8"),
    ) as { params: { arguments: Record<string, unknown> } };
    const mcpResult = scanSuppliedContent({
      ...mcpPayload.params.arguments,
      workspaceRoot: DEMO_DIR,
    });
    expect(mcpResult.violationCount).toBe(4);
    const mcpRuleIds = new Set(mcpResult.results.flatMap((r) => r.violations.map((v) => v.ruleId)));
    expect(mcpRuleIds).toEqual(
      new Set(["QNX-IOCTL-001", "QNX-IOCTL-002", "QNX-BOUNDS-001", "QNX-MSG-002"]),
    );
  });
});
