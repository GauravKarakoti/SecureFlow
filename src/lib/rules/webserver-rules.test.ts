import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { parseSecureFlowConfig, resolveWebServerRuleOptions } from "@/lib/scanner/gate-config";
import { buildSafeCorpusFileChanges } from "./safe-corpus";
import { WEBSERVER_RULE_IDS, runWebServerConfigRules } from "./webserver-rules";

function readFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("Deterministic Nginx & Apache Web Server Rules (#2999)", () => {
  const allRuleIds = Object.values(WEBSERVER_RULE_IDS);

  it("flags all six risky patterns with file, block, and corrected snippet in nginx vulnerable fixture", () => {
    const content = readFixture("webserver-nginx.vulnerable.conf");
    const findings = runWebServerConfigRules([
      { filename: "deploy/nginx/site.conf", patch: toAddedPatch(content) },
    ]);

    const foundIds = new Set(findings.flatMap((f) => f.matchedSignatures ?? []));
    for (const ruleId of allRuleIds) {
      expect(foundIds.has(ruleId), `Expected ${ruleId} in nginx findings`).toBe(true);
    }

    const dirFinding = findings.find((f) =>
      f.matchedSignatures?.includes(WEBSERVER_RULE_IDS.DIR_LISTING),
    );
    expect(dirFinding?.fileLocation).toBe("deploy/nginx/site.conf");
    expect(dirFinding?.description).toContain("server > location /downloads");
    expect(dirFinding?.remediation).toContain("autoindex off;");

    const proxyFinding = findings.find((f) =>
      f.matchedSignatures?.includes(WEBSERVER_RULE_IDS.UNTRUSTED_PROXY_IP_HEADER),
    );
    expect(proxyFinding?.description).toContain("server > location /api");
    expect(proxyFinding?.remediation).toContain("set_real_ip_from 10.0.0.0/8;");
  });

  it("flags all six risky patterns with file, block, and corrected snippet in Apache vulnerable fixture", () => {
    const content = readFixture("webserver-apache.vulnerable.conf");
    const findings = runWebServerConfigRules([
      { filename: "deploy/apache/vhost.conf", patch: toAddedPatch(content) },
    ]);

    const foundIds = new Set(findings.flatMap((f) => f.matchedSignatures ?? []));
    for (const ruleId of allRuleIds) {
      expect(foundIds.has(ruleId), `Expected ${ruleId} in Apache findings`).toBe(true);
    }

    const dirFinding = findings.find((f) =>
      f.matchedSignatures?.includes(WEBSERVER_RULE_IDS.DIR_LISTING),
    );
    expect(dirFinding?.fileLocation).toBe("deploy/apache/vhost.conf");
    expect(dirFinding?.description).toContain(
      "<VirtualHost *:443> > <Directory /var/www/html/uploads>",
    );
    expect(dirFinding?.remediation).toContain("Options -Indexes");

    const proxyFinding = findings.find((f) =>
      f.matchedSignatures?.includes(WEBSERVER_RULE_IDS.UNTRUSTED_PROXY_IP_HEADER),
    );
    expect(proxyFinding?.description).toContain("<VirtualHost *:443>");
    expect(proxyFinding?.remediation).toContain("RemoteIPTrustedProxy");
  });

  it("produces zero findings for both nginx and Apache safe fixtures", () => {
    const nginxSafe = readFixture("webserver-nginx.safe.conf");
    const apacheSafe = readFixture("webserver-apache.safe.conf");

    expect(
      runWebServerConfigRules([
        { filename: "deploy/nginx/site.conf", patch: toAddedPatch(nginxSafe) },
        { filename: "deploy/apache/vhost.conf", patch: toAddedPatch(apacheSafe) },
      ]),
    ).toEqual([]);
  });

  it("scans included files referenced by nginx `include` and Apache `Include` directives when present in the PR", () => {
    const nginxMain = [
      "http {",
      "    server_tokens off;",
      "    include snippets/proxy-extra.inc;",
      "    include snippets/headers.inc;",
      "    server {",
      "        listen 443 ssl;",
      "        ssl_protocols TLSv1.2 TLSv1.3;",
      "    }",
      "}",
    ].join("\n");

    // Non-standard .inc filename only recognizable via parent include directive
    const nginxIncludedProxy = [
      "location /legacy {",
      "    autoindex on;",
      "}",
      "real_ip_header X-Forwarded-For;",
      "set_real_ip_from 0.0.0.0/0;",
    ].join("\n");

    const nginxIncludedHeaders = [
      'add_header X-Content-Type-Options "nosniff" always;',
      'add_header X-Frame-Options "DENY" always;',
      'add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;',
    ].join("\n");

    const apacheMain = [
      "ServerTokens Prod",
      "ServerSignature Off",
      'Header always set X-Content-Type-Options "nosniff"',
      'Header always set X-Frame-Options "DENY"',
      "IncludeOptional extra/custom-proxy.inc",
    ].join("\n");

    const apacheIncluded = [
      "<Directory /var/www/public>",
      "    Options Indexes",
      "</Directory>",
    ].join("\n");

    const findings = runWebServerConfigRules([
      { filename: "nginx/nginx.conf", patch: toAddedPatch(nginxMain) },
      { filename: "nginx/snippets/proxy-extra.inc", patch: toAddedPatch(nginxIncludedProxy) },
      { filename: "nginx/snippets/headers.inc", patch: toAddedPatch(nginxIncludedHeaders) },
      { filename: "apache/httpd.conf", patch: toAddedPatch(apacheMain) },
      { filename: "apache/extra/custom-proxy.inc", patch: toAddedPatch(apacheIncluded) },
    ]);

    expect(
      findings.some(
        (f) =>
          f.fileLocation === "nginx/snippets/proxy-extra.inc" &&
          f.matchedSignatures?.includes(WEBSERVER_RULE_IDS.DIR_LISTING),
      ),
    ).toBe(true);
    expect(
      findings.some(
        (f) =>
          f.fileLocation === "nginx/snippets/proxy-extra.inc" &&
          f.matchedSignatures?.includes(WEBSERVER_RULE_IDS.UNTRUSTED_PROXY_IP_HEADER),
      ),
    ).toBe(true);
    expect(
      findings.some(
        (f) =>
          f.fileLocation === "apache/extra/custom-proxy.inc" &&
          f.matchedSignatures?.includes(WEBSERVER_RULE_IDS.DIR_LISTING),
      ),
    ).toBe(true);
    // Security headers came from included snippets/headers.inc, so nginx.conf should NOT report MISSING_HEADERS
    expect(
      findings.some((f) => f.matchedSignatures?.includes(WEBSERVER_RULE_IDS.MISSING_HEADERS)),
    ).toBe(false);
  });

  it("supports disabling individual rules or the webserver family via options and .secureflow.json", () => {
    const content = readFixture("webserver-nginx.vulnerable.conf");
    const files = [{ filename: "nginx.conf", patch: toAddedPatch(content) }];

    expect(runWebServerConfigRules(files, { enabled: false })).toEqual([]);

    const withoutDirListing = runWebServerConfigRules(files, {
      disabledRules: [WEBSERVER_RULE_IDS.DIR_LISTING, WEBSERVER_RULE_IDS.MISSING_HEADERS],
    });
    const ids = new Set(withoutDirListing.flatMap((f) => f.matchedSignatures ?? []));
    expect(ids.has(WEBSERVER_RULE_IDS.DIR_LISTING)).toBe(false);
    expect(ids.has(WEBSERVER_RULE_IDS.MISSING_HEADERS)).toBe(false);
    expect(ids.has(WEBSERVER_RULE_IDS.OUTDATED_TLS)).toBe(true);

    const cfg = parseSecureFlowConfig(
      JSON.stringify({
        rules: {
          disabledRules: [WEBSERVER_RULE_IDS.OUTDATED_TLS],
        },
      }),
    );
    expect(resolveWebServerRuleOptions(cfg)).toEqual({
      enabled: true,
      disabledRules: [WEBSERVER_RULE_IDS.OUTDATED_TLS],
    });

    const disabledFamily = parseSecureFlowConfig(
      JSON.stringify({
        rules: { webserver: false },
      }),
    );
    expect(resolveWebServerRuleOptions(disabledFamily).enabled).toBe(false);
  });

  it("produces zero false positives across the full safe code corpus", () => {
    expect(runWebServerConfigRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
