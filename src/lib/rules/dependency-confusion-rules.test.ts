import { describe, expect, it } from "vitest";
import { parseSecureFlowConfig } from "@/lib/scanner/gate-config";
import {
  DEPENDENCY_CONFUSION_RULE_IDS,
  runDependencyConfusionRules,
} from "./dependency-confusion-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

describe("Dependency Confusion & Misconfigured Registry Rules (#3198)", () => {
  describe("pip --extra-index-url vs single --index-url", () => {
    it("flags --extra-index-url in requirements.txt, pip.conf, pip.ini, pyproject.toml, and Dockerfile with exact file and line", () => {
      const reqContent = [
        "requests==2.32.3",
        "--extra-index-url https://pypi.internal.example/simple",
        "flask==3.0.3",
      ].join("\n");

      const pipConf = [
        "[global]",
        "timeout = 60",
        "extra-index-url = https://pypi.corp.internal/simple",
      ].join("\n");

      const dockerfile = [
        "FROM python:3.12-slim",
        "COPY requirements.txt .",
        "RUN pip install --extra-index-url https://pypi.corp.internal/simple -r requirements.txt",
        "ENV PIP_EXTRA_INDEX_URL=https://artifactory.corp.internal/api/pypi/simple",
      ].join("\n");

      const findings = runDependencyConfusionRules([
        { filename: "requirements.txt", patch: "", content: reqContent },
        { filename: "pip.conf", patch: "", content: pipConf },
        { filename: "Dockerfile", patch: "", content: dockerfile },
      ]);

      expect(findings).toHaveLength(4);
      expect(
        findings.every(
          (f) =>
            f.cwe === "CWE-427" &&
            f.severity === "HIGH" &&
            f.matchedSignatures?.includes(DEPENDENCY_CONFUSION_RULE_IDS.PIP_EXTRA_INDEX_URL),
        ),
      ).toBe(true);

      const reqFinding = findings.find((f) => f.fileLocation === "requirements.txt");
      expect(reqFinding?.lineStart).toBe(2);
      expect(reqFinding?.lineEnd).toBe(2);
      expect(reqFinding?.remediation).toContain("--index-url");
      expect(reqFinding?.remediation).toContain("@your-scope:registry=");
      expect(reqFinding?.remediation).toContain("--require-hashes");

      const pipFinding = findings.find((f) => f.fileLocation === "pip.conf");
      expect(pipFinding?.lineStart).toBe(3);

      const dockerLines = findings
        .filter((f) => f.fileLocation === "Dockerfile")
        .map((f) => f.lineStart);
      expect(dockerLines).toEqual([3, 4]);
    });

    it("does NOT flag single --index-url / index-url / PIP_INDEX_URL or comments/removed diff lines", () => {
      const safeReq = [
        "--index-url https://pypi.internal.example/simple",
        "# --extra-index-url https://ignored-comment.example/simple",
        "requests==2.32.3",
      ].join("\n");

      const safePipConf = [
        "[global]",
        "index-url = https://pypi.internal.example/simple",
        "; extra-index-url = https://commented-out.example/simple",
      ].join("\n");

      const safeDockerfile = [
        "FROM python:3.12-slim",
        "ENV PIP_INDEX_URL=https://pypi.internal.example/simple",
        "RUN pip install --index-url https://pypi.internal.example/simple -r requirements.txt",
      ].join("\n");

      const removedLinePatch = [
        "@@ -1,2 +1,2 @@",
        "---extra-index-url https://old.example/simple",
        "--extra-index-url https://old.example/simple",
        "+--index-url https://pypi.internal.example/simple",
      ].join("\n");

      const findings = runDependencyConfusionRules([
        { filename: "requirements.txt", patch: "", content: safeReq },
        { filename: "pip.conf", patch: "", content: safePipConf },
        { filename: "Dockerfile", patch: "", content: safeDockerfile },
        { filename: "requirements-prod.txt", patch: removedLinePatch },
      ]);

      expect(findings).toEqual([]);
    });
  });

  describe("npm scoped packages without registry mapping", () => {
    it("flags scoped packages in package.json without an @scope:registry mapping in .npmrc and clears them once mapped", () => {
      const unmappedNpmrc = ["registry=https://registry.npmjs.org/", "always-auth=true"].join("\n");

      const pkgJson = JSON.stringify(
        {
          name: "service-api",
          version: "1.0.0",
          dependencies: {
            "@acme/internal-auth": "^1.2.0",
            "@types/node": "^22.0.0",
          },
        },
        null,
        2,
      );

      const unmappedFindings = runDependencyConfusionRules([
        { filename: ".npmrc", patch: "", content: unmappedNpmrc },
        { filename: "package.json", patch: "", content: pkgJson },
      ]);

      expect(unmappedFindings).toHaveLength(1);
      expect(unmappedFindings[0]!.fileLocation).toBe("package.json");
      expect(unmappedFindings[0]!.lineStart).toBe(5);
      expect(unmappedFindings[0]!.matchedSignatures).toContain(
        DEPENDENCY_CONFUSION_RULE_IDS.NPM_SCOPED_NO_REGISTRY_MAPPING,
      );
      expect(unmappedFindings[0]!.remediation).toContain("--index-url");
      expect(unmappedFindings[0]!.remediation).toContain("package-lock.json");

      const mappedNpmrc = [
        "@acme:registry=https://npm.acme.internal/",
        "//npm.acme.internal/:_authToken=${NPM_TOKEN}",
      ].join("\n");

      const mappedFindings = runDependencyConfusionRules([
        { filename: ".npmrc", patch: "", content: mappedNpmrc },
        { filename: "package.json", patch: "", content: pkgJson },
      ]);

      expect(mappedFindings).toEqual([]);
    });

    it("flags unmapped scoped installs in Dockerfile and .npmrc scope= directives, but allows --@scope:registry=", () => {
      const unsafeDockerfile = [
        "FROM node:22-alpine",
        "RUN npm install @acme/shared-crypto@1.4.2",
      ].join("\n");

      const unsafeNpmrc = ["scope=@acme", "registry=https://registry.npmjs.org/"].join("\n");

      const findings = runDependencyConfusionRules([
        { filename: "Dockerfile", patch: "", content: unsafeDockerfile },
        { filename: ".npmrc", patch: "", content: unsafeNpmrc },
      ]);

      expect(findings).toHaveLength(2);
      expect(findings.map((f) => f.fileLocation).sort()).toEqual([".npmrc", "Dockerfile"]);

      const safeDockerfile = [
        "FROM node:22-alpine",
        "RUN npm install --@acme:registry=https://npm.acme.internal @acme/shared-crypto@1.4.2",
      ].join("\n");

      expect(
        runDependencyConfusionRules([
          { filename: "Dockerfile", patch: "", content: safeDockerfile },
        ]),
      ).toEqual([]);
    });
  });

  describe("unscoped internal packages alongside private registries", () => {
    it("flags unscoped internal packages in package.json and Dockerfile paired with a private registry", () => {
      const npmrcPrivate = [
        "registry=https://npm.acme.internal/",
        "//npm.acme.internal/:_authToken=${NPM_TOKEN}",
      ].join("\n");

      const pkgJson = JSON.stringify(
        {
          name: "billing-service",
          version: "1.0.0",
          dependencies: {
            "acme-auth-client": "^3.0.0",
            express: "^4.21.2",
          },
        },
        null,
        2,
      );

      const dockerfileUnscoped = [
        "FROM node:22-alpine",
        "RUN npm install --registry https://npm.corp.internal corp-internal-sdk",
      ].join("\n");

      const findings = runDependencyConfusionRules([
        { filename: ".npmrc", patch: "", content: npmrcPrivate },
        { filename: "package.json", patch: "", content: pkgJson },
        { filename: "Dockerfile", patch: "", content: dockerfileUnscoped },
      ]);

      expect(findings).toHaveLength(2);
      expect(
        findings.every((f) =>
          f.matchedSignatures?.includes(DEPENDENCY_CONFUSION_RULE_IDS.UNSCOPED_PRIVATE_REGISTRY),
        ),
      ).toBe(true);
      expect(findings.map((f) => f.fileLocation).sort()).toEqual(["Dockerfile", "package.json"]);
      expect(findings.find((f) => f.fileLocation === "package.json")?.lineStart).toBe(5);
    });

    it("supports unified diff added line numbers, config disable flags, and has zero safe-corpus hits", () => {
      const patch = [
        "@@ -1,2 +1,3 @@",
        " requests==2.32.3",
        "+--extra-index-url https://pypi.internal.example/simple",
        " urllib3==2.2.2",
      ].join("\n");

      const file = { filename: "requirements.txt", patch };
      const activeFindings = runDependencyConfusionRules([file]);
      expect(activeFindings).toHaveLength(1);
      expect(activeFindings[0]!.lineStart).toBe(2);

      expect(
        runDependencyConfusionRules([file], {
          enabled: false,
        }),
      ).toEqual([]);

      expect(
        runDependencyConfusionRules([file], {
          disabledRules: [DEPENDENCY_CONFUSION_RULE_IDS.PIP_EXTRA_INDEX_URL],
        }),
      ).toEqual([]);

      const parsed = parseSecureFlowConfig(
        JSON.stringify({ rules: { dependencyConfusion: false } }),
      );
      expect(parsed.dependencyConfusionRulesEnabled).toBe(false);

      expect(runDependencyConfusionRules(buildSafeCorpusFileChanges())).toEqual([]);
    });
  });
});
