import { describe, expect, it } from "vitest";
import { parseSecureFlowConfig } from "@/lib/scanner/gate-config";
import { DOCKER_AUTH_RULE_IDS, runDockerAuthConfigRules } from "./docker-auth-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

describe("Docker & Kubernetes Registry Auth Config Rules (#3061)", () => {
  it("flags Docker config.json and .dockerconfigjson auths entries with the registry host and never exposes the decoded password", () => {
    const rawUser = "deploy-robot";
    const rawPass = "DockerRegPass_9kL3mP8qR2vW";
    const encodedAuth = Buffer.from(`${rawUser}:${rawPass}`, "utf8").toString("base64");

    const dockerConfig = JSON.stringify(
      {
        auths: {
          "ghcr.io": {
            auth: encodedAuth,
          },
          "https://index.docker.io/v1/": {
            username: "hub-svc",
            password: "DockerInlinePassword_7mN4xQ",
          },
        },
      },
      null,
      2,
    );

    const findings = runDockerAuthConfigRules([
      { filename: ".docker/config.json", patch: "", content: dockerConfig },
    ]);

    expect(findings).toHaveLength(2);
    expect(findings.every((f) => f.severity === "CRITICAL")).toBe(true);
    expect(
      findings.every((f) =>
        f.matchedSignatures?.includes(DOCKER_AUTH_RULE_IDS.REGISTRY_AUTH_CONFIG),
      ),
    ).toBe(true);

    expect(findings.some((f) => f.codeSnippet.includes("ghcr.io"))).toBe(true);
    expect(findings.some((f) => f.codeSnippet.includes("https://index.docker.io/v1/"))).toBe(true);
    expect(findings[0]!.description).toContain("ghcr.io");

    const serialized = JSON.stringify(findings);
    expect(serialized).not.toContain(rawPass);
    expect(serialized).not.toContain(encodedAuth);
    expect(serialized).not.toContain("DockerInlinePassword_7mN4xQ");
    expect(serialized).not.toContain(rawUser);
  });

  it("parses base64 and stringData .dockerconfigjson secrets inside Kubernetes YAML and JSON manifests", () => {
    const k8sPassword = "K8sPullSecret_Password_8nV2xP5q";
    const innerConfig = JSON.stringify({
      auths: {
        "registry.internal.acme:5000": {
          auth: Buffer.from(`ci-puller:${k8sPassword}`, "utf8").toString("base64"),
        },
      },
    });
    const k8sYaml = [
      "apiVersion: v1",
      "kind: Secret",
      "metadata:",
      "  name: regcred",
      "type: kubernetes.io/dockerconfigjson",
      "data:",
      `  .dockerconfigjson: ${Buffer.from(innerConfig, "utf8").toString("base64")}`,
    ].join("\n");

    const k8sJson = JSON.stringify({
      apiVersion: "v1",
      kind: "Secret",
      type: "kubernetes.io/dockerconfigjson",
      data: {
        ".dockerconfigjson": Buffer.from(innerConfig, "utf8").toString("base64"),
      },
    });

    const yamlFindings = runDockerAuthConfigRules([
      { filename: "k8s/regcred.yaml", patch: "", content: k8sYaml },
    ]);
    expect(yamlFindings).toHaveLength(1);
    expect(yamlFindings[0]!.codeSnippet).toContain("registry.internal.acme:5000");
    expect(JSON.stringify(yamlFindings)).not.toContain(k8sPassword);

    const jsonFindings = runDockerAuthConfigRules([
      { filename: "k8s/regcred.json", patch: "", content: k8sJson },
    ]);
    expect(jsonFindings).toHaveLength(1);
    expect(jsonFindings[0]!.codeSnippet).toContain("registry.internal.acme:5000");
    expect(JSON.stringify(jsonFindings)).not.toContain(k8sPassword);
  });

  it("ignores files that only configure credential helpers (credsStore, credHelpers) or empty auths", () => {
    const credsStoreOnly = JSON.stringify({
      credsStore: "desktop",
      credHelpers: {
        "123456789012.dkr.ecr.us-east-1.amazonaws.com": "ecr-login",
        "gcr.io": "gcloud",
      },
    });

    const emptyAuthsWithHelpers = JSON.stringify({
      auths: {
        "ghcr.io": {},
        "https://index.docker.io/v1/": {},
      },
      credsStore: "osxkeychain",
      credHelpers: {
        "us-central1-docker.pkg.dev": "gcloud",
      },
    });

    expect(
      runDockerAuthConfigRules([
        { filename: ".docker/config.json", patch: "", content: credsStoreOnly },
        { filename: "config.dockerconfigjson", patch: "", content: emptyAuthsWithHelpers },
      ]),
    ).toEqual([]);
  });

  it("handles empty, placeholder, and malformed files gracefully, respects disable options, and produces zero safe-corpus hits", () => {
    const emptyJson = "{}";
    const placeholderAuth = JSON.stringify({
      auths: {
        "ghcr.io": {
          auth: Buffer.from("user:${DOCKER_PASSWORD}", "utf8").toString("base64"),
        },
        "docker.io": {
          auth: Buffer.from("demo:YOUR_SECRET_KEY", "utf8").toString("base64"),
        },
      },
    });
    const malformedYaml = [
      "apiVersion: v1",
      "kind: Secret",
      "data:",
      "  .dockerconfigjson: !!!not-valid-base64!!!",
    ].join("\n");

    expect(
      runDockerAuthConfigRules([
        { filename: ".docker/config.json", patch: "", content: "" },
        { filename: ".dockerconfigjson", patch: "", content: emptyJson },
        { filename: "broken.dockerconfigjson", patch: "", content: "{ not valid json" },
        { filename: "array.dockerconfigjson", patch: "", content: "[]" },
        { filename: "example.dockerconfigjson", patch: "", content: placeholderAuth },
        { filename: "k8s/broken.yaml", patch: "", content: malformedYaml },
      ]),
    ).toEqual([]);

    const validFile = {
      filename: "deploy/docker-creds.json",
      patch: "",
      content: JSON.stringify({
        credsStore: "pass",
        auths: {
          "quay.io": {
            auth: Buffer.from("bot:QuayRealSecret_7xP4mN2vQ", "utf8").toString("base64"),
          },
        },
      }),
    };

    expect(runDockerAuthConfigRules([validFile])).toHaveLength(1);
    expect(runDockerAuthConfigRules([validFile], { enabled: false })).toEqual([]);
    expect(
      runDockerAuthConfigRules([validFile], {
        disabledRules: [DOCKER_AUTH_RULE_IDS.REGISTRY_AUTH_CONFIG],
      }),
    ).toEqual([]);

    const parsedCfg = parseSecureFlowConfig(JSON.stringify({ rules: { dockerAuth: false } }));
    expect(parsedCfg.dockerAuthRulesEnabled).toBe(false);

    expect(runDockerAuthConfigRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
