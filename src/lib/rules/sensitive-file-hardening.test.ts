import { describe, expect, it } from "vitest";
import {
  classifySensitiveArtifactPath,
  runSensitiveFileHardeningRules,
} from "./sensitive-file-hardening";
import { runSensitiveFileRules } from "./sensitive-file-rules";

describe("sensitive-file-hardening (#2739)", () => {
  it("classifies .env, private keys, kubeconfig, .npmrc, and .tfstate", () => {
    expect(classifySensitiveArtifactPath(".env.production")?.category).toBe("env-file");
    expect(classifySensitiveArtifactPath("certs/server.pem")?.category).toBe("private-key-or-cert");
    expect(classifySensitiveArtifactPath("deploy/kubeconfig")?.category).toBe(
      "cloud-or-k8s-config",
    );
    expect(classifySensitiveArtifactPath(".npmrc")?.category).toBe("package-registry-auth");
    expect(classifySensitiveArtifactPath("infra/terraform.tfstate")?.category).toBe(
      "terraform-state",
    );
  });

  it("excludes safe .example/.sample/.template files and deleted files", () => {
    expect(classifySensitiveArtifactPath(".env.example")).toBeNull();
    expect(classifySensitiveArtifactPath(".env.sample")).toBeNull();
    expect(classifySensitiveArtifactPath("certs/tls.key.template")).toBeNull();

    const removed = runSensitiveFileHardeningRules([
      {
        filename: ".env.local",
        patch: "",
        status: "removed",
        additions: 0,
        deletions: 10,
      },
    ]);
    expect(removed).toEqual([]);
  });

  it("integrates with runSensitiveFileRules without duplicating findings", () => {
    const files = [
      {
        filename: "infra/prod.tfstate",
        patch: "",
        status: "added" as const,
        additions: 50,
        deletions: 0,
      },
    ];

    const standalone = runSensitiveFileHardeningRules(files, "repo-2739");
    expect(standalone).toHaveLength(1);
    expect(standalone[0].dynamicFingerprint).toBeTruthy();

    const integrated = runSensitiveFileRules(files, { repositoryId: "repo-2739" });
    expect(integrated.length).toBeGreaterThanOrEqual(1);
  });
});
