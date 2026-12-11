import { describe, expect, it } from "vitest";
import { analyzeIacHardening } from "./iac-hardening";

describe("iac-hardening (#2625)", () => {
  it("detects Kubernetes privileged/host flags and root/CAP_SYS_ADMIN", () => {
    const findings = analyzeIacHardening([
      {
        filename: "k8s/deployment.yaml",
        patch: [
          "@@ -1,1 +1,4 @@",
          "+        privileged: true",
          "+        runAsUser: 0",
          "+          add: [\"CAP_SYS_ADMIN\"]",
        ].join("\n"),
      },
    ]);
    expect(findings.map((f) => f.ruleId)).toEqual([
      "IAC_K8S_PRIVILEGED_POD",
      "IAC_K8S_ROOT_OR_SYS_ADMIN",
      "IAC_K8S_ROOT_OR_SYS_ADMIN",
    ]);
    expect(findings[0]?.cwe).toBe("CWE-250");
  });

  it("detects Terraform wildcard IAM policies and 0.0.0.0/0 admin port exposure", () => {
    const findings = analyzeIacHardening([
      {
        filename: "infra/main.tf",
        patch: [
          "@@ -1,1 +1,4 @@",
          "+  Action = \"*\"",
          "+  from_port = 22",
          "+  cidr_blocks = [\"0.0.0.0/0\"]",
        ].join("\n"),
      },
    ]);
    expect(findings.map((f) => f.ruleId)).toEqual([
      "IAC_TF_WILDCARD_IAM",
      "IAC_TF_OPEN_ADMIN_PORT",
    ]);
    expect(findings[0]?.cwe).toBe("CWE-732");
    expect(findings[1]?.cwe).toBe("CWE-284");
  });
});
