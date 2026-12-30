import { describe, expect, it } from "vitest";
import {
  DATA_SCIENCE_ROTATION_URLS,
  DATA_SCIENCE_RULE_IDS,
  runDataScienceCredentialRules,
} from "./data-science-credential-rules";

describe("Data science, experiment tracking & .Renviron credential rules (#3074)", () => {
  it("detects kaggle.json content and KAGGLE_KEY with Kaggle platform & rotation link", () => {
    const kaggleKey = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6";
    const findings = runDataScienceCredentialRules([
      {
        filename: ".kaggle/kaggle.json",
        patch: "",
        status: "added",
        content: `{\n  "username": "ds_researcher",\n  "key": "${kaggleKey}"\n}\n`,
      },
    ]);

    expect(findings).toHaveLength(1);
    const f = findings[0]!;
    expect(f.matchedSignatures).toContain(DATA_SCIENCE_RULE_IDS.KAGGLE_CREDENTIALS);
    expect(f.description).toContain("Kaggle");
    expect(f.remediation).toContain(
      DATA_SCIENCE_ROTATION_URLS[DATA_SCIENCE_RULE_IDS.KAGGLE_CREDENTIALS],
    );
    expect(f.codeSnippet).not.toContain(kaggleKey);
    expect(f.description).not.toContain(kaggleKey);
  });

  it("detects W&B API keys (prefixed and contextual) and ignores ambiguous bare hex strings", () => {
    const wandbPrefixed = "wandb_v1_XyZ1234567890AbCdEfGhIjKlMnOpQrSt";
    const wandbHex = "1234567890abcdef1234567890abcdef12345678";
    const shaCommit = "abcdef1234567890abcdef1234567890abcdef12";

    const findings = runDataScienceCredentialRules([
      {
        filename: "train.py",
        patch: "",
        status: "added",
        content: [
          `WANDB_API_KEY="${wandbHex}"`,
          `wandb.login(key="${wandbPrefixed}")`,
          `GIT_COMMIT = "${shaCommit}"`, // bare 40-char hex without W&B context must NOT trigger
        ].join("\n"),
      },
    ]);

    expect(findings).toHaveLength(2);
    for (const f of findings) {
      expect(f.matchedSignatures).toContain(DATA_SCIENCE_RULE_IDS.WANDB_KEY);
      expect(f.description).toContain("Weights & Biases");
      expect(f.remediation).toContain(DATA_SCIENCE_ROTATION_URLS[DATA_SCIENCE_RULE_IDS.WANDB_KEY]);
      expect(f.codeSnippet).not.toContain(wandbPrefixed);
      expect(f.codeSnippet).not.toContain(wandbHex);
    }
    expect(findings.some((f) => f.lineStart === 3)).toBe(false);
  });

  it("detects Comet ML API keys across env vars, SDK calls, and .comet.config", () => {
    const cometKey1 = "CometApiKeyAbcDef1234567890";
    const cometKey2 = "CometConfigKey9876543210XyZ";

    const findings = runDataScienceCredentialRules([
      {
        filename: "experiment.py",
        patch: "",
        status: "added",
        content: `from comet_ml import Experiment\nexp = Experiment(api_key="${cometKey1}", project_name="vision")\n`,
      },
      {
        filename: ".comet.config",
        patch: "",
        status: "added",
        content: `[comet]\napi_key = ${cometKey2}\n`,
      },
    ]);

    expect(findings).toHaveLength(2);
    for (const f of findings) {
      expect(f.matchedSignatures).toContain(DATA_SCIENCE_RULE_IDS.COMET_KEY);
      expect(f.description).toContain("Comet ML");
      expect(f.remediation).toContain(DATA_SCIENCE_ROTATION_URLS[DATA_SCIENCE_RULE_IDS.COMET_KEY]);
      expect(f.codeSnippet).not.toContain(cometKey1);
      expect(f.codeSnippet).not.toContain(cometKey2);
    }
  });

  it("detects MLflow tracking tokens, passwords, and URI credentials with masked output", () => {
    const mlflowToken = "mlflow_tok_ProdSecret99887766";
    const mlflowPwd = "MlflowAdminPass2026!";

    const findings = runDataScienceCredentialRules([
      {
        filename: "scripts/track_mlflow.py",
        patch: "",
        status: "added",
        content: [
          "import mlflow",
          `MLFLOW_TRACKING_TOKEN = "${mlflowToken}"`,
          `mlflow.set_tracking_uri("https://mladmin:${mlflowPwd}@mlflow.internal.corp:5000")`,
        ].join("\n"),
      },
    ]);

    expect(findings).toHaveLength(2);
    for (const f of findings) {
      expect(f.matchedSignatures).toContain(DATA_SCIENCE_RULE_IDS.MLFLOW_CREDENTIALS);
      expect(f.description).toContain("MLflow");
      expect(f.remediation).toContain(
        DATA_SCIENCE_ROTATION_URLS[DATA_SCIENCE_RULE_IDS.MLFLOW_CREDENTIALS],
      );
      expect(f.codeSnippet).not.toContain(mlflowToken);
      expect(f.codeSnippet).not.toContain(mlflowPwd);
    }
  });

  it("flags populated .Renviron secrets while ignoring empty variables and placeholders", () => {
    const ghPat = "ghp_RenvironSecretPatToken1234567890abcd";
    const customToken = "RCustomDatasetSecretValue9988";

    const findings = runDataScienceCredentialRules([
      {
        filename: ".Renviron",
        patch: "",
        status: "added",
        content: [
          "# Template keys should remain empty",
          "EMPTY_API_KEY=",
          'QUOTED_EMPTY_TOKEN=""',
          "PLACEHOLDER_SECRET=your_api_key_here",
          "NON_SECRET_SETTING=42",
          `GITHUB_PAT=${ghPat}`,
          `DATASET_AUTH_TOKEN="${customToken}"`,
        ].join("\n"),
      },
    ]);

    expect(findings).toHaveLength(2);
    expect(findings.map((f) => f.lineStart)).toEqual([6, 7]);
    for (const f of findings) {
      expect(f.matchedSignatures).toContain(DATA_SCIENCE_RULE_IDS.RENVIRON_SECRET);
      expect(f.description).toContain("R Environment (.Renviron)");
      expect(f.remediation).toContain(
        DATA_SCIENCE_ROTATION_URLS[DATA_SCIENCE_RULE_IDS.RENVIRON_SECRET],
      );
      expect(f.codeSnippet).not.toContain(ghPat);
      expect(f.codeSnippet).not.toContain(customToken);
      expect(f.description).not.toContain(ghPat);
      expect(f.description).not.toContain(customToken);
    }
  });

  it("ignores environment lookups and respects disable controls", () => {
    expect(
      runDataScienceCredentialRules([
        {
          filename: "safe_pipeline.py",
          patch: "",
          content: [
            "WANDB_API_KEY = os.environ['WANDB_API_KEY']",
            "comet_ml.Experiment(api_key=os.getenv('COMET_API_KEY'))",
            "MLFLOW_TRACKING_TOKEN = os.environ.get('MLFLOW_TRACKING_TOKEN')",
          ].join("\n"),
        },
      ]),
    ).toEqual([]);

    expect(
      runDataScienceCredentialRules(
        [
          {
            filename: ".kaggle/kaggle.json",
            patch: "",
            content: '{"username":"a","key":"0123456789abcdef0123456789abcdef"}',
          },
        ],
        { enabled: false },
      ),
    ).toEqual([]);
  });
});
