import { describe, expect, it } from "vitest";
import {
  parseSecureFlowConfig,
  resolveAnsibleServerlessRuleOptions,
} from "@/lib/scanner/gate-config";
import {
  ANSIBLE_SERVERLESS_RULE_IDS,
  runAnsibleServerlessRules,
  scanSourceForAnsibleAndServerless,
} from "./ansible-serverless-rules";

const FAKE_DB_PASS = "ProdPostgresPass!4291";
const FAKE_STRIPE_KEY = "sk_" + "live_51TestStripeSecretValue12345678";
const FAKE_GH_PAT = "ghp_" + "AbCdEf1234567890AbCdEf1234567890AbCd";

const VULNERABLE_ANSIBLE_PLAYBOOK = `---
- name: Configure Billing Service
  hosts: billing_servers
  vars:
    db_password: "${FAKE_DB_PASS}"
    vault_encrypted_secret: !vault |
      $ANSIBLE_VAULT;1.1;AES256
      30343536373839616263646566
  tasks:
    - name: Create Postgres application user
      ansible.builtin.postgresql_user:
        name: app_user
        password: "{{ vault_db_password }}"

    - name: Fetch release artifact from internal gateway
      ansible.builtin.uri:
        url: https://artifacts.internal.example/release.tar.gz
        validate_certs: false
`;

const SAFE_ANSIBLE_PLAYBOOK = `---
- name: Configure Billing Service Safely
  hosts: billing_servers
  vars:
    db_password: !vault |
      $ANSIBLE_VAULT;1.1;AES256
      61626364656630313233343536
    api_token: "{{ vault_api_token }}"
    app_env_secret: "{{ lookup('env', 'APP_SECRET') }}"
    password_length: 32
  tasks:
    - name: Create Postgres application user
      ansible.builtin.postgresql_user:
        name: app_user
        password: "{{ vault_db_password }}"
      no_log: true

    - name: Fetch release artifact with strict TLS
      ansible.builtin.uri:
        url: https://artifacts.example.com/release.tar.gz
        validate_certs: true
`;

const VULNERABLE_SERVERLESS_YML = `
service: billing-api

provider:
  name: aws
  runtime: nodejs20.x
  environment:
    MASTER_API_TOKEN: "${FAKE_GH_PAT}"
  iam:
    role:
      statements:
        - Effect: Allow
          Action: "s3:*"
          Resource: "*"

functions:
  processPayment:
    handler: src/handlers/payment.handler
    environment:
      STRIPE_SECRET_KEY: "${FAKE_STRIPE_KEY}"
      TABLE_NAME: "\${ssm:/prod/table_name}"
    iamRoleStatements:
      - Effect: Allow
        Action:
          - dynamodb:PutItem
        Resource: "*"
`;

const SAFE_SERVERLESS_YML = `
service: billing-api

provider:
  name: aws
  runtime: nodejs20.x
  environment:
    LOG_LEVEL: info
    DB_PASSWORD: "\${ssm:/prod/db_password}"
    API_KEY: "\${env:API_KEY}"
  iam:
    role:
      statements:
        - Effect: Allow
          Action:
            - dynamodb:GetItem
            - dynamodb:PutItem
          Resource: arn:aws:dynamodb:us-east-1:123456789012:table/orders

functions:
  processPayment:
    handler: src/handlers/payment.handler
    environment:
      STRIPE_SECRET_KEY: "\${secretsmanager:prod/stripe_key}"
`;

describe("ansible-serverless-rules (#2848)", () => {
  it("flags unencrypted Ansible secrets, missing no_log, and disabled cert validation with play name and remediation", () => {
    const findings = scanSourceForAnsibleAndServerless(
      VULNERABLE_ANSIBLE_PLAYBOOK,
      "playbooks/deploy.yml",
    );

    expect(findings.map((f) => f.ruleId)).toEqual([
      ANSIBLE_SERVERLESS_RULE_IDS.ANSIBLE_UNENCRYPTED_SECRET,
      ANSIBLE_SERVERLESS_RULE_IDS.ANSIBLE_MISSING_NO_LOG,
      ANSIBLE_SERVERLESS_RULE_IDS.ANSIBLE_DISABLED_CERT_VALIDATION,
    ]);

    for (const f of findings) {
      expect(f.description).toContain("Configure Billing Service");
      expect(f.remediation.length).toBeGreaterThan(20);
      expect(f.snippet).not.toContain(FAKE_DB_PASS);
    }
  });

  it("does not flag ansible-vault encrypted secrets, Jinja2 lookups, no_log tasks, or strict TLS checks", () => {
    const findings = scanSourceForAnsibleAndServerless(
      SAFE_ANSIBLE_PLAYBOOK,
      "playbooks/deploy.yml",
    );
    expect(findings).toEqual([]);
  });

  it("flags Serverless wildcard IAM statements and hardcoded environment secrets referencing function/provider names", () => {
    const findings = scanSourceForAnsibleAndServerless(
      VULNERABLE_SERVERLESS_YML,
      "services/billing/serverless.yml",
    );

    const rules = findings.map((f) => f.ruleId);
    expect(
      rules.filter((r) => r === ANSIBLE_SERVERLESS_RULE_IDS.SERVERLESS_ENVIRONMENT_SECRET),
    ).toHaveLength(2);
    expect(
      rules.filter((r) => r === ANSIBLE_SERVERLESS_RULE_IDS.SERVERLESS_WILDCARD_IAM),
    ).toHaveLength(2);

    const fnFindings = findings.filter((f) => f.description.includes("processPayment"));
    expect(fnFindings).toHaveLength(2);

    const secretSnippets = findings
      .filter((f) => f.ruleId === ANSIBLE_SERVERLESS_RULE_IDS.SERVERLESS_ENVIRONMENT_SECRET)
      .map((f) => f.snippet)
      .join("\n");
    expect(secretSnippets).not.toContain(FAKE_GH_PAT);
    expect(secretSnippets).not.toContain(FAKE_STRIPE_KEY);
    expect(findings.every((f) => f.remediation.length > 20)).toBe(true);
  });

  it("does not flag scoped Serverless IAM statements or SSM/SecretsManager/env references", () => {
    const findings = scanSourceForAnsibleAndServerless(
      SAFE_SERVERLESS_YML,
      "services/billing/serverless.yml",
    );
    expect(findings).toEqual([]);
  });

  it("allows disabling individual rules via .secureflow.json (disabledRules & rules map)", () => {
    const parsedConfig = parseSecureFlowConfig(
      JSON.stringify({
        rules: {
          disabledRules: [ANSIBLE_SERVERLESS_RULE_IDS.ANSIBLE_MISSING_NO_LOG],
          [ANSIBLE_SERVERLESS_RULE_IDS.SERVERLESS_WILDCARD_IAM]: false,
        },
      }),
    );

    const resolved = resolveAnsibleServerlessRuleOptions(parsedConfig);
    expect(resolved.enabled).toBe(true);
    expect(resolved.disabledRules).toContain(ANSIBLE_SERVERLESS_RULE_IDS.ANSIBLE_MISSING_NO_LOG);
    expect(resolved.disabledRules).toContain(ANSIBLE_SERVERLESS_RULE_IDS.SERVERLESS_WILDCARD_IAM);

    const findings = runAnsibleServerlessRules(
      [
        { filename: "playbooks/deploy.yml", patch: VULNERABLE_ANSIBLE_PLAYBOOK },
        { filename: "serverless.yml", patch: VULNERABLE_SERVERLESS_YML },
      ],
      {
        enabled: resolved.enabled,
        disabledRules: resolved.disabledRules,
      },
    );

    const activeIds = new Set(findings.map((f) => f.matchedSignatures?.[0]));
    expect(activeIds.has(ANSIBLE_SERVERLESS_RULE_IDS.ANSIBLE_MISSING_NO_LOG)).toBe(false);
    expect(activeIds.has(ANSIBLE_SERVERLESS_RULE_IDS.SERVERLESS_WILDCARD_IAM)).toBe(false);
    expect(activeIds.has(ANSIBLE_SERVERLESS_RULE_IDS.ANSIBLE_UNENCRYPTED_SECRET)).toBe(true);
    expect(activeIds.has(ANSIBLE_SERVERLESS_RULE_IDS.ANSIBLE_DISABLED_CERT_VALIDATION)).toBe(true);
    expect(activeIds.has(ANSIBLE_SERVERLESS_RULE_IDS.SERVERLESS_ENVIRONMENT_SECRET)).toBe(true);
  });
});
