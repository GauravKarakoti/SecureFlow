import { describe, expect, it } from "vitest";
import {
  resolveEffectiveRepositoryPolicy,
  validateRepositoryPolicyOverridePatch,
  SYSTEM_DEFAULT_POLICY_VALUES,
  type OrganizationPolicySetInput,
  type PolicyTemplateBaselineInput,
  type RepositoryPolicyOverrideInput,
} from "./org-inheritance";

const SAMPLE_TEMPLATES: PolicyTemplateBaselineInput[] = [
  {
    id: "tpl-secrets",
    name: "Block Exposed Secrets",
    description: "Prevent hardcoded API keys and private tokens.",
    severity: "CRITICAL",
    enforcementMode: "ENFORCE",
    isDefault: true,
  },
  {
    id: "tpl-sqli",
    name: "Detect SQL Injection",
    description: "Flag unparameterized SQL queries.",
    severity: "HIGH",
    enforcementMode: "ENFORCE",
    isDefault: true,
  },
  {
    id: "tpl-iac",
    name: "Terraform Hardening",
    description: "Check IaC misconfigurations.",
    severity: "MEDIUM",
    enforcementMode: "SHADOW",
    isDefault: false,
  },
];

describe("Organization Policy Inheritance & Lock Engine (#3277)", () => {
  it("resolves system defaults with origin 'default' when neither org nor repo overrides exist", () => {
    const effective = resolveEffectiveRepositoryPolicy({
      policyTemplates: SAMPLE_TEMPLATES,
    });

    expect(effective.settings.gateBlockOn).toMatchObject({
      value: SYSTEM_DEFAULT_POLICY_VALUES.gateBlockOn,
      origin: "default",
      isLocked: false,
    });
    expect(effective.settings.skipDrafts).toMatchObject({
      value: false,
      origin: "default",
      isLocked: false,
    });
    expect(effective.settings.requestChangesOnCritical).toMatchObject({
      value: false,
      origin: "default",
      isLocked: false,
    });

    const secretsRule = effective.rules.find((r) => r.policyTemplateId === "tpl-secrets");
    expect(secretsRule).toMatchObject({
      isActive: true,
      severity: "CRITICAL",
      enforcementMode: "ENFORCE",
      origin: "default",
      isLocked: false,
    });
  });

  it("applies organization defaults dynamically over system defaults and tracks origin 'organization'", () => {
    const orgSet: OrganizationPolicySetInput = {
      id: "org-set-1",
      organizationSlug: "acme",
      name: "Acme Security Baseline",
      gateBlockOn: "HIGH",
      requestChangesOnCritical: true,
      enabledPresets: ["nextjs", "express"],
      lockedSettings: ["gateBlockOn"],
      ruleDefaults: [
        {
          policyTemplateId: "tpl-iac",
          isActive: true,
          severityOverride: "HIGH",
          enforcementMode: "ENFORCE",
          isLocked: true,
        },
      ],
    };

    const effective = resolveEffectiveRepositoryPolicy({
      organizationPolicySet: orgSet,
      policyTemplates: SAMPLE_TEMPLATES,
    });

    expect(effective.organizationSlug).toBe("acme");
    expect(effective.settings.gateBlockOn).toMatchObject({
      value: "HIGH",
      origin: "organization",
      isLocked: true,
    });
    expect(effective.settings.requestChangesOnCritical).toMatchObject({
      value: true,
      origin: "organization",
      isLocked: false,
    });
    expect(effective.settings.enabledPresets).toMatchObject({
      value: ["express", "nextjs"],
      origin: "organization",
      isLocked: false,
    });
    expect(effective.settings.skipDrafts.origin).toBe("default");

    const iacRule = effective.rules.find((r) => r.policyTemplateId === "tpl-iac");
    expect(iacRule).toMatchObject({
      isActive: true,
      severity: "HIGH",
      enforcementMode: "ENFORCE",
      origin: "organization",
      isLocked: true,
    });

    // Updating orgSet immediately changes effective configuration for inheriting repositories
    const updatedEffective = resolveEffectiveRepositoryPolicy({
      organizationPolicySet: { ...orgSet, gateReviewOn: "MEDIUM", skipDrafts: true },
      policyTemplates: SAMPLE_TEMPLATES,
    });
    expect(updatedEffective.settings.gateReviewOn).toMatchObject({
      value: "MEDIUM",
      origin: "organization",
    });
    expect(updatedEffective.settings.skipDrafts).toMatchObject({
      value: true,
      origin: "organization",
    });
  });

  it("allows repository overrides only for unlocked settings and attributes origin 'repository'", () => {
    const orgSet: OrganizationPolicySetInput = {
      id: "org-set-1",
      organizationSlug: "acme",
      gateBlockOn: "HIGH",
      skipDrafts: false,
      requestChangesOnCritical: true,
      lockedSettings: ["gateBlockOn"],
      ruleDefaults: [
        {
          policyTemplateId: "tpl-secrets",
          isActive: true,
          severityOverride: "CRITICAL",
          enforcementMode: "ENFORCE",
          isLocked: true,
        },
        {
          policyTemplateId: "tpl-sqli",
          isActive: true,
          severityOverride: "HIGH",
          enforcementMode: "ENFORCE",
          isLocked: false,
        },
      ],
    };

    const repoOverride: RepositoryPolicyOverrideInput = {
      repositoryId: "repo-1",
      skipDrafts: true,
      ruleOverrides: [
        {
          policyTemplateId: "tpl-sqli",
          isActive: true,
          severityOverride: "CRITICAL",
          enforcementMode: "ENFORCE",
        },
      ],
    };

    const effective = resolveEffectiveRepositoryPolicy({
      organizationPolicySet: orgSet,
      repositoryOverride: repoOverride,
      policyTemplates: SAMPLE_TEMPLATES,
    });

    expect(effective.blockedAttempts).toEqual([]);
    expect(effective.settings.skipDrafts).toMatchObject({
      value: true,
      origin: "repository",
      isLocked: false,
    });
    expect(effective.settings.gateBlockOn).toMatchObject({
      value: "HIGH",
      origin: "organization",
      isLocked: true,
    });
    expect(effective.rules.find((r) => r.policyTemplateId === "tpl-sqli")).toMatchObject({
      severity: "CRITICAL",
      origin: "repository",
      isLocked: false,
    });
  });

  it("prevents overriding locked settings or locked policy rules at repository level and reports attempts", () => {
    const orgSet: OrganizationPolicySetInput = {
      id: "org-set-1",
      organizationSlug: "acme",
      gateBlockOn: "HIGH",
      requestChangesOnCritical: true,
      lockedSettings: ["gateBlockOn", "requestChangesOnCritical"],
      lockedPolicyIds: ["tpl-secrets"],
      ruleDefaults: [
        {
          policyTemplateId: "tpl-secrets",
          isActive: true,
          severityOverride: "CRITICAL",
          enforcementMode: "ENFORCE",
          isLocked: true,
        },
      ],
    };

    const repoOverride: RepositoryPolicyOverrideInput = {
      repositoryId: "repo-1",
      gateBlockOn: "NONE",
      requestChangesOnCritical: false,
      skipDrafts: true,
      ruleOverrides: [
        {
          policyTemplateId: "tpl-secrets",
          isActive: false,
        },
      ],
    };

    const effective = resolveEffectiveRepositoryPolicy({
      organizationPolicySet: orgSet,
      repositoryOverride: repoOverride,
      policyTemplates: SAMPLE_TEMPLATES,
    });

    // Locked settings remain at organization value
    expect(effective.settings.gateBlockOn).toMatchObject({
      value: "HIGH",
      origin: "organization",
      isLocked: true,
    });
    expect(effective.settings.requestChangesOnCritical).toMatchObject({
      value: true,
      origin: "organization",
      isLocked: true,
    });
    // Unlocked override still applies
    expect(effective.settings.skipDrafts).toMatchObject({
      value: true,
      origin: "repository",
      isLocked: false,
    });
    // Locked policy remains active
    expect(effective.rules.find((r) => r.policyTemplateId === "tpl-secrets")).toMatchObject({
      isActive: true,
      origin: "organization",
      isLocked: true,
    });
    // All 3 locked override attempts are reported
    expect(effective.blockedAttempts).toHaveLength(3);
    expect(effective.blockedAttempts.map((a) => a.key)).toEqual([
      "gateBlockOn",
      "requestChangesOnCritical",
      "tpl-secrets",
    ]);
  });

  it("validates override patches and reports blocked attempts plus changed unlocked fields", () => {
    const orgSet: OrganizationPolicySetInput = {
      organizationSlug: "acme",
      gateBlockOn: "CRITICAL",
      skipDrafts: false,
      lockedSettings: ["gateBlockOn"],
      lockedPolicyIds: ["tpl-secrets"],
    };

    const blockedValidation = validateRepositoryPolicyOverridePatch({
      organizationPolicySet: orgSet,
      policyTemplates: SAMPLE_TEMPLATES,
      patch: {
        settings: {
          gateBlockOn: "LOW",
          skipDrafts: true,
        },
        rules: [
          {
            policyTemplateId: "tpl-secrets",
            isActive: false,
          },
        ],
      },
    });

    expect(blockedValidation.allowed).toBe(false);
    expect(blockedValidation.blockedAttempts).toHaveLength(2);
    expect(blockedValidation.changedSettings).toEqual([
      {
        key: "skipDrafts",
        previousValue: null,
        nextValue: true,
      },
    ]);

    const allowedValidation = validateRepositoryPolicyOverridePatch({
      organizationPolicySet: orgSet,
      policyTemplates: SAMPLE_TEMPLATES,
      patch: {
        settings: {
          skipDrafts: true,
        },
      },
    });

    expect(allowedValidation.allowed).toBe(true);
    expect(allowedValidation.blockedAttempts).toHaveLength(0);
    expect(allowedValidation.changedSettings).toHaveLength(1);
  });
});
