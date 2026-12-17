import { describe, expect, it } from "vitest";
import { runIacSecurityRules } from "@/lib/rules/iac-rules";
import {
  AZURE_IAC_RULE_IDS,
  classifyAzureTemplateFormat,
  runAzureIacRules,
  scanSourceForAzureIac,
} from "./azure-iac-rules";

const VULNERABLE_BICEP = `
param adminPassword string
param sqlApiKey string = 'plaintext-key-value-123'
@secure()
param vaultSecret string
param storageAccountName string = 'acmestorage01'

resource stg 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: storageAccountName
  location: 'eastus'
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    allowBlobPublicAccess: true
    supportsHttpsTrafficOnly: false
  }
}

resource webapp 'Microsoft.Web/sites@2022-09-01' = {
  name: 'acme-api-site'
  location: 'eastus'
  properties: {
    httpsOnly: false
    siteConfig: {
      minTlsVersion: '1.0'
    }
  }
}
`;

const SAFE_BICEP = `
@secure()
param adminPassword string
@secure()
param sqlApiKey string
param storageAccountName string = 'acmesafe01'

resource stg 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: storageAccountName
  location: 'eastus'
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    allowBlobPublicAccess: false
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
  }
}

resource webapp 'Microsoft.Web/sites@2022-09-01' = {
  name: 'acme-api-safe'
  location: 'eastus'
  properties: {
    httpsOnly: true
    siteConfig: {
      minTlsVersion: '1.2'
    }
  }
}
`;

const VULNERABLE_ARM_JSON = JSON.stringify(
  {
    $schema: "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
    contentVersion: "1.0.0.0",
    parameters: {
      adminPassword: {
        type: "string",
      },
      dbConnectionString: {
        type: "String",
      },
      apiSecretToken: {
        type: "securestring",
      },
    },
    resources: [
      {
        type: "Microsoft.Storage/storageAccounts",
        apiVersion: "2023-01-01",
        name: "acmelogsstorage",
        location: "eastus",
        properties: {
          allowBlobPublicAccess: true,
          supportsHttpsTrafficOnly: false,
          minimumTlsVersion: "TLS1_0",
        },
        resources: [
          {
            type: "Microsoft.Storage/storageAccounts/blobServices/containers",
            apiVersion: "2023-01-01",
            name: "default/public-container",
            properties: {
              publicAccess: "Blob",
            },
          },
        ],
      },
    ],
  },
  null,
  2,
);

const SAFE_ARM_JSON = JSON.stringify(
  {
    $schema: "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
    contentVersion: "1.0.0.0",
    parameters: {
      adminPassword: {
        type: "securestring",
      },
      dbConnectionString: {
        type: "securestring",
      },
      environmentName: {
        type: "string",
      },
    },
    resources: [
      {
        type: "Microsoft.Storage/storageAccounts",
        apiVersion: "2023-01-01",
        name: "acmesafestorage",
        location: "eastus",
        properties: {
          allowBlobPublicAccess: false,
          supportsHttpsTrafficOnly: true,
          minimumTlsVersion: "TLS1_2",
        },
        resources: [
          {
            type: "Microsoft.Storage/storageAccounts/blobServices/containers",
            apiVersion: "2023-01-01",
            name: "default/private-container",
            properties: {
              publicAccess: "None",
            },
          },
        ],
      },
    ],
  },
  null,
  2,
);

describe("azure-iac-rules (#2847)", () => {
  it("classifies .bicep files and ARM JSON templates while ignoring plain JSON configs", () => {
    expect(classifyAzureTemplateFormat("infra/main.bicep", VULNERABLE_BICEP)).toBe("bicep");
    expect(classifyAzureTemplateFormat("infra/azuredeploy.json", VULNERABLE_ARM_JSON)).toBe(
      "arm-json",
    );
    expect(classifyAzureTemplateFormat("package.json", '{"name":"app"}')).toBeNull();
  });

  it("flags public blob access, HTTP endpoints, missing/weak TLS, and plain secret params in Bicep with resourceType, propertyPath, and remediation", () => {
    const findings = scanSourceForAzureIac(VULNERABLE_BICEP, "infra/storage.bicep");
    const ruleIds = findings.map((f) => f.ruleId);

    // adminPassword + sqlApiKey flagged; @secure() vaultSecret + non-secret storageAccountName ignored
    expect(ruleIds.filter((id) => id === AZURE_IAC_RULE_IDS.PLAINTEXT_SECRET_PARAM)).toHaveLength(
      2,
    );
    expect(ruleIds.filter((id) => id === AZURE_IAC_RULE_IDS.STORAGE_PUBLIC_BLOB)).toHaveLength(1);
    expect(ruleIds.filter((id) => id === AZURE_IAC_RULE_IDS.INSECURE_HTTP_ENDPOINT)).toHaveLength(
      2,
    );
    // Missing minimumTlsVersion on Storage + weak 1.0 on Web/sites
    expect(ruleIds.filter((id) => id === AZURE_IAC_RULE_IDS.TLS_MINIMUM_VERSION)).toHaveLength(2);

    const blobFinding = findings.find((f) => f.ruleId === AZURE_IAC_RULE_IDS.STORAGE_PUBLIC_BLOB)!;
    expect(blobFinding.resourceType).toBe("Microsoft.Storage/storageAccounts");
    expect(blobFinding.propertyPath).toBe("properties.allowBlobPublicAccess");
    expect(blobFinding.description).toContain("Microsoft.Storage/storageAccounts");
    expect(blobFinding.description).toContain("properties.allowBlobPublicAccess");
    expect(blobFinding.remediation.length).toBeGreaterThan(20);

    // Sensitive default literal in sqlApiKey param is masked
    const sqlParamFinding = findings.find((f) => f.propertyPath === "parameters.sqlApiKey")!;
    expect(sqlParamFinding.snippet).not.toContain("plaintext-key-value-123");
  });

  it("flags insecure settings and plain secret params in ARM JSON templates while ignoring securestring params", () => {
    const findings = scanSourceForAzureIac(VULNERABLE_ARM_JSON, "infra/template.json");
    const ruleIds = findings.map((f) => f.ruleId);

    // adminPassword + dbConnectionString flagged; apiSecretToken (securestring) not flagged
    expect(ruleIds.filter((id) => id === AZURE_IAC_RULE_IDS.PLAINTEXT_SECRET_PARAM)).toHaveLength(
      2,
    );
    // storageAccounts allowBlobPublicAccess + child blobServices/containers publicAccess: Blob
    expect(ruleIds.filter((id) => id === AZURE_IAC_RULE_IDS.STORAGE_PUBLIC_BLOB)).toHaveLength(2);
    expect(ruleIds.filter((id) => id === AZURE_IAC_RULE_IDS.INSECURE_HTTP_ENDPOINT)).toHaveLength(
      1,
    );
    expect(ruleIds.filter((id) => id === AZURE_IAC_RULE_IDS.TLS_MINIMUM_VERSION)).toHaveLength(1);

    for (const f of findings) {
      expect(f.resourceType.length).toBeGreaterThan(0);
      expect(f.propertyPath.length).toBeGreaterThan(0);
      expect(f.description).toContain(f.resourceType);
      expect(f.description).toContain(f.propertyPath);
      expect(f.remediation.length).toBeGreaterThan(20);
    }
  });

  it("produces zero findings for secure Bicep and ARM JSON negative fixtures", () => {
    expect(scanSourceForAzureIac(SAFE_BICEP, "infra/safe.bicep")).toEqual([]);
    expect(scanSourceForAzureIac(SAFE_ARM_JSON, "infra/safe.json")).toEqual([]);
  });

  it("skips malformed Bicep and ARM JSON templates safely without failing the scan", () => {
    const malformedBicep = `
      param adminPassword string
      resource stg 'Microsoft.Storage/storageAccounts@2023-01-01' = {
        properties: {
          allowBlobPublicAccess: true
    `;
    const malformedArmJson = `{ "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#", "resources": [ { `;

    expect(scanSourceForAzureIac(malformedBicep, "infra/broken.bicep")).toEqual([]);
    expect(scanSourceForAzureIac(malformedArmJson, "infra/broken.json")).toEqual([]);
    expect(
      runAzureIacRules([
        { filename: "infra/broken.bicep", patch: malformedBicep },
        { filename: "infra/broken.json", patch: malformedArmJson },
      ]),
    ).toEqual([]);
  });

  it("integrates into runIacSecurityRules and respects disabledRules", () => {
    const findings = runIacSecurityRules([
      { filename: "infra/main.bicep", patch: VULNERABLE_BICEP },
      { filename: "infra/arm.json", patch: VULNERABLE_ARM_JSON },
    ]);
    expect(findings.length).toBe(13);

    const filtered = runAzureIacRules(
      [{ filename: "infra/arm.json", patch: VULNERABLE_ARM_JSON }],
      { disabledRules: [AZURE_IAC_RULE_IDS.STORAGE_PUBLIC_BLOB] },
    );
    expect(
      filtered.some((f) => f.matchedSignatures?.includes(AZURE_IAC_RULE_IDS.STORAGE_PUBLIC_BLOB)),
    ).toBe(false);
  });
});
