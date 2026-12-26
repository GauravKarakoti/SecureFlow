import { describe, it, expect } from "vitest";
import {
  CLIENT_ENV_RULE_IDS,
  DEFAULT_CLIENT_ENV_PREFIXES,
  runClientEnvSecurityRules,
} from "./client-env-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";
import type { FileChange } from "@/lib/armor/scanner";

function makePatch(filename: string, addedBody: string[]): FileChange {
  const lines = addedBody.map((line) => `+${line}`).join("\n");
  return {
    filename,
    patch: `@@ -0,0 +1,${addedBody.length} @@\n${lines}`,
  };
}

describe("Client-Exposed Environment Variable Secret Rules (#2840)", () => {
  describe("Default prefix coverage", () => {
    it.each(DEFAULT_CLIENT_ENV_PREFIXES)(
      "flags secret-like variable using default prefix %s as HIGH severity",
      (prefix) => {
        const varName = `${prefix}INTERNAL_SIGNING_SECRET`;
        const rawSecret = "super_secret_signing_value_987654";
        const findings = runClientEnvSecurityRules([
          makePatch(".env.local", [`${varName}="${rawSecret}"`]),
        ]);

        expect(findings).toHaveLength(1);
        const finding = findings[0]!;
        expect(finding.severity).toBe("HIGH");
        expect(finding.matchedSignatures).toContain(CLIENT_ENV_RULE_IDS.CLIENT_EXPOSED_SECRET_ENV);
        expect(finding.type).toContain(varName);
        expect(finding.codeSnippet).not.toContain(rawSecret);
        expect(finding.description).not.toContain(rawSecret);
        expect(finding.description.toLowerCase()).toContain("browser");
        expect(finding.remediation?.toLowerCase()).toContain("server-side");
        expect(finding.description).toContain(prefix);
      },
    );
  });

  describe("Detection across .env, framework configs, and source code", () => {
    it("flags explicit secret patterns behind a neutral client-prefixed name in .env", () => {
      const stripeSecret = ["sk", "live", "51TestStripeSecretKeyValue123456"].join("_");
      const findings = runClientEnvSecurityRules([
        makePatch(".env.production", [`NEXT_PUBLIC_BILLING_CONFIG=${stripeSecret}`]),
      ]);

      expect(findings).toHaveLength(1);
      expect(findings[0]!.severity).toBe("HIGH");
      expect(findings[0]!.codeSnippet).not.toContain(stripeSecret);
      expect(findings[0]!.description).not.toContain(stripeSecret);
    });

    it("flags client-exposed secrets defined in next.config.ts, vite.config.ts, and nuxt.config.ts", () => {
      const nextJwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.sigValue123456789";
      const viteToken = ["ghp", "1234567890abcdef1234567890abcdef1234"].join("_");
      const nuxtSecret = "nuxt_private_api_secret_998877";

      const findings = runClientEnvSecurityRules([
        makePatch("next.config.ts", [`env: { NEXT_PUBLIC_SESSION_TOKEN: "${nextJwt}" },`]),
        makePatch("vite.config.ts", [
          `define: { "import.meta.env.VITE_GITHUB_TOKEN": JSON.stringify("${viteToken}") },`,
        ]),
        makePatch("nuxt.config.ts", [
          `runtimeConfig: { public: { NUXT_PUBLIC_ADMIN_SECRET: "${nuxtSecret}" } }`,
        ]),
      ]);

      expect(findings).toHaveLength(3);
      for (const finding of findings) {
        expect(finding.severity).toBe("HIGH");
      }
      expect(findings[0]!.codeSnippet).not.toContain(nextJwt);
      expect(findings[1]!.codeSnippet).not.toContain(viteToken);
      expect(findings[2]!.codeSnippet).not.toContain(nuxtSecret);
    });

    it("flags direct process.env and import.meta.env reads of SECRET/PRIVATE/TOKEN client vars in code", () => {
      const findings = runClientEnvSecurityRules([
        makePatch("src/client/auth.tsx", [
          `const secret = process.env.NEXT_PUBLIC_JWT_SECRET;`,
          `const priv = import.meta.env.VITE_PRIVATE_KEY;`,
          `const tok = process.env.REACT_APP_ADMIN_TOKEN;`,
        ]),
      ]);

      expect(findings).toHaveLength(3);
      expect(findings.map((f) => f.lineStart)).toEqual([1, 2, 3]);
      for (const finding of findings) {
        expect(finding.severity).toBe("HIGH");
        expect(finding.description.toLowerCase()).toContain("browser");
      }
    });

    it("flags client-exposed secrets in Dockerfile and Containerfile ENV, ARG, and RUN assignments", () => {
      const dockerSecret = "docker_next_public_secret_887766";
      const viteSecret = "vite_build_arg_token_554433";
      const legacyToken = "legacy_env_auth_token_991122";
      const ciSecret = ["ghp", "DockerRunToken1234567890abcdef123456"].join("_");

      const findings = runClientEnvSecurityRules([
        makePatch("Dockerfile", [
          `ENV NEXT_PUBLIC_APP_URL=https://app.example.com NEXT_PUBLIC_SECRET_KEY=${dockerSecret}`,
          `ARG VITE_PRIVATE_API_KEY="${viteSecret}"`,
          `ENV REACT_APP_AUTH_TOKEN ${legacyToken}`,
        ]),
        makePatch("apps/web/Dockerfile.prod", [
          `RUN NEXT_PUBLIC_GITHUB_TOKEN=${ciSecret} npm run build`,
          `ENV NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_live_51PublicStripeKey1234567890`,
          `ENV NEXT_PUBLIC_RUNTIME_SECRET=\${SERVER_BUILD_SECRET}`,
          `# ENV NEXT_PUBLIC_COMMENTED_SECRET=ignored_comment`,
        ]),
        makePatch("Containerfile", [`ARG PUBLIC_SIGNING_SECRET="containerfile_secret_value"`]),
      ]);

      expect(findings).toHaveLength(5);
      expect(findings.map((f) => f.type)).toEqual([
        "Client-Exposed Secret Variable (NEXT_PUBLIC_SECRET_KEY)",
        "Client-Exposed Secret Variable (VITE_PRIVATE_API_KEY)",
        "Client-Exposed Secret Variable (REACT_APP_AUTH_TOKEN)",
        "Client-Exposed Secret Variable (NEXT_PUBLIC_GITHUB_TOKEN)",
        "Client-Exposed Secret Variable (PUBLIC_SIGNING_SECRET)",
      ]);

      const serialized = JSON.stringify(findings);
      expect(serialized).not.toContain(dockerSecret);
      expect(serialized).not.toContain(viteSecret);
      expect(serialized).not.toContain(legacyToken);
      expect(serialized).not.toContain(ciSecret);
      expect(serialized).not.toContain("containerfile_secret_value");
    });
  });

  describe("Negative cases and public value allowlist", () => {
    it("does NOT flag known public keys, analytics IDs, public URLs, or placeholders", () => {
      const findings = runClientEnvSecurityRules([
        makePatch(".env", [
          "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_live_51PublicStripeKey1234567890",
          "VITE_CLERK_PUBLISHABLE_KEY=pk_test_Y2xlcmsuZGV2LmFjY291bnQ=",
          "NEXT_PUBLIC_GA_ID=G-ABC123DEF4",
          "REACT_APP_GTM_ID=GTM-XYZ1234",
          "NEXT_PUBLIC_POSTHOG_KEY=phc_1234567890abcdef1234567890",
          "VITE_MAPBOX_ACCESS_TOKEN=pk.eyJ1IjoiZGVtbyIsImEiOiJjbDF2MyJ9.publictoken",
          "NEXT_PUBLIC_API_URL=https://api.example.com/v1",
          "PUBLIC_FEATURE_FLAG=true",
          "EXPO_PUBLIC_API_SECRET=<YOUR_API_SECRET>",
          "GATSBY_WEBHOOK_SECRET=${WEBHOOK_SECRET}",
        ]),
      ]);

      expect(findings).toHaveLength(0);
    });

    it("ignores deleted lines and comment lines", () => {
      const findings = runClientEnvSecurityRules([
        {
          filename: ".env",
          patch: [
            "@@ -1,2 +1,2 @@",
            "-NEXT_PUBLIC_OLD_SECRET=secret_value_should_be_ignored",
            "+# NEXT_PUBLIC_COMMENTED_SECRET=also_ignored",
          ].join("\n"),
        },
        makePatch("src/app.ts", ["// process.env.NEXT_PUBLIC_COMMENT_TOKEN"]),
      ]);

      expect(findings).toHaveLength(0);
    });
  });

  describe("Configuration & rule disabling", () => {
    it("supports custom client prefixes configured via options", () => {
      const customSecret = "custom_exposed_secret_value_123";
      const findings = runClientEnvSecurityRules(
        [
          makePatch(".env", [
            `CLIENT_SIDE_API_SECRET="${customSecret}"`,
            `NEXT_PUBLIC_API_SECRET="ignored_when_overridden"`,
          ]),
        ],
        { prefixes: ["CLIENT_SIDE_"] },
      );

      expect(findings).toHaveLength(1);
      expect(findings[0]!.type).toContain("CLIENT_SIDE_API_SECRET");
      expect(findings[0]!.codeSnippet).not.toContain(customSecret);
    });

    it("returns empty when disabled via enabled: false or disabledRules", () => {
      const patch = [makePatch(".env", [`NEXT_PUBLIC_JWT_SECRET="very_secret_12345"`])];

      expect(runClientEnvSecurityRules(patch, { enabled: false })).toEqual([]);
      expect(
        runClientEnvSecurityRules(patch, {
          disabledRules: [CLIENT_ENV_RULE_IDS.CLIENT_EXPOSED_SECRET_ENV],
        }),
      ).toEqual([]);

      expect(runClientEnvSecurityRules(buildSafeCorpusFileChanges())).toEqual([]);
    });
  });
});
