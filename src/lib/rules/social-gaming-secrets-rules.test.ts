import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { REDACTION_PLACEHOLDER, maskFindingText } from "@/lib/armor/secret-masking";
import { scrubCredentials } from "@/lib/redaction";
import { parseSecureFlowConfig, resolveSocialGamingRuleOptions } from "@/lib/scanner/gate-config";
import {
  SOCIAL_GAMING_REVOCATION_URLS,
  SOCIAL_GAMING_RULE_IDS,
  runSocialGamingSecretRules,
} from "./social-gaming-secrets-rules";
import { buildSafeCorpusFileChanges } from "./safe-corpus";

function readFixture(name: string): string {
  return fs.readFileSync(path.resolve(process.cwd(), "src/lib/rules/fixtures", name), "utf8");
}

function toAddedPatch(content: string): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  return [`@@ -0,0 +1,${lines.length} @@`, ...lines.map((line) => `+${line}`)].join("\n");
}

describe("Social & Gaming Platform App Secret Rules (#3067)", () => {
  it("detects leaked secrets for Facebook, X, LinkedIn, Twitch, Steam, and Discord with platform names, revocation links, and masking", () => {
    const fbSecret = "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d";
    const xConsumerSecret = "9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3q";
    const xBearer =
      "AAAAAAAAAAAAAAAAAAAAANRILgAAAAAAnNwIzUejRCOuH5E6I8xnZz4puTs%3D9Q7wR5tY3uI1oP8aS6dF";
    const linkedInSecret = "lnSec9Q7wR5tY3uI1oP8a";
    const twitchSecret = "tw7q9wR5tY3uI1oP8aS6dF4gH2jK0l";
    const steamKey = "9A8B7C6D5E4F3A2B1C0D9E8F7A6B5C4D";
    const discordSecret = "dcSec9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ";

    const fixtures = [
      {
        platform: "Facebook",
        ruleId: SOCIAL_GAMING_RULE_IDS.FACEBOOK_APP_SECRET,
        filename: "social-facebook.vulnerable.env",
        expectedCount: 1,
        secrets: [fbSecret],
      },
      {
        platform: "X (Twitter)",
        ruleId: SOCIAL_GAMING_RULE_IDS.X_API_CREDENTIALS,
        filename: "social-x.vulnerable.env",
        expectedCount: 2,
        secrets: [xConsumerSecret, xBearer],
      },
      {
        platform: "LinkedIn",
        ruleId: SOCIAL_GAMING_RULE_IDS.LINKEDIN_CLIENT_SECRET,
        filename: "social-linkedin.vulnerable.env",
        expectedCount: 1,
        secrets: [linkedInSecret],
      },
      {
        platform: "Twitch",
        ruleId: SOCIAL_GAMING_RULE_IDS.TWITCH_CLIENT_SECRET,
        filename: "gaming-twitch.vulnerable.env",
        expectedCount: 1,
        secrets: [twitchSecret],
      },
      {
        platform: "Steam",
        ruleId: SOCIAL_GAMING_RULE_IDS.STEAM_API_KEY,
        filename: "gaming-steam.vulnerable.env",
        expectedCount: 1,
        secrets: [steamKey],
      },
      {
        platform: "Discord",
        ruleId: SOCIAL_GAMING_RULE_IDS.DISCORD_CLIENT_SECRET,
        filename: "social-discord.vulnerable.env",
        expectedCount: 1,
        secrets: [discordSecret],
      },
    ];

    for (const fx of fixtures) {
      const content = readFixture(fx.filename);
      const findings = runSocialGamingSecretRules([
        { filename: fx.filename, patch: toAddedPatch(content) },
      ]);
      expect(findings).toHaveLength(fx.expectedCount);
      for (const f of findings) {
        expect(f.matchedSignatures).toContain(fx.ruleId);
        expect(f.description).toContain(fx.platform);
        expect(f.description).toContain(SOCIAL_GAMING_REVOCATION_URLS[fx.ruleId]);
        expect(f.remediation).toContain(SOCIAL_GAMING_REVOCATION_URLS[fx.ruleId]);
        for (const secret of fx.secrets) {
          expect(f.codeSnippet).not.toContain(secret);
          expect(f.description).not.toContain(secret);
        }
      }
    }
  });

  it("ignores public client IDs, safe negative fixtures, and unrelated hex digests", () => {
    const safeFixtures = [
      "social-facebook.safe.env",
      "social-x.safe.env",
      "social-linkedin.safe.env",
      "gaming-twitch.safe.env",
      "gaming-steam.safe.env",
      "social-discord.safe.env",
    ];
    expect(
      runSocialGamingSecretRules(
        safeFixtures.map((filename) => ({
          filename,
          patch: toAddedPatch(readFixture(filename)),
        })),
      ),
    ).toEqual([]);

    expect(
      runSocialGamingSecretRules([
        {
          filename: "src/config/oauth.ts",
          patch: toAddedPatch(
            [
              'export const hash = "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d";',
              'export const STEAM_APP_ID = "730";',
              'export const DISCORD_APPLICATION_ID = "112233445566778899";',
            ].join("\n"),
          ),
        },
      ]),
    ).toEqual([]);
  });

  it("uses URL and key-name context proximity for Steam URLs and SDK configs", () => {
    const steamUrl =
      'fetch("https://api.steampowered.com/ISteamUser/GetPlayerSummaries/v0002/?key=9A8B7C6D5E4F3A2B1C0D9E8F7A6B5C4D&steamids=76561198012345678");';
    const findings = runSocialGamingSecretRules([
      { filename: "src/services/steam.ts", patch: toAddedPatch(steamUrl) },
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.matchedSignatures).toContain(SOCIAL_GAMING_RULE_IDS.STEAM_API_KEY);
    expect(findings[0]!.codeSnippet).not.toContain("9A8B7C6D5E4F3A2B1C0D9E8F7A6B5C4D");
  });

  it("masks all social & gaming token formats in maskFindingText & scrubCredentials and supports disable controls", () => {
    const samples = [
      "FACEBOOK_APP_SECRET=9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
      "TWITTER_BEARER_TOKEN=AAAAAAAAAAAAAAAAAAAAANRILgAAAAAAnNwIzUejRCOuH5E6I8xnZz4puTs%3D9Q7wR5tY3uI1oP8aS6dF",
      "LINKEDIN_CLIENT_SECRET=lnSec9Q7wR5tY3uI1oP8a",
      "TWITCH_CLIENT_SECRET=tw7q9wR5tY3uI1oP8aS6dF4gH2jK0l",
      "STEAM_API_KEY=9A8B7C6D5E4F3A2B1C0D9E8F7A6B5C4D",
      "DISCORD_CLIENT_SECRET=dcSec9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ",
    ];

    for (const line of samples) {
      const secretVal = line.split("=")[1]!;
      const masked = maskFindingText(line);
      expect(masked).toContain(REDACTION_PLACEHOLDER);
      expect(masked).not.toContain(secretVal);

      const scrubbed = scrubCredentials(line);
      expect(scrubbed).not.toContain(secretVal);
    }

    const fbFile = {
      filename: ".env",
      patch: toAddedPatch("FACEBOOK_APP_SECRET=9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d"),
    };
    expect(runSocialGamingSecretRules([fbFile], { enabled: false })).toEqual([]);
    expect(
      runSocialGamingSecretRules([fbFile], {
        disabledRules: [SOCIAL_GAMING_RULE_IDS.FACEBOOK_APP_SECRET],
      }),
    ).toEqual([]);

    expect(
      resolveSocialGamingRuleOptions(
        parseSecureFlowConfig(JSON.stringify({ socialGamingRulesEnabled: false })),
      ).enabled,
    ).toBe(false);
    expect(
      resolveSocialGamingRuleOptions(
        parseSecureFlowConfig(JSON.stringify({ rules: { socialGaming: false } })),
      ).enabled,
    ).toBe(false);
    expect(
      resolveSocialGamingRuleOptions(
        parseSecureFlowConfig(
          JSON.stringify({ rules: { disabledRules: [SOCIAL_GAMING_RULE_IDS.STEAM_API_KEY] } }),
        ),
      ).disabledRules,
    ).toContain(SOCIAL_GAMING_RULE_IDS.STEAM_API_KEY);

    expect(runSocialGamingSecretRules(buildSafeCorpusFileChanges())).toEqual([]);
  });
});
