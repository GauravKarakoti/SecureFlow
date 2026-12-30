import { describe, expect, it } from "vitest";
import {
  compareEcosystemVersions,
  isVersionInOsvRanges,
  normalizeEcosystemPackageName,
} from "./ecosystem-version";

describe("Ecosystem-specific version & OSV range comparison (#3266)", () => {
  it("enforces SemVer 2.0.0 rules for npm and cargo including prerelease numeric vs lexical precedence", () => {
    expect(compareEcosystemVersions("npm", "1.0.0-1", "1.0.0-alpha")).toBeLessThan(0);
    expect(compareEcosystemVersions("npm", "1.0.0-alpha", "1.0.0-alpha.1")).toBeLessThan(0);
    expect(compareEcosystemVersions("npm", "1.0.0-alpha.1", "1.0.0-beta")).toBeLessThan(0);
    expect(compareEcosystemVersions("npm", "1.0.0-beta", "1.0.0-rc.1")).toBeLessThan(0);
    expect(compareEcosystemVersions("npm", "1.0.0-rc.1", "1.0.0")).toBeLessThan(0);
    expect(compareEcosystemVersions("npm", "1.2.3+build.1", "1.2.3+build.99")).toBe(0);
    expect(compareEcosystemVersions("cargo", "0.10.63", "0.10.64")).toBeLessThan(0);
    expect(normalizeEcosystemPackageName("cargo", "serde_yaml")).toBe("serde-yaml");
  });

  it("enforces PyPI PEP 440 ordering (epochs, .dev, a/b/rc, .post) and PEP 503 name normalization", () => {
    expect(compareEcosystemVersions("pypi", "1.0.dev1", "1.0a1")).toBeLessThan(0);
    expect(compareEcosystemVersions("pypi", "1.0a1", "1.0b1")).toBeLessThan(0);
    expect(compareEcosystemVersions("pypi", "1.0b1", "1.0rc1")).toBeLessThan(0);
    expect(compareEcosystemVersions("pypi", "1.0rc1", "1.0")).toBeLessThan(0);
    expect(compareEcosystemVersions("pypi", "1.0", "1.0.post1")).toBeLessThan(0);
    expect(compareEcosystemVersions("pypi", "1.0.post1.dev1", "1.0.post1")).toBeLessThan(0);
    expect(compareEcosystemVersions("pypi", "1!0.1.0", "99.0.0")).toBeGreaterThan(0);
    expect(normalizeEcosystemPackageName("pypi", "Py_YAML.Beta")).toBe("py-yaml-beta");
  });

  it("enforces Maven qualifiers, RubyGems trailing zeros, and Go pseudo-versions", () => {
    // Maven
    expect(compareEcosystemVersions("maven", "2.0-alpha-1", "2.0-beta9")).toBeLessThan(0);
    expect(compareEcosystemVersions("maven", "2.0-beta9", "2.0-rc1")).toBeLessThan(0);
    expect(compareEcosystemVersions("maven", "2.0-rc1", "2.0-SNAPSHOT")).toBeLessThan(0);
    expect(compareEcosystemVersions("maven", "2.0-SNAPSHOT", "2.0")).toBeLessThan(0);
    expect(compareEcosystemVersions("maven", "2.0.0-FINAL", "2.0")).toBe(0);
    expect(compareEcosystemVersions("maven", "2.0", "2.0-sp1")).toBeLessThan(0);

    // RubyGems
    expect(compareEcosystemVersions("gem", "2.2.8.pre", "2.2.8")).toBeLessThan(0);
    expect(compareEcosystemVersions("gem", "2.2.8.0", "2.2.8")).toBe(0);
    expect(compareEcosystemVersions("gem", "2.2.8", "2.2.8.1")).toBeLessThan(0);

    // Go pseudo-versions & v-prefix
    expect(
      compareEcosystemVersions(
        "go",
        "v0.0.0-20230101000000-abcdef123456",
        "v0.0.0-20240101000000-fedcba654321",
      ),
    ).toBeLessThan(0);
    expect(
      compareEcosystemVersions("go", "v0.0.0-20240101000000-fedcba654321", "v0.0.1"),
    ).toBeLessThan(0);
  });

  it("evaluates multi-branch OSV introduced/fixed and last_affected ranges accurately", () => {
    const semverRanges = [
      { type: "SEMVER", events: [{ introduced: "0" }, { fixed: "5.7.2" }] },
      { type: "SEMVER", events: [{ introduced: "6.0.0" }, { fixed: "6.3.1" }] },
      { type: "SEMVER", events: [{ introduced: "7.0.0" }, { fixed: "7.5.2" }] },
    ];

    const branch6 = isVersionInOsvRanges("npm", "6.2.0", semverRanges);
    expect(branch6).toEqual({
      affected: true,
      affectedRange: ">=6.0.0 <6.3.1",
      fixedVersion: "6.3.1",
    });

    expect(isVersionInOsvRanges("npm", "6.3.1", semverRanges).affected).toBe(false);
    expect(isVersionInOsvRanges("npm", "7.5.2", semverRanges).affected).toBe(false);

    const log4jRanges = [
      { type: "ECOSYSTEM", events: [{ introduced: "2.0-beta9" }, { last_affected: "2.14.1" }] },
    ];
    expect(isVersionInOsvRanges("maven", "2.14.1", log4jRanges)).toEqual({
      affected: true,
      affectedRange: ">=2.0-beta9 <=2.14.1",
      fixedVersion: null,
    });
    expect(isVersionInOsvRanges("maven", "2.15.0", log4jRanges).affected).toBe(false);
  });
});
