import { describe, expect, it } from "vitest";
import { detectDependencyCycles, verifyPackageLockIntegrity } from "./lockfile-integrity";

describe("lockfile-integrity (#2628)", () => {
  it("detects cyclic dependency edges deterministically", () => {
    const cycles = detectDependencyCycles({
      a: ["b"],
      b: ["c"],
      c: ["a"],
    });
    expect(cycles).toEqual([["a", "b", "c", "a"]]);
  });

  it("flags missing/weak integrity hashes, non-HTTPS resolved URLs, and cycles in package-lock.json", () => {
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": { name: "app", version: "1.0.0" },
        "node_modules/pkg-a": {
          version: "1.0.0",
          resolved: "http://evil.registry.local/pkg-a.tgz",
          dependencies: { "pkg-b": "^1.0.0" },
        },
        "node_modules/pkg-b": {
          version: "1.0.0",
          resolved: "https://registry.npmjs.org/pkg-b/-/pkg-b-1.0.0.tgz",
          integrity: "sha1-deadbeef",
          dependencies: { "pkg-a": "^1.0.0" },
        },
      },
    });

    const report = verifyPackageLockIntegrity(lock);
    expect(report.valid).toBe(false);
    expect(report.checkedPackages).toBe(2);
    expect(report.cycles).toEqual([["pkg-a", "pkg-b", "pkg-a"]]);
    expect(report.issues.map((i) => i.code)).toEqual(
      expect.arrayContaining([
        "INSECURE_TARBALL_URL",
        "MISSING_INTEGRITY",
        "WEAK_SHA1_INTEGRITY",
        "DEPENDENCY_CYCLE",
      ]),
    );
  });
});
