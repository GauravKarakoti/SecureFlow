import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import {
  isPinnedActionReference,
  lintCiExamplesDirectory,
  lintWorkflowExampleContent,
} from "./lint-ci-examples.mjs";

describe("CI Workflow Examples Gallery & YAML Linter (#2723)", () => {
  const repoRoot = path.resolve(__dirname, "..");

  it("validates all examples in docs/ci-examples/ (>= 5) and gallery index coverage", () => {
    const result = lintCiExamplesDirectory(repoRoot);

    expect(result.errors).toEqual([]);
    expect(result.ok).toBe(true);
    expect(result.filesChecked.length).toBeGreaterThanOrEqual(5);
    expect(result.filesChecked).toEqual(
      expect.arrayContaining([
        "caching.yml",
        "fail-on-severity.yml",
        "fork-prs.yml",
        "matrix-builds.yml",
        "monorepo.yml",
      ]),
    );
  });

  it("links the CI examples gallery from README.md", () => {
    const readme = fs.readFileSync(path.join(repoRoot, "README.md"), "utf8");
    expect(readme).toContain("./docs/ci-examples/index.md");
  });

  it("recognizes pinned 40-char commit SHA action refs and rejects mutable tags", () => {
    expect(
      isPinnedActionReference("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"),
    ).toBe(true);
    expect(isPinnedActionReference("./")).toBe(true);
    expect(isPinnedActionReference("actions/checkout@v4")).toBe(false);
    expect(isPinnedActionReference("GauravKarakoti/SecureFlow@main")).toBe(false);
  });

  it("rejects unpinned action tags, missing or broad permissions, invalid YAML, and unsafe fork checkouts", () => {
    const unpinnedErrors = lintWorkflowExampleContent(
      "bad-tag.yml",
      `# Purpose: Bad example using tag
name: Bad Tag
on: [push]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
`,
    );
    expect(unpinnedErrors.some((e) => e.includes("40-char commit SHA"))).toBe(true);

    const broadPermErrors = lintWorkflowExampleContent(
      "broad-perms.yml",
      `# Purpose: Bad example with write-all
name: Broad Perms
on: [push]
permissions: write-all
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`,
    );
    expect(broadPermErrors.some((e) => e.includes("least privilege"))).toBe(true);

    const missingPermErrors = lintWorkflowExampleContent(
      "no-perms.yml",
      `# Purpose: Bad example missing permissions
name: Missing Perms
on: [push]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`,
    );
    expect(missingPermErrors.some((e) => e.includes("permissions"))).toBe(true);

    const unsafeForkErrors = lintWorkflowExampleContent(
      "unsafe-fork.yml",
      `# Purpose: Unsafe fork PR checkout
name: Unsafe Fork
on: [pull_request_target]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          ref: \${{ github.event.pull_request.head.sha }}
`,
    );
    expect(unsafeForkErrors.some((e) => e.includes("pull_request_target"))).toBe(true);

    const invalidYamlErrors = lintWorkflowExampleContent("broken.yml", "name: [unclosed\n");
    expect(invalidYamlErrors.some((e) => e.includes("YAML parse error"))).toBe(true);
  });
});
