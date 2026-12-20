import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { execFileSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { scanGitHistory, scanAddedLineForSecrets, formatHistoryReport } from "./history.js";
import { parseHistoryArg, parseMaxCommitsArg, CliUsageError } from "./lib/output-args.js";
import { GitError } from "./git.js";
import { REDACTION_PLACEHOLDER } from "./secret-masker.js";

function gitIn(cwd: string, args: string[]): string {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf-8",
    stdio: ["pipe", "pipe", "pipe"],
  });
}

function initTempGitRepo(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "secureflow-history-test-"));
  gitIn(dir, ["init"]);
  gitIn(dir, ["config", "user.email", "test@example.com"]);
  gitIn(dir, ["config", "user.name", "Test User"]);
  return dir;
}

describe("history CLI argument parsers", () => {
  it("parses --history flag correctly", () => {
    expect(parseHistoryArg(["node", "secureflow"])).toBe(false);
    expect(parseHistoryArg(["node", "secureflow", "--history"])).toBe(true);
    expect(parseHistoryArg(["node", "secureflow", "--history=true"])).toBe(true);
    expect(parseHistoryArg(["node", "secureflow", "--history=false"])).toBe(false);
    expect(() => parseHistoryArg(["node", "secureflow", "--history=maybe"])).toThrow(CliUsageError);
  });

  it("parses --max-commits flag and validates positive integers", () => {
    expect(parseMaxCommitsArg(["node", "secureflow"])).toBeUndefined();
    expect(parseMaxCommitsArg(["node", "secureflow", "--max-commits", "25"])).toBe(25);
    expect(parseMaxCommitsArg(["node", "secureflow", "--max-commits=100"])).toBe(100);
    expect(() => parseMaxCommitsArg(["node", "secureflow", "--max-commits"])).toThrow(
      CliUsageError,
    );
    expect(() => parseMaxCommitsArg(["node", "secureflow", "--max-commits=0"])).toThrow(
      CliUsageError,
    );
    expect(() => parseMaxCommitsArg(["node", "secureflow", "--max-commits", "-5"])).toThrow(
      CliUsageError,
    );
    expect(() => parseMaxCommitsArg(["node", "secureflow", "--max-commits", "abc"])).toThrow(
      CliUsageError,
    );
    expect(() => parseMaxCommitsArg(["node", "secureflow", "--max-commits", "2.5"])).toThrow(
      CliUsageError,
    );
  });
});

describe("scanAddedLineForSecrets", () => {
  const commit = {
    hash: "1234567890abcdef1234567890abcdef12345678",
    date: "2026-11-30T12:00:00+00:00",
  };

  it("detects known secrets, masks them completely, and recommends rotation", () => {
    const awsKey = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
    const line = `const awsAccessKey = "${awsKey}";`;
    const findings = scanAddedLineForSecrets("src/aws.ts", line, 12, commit);

    expect(findings.length).toBeGreaterThanOrEqual(1);
    const finding = findings.find((f) => f.ruleId === "aws-access-key-id");
    expect(finding).toBeDefined();
    expect(finding!.commit).toBe(commit.hash);
    expect(finding!.shortCommit).toBe("1234567");
    expect(finding!.date).toBe(commit.date);
    expect(finding!.file).toBe("src/aws.ts");
    expect(finding!.line).toBe(12);
    expect(finding!.severity).toBe("CRITICAL");
    expect(finding!.maskedLine).toContain(REDACTION_PLACEHOLDER);
    expect(finding!.maskedLine).not.toContain(awsKey);
    expect(finding!.recommendation.toLowerCase()).toContain("rotate");
    expect(JSON.stringify(findings)).not.toContain(awsKey);
  });

  it("detects single-line private key headers and masks them", () => {
    const header = ["-----BEGIN ", "RSA PRIVATE KEY-----"].join("");
    const findings = scanAddedLineForSecrets("keys/id_rsa", header, 1, commit);

    expect(findings.some((f) => f.ruleId === "private-key-header")).toBe(true);
    expect(JSON.stringify(findings)).not.toContain(header);
  });

  it("ignores benign placeholders and env references", () => {
    expect(
      scanAddedLineForSecrets("src/env.ts", 'const apiKey = "your_api_key_here";', 1, commit),
    ).toEqual([]);
    expect(
      scanAddedLineForSecrets("src/env.ts", "const apiKey = process.env.API_KEY;", 2, commit),
    ).toEqual([]);
  });
});

describe("scanGitHistory with real git repository", () => {
  const tempDirs: string[] = [];

  const createRepo = () => {
    const dir = initTempGitRepo();
    tempDirs.push(dir);
    return dir;
  };

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("detects a secret that was committed and later removed, and never prints the full secret", () => {
    const repoDir = createRepo();
    const fakeAwsKey = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
    const fakeGhToken = ["ghp_", "abcdefghijklmnopqrstuvwxyz1234567890"].join("");

    // Commit 1: clean initial commit
    fs.writeFileSync(path.join(repoDir, "README.md"), "# Test Repo\n", "utf-8");
    gitIn(repoDir, ["add", "README.md"]);
    gitIn(repoDir, ["commit", "-m", "chore: initial commit"]);

    // Commit 2: accidentally commit secrets
    fs.mkdirSync(path.join(repoDir, "src"), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, "src", "secrets.ts"),
      `export const AWS_KEY = "${fakeAwsKey}";\nexport const GH_TOKEN = "${fakeGhToken}";\n`,
      "utf-8",
    );
    gitIn(repoDir, ["add", "src/secrets.ts"]);
    gitIn(repoDir, ["commit", "-m", "feat: add config"]);
    const secretCommitHash = gitIn(repoDir, ["rev-parse", "HEAD"]).trim();

    // Commit 3: remove the secrets in a later commit (HEAD is now clean)
    fs.writeFileSync(
      path.join(repoDir, "src", "secrets.ts"),
      `export const AWS_KEY = process.env.AWS_KEY;\nexport const GH_TOKEN = process.env.GH_TOKEN;\n`,
      "utf-8",
    );
    gitIn(repoDir, ["add", "src/secrets.ts"]);
    gitIn(repoDir, ["commit", "-m", "fix: remove hardcoded secrets"]);

    const result = scanGitHistory({ cwd: repoDir });
    expect(result.commitsScanned).toBe(3);
    expect(result.truncated).toBe(false);
    expect(result.findings.length).toBeGreaterThanOrEqual(2);

    const awsFinding = result.findings.find((f) => f.ruleId === "aws-access-key-id");
    const ghFinding = result.findings.find((f) => f.ruleId === "github-token");

    expect(awsFinding).toBeDefined();
    expect(awsFinding!.commit).toBe(secretCommitHash);
    expect(awsFinding!.file).toBe("src/secrets.ts");
    expect(awsFinding!.date).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    expect(awsFinding!.maskedLine).toContain(REDACTION_PLACEHOLDER);
    expect(awsFinding!.recommendation.toLowerCase()).toContain("rotate");

    expect(ghFinding).toBeDefined();
    expect(ghFinding!.commit).toBe(secretCommitHash);

    // Acceptance criteria: full secrets are NEVER printed or logged
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain(fakeAwsKey);
    expect(serialized).not.toContain(fakeGhToken);

    const report = formatHistoryReport(result);
    expect(report).toContain(secretCommitHash);
    expect(report).toContain("src/secrets.ts");
    expect(report).toContain("aws-access-key-id");
    expect(report).toContain("Rotate");
    expect(report).toContain("Rotate and revoke the exposed secret(s) FIRST");
    expect(report).toContain("git filter-repo --invert-paths --path 'src/secrets.ts' --force");
    expect(report).toContain("bfg --delete-files 'secrets.ts' repo.git");
    expect(report).toContain("does NOT undo exposure");
    expect(report).not.toContain(fakeAwsKey);
    expect(report).not.toContain(fakeGhToken);
  });

  it("respects --max-commits limit and stops gracefully with a clear notice", () => {
    const repoDir = createRepo();
    const fakeStripeKey = ["sk_live_", "51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz"].join("");

    // Commit 1 (oldest): contains secret
    fs.writeFileSync(path.join(repoDir, "billing.ts"), `const k = "${fakeStripeKey}";\n`, "utf-8");
    gitIn(repoDir, ["add", "billing.ts"]);
    gitIn(repoDir, ["commit", "-m", "commit 1: add stripe key"]);

    // Commits 2, 3, 4: clean commits
    for (let i = 2; i <= 4; i++) {
      fs.writeFileSync(path.join(repoDir, `file${i}.txt`), `clean ${i}\n`, "utf-8");
      gitIn(repoDir, ["add", `file${i}.txt`]);
      gitIn(repoDir, ["commit", "-m", `commit ${i}`]);
    }

    // Limit to 2 most recent commits -> should stop before reaching commit 1
    const limitedResult = scanGitHistory({ cwd: repoDir, maxCommits: 2 });
    expect(limitedResult.commitsScanned).toBe(2);
    expect(limitedResult.maxCommits).toBe(2);
    expect(limitedResult.truncated).toBe(true);
    expect(limitedResult.findings).toHaveLength(0);
    expect(limitedResult.notices.some((n) => n.includes("--max-commits=2"))).toBe(true);

    const limitedReport = formatHistoryReport(limitedResult);
    expect(limitedReport).toContain("--max-commits=2");

    // Limit to 4 commits -> reaches commit 1 and detects the secret
    const fullResult = scanGitHistory({ cwd: repoDir, maxCommits: 4 });
    expect(fullResult.commitsScanned).toBe(4);
    expect(fullResult.truncated).toBe(false);
    expect(fullResult.findings.some((f) => f.ruleId === "stripe")).toBe(true);
    expect(JSON.stringify(fullResult)).not.toContain(fakeStripeKey);
  });

  it("stops gracefully with a notice when diff volume exceeds threshold", () => {
    const repoDir = createRepo();
    for (let i = 1; i <= 30; i++) {
      fs.writeFileSync(path.join(repoDir, `data${i}.txt`), "x".repeat(500), "utf-8");
      gitIn(repoDir, ["add", `data${i}.txt`]);
      gitIn(repoDir, ["commit", "-m", `commit ${i}`]);
    }

    const result = scanGitHistory({ cwd: repoDir, maxTotalDiffBytes: 200 });
    expect(result.truncated).toBe(true);
    expect(result.commitsScanned).toBeLessThan(30);
    expect(result.notices.some((n) => n.includes("Stopped gracefully"))).toBe(true);
  });

  it("handles an empty git repository with no commits gracefully", () => {
    const repoDir = createRepo();
    const result = scanGitHistory({ cwd: repoDir });
    expect(result.commitsScanned).toBe(0);
    expect(result.findings).toEqual([]);
    expect(result.truncated).toBe(false);
    expect(result.notices.length).toBeGreaterThan(0);
  });

  it("throws GitError when run outside a git repository", () => {
    const nonGitDir = fs.mkdtempSync(path.join(os.tmpdir(), "secureflow-nongit-"));
    tempDirs.push(nonGitDir);
    expect(() => scanGitHistory({ cwd: nonGitDir })).toThrow(GitError);
  });
});
