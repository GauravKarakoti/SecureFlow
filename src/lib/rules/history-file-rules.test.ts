import { describe, expect, it } from "vitest";
import {
  HISTORY_FILE_RULE_IDS,
  inspectHistoryFiles,
  isShellHistoryFile,
  runHistoryFileSecurityRules,
} from "./history-file-rules";

describe("Committed shell & editor history file rules (#3076)", () => {
  it("recognizes .bash_history, .zsh_history, .python_history, and .viminfo files", () => {
    expect(isShellHistoryFile(".bash_history")).toBe(true);
    expect(isShellHistoryFile("home/dev/.zsh_history")).toBe(true);
    expect(isShellHistoryFile(".python_history")).toBe(true);
    expect(isShellHistoryFile("dotfiles/.viminfo")).toBe(true);

    expect(isShellHistoryFile(".bashrc")).toBe(false);
    expect(isShellHistoryFile("src/history.ts")).toBe(false);
    expect(isShellHistoryFile("docs/bash_history.md")).toBe(false);
  });

  it("flags clean history files with HIGH severity and recommends .gitignore for every supported file type", () => {
    const historyFiles = [
      {
        filename: ".bash_history",
        patch: "",
        content: "ls -la\ngit status\ncargo test\n",
        status: "added" as const,
      },
      {
        filename: ".zsh_history",
        patch: "",
        content: ": 1700000100:0;npm test\n: 1700000105:0;git diff\n",
        status: "added" as const,
      },
      {
        filename: ".python_history",
        patch: "",
        content: "import sys\nprint(sys.version)\n",
        status: "added" as const,
      },
      {
        filename: ".viminfo",
        patch: "",
        content: "# viminfo file\n:q!\n",
        status: "added" as const,
      },
    ];

    for (const file of historyFiles) {
      const findings = inspectHistoryFiles([file]);
      expect(findings).toHaveLength(1);
      expect(findings[0]?.severity).toBe("HIGH");
      expect(findings[0]?.matchedSignatures).toContain(
        HISTORY_FILE_RULE_IDS.HISTORY_FILE_COMMITTED,
      );
      expect(findings[0]?.remediation).toContain(".gitignore");
      expect(findings[0]?.remediation).toContain(file.filename);
    }
  });

  it("reports secrets in .bash_history with exact line numbers and masks credential values", () => {
    const rawGhToken = "ghp_BashHistoryLeakToken1234567890abcd";
    const dbPass = "SuperSecretPostgresPass99!";
    const findings = inspectHistoryFiles([
      {
        filename: ".bash_history",
        patch: "",
        status: "added",
        content: [
          "cd /srv/app",
          `export GITHUB_TOKEN=${rawGhToken}`,
          "ls -la",
          `psql postgres://admin:${dbPass}@db.internal.corp:5432/prod`,
        ].join("\n"),
      },
    ]);

    const secretFindings = findings.filter((f) =>
      f.matchedSignatures?.includes(HISTORY_FILE_RULE_IDS.HISTORY_FILE_SECRET),
    );
    expect(secretFindings.length).toBe(2);
    expect(secretFindings.map((f) => f.lineStart)).toEqual([2, 4]);
    for (const sf of secretFindings) {
      expect(sf.codeSnippet).not.toContain(rawGhToken);
      expect(sf.codeSnippet).not.toContain(dbPass);
      expect(sf.remediation).toContain(".gitignore");
    }
  });

  it("parses .zsh_history extended timestamps and reports secrets on exact patch line numbers", () => {
    const rawBearer = "tok_ZshExtendedHistorySecretBearerToken99";
    const findings = inspectHistoryFiles([
      {
        filename: "user/.zsh_history",
        status: "added",
        patch: [
          "@@ -0,0 +1,3 @@",
          "+: 1700000001:0;git status",
          `+: 1700000002:0;curl -H "Authorization: Bearer ${rawBearer}" https://api.internal/v1`,
          "+: 1700000003:0;exit",
        ].join("\n"),
      },
    ]);

    const secretFinding = findings.find((f) =>
      f.matchedSignatures?.includes(HISTORY_FILE_RULE_IDS.HISTORY_FILE_SECRET),
    );
    expect(secretFinding).toBeDefined();
    expect(secretFinding?.lineStart).toBe(2);
    expect(secretFinding?.codeSnippet).not.toContain(rawBearer);
    expect(secretFinding?.remediation).toContain(".zsh_history");
    expect(secretFinding?.remediation).toContain(".gitignore");
  });

  it("detects secrets in .python_history and .viminfo with line numbers", () => {
    const pyKey = "sk-proj-PythonHistoryOpenAiKey1234567890abcd";
    const vimPass = "VimCommandSecretPass2026!";

    const pyFindings = inspectHistoryFiles([
      {
        filename: ".python_history",
        patch: "",
        status: "added",
        content: `import os\napi_key = "${pyKey}"\n`,
      },
    ]);
    const pySecret = pyFindings.find((f) =>
      f.matchedSignatures?.includes(HISTORY_FILE_RULE_IDS.HISTORY_FILE_SECRET),
    );
    expect(pySecret).toBeDefined();
    expect(pySecret?.lineStart).toBe(2);
    expect(pySecret?.codeSnippet).not.toContain(pyKey);

    const vimFindings = inspectHistoryFiles([
      {
        filename: ".viminfo",
        patch: "",
        status: "added",
        content: `# History of ':' commands\n: !mysql -u root --password=${vimPass}\n`,
      },
    ]);
    const vimSecret = vimFindings.find((f) =>
      f.matchedSignatures?.includes(HISTORY_FILE_RULE_IDS.HISTORY_FILE_SECRET),
    );
    expect(vimSecret).toBeDefined();
    expect(vimSecret?.lineStart).toBe(2);
    expect(vimSecret?.codeSnippet).not.toContain(vimPass);
  });

  it("skips removed files and respects disable controls", () => {
    expect(
      runHistoryFileSecurityRules([
        {
          filename: ".bash_history",
          patch: "",
          status: "removed",
          content: "ghp_ShouldNotFlagRemovedFile1234567890ab",
        },
      ]),
    ).toEqual([]);

    expect(
      runHistoryFileSecurityRules([{ filename: ".bash_history", patch: "", content: "ls\n" }], {
        enabled: false,
      }),
    ).toEqual([]);

    expect(
      runHistoryFileSecurityRules([{ filename: ".bash_history", patch: "", content: "ls\n" }], {
        disabledRules: [HISTORY_FILE_RULE_IDS.HISTORY_FILE_COMMITTED],
      }),
    ).toEqual([]);
  });
});
