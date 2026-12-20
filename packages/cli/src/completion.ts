export const SUPPORTED_SHELLS = ["bash", "zsh", "fish"] as const;

export type CompletionShell = (typeof SUPPORTED_SHELLS)[number];

export interface CliFlagSpec {
  long: string;
  short?: string;
  description: string;
  choices?: readonly string[];
}

export interface CliCommandSpec {
  name: string;
  description: string;
  subcommands?: readonly { name: string; description: string }[];
  flags?: readonly CliFlagSpec[];
}

export const CLI_GLOBAL_FLAGS: readonly CliFlagSpec[] = [
  { long: "--help", short: "-h", description: "Show help message" },
  { long: "--quiet", short: "-q", description: "Print only the summary and errors" },
  { long: "--verbose", description: "Enable verbose logging" },
  { long: "--dry-run", description: "Simulate execution without writing files" },
  { long: "--color", description: "Force colored terminal output" },
  { long: "--no-color", description: "Disable colored terminal output" },
  {
    long: "--format",
    description: "Output report format",
    choices: ["text", "json", "sarif", "csv", "html", "markdown", "junit"],
  },
  { long: "--output", short: "-o", description: "Write report to file path" },
  { long: "--config", short: "-c", description: "Path to .secureflow.json configuration file" },
  {
    long: "--fail-on",
    description: "Minimum severity threshold to fail scan",
    choices: ["critical", "high", "medium", "low", "none"],
  },
  {
    long: "--severity",
    description: "Minimum severity threshold or filter",
    choices: ["critical", "high", "medium", "low", "none"],
  },
];

export const CLI_COMMANDS: readonly CliCommandSpec[] = [
  {
    name: "scan",
    description: "Scan workspace or staged files for security violations",
    flags: [
      { long: "--staged", description: "Scan only staged git diff" },
      { long: "--ai", description: "Enable hosted AI API scan during staged checks" },
      { long: "--fail-closed", description: "Fail if hosted API is unreachable" },
      {
        long: "--fail-on",
        description: "Fail threshold level",
        choices: ["critical", "high", "medium", "low", "none"],
      },
      {
        long: "--format",
        description: "Output report format",
        choices: ["text", "json", "sarif", "csv", "html", "markdown", "junit"],
      },
      { long: "--output", short: "-o", description: "Write report to file path" },
      { long: "--ignore-file", description: "Path to .secureflowignore file" },
      { long: "--config", short: "-c", description: "Path to .secureflow.json file" },
      { long: "--since", description: "Scan files changed relative to git ref" },
      { long: "--history", description: "Scan git commit history for leaked secrets" },
      { long: "--max-commits", description: "Max commits to inspect with --history" },
      { long: "--dir", description: "Recursively scan workspace directory" },
      { long: "--no-cache", description: "Disable local scan cache" },
      { long: "--cache-dir", description: "Custom local cache directory" },
      { long: "--concurrency", description: "Number of concurrent file workers" },
      { long: "--baseline", description: "Path to baseline file" },
      { long: "--ignore-suppressions", description: "Report suppressed findings too" },
      { long: "--local", description: "Run scan locally without cloud uploads" },
      { long: "--local-model", description: "Local AI model tag" },
      { long: "--ollama", description: "Use local Ollama provider" },
      { long: "--vllm", description: "Use local vLLM provider" },
      { long: "--voice", short: "-v", description: "Play audio debrief on completion" },
      { long: "--severity", description: "Filter findings by severity" },
    ],
  },
  {
    name: "watch",
    description: "Watch workspace for file changes and rescan continuously",
    flags: [
      { long: "--concurrency", description: "Number of concurrent file workers" },
      { long: "--ignore-file", description: "Path to .secureflowignore file" },
      { long: "--config", short: "-c", description: "Path to .secureflow.json file" },
      {
        long: "--fail-on",
        description: "Fail threshold level",
        choices: ["critical", "high", "medium", "low", "none"],
      },
      { long: "--local", description: "Run scan locally without cloud uploads" },
      { long: "--local-model", description: "Local AI model tag" },
    ],
  },
  {
    name: "install-hook",
    description: "Install Git pre-commit hook to scan staged files",
    flags: [
      { long: "--severity", description: "Minimum blocking severity threshold" },
      { long: "--fail-on", description: "Minimum blocking severity threshold" },
      { long: "--force", short: "-f", description: "Overwrite existing hook block" },
      { long: "--husky", description: "Target .husky/pre-commit" },
      { long: "--git-hooks", description: "Target .git/hooks/pre-commit" },
      { long: "--no-husky", description: "Do not install into .husky" },
      { long: "--yes", short: "-y", description: "Accept defaults without prompts" },
    ],
  },
  {
    name: "uninstall-hook",
    description: "Uninstall Git pre-commit hook and restore backup",
    flags: [
      { long: "--husky", description: "Target .husky/pre-commit" },
      { long: "--git-hooks", description: "Target .git/hooks/pre-commit" },
      { long: "--no-husky", description: "Do not modify .husky" },
    ],
  },
  {
    name: "hook",
    description: "Manage Git pre-commit hooks (install/uninstall)",
    subcommands: [
      { name: "install", description: "Install Git pre-commit hook" },
      { name: "uninstall", description: "Uninstall Git pre-commit hook" },
    ],
    flags: [
      { long: "--severity", description: "Minimum blocking severity threshold" },
      { long: "--fail-on", description: "Minimum blocking severity threshold" },
      { long: "--force", short: "-f", description: "Overwrite existing hook block" },
      { long: "--husky", description: "Target .husky/pre-commit" },
      { long: "--git-hooks", description: "Target .git/hooks/pre-commit" },
      { long: "--no-husky", description: "Do not target .husky" },
      { long: "--yes", short: "-y", description: "Accept defaults without prompts" },
    ],
  },
  {
    name: "validate",
    description: "Validate .secureflow.json, .secureflow.yml, and .secureflowignore",
    flags: [
      { long: "--config", short: "-c", description: "Path to config file" },
      { long: "--ignore-file", description: "Path to ignore file" },
    ],
  },
  {
    name: "init",
    description: "Initialize SecureFlow configuration and git hooks",
    flags: [
      { long: "--force", short: "-f", description: "Overwrite existing configuration files" },
      { long: "--severity", description: "Minimum blocking severity threshold" },
      { long: "--ignore", description: "Comma-separated ignore globs" },
      { long: "--languages", description: "Comma-separated repository languages" },
      { long: "--husky", description: "Initialize using Husky hook" },
      { long: "--blank", description: "Initialize using package.json prepare script" },
    ],
  },
  {
    name: "doctor",
    description: "Diagnose environment variables, DB/Redis, LLM keys, and toolchain",
    flags: [
      { long: "--json", description: "Output diagnostic report as JSON" },
      { long: "--qnx", description: "Run QNX SDP 8.0 toolchain checks" },
      { long: "--qnx-target", description: "Probe QNX target host[:port]" },
    ],
  },
  {
    name: "mcp",
    description: "Start the Threat Intelligence MCP server over stdio",
    flags: [
      { long: "--heartbeat-interval", description: "Heartbeat interval in ms (default 30000)" },
      { long: "--heartbeat-timeout", description: "Heartbeat pong timeout in ms (default 10000)" },
      {
        long: "--stall-timeout",
        description: "Stdio stall detection timeout in ms (default 60000)",
      },
    ],
  },
  {
    name: "sbom",
    description: "Scan dependency manifests for vulnerabilities",
    flags: [{ long: "--poll", description: "Poll until SBOM scan finishes" }],
  },
  {
    name: "rules",
    description: "Inspect deterministic rules, CWEs, and disable keys",
    subcommands: [
      {
        name: "list",
        description: "List all registered deterministic rules",
      },
    ],
    flags: [
      { long: "--json", description: "Output rules metadata as JSON" },
      { long: "--severity", description: "Filter by default severity" },
      { long: "--family", description: "Filter by rule family" },
      { long: "--language", description: "Filter by language or framework" },
    ],
  },
  {
    name: "explain",
    description: "Show detailed guidance for built-in rules or Web3 findings",
    flags: [
      { long: "--list", description: "List built-in rule IDs and severities" },
      { long: "--web3", description: "Generate AI remediation for smart contracts" },
      { long: "--file", description: "Target source file for Web3 explanation" },
      { long: "--finding-type", description: "Vulnerability type identifier" },
      { long: "--severity", description: "Finding severity level" },
    ],
  },
  {
    name: "remediate",
    description: "Show an AI-generated fix for a finding (suggest-only by default)",
    flags: [
      { long: "--apply", description: "Apply the reviewed patch to the working tree" },
      { long: "--base-url", description: "SecureFlow API base URL" },
      { long: "--json", description: "Print the result as JSON" },
    ],
  },
  {
    name: "baseline",
    description: "Create or update findings baseline files (.secureflow-baseline.json)",
    subcommands: [
      { name: "create", description: "Create or overwrite a findings baseline file" },
      { name: "update", description: "Update existing baseline with current scan results" },
    ],
    flags: [
      { long: "--staged", description: "Include only staged files" },
      { long: "--prune-deleted", description: "Remove deleted files from baseline on update" },
    ],
  },
  {
    name: "cache-clear",
    description: "Clear the local scan cache directory",
    flags: [{ long: "--cache-dir", description: "Custom local cache directory" }],
  },
  {
    name: "cache-prune",
    description: "Prune expired or oversized scan cache entries",
    flags: [
      { long: "--cache-dir", description: "Custom local cache directory" },
      { long: "--cache-ttl", description: "Max TTL for cached entries (e.g. 7d, 24h)" },
      { long: "--cache-max-size", description: "Max cache size ceiling (e.g. 50MB)" },
      { long: "--ttl", description: "Alias for --cache-ttl" },
      { long: "--max-size", description: "Alias for --cache-max-size" },
    ],
  },
  {
    name: "cache-stats",
    description: "Display scan cache storage statistics",
    flags: [
      { long: "--cache-dir", description: "Custom local cache directory" },
      { long: "--json", description: "Output cache stats as JSON" },
    ],
  },
  {
    name: "completion",
    description: "Print shell completion script for bash, zsh, or fish",
    subcommands: [
      { name: "bash", description: "Print Bash completion script" },
      { name: "zsh", description: "Print Zsh completion script" },
      { name: "fish", description: "Print Fish completion script" },
    ],
  },
];

export function isSupportedShell(shell: string | undefined): shell is CompletionShell {
  return (
    typeof shell === "string" &&
    (SUPPORTED_SHELLS as readonly string[]).includes(shell.trim().toLowerCase())
  );
}

function collectFlags(flags: readonly CliFlagSpec[] = []): string[] {
  const out = new Set<string>();
  for (const flag of [...flags, ...CLI_GLOBAL_FLAGS]) {
    out.add(flag.long);
    if (flag.short) out.add(flag.short);
  }
  return [...out];
}

function escapeFishDescription(text: string): string {
  return text.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function escapeZshDescription(text: string): string {
  return text.replace(/'/g, "'\\''");
}

function generateBashCompletion(): string {
  const topCommands = CLI_COMMANDS.map((c) => c.name).join(" ");
  const globalFlags = collectFlags([]).join(" ");

  const cases = CLI_COMMANDS.map((cmd) => {
    const subs = (cmd.subcommands ?? []).map((s) => s.name);
    const flags = collectFlags(cmd.flags);
    const words = [...subs, ...flags].join(" ");
    return `      ${cmd.name})
        COMPREPLY=( $(compgen -W "${words}" -- "$cur") )
        return 0
        ;;`;
  }).join("\n");

  return `# bash completion for secureflow
_secureflow_completions() {
  local cur prev cmd
  cur="\${COMP_WORDS[COMP_CWORD]}"
  prev="\${COMP_WORDS[COMP_CWORD-1]}"

  case "$prev" in
    --format)
      COMPREPLY=( $(compgen -W "text json sarif csv html markdown junit" -- "$cur") )
      return 0
      ;;
    --fail-on|--severity)
      COMPREPLY=( $(compgen -W "critical high medium low none" -- "$cur") )
      return 0
      ;;
  esac

  if [[ $COMP_CWORD -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${topCommands} ${globalFlags}" -- "$cur") )
    return 0
  fi

  cmd="\${COMP_WORDS[1]}"
  case "$cmd" in
${cases}
    *)
      COMPREPLY=( $(compgen -W "${globalFlags}" -- "$cur") )
      return 0
      ;;
  esac
}

complete -o default -F _secureflow_completions secureflow
complete -o default -F _secureflow_completions secureflow-cli
`;
}

function generateZshCompletion(): string {
  const commandLines = CLI_COMMANDS.map(
    (cmd) => `    '${cmd.name}:${escapeZshDescription(cmd.description)}'`,
  ).join("\n");
  const globalWords = collectFlags([]).join(" ");

  const commandCases = CLI_COMMANDS.map((cmd) => {
    const subs = cmd.subcommands ?? [];
    const flagWords = collectFlags(cmd.flags).join(" ");
    if (subs.length > 0) {
      const subLines = subs
        .map((s) => `          '${s.name}:${escapeZshDescription(s.description)}'`)
        .join("\n");
      return `    ${cmd.name})
      local -a subcommands
      subcommands=(
${subLines}
      )
      if (( CURRENT == 3 )); then
        _describe -t subcommands '${cmd.name} subcommands' subcommands
      fi
      compadd -- ${flagWords}
      ;;`;
    }
    return `    ${cmd.name})
      compadd -- ${flagWords}
      ;;`;
  }).join("\n");

  return `#compdef secureflow secureflow-cli

_secureflow() {
  local -a commands
  commands=(
${commandLines}
  )

  if (( CURRENT == 2 )); then
    _describe -t commands 'secureflow commands' commands
    compadd -- ${globalWords}
    return 0
  fi

  case "\${words[2]}" in
${commandCases}
    *)
      compadd -- ${globalWords}
      ;;
  esac
}

_secureflow "$@"
`;
}

function generateFishCompletion(): string {
  const lines: string[] = [
    "# fish completion for secureflow",
    "",
    "# Disable file completion by default for command names unless completing a subcommand argument",
    "complete -c secureflow -f",
    "complete -c secureflow-cli -f",
    "",
    "# Top-level commands",
  ];

  for (const bin of ["secureflow", "secureflow-cli"]) {
    for (const cmd of CLI_COMMANDS) {
      lines.push(
        `complete -c ${bin} -n "__fish_use_subcommand" -a "${cmd.name}" -d "${escapeFishDescription(cmd.description)}"`,
      );
    }
    lines.push("");

    for (const flag of CLI_GLOBAL_FLAGS) {
      const shortArg = flag.short ? ` -s ${flag.short.replace(/^-/, "")}` : "";
      const longArg = ` -l ${flag.long.replace(/^--/, "")}`;
      const choiceArg = flag.choices ? ` -x -a "${flag.choices.join(" ")}"` : "";
      lines.push(
        `complete -c ${bin} -n "__fish_use_subcommand"${shortArg}${longArg}${choiceArg} -d "${escapeFishDescription(flag.description)}"`,
      );
    }
    lines.push("");

    for (const cmd of CLI_COMMANDS) {
      const subNames = (cmd.subcommands ?? []).map((s) => s.name);
      for (const sub of cmd.subcommands ?? []) {
        const notSeenSubs = subNames
          .map((n) => `not __fish_seen_subcommand_from ${n}`)
          .join("; and ");
        lines.push(
          `complete -c ${bin} -n "__fish_seen_subcommand_from ${cmd.name}; and ${notSeenSubs}" -a "${sub.name}" -d "${escapeFishDescription(sub.description)}"`,
        );
      }
      for (const flag of cmd.flags ?? []) {
        const shortArg = flag.short ? ` -s ${flag.short.replace(/^-/, "")}` : "";
        const longArg = ` -l ${flag.long.replace(/^--/, "")}`;
        const choiceArg = flag.choices ? ` -x -a "${flag.choices.join(" ")}"` : "";
        lines.push(
          `complete -c ${bin} -n "__fish_seen_subcommand_from ${cmd.name}"${shortArg}${longArg}${choiceArg} -d "${escapeFishDescription(flag.description)}"`,
        );
      }
    }
    lines.push("");
  }

  return lines.join("\n");
}

/**
 * Generates a shell completion script for Bash, Zsh, or Fish covering all
 * registered SecureFlow commands, subcommands, and flags.
 */
export function generateCompletionScript(shell: CompletionShell): string {
  switch (shell) {
    case "bash":
      return generateBashCompletion();
    case "zsh":
      return generateZshCompletion();
    case "fish":
      return generateFishCompletion();
  }
}

export function getCompletionHelpText(): string {
  return `
SecureFlow CLI - Shell Completion Generator

Usage:
  secureflow completion <bash|zsh|fish>

Description:
  Prints a shell completion script for commands, subcommands, and flags.

Examples:
  # Bash (current session or add to ~/.bashrc)
  source <(secureflow completion bash)

  # Zsh (add to ~/.zshrc or fpath completion directory)
  source <(secureflow completion zsh)

  # Fish
  secureflow completion fish | source
`;
}

export function handleCompletionCommand(argv: readonly string[]): {
  exitCode: number;
  stdout?: string;
  stderr?: string;
} {
  if (argv.includes("--help") || argv.includes("-h")) {
    return { exitCode: 0, stdout: getCompletionHelpText() };
  }

  const shellArg = argv[0];
  if (!shellArg || shellArg.startsWith("-")) {
    return {
      exitCode: 1,
      stderr: `❌ [SecureFlow] Missing shell argument. Usage: secureflow completion <${SUPPORTED_SHELLS.join("|")}>`,
    };
  }

  const normalized = shellArg.trim().toLowerCase();
  if (!isSupportedShell(normalized)) {
    return {
      exitCode: 1,
      stderr: `❌ [SecureFlow] Unsupported shell "${shellArg}". Supported shells: ${SUPPORTED_SHELLS.join(", ")}.`,
    };
  }

  return { exitCode: 0, stdout: generateCompletionScript(normalized) };
}
