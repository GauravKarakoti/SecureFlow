/**
 * Why the hosted AI pass must not run for this invocation, or `null` when it may.
 *
 * `--local`, `--ollama`, and `--vllm` promise that no code leaves the machine (#892).
 * The CLI has no AI model of its own: its AI pass is `requestAiFileScan`, which uploads
 * staged file contents to the hosted SecureFlow API. Setting `LOCAL_AI_URL` in the CLI
 * process does not change where that upload goes, so under `--local`, `--ollama`, or `--vllm`
 * the only way to keep the promise is not to upload. The local pattern scan still runs.
 */
/**
 * The URL given to a local-provider flag, either inline (`--ollama=<url>`) or as
 * the next argument (`--ollama <url>`), or `undefined` when there is none.
 *
 * The inline form is split on the *first* `=` only: a URL can carry its own
 * (`http://gateway:8080/v1?tenant=a`), and splitting on every `=` cut it off
 * there.
 */
function flagUrl(argv: readonly string[], flag: string): string | undefined {
  const inline = argv.find((a) => a.startsWith(`${flag}=`));
  if (inline !== undefined) return inline.slice(flag.length + 1) || undefined;

  const next = argv[argv.indexOf(flag) + 1];
  return next && (next.startsWith("http://") || next.startsWith("https://")) ? next : undefined;
}

function flagValue(argv: readonly string[], flag: string): string | undefined {
  const idx = argv.indexOf(flag);
  if (idx === -1) return undefined;
  const next = argv[idx + 1];
  // A following flag is not a value: `--local-model --verbose` must not set
  // the model to "--verbose" (and swallow the flag).
  return next !== undefined && !next.startsWith("--") ? next : undefined;
}

function hasFlag(argv: readonly string[], flag: string): boolean {
  return argv.some((a) => a === flag || a.startsWith(`${flag}=`));
}

/**
 * Environment for the `--local`, `--ollama` and `--vllm` flags, or an empty
 * object when none is given. `LOCAL_AI_URL` / `LOCAL_AI_MODEL` /
 * `LOCAL_AI_PROVIDER` are read by `resolveLocalModelConfig()` in any in-process
 * AI module. The model can be overridden with `--local-model <tag>`,
 * `--ollama-model <tag>` or `--vllm-model <tag>`.
 */
export function localModeEnv(
  argv: readonly string[],
  env: Readonly<Record<string, string | undefined>>,
): Record<string, string> {
  let provider: "ollama" | "vllm" | undefined;
  let url: string | undefined;
  let model: string | undefined;

  if (hasFlag(argv, "--ollama")) {
    provider = "ollama";
    url = flagUrl(argv, "--ollama");
    model = flagValue(argv, "--ollama-model");
  } else if (hasFlag(argv, "--vllm")) {
    provider = "vllm";
    url = flagUrl(argv, "--vllm");
    model = flagValue(argv, "--vllm-model");
  } else if (argv.includes("--local")) {
    url = flagUrl(argv, "--local");
  } else {
    return {};
  }

  model = flagValue(argv, "--local-model") ?? model;

  const defaultUrl = provider === "vllm" ? "http://localhost:8000/v1" : "http://localhost:11434/v1";
  const result: Record<string, string> = {
    LOCAL_AI_URL: url || env.LOCAL_AI_URL || defaultUrl,
  };
  if (provider) result.LOCAL_AI_PROVIDER = provider;
  if (model) result.LOCAL_AI_MODEL = model;
  return result;
}

export function hostedAiScanSkipReason(argv: readonly string[]): "no-ai" | "local" | null {
  if (argv.includes("--no-ai")) return "no-ai";
  if (
    argv.includes("--local") ||
    (argv.includes("--staged") && !argv.includes("--ai")) ||
    argv.some((a) => a === "--ollama" || a.startsWith("--ollama=")) ||
    argv.some((a) => a === "--vllm" || a.startsWith("--vllm="))
  ) {
    return "local";
  }
  return null;
}

export const SUPPORTED_AI_PROVIDERS = ["groq", "ollama", "vllm", "openai", "custom"] as const;

export interface CliAiModelConfig {
  provider: string;
  model: string;
  baseUrl?: string | undefined;
}

/**
 * Validates and resolves the active AI provider, model name, and base URL for the CLI.
 * Catches invalid configuration early at CLI startup with clear, actionable error messages.
 */
export function validateCliAiConfig(
  argv: readonly string[],
  env: Readonly<Record<string, string | undefined>> = process.env,
): CliAiModelConfig {
  const localEnv = localModeEnv(argv, env);
  const effectiveEnv = { ...env, ...localEnv };

  const rawProvider =
    effectiveEnv.AI_PROVIDER ||
    effectiveEnv.REMEDIATION_MODEL_PROVIDER ||
    effectiveEnv.LOCAL_AI_PROVIDER;

  let provider = "groq";
  if (rawProvider) {
    const norm = rawProvider.toLowerCase().trim();
    if (!SUPPORTED_AI_PROVIDERS.includes(norm as any)) {
      throw new Error(
        `Invalid AI provider "${rawProvider}". Supported providers are: ${SUPPORTED_AI_PROVIDERS.join(", ")}.`,
      );
    }
    provider = norm;
  } else if (localEnv.LOCAL_AI_URL || effectiveEnv.LOCAL_AI_URL) {
    provider = localEnv.LOCAL_AI_PROVIDER || "ollama";
  }

  const rawModel =
    effectiveEnv.AI_MODEL ??
    effectiveEnv.AI_MODEL_NAME ??
    effectiveEnv.REMEDIATION_MODEL ??
    effectiveEnv.LOCAL_AI_MODEL;

  if (rawModel !== undefined && rawModel.trim() === "") {
    throw new Error(
      "AI_MODEL cannot be empty. Please specify a valid model name or unset the variable to use the default.",
    );
  }

  const model =
    rawModel?.trim() ||
    effectiveEnv.AI_MODEL?.trim() ||
    (provider === "groq"
      ? "openai/gpt-oss-20b"
      : provider === "vllm"
        ? "meta-llama/Meta-Llama-3-8B-Instruct"
        : "llama3");

  const rawBaseUrl =
    effectiveEnv.AI_BASE_URL || effectiveEnv.REMEDIATION_BASE_URL || effectiveEnv.LOCAL_AI_URL;

  if (rawBaseUrl) {
    try {
      const parsed = new URL(rawBaseUrl.trim());
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error();
      }
    } catch {
      throw new Error(
        `Invalid AI base URL "${rawBaseUrl}": must be a valid HTTP or HTTPS URL (e.g. http://localhost:11434/v1).`,
      );
    }
  }

  return {
    provider,
    model,
    baseUrl: rawBaseUrl?.trim(),
  };
}
