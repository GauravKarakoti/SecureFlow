/**
 * Shared CLI output, verbosity, color, and secret-redaction helper (#2647).
 */

import { maskSecrets, REDACTION_PLACEHOLDER } from "../secret-masker.js";
import { parseVerbosityArg, type VerbosityLevel } from "./output-args.js";
import { resolveColorSupport, stripAnsi } from "./tui.js";

const INLINE_SECRET_ASSIGNMENT_RE =
  /\b([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|PASSPHRASE|API_KEY|APIKEY|PRIVATE_KEY|SIGNING_KEY|ENCRYPTION_KEY|CREDENTIAL))[ \t]*([=:])[ \t]*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s,;'"`]+))/gi;

const CLI_SECRET_FLAG_RE =
  /(--(?:api-key|token|secret|password|auth-token|access-token))(?:=|[ \t]+)(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s'"`]+))/gi;

const AUTH_SCHEME_RE = /\b(Bearer|Basic)[ \t]+([^\s'"]+)/gi;

/**
 * Redacts known secret formats, URL credentials, auth headers, and inline secret
 * key/value assignments before emitting CLI diagnostics or verbose logs.
 */
export function sanitizeCliText(text: string): string {
  if (!text) return text;
  let masked = maskSecrets(text);
  masked = masked.replace(AUTH_SCHEME_RE, (_full, scheme: string) => {
    return `${scheme} ${REDACTION_PLACEHOLDER}`;
  });
  masked = masked.replace(
    INLINE_SECRET_ASSIGNMENT_RE,
    (_full, key: string, sep: string, dq?: string, sq?: string, bare?: string) => {
      const val = dq ?? sq ?? bare ?? "";
      if (val === REDACTION_PLACEHOLDER || /^\$\{.*\}$/.test(val)) {
        return _full;
      }
      if (dq !== undefined) return `${key}${sep}"${REDACTION_PLACEHOLDER}"`;
      if (sq !== undefined) return `${key}${sep}'${REDACTION_PLACEHOLDER}'`;
      return `${key}${sep}${REDACTION_PLACEHOLDER}`;
    },
  );
  masked = masked.replace(CLI_SECRET_FLAG_RE, (_full, flag: string) => {
    return `${flag}=${REDACTION_PLACEHOLDER}`;
  });
  return masked;
}

export interface CliOutputStyle {
  bold: (text: string) => string;
  dim: (text: string) => string;
  red: (text: string) => string;
  green: (text: string) => string;
  yellow: (text: string) => string;
  blue: (text: string) => string;
  magenta: (text: string) => string;
  cyan: (text: string) => string;
  gray: (text: string) => string;
}

export interface CliOutputOptions {
  argv?: readonly string[] | undefined;
  env?: Record<string, string | undefined> | undefined;
  stdout?: { isTTY?: boolean } | undefined;
  isTTY?: boolean | undefined;
  verbosity?: VerbosityLevel | undefined;
  color?: boolean | undefined;
  log?: ((message: string) => void) | undefined;
  warn?: ((message: string) => void) | undefined;
  error?: ((message: string) => void) | undefined;
  sanitize?: ((message: string) => string) | undefined;
}

export interface CliOutput {
  verbosity: VerbosityLevel;
  readonly isQuiet: boolean;
  readonly isVerbose: boolean;
  colorEnabled: boolean;
  readonly style: CliOutputStyle;
  setVerbosity: (level: VerbosityLevel) => void;
  setColorEnabled: (enabled: boolean) => void;
  formatMessage: (message: string) => string;
  verbose: (message: string) => void;
  verboseWarn: (message: string) => void;
  info: (message: string) => void;
  warn: (message: string) => void;
  summary: (message: string) => void;
  error: (message: string) => void;
  rawResult: (message: string) => void;
}

function createStyleHelpers(isEnabled: () => boolean): CliOutputStyle {
  const wrap = (open: string, close: string) => (text: string) =>
    isEnabled() ? `${open}${text}${close}` : stripAnsi(text);

  return {
    bold: wrap("\x1b[1m", "\x1b[22m"),
    dim: wrap("\x1b[2m", "\x1b[22m"),
    red: wrap("\x1b[31m", "\x1b[39m"),
    green: wrap("\x1b[32m", "\x1b[39m"),
    yellow: wrap("\x1b[33m", "\x1b[39m"),
    blue: wrap("\x1b[34m", "\x1b[39m"),
    magenta: wrap("\x1b[35m", "\x1b[39m"),
    cyan: wrap("\x1b[36m", "\x1b[39m"),
    gray: wrap("\x1b[90m", "\x1b[39m"),
  };
}

/**
 * Resolves initial CLI verbosity defensively without throwing at module load time
 * when conflicting flags are present; main() calls parseVerbosityArg for strict validation.
 */
function resolveSafeVerbosity(argv: readonly string[]): VerbosityLevel {
  try {
    return parseVerbosityArg(argv);
  } catch {
    return "normal";
  }
}

/**
 * Creates a unified CLI output helper enforcing color, verbosity, and secret masking rules.
 */
export function createCliOutput(options: CliOutputOptions = {}): CliOutput {
  const argv = options.argv ?? (typeof process !== "undefined" ? process.argv : []);
  const env = options.env ?? (typeof process !== "undefined" ? process.env : {});
  let verbosity: VerbosityLevel = options.verbosity ?? resolveSafeVerbosity(argv);
  let colorEnabled =
    options.color ??
    resolveColorSupport({
      argv,
      env,
      stream: options.stdout,
      isTTY: options.isTTY,
    });

  const logFn = options.log ?? ((msg: string) => console.log(msg));
  const warnFn = options.warn ?? ((msg: string) => console.warn(msg));
  const errorFn = options.error ?? ((msg: string) => console.error(msg));
  const sanitizeFn = options.sanitize ?? sanitizeCliText;

  const formatMessage = (message: string): string => {
    const base = colorEnabled ? message : stripAnsi(message);
    return sanitizeFn(base);
  };

  const style = createStyleHelpers(() => colorEnabled);

  return {
    get verbosity() {
      return verbosity;
    },
    set verbosity(level: VerbosityLevel) {
      verbosity = level;
    },
    get isQuiet() {
      return verbosity === "quiet";
    },
    get isVerbose() {
      return verbosity === "verbose";
    },
    get colorEnabled() {
      return colorEnabled;
    },
    set colorEnabled(enabled: boolean) {
      colorEnabled = enabled;
    },
    style,
    setVerbosity(level: VerbosityLevel) {
      verbosity = level;
    },
    setColorEnabled(enabled: boolean) {
      colorEnabled = enabled;
    },
    formatMessage,
    verbose(message: string) {
      if (verbosity === "verbose") {
        logFn(formatMessage(message));
      }
    },
    verboseWarn(message: string) {
      if (verbosity === "verbose") {
        warnFn(formatMessage(message));
      }
    },
    info(message: string) {
      if (verbosity !== "quiet") {
        logFn(formatMessage(message));
      }
    },
    warn(message: string) {
      if (verbosity !== "quiet") {
        warnFn(formatMessage(message));
      }
    },
    summary(message: string) {
      logFn(formatMessage(message));
    },
    error(message: string) {
      errorFn(formatMessage(message));
    },
    rawResult(message: string) {
      logFn(message);
    },
  };
}
