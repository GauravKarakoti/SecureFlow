/**
 * Clipboard copy result detailing whether the copy succeeded and which mechanism was used.
 */
export interface ClipboardCopyResult {
  ok: boolean;
  method: "clipboard" | "execCommand" | "none";
}

function copyWithExecCommandFallback(text: string): boolean {
  if (
    typeof document === "undefined" ||
    typeof document.execCommand !== "function" ||
    !document.body
  ) {
    return false;
  }

  const previousFocus =
    document.activeElement instanceof HTMLElement ? document.activeElement : null;
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.setAttribute("aria-hidden", "true");
  textarea.style.position = "fixed";
  textarea.style.top = "0";
  textarea.style.left = "-9999px";
  textarea.style.opacity = "0";

  document.body.appendChild(textarea);
  try {
    textarea.focus();
    textarea.select();
    if (typeof textarea.setSelectionRange === "function") {
      textarea.setSelectionRange(0, text.length);
    }
    return Boolean(document.execCommand("copy"));
  } catch {
    return false;
  } finally {
    if (textarea.parentNode) {
      textarea.parentNode.removeChild(textarea);
    }
    if (
      previousFocus &&
      typeof previousFocus.focus === "function" &&
      document.contains(previousFocus)
    ) {
      previousFocus.focus();
    }
  }
}

/**
 * Copies plain text to the system clipboard using the async Clipboard API when available,
 * and falls back to a hidden textarea + `document.execCommand("copy")` when unavailable or blocked.
 */
export async function copyTextToClipboard(text: string): Promise<ClipboardCopyResult> {
  if (
    typeof navigator !== "undefined" &&
    navigator.clipboard &&
    typeof navigator.clipboard.writeText === "function"
  ) {
    try {
      await navigator.clipboard.writeText(text);
      return { ok: true, method: "clipboard" };
    } catch {
      // Fall through to execCommand fallback if supported in this environment.
    }
  }

  if (copyWithExecCommandFallback(text)) {
    return { ok: true, method: "execCommand" };
  }

  return { ok: false, method: "none" };
}
