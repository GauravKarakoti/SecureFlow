/**
 * SVG status badge generator.
 *
 * Produces shields.io-style flat badges entirely server-side — no external
 * service dependency. The label defaults to "SecureFlow" and the message
 * reflects the latest scan policy decision, finding counts, or highest severity.
 */

export type BadgeState = "passing" | "review required" | "blocked" | "unknown" | "error";

export type BadgeStyle = "status" | "findings" | "severity";

export interface BadgeOptions {
  label?: string;
  message?: string;
  status?: "passing" | "findings" | "error" | BadgeState;
  severity?: string;
  findingsCount?: number;
  style?: BadgeStyle;
  color?: string;
}

const STATE_COLOURS: Record<BadgeState, string> = {
  passing: "#4c1",
  "review required": "#dfb317",
  blocked: "#e05d44",
  unknown: "#9f9f9f",
  error: "#e05d44",
};

const SEVERITY_COLOURS: Record<string, string> = {
  CRITICAL: "#cb2431",
  HIGH: "#e05d44",
  MEDIUM: "#dfb317",
  LOW: "#3b82f6",
  INFO: "#58a6ff",
  NONE: "#4c1",
};

/** Approximate the rendered width of a string in the Verdana 11px font used by shields.io. */
export function textWidth(text: string): number {
  // Average character width for Verdana 11px is ~6.8px; add padding.
  return Math.max(Math.round(text.length * 6.8 + 10), 20);
}

/**
 * Generate an SVG badge for a given scan state or configuration options.
 *
 * The returned string is a self-contained SVG document ready to serve with
 * `Content-Type: image/svg+xml`.
 */
export function generateBadgeSvg(stateOrOptions: BadgeState | BadgeOptions): string {
  let label = "SecureFlow";
  let message = "unknown";
  let colour = STATE_COLOURS.unknown;

  if (typeof stateOrOptions === "string") {
    message = stateOrOptions;
    colour = STATE_COLOURS[stateOrOptions] || STATE_COLOURS.unknown;
  } else if (stateOrOptions && typeof stateOrOptions === "object") {
    label = stateOrOptions.label || label;
    const style = stateOrOptions.style || "status";
    const status = stateOrOptions.status;
    const findingsCount = stateOrOptions.findingsCount ?? 0;
    const severity = (stateOrOptions.severity || "NONE").toUpperCase();

    if (stateOrOptions.message) {
      message = stateOrOptions.message;
      colour =
        stateOrOptions.color ||
        (status && STATE_COLOURS[status as BadgeState]) ||
        STATE_COLOURS.unknown;
    } else if (status === "error") {
      message = "error";
      colour = stateOrOptions.color || STATE_COLOURS.error;
    } else if (status === "passing" || (findingsCount === 0 && !status)) {
      if (style === "findings") {
        message = "0 findings";
      } else if (style === "severity") {
        message = "passing";
      } else {
        message = "passing";
      }
      colour = stateOrOptions.color || STATE_COLOURS.passing;
    } else if (status === "findings" || findingsCount > 0) {
      if (style === "findings") {
        message = `${findingsCount} ${findingsCount === 1 ? "finding" : "findings"}`;
      } else if (style === "severity") {
        message = severity === "NONE" ? "passing" : severity.toLowerCase();
      } else {
        message = `${findingsCount} ${findingsCount === 1 ? "finding" : "findings"}`;
      }
      colour = stateOrOptions.color || SEVERITY_COLOURS[severity] || STATE_COLOURS.blocked;
    } else if (status && STATE_COLOURS[status as BadgeState]) {
      message = status;
      colour = stateOrOptions.color || STATE_COLOURS[status as BadgeState];
    }

    if (stateOrOptions.color) {
      colour = stateOrOptions.color;
    }
  }

  const labelWidth = textWidth(label);
  const messageWidth = textWidth(message);
  const totalWidth = labelWidth + messageWidth;

  const labelCenter = Math.round((labelWidth / 2) * 10);
  const messageCenter = Math.round((labelWidth + messageWidth / 2) * 10);
  const labelTextLength = Math.max(0, (labelWidth - 10) * 10);
  const messageTextLength = Math.max(0, (messageWidth - 10) * 10);

  // prettier-ignore
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="20" role="img" aria-label="${label}: ${message}">`,
    `  <title>${label}: ${message}</title>`,
    `  <linearGradient id="s" x2="0" y2="100%">`,
    `    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>`,
    `    <stop offset="1" stop-opacity=".1"/>`,
    `  </linearGradient>`,
    `  <clipPath id="r"><rect width="${totalWidth}" height="20" rx="3" fill="#fff"/></clipPath>`,
    `  <g clip-path="url(#r)">`,
    `    <rect width="${labelWidth}" height="20" fill="#555"/>`,
    `    <rect x="${labelWidth}" width="${messageWidth}" height="20" fill="${colour}"/>`,
    `    <rect width="${totalWidth}" height="20" fill="url(#s)"/>`,
    `  </g>`,
    `  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="110">`,
    `    <text aria-hidden="true" x="${labelCenter}" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)" textLength="${labelTextLength}">${label}</text>`,
    `    <text x="${labelCenter}" y="140" transform="scale(.1)" fill="#fff" textLength="${labelTextLength}">${label}</text>`,
    `    <text aria-hidden="true" x="${messageCenter}" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)" textLength="${messageTextLength}">${message}</text>`,
    `    <text x="${messageCenter}" y="140" transform="scale(.1)" fill="#fff" textLength="${messageTextLength}">${message}</text>`,
    `  </g>`,
    `</svg>`,
  ].join("\n");
}
