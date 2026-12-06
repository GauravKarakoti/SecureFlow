export type NotificationType =
  | "FINDING_ASSIGNED"
  | "MENTION"
  | "DISMISSAL_EXPIRING"
  | "TOKEN_BUDGET_WARNING"
  | "TOKEN_BUDGET_EXHAUSTED";

export interface NotificationDto {
  id: string;
  userId: string;
  type: NotificationType;
  title: string;
  message: string;
  link: string | null;
  findingId: string | null;
  scanId: string | null;
  readAt: Date | null;
  createdAt: Date;
}

export interface NotificationPreferencesDto {
  notifyOnAssignment: boolean;
  notifyOnMention: boolean;
  notifyOnDismissalExpiry: boolean;
}

export interface CreateNotificationInput {
  userId: string;
  type: NotificationType;
  title: string;
  message: string;
  link?: string | null;
  findingId?: string | null;
  scanId?: string | null;
}

/**
 * Sanitizes notification message to ensure no code snippets, diffs, or secrets
 * are leaked in the notification text.
 */
export function sanitizeNotificationMessage(text: string): string {
  if (!text) return "";
  // Strip code blocks: ```code```
  let sanitized = text.replace(/```[\s\S]*?```/g, "[code snippet omitted]");
  // Strip inline code: `code`
  sanitized = sanitized.replace(/`[^`]+`/g, "[code omitted]");
  // Redact potential secret-like tokens
  sanitized = sanitized.replace(
    /(ghp_[A-Za-z0-9_]{36}|github_pat_[A-Za-z0-9_]{82})/g,
    "[REDACTED_SECRET]",
  );
  sanitized = sanitized.replace(/(AKIA[0-9A-Z]{16})/g, "[REDACTED_AWS_KEY]");
  sanitized = sanitized.replace(/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, "Bearer [REDACTED]");
  return sanitized.trim();
}

/**
 * Parses @mentions in note text and returns a list of unique mentioned user identifiers.
 * e.g., "@alice check this with @bob" -> ["alice", "bob"]
 */
export function extractMentions(text: string): string[] {
  if (!text) return [];
  const regex = /@([a-zA-Z0-9_\-\.]+)/g;
  const matches = Array.from(text.matchAll(regex)).map((m) => m[1]);
  return Array.from(new Set(matches.map((m) => m.toLowerCase())));
}
