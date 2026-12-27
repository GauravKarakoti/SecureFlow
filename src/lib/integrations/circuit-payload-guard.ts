export type ChatProviderKind = "slack" | "teams" | "telegram" | "discord";

export interface GuardedChatTextResult {
  provider: ChatProviderKind;
  text: string;
  truncated: boolean;
  originalLength: number;
}

const PROVIDER_MAX_CHARS: Record<ChatProviderKind, number> = {
  slack: 30_000,
  teams: 24_000,
  telegram: 4_096,
  discord: 2_000,
};

export function guardChatProviderPayload(
  provider: ChatProviderKind,
  text: string,
): GuardedChatTextResult {
  const maxChars = PROVIDER_MAX_CHARS[provider];
  if (text.length <= maxChars) {
    return {
      provider,
      text,
      truncated: false,
      originalLength: text.length,
    };
  }

  const suffix = "\n...[truncated]";
  const budget = Math.max(0, maxChars - suffix.length);
  let slice = text.slice(0, budget);

  // Close an unclosed triple-backtick code fence if truncation split one open
  const fenceCount = (slice.match(/```/g) ?? []).length;
  const closingFence = fenceCount % 2 === 1 ? "\n```" : "";
  const adjustedBudget = Math.max(0, budget - closingFence.length);
  slice = text.slice(0, adjustedBudget);

  return {
    provider,
    text: `${slice}${closingFence}${suffix}`,
    truncated: true,
    originalLength: text.length,
  };
}
