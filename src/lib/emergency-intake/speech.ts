import type { LifeSavingAction } from "./schemas";

/** The sentence an operator hears, and reads, for a LifeSavingAction. */
export function describeLifeSavingAction(action: LifeSavingAction): string {
  const words = (value: string) => value.replace(/_+/g, " ");
  const parts = [
    `Recommended action: ${words(action.action).toLowerCase()}.`,
    `Target: ${words(action.target)}.`,
    `Confidence: ${Math.round(action.confidence * 100)} percent.`,
  ];
  const rationale = action.rationale?.trim();
  if (rationale) {
    parts.push(/[.!?]$/.test(rationale) ? rationale : `${rationale}.`);
  }
  return parts.join(" ");
}
