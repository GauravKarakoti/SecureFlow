export const MIN_ROTATION_NOTE_LENGTH = 5;
export const MAX_ROTATION_NOTE_LENGTH = 500;

export type RotationState = "pending" | "confirmed" | null;

export interface RotationStateInput {
  type?: string | null;
  status?: string | null;
  rotationConfirmedAt?: Date | string | null;
}

export function getRotationState(input: RotationStateInput): RotationState {
  if (input.type !== "SECRET" || input.status !== "RESOLVED") return null;
  return input.rotationConfirmedAt ? "confirmed" : "pending";
}
