export const MAX_TEXT_CHARS = 10000;

const AUDIO_TYPES = ["audio/wav", "audio/mpeg", "audio/mp4", "audio/ogg", "audio/webm"];
const IMAGE_TYPES = ["image/jpeg", "image/png", "image/webp", "image/gif"];
const AUDIO_LIMIT_MB = 25;
const IMAGE_LIMIT_MB = 10;

export const ACCEPTED_FILES = [...AUDIO_TYPES, ...IMAGE_TYPES, "text/plain", ".txt", ".log"].join(
  ",",
);

export type SortedFile =
  { kind: "audio" | "image" | "log"; file: File } | { kind: "rejected"; reason: string };

/** Decides which intake field a dropped file belongs to, mirroring the API limits. */
export function sortFile(file: File): SortedFile {
  if (file.type === "text/plain" || /\.(txt|log)$/i.test(file.name)) {
    return { kind: "log", file };
  }
  const isAudio = AUDIO_TYPES.includes(file.type);
  if (!isAudio && !IMAGE_TYPES.includes(file.type)) {
    return { kind: "rejected", reason: `${file.name} is not a supported file type.` };
  }
  const limit = isAudio ? AUDIO_LIMIT_MB : IMAGE_LIMIT_MB;
  if (file.size > limit * 1024 * 1024) {
    return { kind: "rejected", reason: `${file.name} is larger than ${limit}MB.` };
  }
  return { kind: isAudio ? "audio" : "image", file };
}
