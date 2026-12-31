import { createLlmProvider } from "@/ai/provider";
import { resolveAiConfig } from "@/ai/model-config";
import { env } from "@/lib/env";
import { queryLiveThreatIntelligence } from "../../../packages/cli/src/threat-intel";
import type { EmergencyIntakeInput, LifeSavingAction } from "./schemas";
import { EmergencyIntakeInputSchema } from "./schemas";
import { LifeSavingActionSchema, LifeSavingActionValidationError } from "./schemas";
import { buildEmergencyIntakeSystemPrompt, buildEmergencyIntakeUserPrompt } from "./prompts";
import { applyConfidenceThreshold } from "./confidence";
import {
  matchAdvisoryBlastRadius,
  parseP0AdvisoryPayload,
  type BlastRadiusImpact,
  type EmergencyAdvisory,
  type RepoSbomSnapshot,
} from "./advisory-matcher";
import {
  buildDegradedEmergencyFallbackPlan,
  verifyMediaBufferIntegrity,
} from "./multimodal-degradation-guard";

type GroqMessageContentPart =
  | { type: "text"; text: string }
  | { type: "image_url"; image_url: { url: string } }
  | {
      type: "input_audio";
      input_audio: { data: string; format: string };
    };

const DEFAULT_MODEL = env.AI_MODEL || "openai/gpt-oss-20b";
const MAX_AUDIO_BASE64_CHARS = 4000;
const MAX_IMAGE_BASE64_CHARS = 4000;

/**
 * Extract threat-intelligence-relevant keywords from the raw text input so the
 * MCP Threat Intelligence server can be queried for context.
 */
function extractThreatIntelQuery(text: string): string {
  const keywords = text
    .split(/[\s,;.!?]+/)
    .map((w) => w.trim().toLowerCase())
    .filter(
      (w) =>
        w.length > 3 &&
        !["the", "and", "that", "with", "from", "this", "then", "have", "been", "were"].includes(w),
    );
  return keywords.slice(0, 8).join(" ");
}

/**
 * Verifies the emergency context against the Threat Intelligence MCP Server.
 * Returns advisory context text to be folded into the Groq prompt, or "" when
 * the MCP server is unavailable (graceful degradation).
 */
async function fetchThreatIntelContext(text: string): Promise<string> {
  if (!text.trim()) return "";
  try {
    const query = extractThreatIntelQuery(text);
    if (!query) return "";
    return await queryLiveThreatIntelligence(query);
  } catch {
    // Graceful degradation if the MCP/threat-intel module cannot be reached.
    return "";
  }
}

/**
 * Validates and sanitizes a Groq-produced LifeSavingAction output.
 */
export function validateLifeSavingAction(rawOutput: unknown): LifeSavingAction {
  let parsedRaw = rawOutput;
  if (typeof rawOutput === "string") {
    try {
      parsedRaw = JSON.parse(rawOutput);
    } catch {
      throw new LifeSavingActionValidationError(
        "Failed to parse Groq action output: invalid JSON string",
      );
    }
  }
  if (!parsedRaw || typeof parsedRaw !== "object" || Array.isArray(parsedRaw)) {
    throw new LifeSavingActionValidationError("LifeSavingAction output must be an object");
  }
  const parseResult = LifeSavingActionSchema.safeParse(parsedRaw);
  if (!parseResult.success) {
    throw new LifeSavingActionValidationError(
      `LifeSavingAction validation failed: ${parseResult.error.issues
        .map((i) => `${i.path.join(".")}: ${i.message}`)
        .join("; ")}`,
      parseResult.error.issues,
    );
  }
  return parseResult.data;
}

/**
 * Runs the full multimodal emergency intake pipeline:
 *   1. Validate input
 *   2. Build media parts (base64 data URIs) for Groq
 *   3. Verify context against Threat Intelligence MCP Server
 *   4. Prompt Groq to emit a strict LifeSavingAction JSON
 *   5. Validate the structured output
 *   6. Hold low-confidence actions as MONITOR
 *
 * @param input - validated emergency intake input
 * @param mediaBuffers - optional buffers keyed by media kind ("audio" | "image")
 * @returns the validated LifeSavingAction, after the confidence threshold
 */
export async function runEmergencyIntakePipeline(
  input: EmergencyIntakeInput,
  mediaBuffers?: Record<string, Buffer>,
  degradedContext?: {
    advisory?: EmergencyAdvisory | null;
    impacts?: readonly BlastRadiusImpact[];
    enableDegradedFallback?: boolean;
  },
): Promise<LifeSavingAction> {
  const validatedInput = EmergencyIntakeInputSchema.parse(input);

  const media: Array<{ kind: "audio" | "image"; mimeType: string; base64: string }> = [];
  if ((validatedInput.hasAudio ?? false) && mediaBuffers?.audio) {
    const audioCheck = verifyMediaBufferIntegrity(
      mediaBuffers.audio,
      validatedInput.audioMimeType || "audio/wav",
      "audio",
      { maxBase64Chars: MAX_AUDIO_BASE64_CHARS },
    );
    if (!audioCheck.valid) {
      throw new LifeSavingActionValidationError(
        audioCheck.reason ?? "Invalid emergency audio attachment.",
      );
    }
    media.push({
      kind: "audio",
      mimeType: validatedInput.audioMimeType || "audio/wav",
      base64: audioCheck.safeBase64,
    });
  }
  if ((validatedInput.hasImage ?? false) && mediaBuffers?.image) {
    const imageCheck = verifyMediaBufferIntegrity(
      mediaBuffers.image,
      validatedInput.imageMimeType || "image/jpeg",
      "image",
      { maxBase64Chars: MAX_IMAGE_BASE64_CHARS },
    );
    if (!imageCheck.valid) {
      throw new LifeSavingActionValidationError(
        imageCheck.reason ?? "Invalid emergency image attachment.",
      );
    }
    media.push({
      kind: "image",
      mimeType: validatedInput.imageMimeType || "image/jpeg",
      base64: imageCheck.safeBase64,
    });
  }

  // 1. Verify context against Threat Intelligence MCP Server (graceful degradation)
  const threatIntelContext = await fetchThreatIntelContext(validatedInput.text);

  // 2. Build the multimodal prompt
  const systemPrompt = buildEmergencyIntakeSystemPrompt();
  const userPrompt = buildEmergencyIntakeUserPrompt(validatedInput, media);
  const fullUserPrompt = threatIntelContext
    ? `${userPrompt}\n\n-- THREAT INTELLIGENCE CONTEXT (MCP Server) --\n${threatIntelContext}\n-- END --`
    : userPrompt;

  // 3. Build multimodal content parts for Groq
  const contentParts: GroqMessageContentPart[] = [{ type: "text", text: fullUserPrompt }];
  for (const m of media) {
    if (m.kind === "image") {
      contentParts.push({
        type: "image_url",
        image_url: { url: `data:${m.mimeType};base64,${m.base64}` },
      });
    } else {
      const format = m.mimeType.includes("mp4") ? "mp4" : m.mimeType.split("/")[1] || "wav";
      contentParts.push({
        type: "input_audio",
        input_audio: { data: m.base64, format },
      });
    }
  }

  // 4. Call configured LLM provider to parse into a strict JSON LifeSavingAction
  const aiConfig = resolveAiConfig();
  const provider = createLlmProvider(aiConfig);
  try {
    const response = await provider.chatCompletion({
      model: aiConfig.provider === "groq" ? DEFAULT_MODEL : aiConfig.model,
      temperature: 0.2,
      maxTokens: 1024,
      responseFormat: { type: "json_object" },
      messages: [
        { role: "system", content: systemPrompt },
        {
          role: "user",
          content: contentParts,
        },
      ],
    });

    const rawOutput = response.content ?? "";

    // 5. Validate the structured output, then apply the confidence threshold
    return applyConfidenceThreshold(validateLifeSavingAction(rawOutput));
  } catch (err) {
    if (degradedContext?.enableDegradedFallback) {
      const fallback = buildDegradedEmergencyFallbackPlan({
        rawText: validatedInput.text,
        advisoryId: degradedContext.advisory?.advisoryId,
        advisorySeverity: degradedContext.advisory?.severity,
        impacts: degradedContext.impacts,
        failureReason: err instanceof Error ? err.message : String(err),
      });
      return applyConfidenceThreshold(validateLifeSavingAction(fallback));
    }
    throw err;
  }
}

/**
 * Parses an incoming P0 CVE/GHSA advisory and evaluates affected-repository blast radius (#2869).
 */
export function evaluateEmergencyAdvisoryBlastRadius(
  rawAdvisory: unknown,
  snapshots: readonly RepoSbomSnapshot[],
): { advisory: EmergencyAdvisory; impacts: BlastRadiusImpact[] } | null {
  const advisory = parseP0AdvisoryPayload(rawAdvisory);
  if (!advisory) return null;
  return {
    advisory,
    impacts: matchAdvisoryBlastRadius(advisory, snapshots),
  };
}
