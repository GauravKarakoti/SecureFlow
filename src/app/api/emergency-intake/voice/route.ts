import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import { withRateLimit, TIERS } from "@/lib/middleware/rate-limit";
import { fetchElevenLabsAudioStream } from "@/lib/findings/audio-debrief";
import { LifeSavingActionSchema } from "@/lib/emergency-intake/schemas";
import { describeLifeSavingAction } from "@/lib/emergency-intake/speech";

export const dynamic = "force-dynamic";

/**
 * POST /api/emergency-intake/voice
 *
 * Reads a LifeSavingAction aloud through ElevenLabs. The spoken sentence is
 * built here from the validated action, so callers cannot send arbitrary text.
 * Returns 503 when no speech is available: a silent clip would leave an
 * operator waiting for audio that never says anything.
 */
async function handler(request: NextRequest): Promise<NextResponse> {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { error: "Bad Request", message: "Expected a JSON body" },
      { status: 400 },
    );
  }

  const parsed = LifeSavingActionSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Bad Request", message: "Body is not a valid LifeSavingAction" },
      { status: 400 },
    );
  }

  const speech = await fetchElevenLabsAudioStream(describeLifeSavingAction(parsed.data), {
    voiceId: process.env.ELEVENLABS_VOICE_ID_ALERT || process.env.ELEVENLABS_VOICE_ID,
  });
  if (!speech?.body) {
    return NextResponse.json(
      { error: "Service Unavailable", message: "Voice readout is unavailable" },
      { status: 503 },
    );
  }

  return new NextResponse(speech.body, {
    headers: { "Content-Type": "audio/mpeg", "Cache-Control": "no-store" },
  });
}

export const POST = withRateLimit(handler, {
  ...TIERS.AI_STREAM,
  keyPrefix: "emergency-intake-voice",
});
