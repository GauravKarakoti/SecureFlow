import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import { markWhatsNewAsRead } from "@/lib/actions/changelog";
import { validateRequest } from "@/lib/middleware/validate";
import { changelogMarkReadBodySchema } from "@/lib/validation/schemas";

export const dynamic = "force-dynamic";

/**
 * POST /api/changelog/read
 *
 * Persists the authenticated user's `lastSeenChangelogVersion` once they open
 * the What's New panel.
 */
export async function POST(req: NextRequest) {
  const session = await auth();
  if (!session?.user?.id) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  let parsedVersion: string | undefined;
  const rawBody = await req.text();
  if (rawBody.trim().length > 0) {
    const reconstructedReq = new NextRequest(req.url, {
      method: "POST",
      headers: req.headers,
      body: rawBody,
    });
    const validation = await validateRequest(reconstructedReq, {
      body: changelogMarkReadBodySchema,
    });
    if (!validation.ok) {
      return validation.response;
    }
    parsedVersion = validation.data.body.version;
  }

  const result = await markWhatsNewAsRead(parsedVersion, session.user.id);
  if (!result.ok) {
    const status = result.error === "Authentication required." ? 401 : 400;
    return NextResponse.json({ error: result.error }, { status });
  }

  return NextResponse.json(
    {
      ok: true,
      lastSeenVersion: result.lastSeenVersion,
    },
    { status: 200 },
  );
}
