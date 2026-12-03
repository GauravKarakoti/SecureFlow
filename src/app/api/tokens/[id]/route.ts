/**
 * DELETE /api/tokens/[id] - Revoke an API token owned by the signed-in user (#2406).
 */

import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import { withErrorHandler } from "@/lib/middleware/error-handler";
import { revokeApiToken } from "@/lib/actions/settings";

export const dynamic = "force-dynamic";

export const DELETE = withErrorHandler(
  async (_req: NextRequest, context: { params: Promise<{ id: string }> }) => {
    const session = await auth();
    if (!session?.user?.id) {
      return NextResponse.json({ ok: false, error: "Unauthorized" }, { status: 401 });
    }

    const { id } = await context.params;
    if (!id || typeof id !== "string") {
      return NextResponse.json({ ok: false, error: "Invalid token id" }, { status: 400 });
    }

    const result = await revokeApiToken(id);
    if (!result.success) {
      const msg = result.error || "Failed to revoke API token";
      const status = msg.toLowerCase().includes("permission denied")
        ? 403
        : msg.toLowerCase().includes("not found")
          ? 404
          : 400;
      return NextResponse.json({ ok: false, success: false, error: msg }, { status });
    }

    return NextResponse.json({ ok: true, success: true });
  },
);
