import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import { can } from "@/lib/auth/permissions";
import { resolveUserWithOrgRole } from "@/lib/auth/org-role";
import { batchReplayDlq } from "@/lib/webhooks/dlq";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const session = await auth();
  const effectiveUser = await resolveUserWithOrgRole(session?.user);
  if (!session?.user || !can(effectiveUser, null, "webhooks:manage")) {
    return NextResponse.json(
      { error: "Forbidden: Owner role required to manage webhooks" },
      { status: 403 },
    );
  }

  let ids: string[] | undefined;
  try {
    const body = await req.json();
    if (Array.isArray(body?.ids)) {
      ids = body.ids;
    }
  } catch {
    // Body is optional; replays all quarantined if omitted
  }

  try {
    const result = await batchReplayDlq(ids);
    return NextResponse.json(result);
  } catch (err: any) {
    return NextResponse.json({ error: err?.message || "Batch replay failed" }, { status: 500 });
  }
}
