import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { getScanHistoryDetailForUser } from "@/lib/scans/history";

export const GET = withErrorHandler(async function GET(
  _req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new AppError("Unauthorized", 401);
  }

  const { id } = await context.params;
  const item = await getScanHistoryDetailForUser({ id, userId });
  if (!item) {
    throw new AppError("Scan history record not found", 404);
  }

  return NextResponse.json({ scan: item });
});
