import { NextRequest, NextResponse } from "next/server";
import { auth } from "@/auth";
import { withErrorHandler, AppError } from "@/lib/middleware/error-handler";
import { listScanHistoryForUser } from "@/lib/scans/history";

export const GET = withErrorHandler(async function GET(req: NextRequest) {
  const session = await auth();
  const userId = session?.user?.id;
  if (!userId) {
    throw new AppError("Unauthorized", 401);
  }

  const { searchParams } = new URL(req.url);
  const repositoryId = searchParams.get("repositoryId");
  const status = searchParams.get("status");
  const page = Number(searchParams.get("page") || "1");
  const pageSize = Number(searchParams.get("pageSize") || "25");

  const data = await listScanHistoryForUser({
    userId,
    repositoryId,
    status,
    page: Number.isFinite(page) ? page : 1,
    pageSize: Number.isFinite(pageSize) ? pageSize : 25,
  });

  return NextResponse.json(data);
});
