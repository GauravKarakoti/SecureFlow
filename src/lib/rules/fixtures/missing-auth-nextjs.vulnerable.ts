import { NextResponse, type NextRequest } from "next/server";

export async function DELETE(req: NextRequest) {
  const id = req.nextUrl.searchParams.get("id");
  return NextResponse.json({ deleted: id });
}
