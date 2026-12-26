import { NextResponse, type NextRequest } from "next/server";

async function getServerSession() {
  return { user: { id: "u_1" } };
}

export async function DELETE(req: NextRequest) {
  const session = await getServerSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const id = req.nextUrl.searchParams.get("id");
  return NextResponse.json({ deleted: id });
}
