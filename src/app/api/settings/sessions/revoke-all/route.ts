import { handleRevokeAllSessions } from "../route";

export const dynamic = "force-dynamic";

export async function POST() {
  return handleRevokeAllSessions();
}
