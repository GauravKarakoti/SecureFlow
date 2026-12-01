import { auth } from "@/auth";
import { redirect } from "next/navigation";
import IncidentClient from "./incident-client";

export const metadata = {
  title: "Incident Intake | SecureFlow",
  description: "Upload crisis inputs and hear the recommended action read aloud.",
};

export default async function IncidentPage() {
  const session = await auth();
  if (!session?.user?.id) {
    redirect("/login");
  }

  return <IncidentClient />;
}
