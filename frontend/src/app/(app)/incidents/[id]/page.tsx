import type { Metadata } from "next";
import { IncidentScreen } from "@/components/screens/incident-screen";

export const metadata: Metadata = { title: "Incident" };

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return <IncidentScreen incidentId={id} />;
}
