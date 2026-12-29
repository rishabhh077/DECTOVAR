import type { Metadata } from "next";
import { PendingScreen } from "@/components/screens/pending";

export const metadata: Metadata = { title: "Live Threat Monitor" };

export default function Page() {
  return <PendingScreen title="Live Threat Monitor" description="Alerts as they are raised, with controls for simulation and replay runs." task="E5" />;
}
