import type { Metadata } from "next";
import { PendingScreen } from "@/components/screens/pending";

export const metadata: Metadata = { title: "Command Centre" };

export default function Page() {
  return <PendingScreen title="Command Centre" description="Security posture, open work and what the current view is made of." task="E4" />;
}
