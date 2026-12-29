import type { Metadata } from "next";
import { PendingScreen } from "@/components/screens/pending";

export const metadata: Metadata = { title: "Network Activity" };

export default function Page() {
  return <PendingScreen title="Network Activity" description="Traffic volume, protocols, top talkers and the host topology." task="E6" />;
}
