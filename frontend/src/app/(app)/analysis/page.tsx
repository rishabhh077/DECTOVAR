import type { Metadata } from "next";
import { PendingScreen } from "@/components/screens/pending";

export const metadata: Metadata = { title: "AI Analysis" };

export default function Page() {
  return <PendingScreen title="AI Analysis" description="Isolation Forest anomaly scores, feature contributions and the model's measured limits." task="E12" />;
}
