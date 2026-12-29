import type { Metadata } from "next";
import { PendingScreen } from "@/components/screens/pending";

export const metadata: Metadata = { title: "Incident Investigation" };

export default function Page() {
  return <PendingScreen title="Incident Investigation" description="Correlated incidents and the alerts and evidence behind them." task="E7" />;
}
