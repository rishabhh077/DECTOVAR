import type { Metadata } from "next";
import { PendingScreen } from "@/components/screens/pending";

export const metadata: Metadata = { title: "Reports & Analytics" };

export default function Page() {
  return <PendingScreen title="Reports & Analytics" description="Trends, rule performance and exportable reports." task="E9" />;
}
