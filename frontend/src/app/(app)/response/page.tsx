import type { Metadata } from "next";
import { PendingScreen } from "@/components/screens/pending";

export const metadata: Metadata = { title: "Incident Response" };

export default function Page() {
  return <PendingScreen title="Incident Response" description="Response actions proposed, approved and recorded. People carry them out." task="E8" />;
}
