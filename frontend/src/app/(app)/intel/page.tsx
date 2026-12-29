import type { Metadata } from "next";
import { PendingScreen } from "@/components/screens/pending";

export const metadata: Metadata = { title: "Threat Intelligence" };

export default function Page() {
  return <PendingScreen title="Threat Intelligence" description="Indicator sources, matches against traffic, and address lookups." task="E11" />;
}
