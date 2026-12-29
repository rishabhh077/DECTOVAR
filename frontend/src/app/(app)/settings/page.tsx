import type { Metadata } from "next";
import { PendingScreen } from "@/components/screens/pending";

export const metadata: Metadata = { title: "System Settings" };

export default function Page() {
  return <PendingScreen title="System Settings" description="Rules, sensors, users and the audit log." task="E13" />;
}
