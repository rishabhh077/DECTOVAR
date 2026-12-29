import type { Metadata } from "next";
import { PendingScreen } from "@/components/screens/pending";

export const metadata: Metadata = { title: "User Profile" };

export default function Page() {
  return <PendingScreen title="User Profile" description="Your account, password and sessions." task="E13" />;
}
