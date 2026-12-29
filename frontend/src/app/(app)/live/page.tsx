import type { Metadata } from "next";
import { LiveScreen } from "@/components/screens/live-screen";

export const metadata: Metadata = { title: "Live Threat Monitor" };

export default function Page() {
  return <LiveScreen />;
}
