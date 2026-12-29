import type { Metadata } from "next";
import { Suspense } from "react";
import { NetworkScreen } from "@/components/screens/network-screen";

export const metadata: Metadata = { title: "Network Activity" };

export default function Page() {
  return (
    <Suspense>
      <NetworkScreen />
    </Suspense>
  );
}
