import type { Metadata } from "next";
import { Suspense } from "react";
import { IntelScreen } from "@/components/screens/intel-screen";

export const metadata: Metadata = { title: "Threat Intelligence" };

export default function Page() {
  return (
    <Suspense>
      <IntelScreen />
    </Suspense>
  );
}
