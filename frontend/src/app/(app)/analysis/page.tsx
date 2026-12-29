import type { Metadata } from "next";
import { Suspense } from "react";
import { AnalysisScreen } from "@/components/screens/analysis-screen";

export const metadata: Metadata = { title: "AI Analysis" };

export default function Page() {
  return (
    <Suspense>
      <AnalysisScreen />
    </Suspense>
  );
}
