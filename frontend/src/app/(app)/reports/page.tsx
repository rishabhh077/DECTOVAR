import type { Metadata } from "next";
import { Suspense } from "react";
import { ReportsScreen } from "@/components/screens/reports-screen";

export const metadata: Metadata = { title: "Reports & Analytics" };

export default function Page() {
  return (
    <Suspense>
      <ReportsScreen />
    </Suspense>
  );
}
