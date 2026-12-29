import type { Metadata } from "next";
import { Suspense } from "react";
import { IncidentsScreen } from "@/components/screens/incidents-screen";

export const metadata: Metadata = { title: "Incident Investigation" };

export default function Page() {
  return (
    <Suspense>
      <IncidentsScreen />
    </Suspense>
  );
}
