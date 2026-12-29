import type { Metadata } from "next";
import { Suspense } from "react";
import { ResponseScreen } from "@/components/screens/response-screen";

export const metadata: Metadata = { title: "Incident Response" };

export default function Page() {
  return (
    <Suspense>
      <ResponseScreen />
    </Suspense>
  );
}
