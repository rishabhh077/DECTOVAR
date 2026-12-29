import type { Metadata } from "next";
import { Suspense } from "react";
import { CommandScreen } from "@/components/screens/command-screen";

export const metadata: Metadata = { title: "Command Centre" };

export default function Page() {
  return (
    <Suspense>
      <CommandScreen />
    </Suspense>
  );
}
