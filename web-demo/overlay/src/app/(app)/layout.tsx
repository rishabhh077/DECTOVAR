import { Suspense, type ReactNode } from "react";
import { AppShell } from "@/components/shell/app-shell";
import { DemoBanner } from "@/demo/banner";

export default function AppLayout({ children }: { children: ReactNode }) {
  return (
    <Suspense>
      <AppShell>
        <DemoBanner />
        {children}
      </AppShell>
    </Suspense>
  );
}
