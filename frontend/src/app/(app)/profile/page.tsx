import type { Metadata } from "next";
import { Suspense } from "react";
import { ProfileScreen } from "@/components/screens/profile-screen";

export const metadata: Metadata = { title: "User Profile" };

export default function Page() {
  return (
    <Suspense>
      <ProfileScreen />
    </Suspense>
  );
}
