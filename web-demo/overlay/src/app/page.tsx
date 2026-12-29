"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect } from "react";

/** The demo opens on the Command Centre. */
export default function Home() {
  const router = useRouter();
  useEffect(() => router.replace("/command"), [router]);
  return (
    <main id="main" className="flex min-h-dvh items-center justify-center px-6">
      <Link href="/command" className="text-ink underline underline-offset-4">
        Open the recorded DECTOVAR demo
      </Link>
    </main>
  );
}
