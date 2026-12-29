import type { Metadata, Viewport } from "next";
import { JetBrains_Mono, Red_Hat_Display, Red_Hat_Text } from "next/font/google";
import { headers } from "next/headers";
import { Providers } from "@/components/providers";
import "./globals.css";

const display = Red_Hat_Display({ variable: "--font-red-hat-display", subsets: ["latin"], weight: ["500", "600", "700", "800"] });
const text = Red_Hat_Text({ variable: "--font-red-hat-text", subsets: ["latin"], weight: ["400", "500", "600", "700"] });
const mono = JetBrains_Mono({ variable: "--font-jetbrains-mono", subsets: ["latin"], weight: ["400", "500"] });

export const metadata: Metadata = {
  title: { default: "DECTOVAR", template: "%s · DECTOVAR" },
  description: "Turning network activity into actionable cyber intelligence.",
  robots: { index: false, follow: false },
};

export const viewport: Viewport = {
  themeColor: "#0f1513",
  colorScheme: "dark",
};

export default async function RootLayout({ children }: LayoutProps<"/">) {
  // Reading the request makes every page render per request, so Next can apply the
  // CSP nonce that src/proxy.ts put on it.
  await headers();
  return (
    <html lang="en-GB" className={`${display.variable} ${text.variable} ${mono.variable}`}>
      <body className="bg-ground text-ink antialiased">
        <a
          href="#main"
          className="fixed top-2 left-2 z-[100] -translate-y-16 rounded-md bg-emerald px-3 py-2 text-sm font-semibold text-emerald-ink transition-transform focus:translate-y-0"
        >
          Skip to content
        </a>
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
