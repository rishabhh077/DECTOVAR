import {
  Activity,
  ClipboardCheck,
  FileBarChart2,
  FolderSearch,
  Gauge,
  Network,
  ScanSearch,
  Settings2,
  Sigma,
  type LucideIcon,
} from "lucide-react";

export interface NavItem {
  href: string;
  label: string;
  icon: LucideIcon;
  /** Module(s) the screen is built on, shown as a quiet hint. */
  modules: string;
}

export interface NavGroup {
  label: string;
  items: NavItem[];
}

export const NAV: NavGroup[] = [
  {
    label: "Monitor",
    items: [
      { href: "/command", label: "Command Centre", icon: Gauge, modules: "ORACLE · LEVI" },
      { href: "/live", label: "Live Threat Monitor", icon: Activity, modules: "ARES · run engine" },
      { href: "/network", label: "Network Activity", icon: Network, modules: "GHOST" },
    ],
  },
  {
    label: "Investigate",
    items: [
      { href: "/incidents", label: "Incident Investigation", icon: FolderSearch, modules: "TITAN · LEVI" },
      { href: "/intel", label: "Threat Intelligence", icon: ScanSearch, modules: "CIPHER" },
      { href: "/analysis", label: "AI Analysis", icon: Sigma, modules: "PHANTOM" },
    ],
  },
  {
    label: "Respond",
    items: [
      { href: "/response", label: "Incident Response", icon: ClipboardCheck, modules: "TITAN" },
      { href: "/reports", label: "Reports & Analytics", icon: FileBarChart2, modules: "ORACLE" },
    ],
  },
  {
    label: "System",
    items: [{ href: "/settings", label: "System Settings", icon: Settings2, modules: "Admin" }],
  },
];

export function isActive(pathname: string, href: string): boolean {
  return pathname === href || pathname.startsWith(`${href}/`) || (href === "/incidents" && pathname.startsWith("/alerts/"));
}

export function titleFor(pathname: string): string {
  if (pathname.startsWith("/profile")) return "User Profile";
  for (const g of NAV) for (const i of g.items) if (isActive(pathname, i.href)) return i.label;
  return "DECTOVAR";
}
